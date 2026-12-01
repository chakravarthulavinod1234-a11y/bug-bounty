"""Surface classification helpers for the attack-surface phase.

Pure functions over already-fetched responses: no network access lives here, so
the phase keeps a single HTTP path through ``ctx.http``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from scanner.detection.intel import load

ADMIN_PATHS_FILE = "fingerprints/admin_paths.json"

#: Probe budget split per surface category (total request budget is separate).
CATEGORY_ORDER: tuple[str, ...] = (
    "debug",
    "admin",
    "documentation",
    "graphql",
    "monitoring",
    "api",
    "upload",
    "staging",
)

#: Maximum probes per category per origin, so one category cannot eat the budget.
CATEGORY_CAP: dict[str, int] = {
    "debug": 16,
    "admin": 20,
    "documentation": 14,
    "graphql": 5,
    "monitoring": 12,
    "api": 7,
    "upload": 10,
    "staging": 9,
}

DEFAULT_ADMIN_PATHS: dict[str, list[str]] = {
    "admin": [
        "/admin/", "/admin", "/admin/login", "/administrator/", "/wp-admin/",
        "/wp-login.php", "/manager/html", "/console", "/backend", "/cpanel",
        "/dashboard", "/login", "/phpmyadmin/",
    ],
    "staging": ["/staging", "/stage", "/dev", "/test", "/uat", "/qa", "/preprod", "/demo"],
    "documentation": [
        "/docs", "/documentation", "/api-docs", "/swagger", "/swagger-ui", "/swagger.json",
        "/openapi.json", "/api/openapi.json", "/redoc", "/api/docs",
    ],
    "graphql": ["/graphql", "/api/graphql", "/graphql/v1", "/gql", "/graphiql"],
    "api": ["/api", "/api/v1", "/api/v2", "/rest", "/rpc"],
    "debug": [
        "/phpinfo.php", "/info.php", "/server-status", "/server-info", "/debug", "/debug/vars",
        "/actuator", "/actuator/env", "/actuator/health", "/actuator/metrics", "/trace",
        "/elmah.axd",
    ],
    "monitoring": [
        "/metrics", "/status", "/health", "/healthz", "/version", "/grafana", "/grafana/",
        "/kibana", "/prometheus", "/monitoring",
    ],
    "upload": ["/uploads/", "/upload", "/files/", "/media/", "/assets/", "/downloads/", "/backup"],
}

#: Paths that represent a debug interface with extra severity weight.
HIGH_VALUE_DEBUG_HINTS: tuple[str, ...] = (
    "actuator/env",
    "actuator/configprops",
    "debug/pprof",
    "debug/vars",
    "phpinfo",
    "server-status",
    "server-info",
    "internal/debug",
    "elmah",
)

UPLOAD_HINTS: tuple[str, ...] = ("/upload", "/files", "/media", "/download", "/storage", "/backup")

STAGING_HOST_HINTS: tuple[str, ...] = ("staging", "stage", "dev", "test", "uat", "qa", "preprod", "sandbox")

_ADMIN_BODY_RE = re.compile(r"\b(admin|administrator|login|sign in|dashboard|console|control panel)\b", re.I)
_ADMIN_TITLE_RE = re.compile(r"\b(admin|administrator|dashboard|console|control panel)\b", re.I)
_INDEX_LISTING_RE = re.compile(r"(index of /|directory listing|<title>\s*index of)", re.I)
_SENSITIVE_BODY_RE = re.compile(
    r"(password|passwd|secret|api[_-]?key|access[_-]?key|token|credential|private[_-]?key"
    r"|jdbc:|DATABASE_URL|connection[_-]?string)",
    re.I,
)
_JSON_START_RE = re.compile(r"^\s*[\[{]")


# --------------------------------------------------------------------------- #
# Probe plan
# --------------------------------------------------------------------------- #


def load_admin_paths() -> tuple[dict[str, list[str]], str]:
    """Load the probe path catalogue; falls back to a built-in minimal set."""
    raw = load(ADMIN_PATHS_FILE, None)
    if isinstance(raw, Mapping):
        groups: dict[str, list[str]] = {}
        for category, entries in raw.items():
            if str(category).startswith("_") or not isinstance(entries, (list, tuple)):
                continue
            paths = []
            for entry in entries:
                path = str(entry).strip()
                if not path:
                    continue
                if not path.startswith("/"):
                    path = "/" + path
                if path not in paths:
                    paths.append(path)
            if paths:
                groups[str(category)] = paths
        if groups:
            return groups, ADMIN_PATHS_FILE
    return {k: list(v) for k, v in DEFAULT_ADMIN_PATHS.items()}, "builtin-fallback"


def build_probe_plan(
    groups: Mapping[str, Sequence[str]],
    per_origin_budget: int,
) -> list[tuple[str, str]]:
    """Ordered ``(category, path)`` plan trimmed to ``per_origin_budget`` entries.

    Categories are interleaved round-robin in :data:`CATEGORY_ORDER` priority so a
    tight budget still covers admin, debug and documentation surfaces.
    """
    budget = max(1, int(per_origin_budget))
    queues: list[tuple[str, list[str]]] = []
    for category in CATEGORY_ORDER:
        paths = list(groups.get(category) or [])
        if not paths:
            continue
        queues.append((category, paths[: CATEGORY_CAP.get(category, 10)]))
    for category, paths in groups.items():  # categories not in the priority list
        if category not in CATEGORY_ORDER and paths:
            queues.append((category, list(paths)[:6]))

    plan: list[tuple[str, str]] = []
    seen: set[str] = set()
    index = 0
    while len(plan) < budget and queues:
        progressed = False
        for category, paths in list(queues):
            if index >= len(paths):
                continue
            path = paths[index]
            progressed = True
            if path not in seen:
                seen.add(path)
                plan.append((category, path))
                if len(plan) >= budget:
                    break
        if not progressed:
            break
        index += 1
    return plan


# --------------------------------------------------------------------------- #
# Response classification
# --------------------------------------------------------------------------- #


@dataclass
class SurfaceHit:
    """A confirmed surface discovered at a URL."""

    category: str
    url: str
    kind: str  # asset kind: admin_panel | staging | documentation | debug_interface | ...
    status: int | None = None
    title: str = ""
    content_type: str = ""
    confidence: float = 0.7
    meta: dict[str, Any] = field(default_factory=dict)


def api_bases_from_spec(text: str, origin: str) -> list[tuple[str, str]]:
    """Derive declared API base URLs from an OpenAPI/Swagger document.

    Returns ``(base_url, evidence)`` pairs.  Relative ``basePath``/server URLs are
    resolved against the probed origin; absolute references are kept verbatim as
    documentation of where the API is published (they are never requested).
    """
    payload = _try_json(text)
    if not isinstance(payload, Mapping):
        return []
    if "openapi" not in payload and "swagger" not in payload:
        return []
    origin = origin.rstrip("/")
    bases: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(value: str, evidence: str) -> None:
        value = (value or "").strip().rstrip("/")
        if not value:
            return
        if value.startswith("/"):
            value = origin + value
        if value.lower() in seen:
            return
        seen.add(value.lower())
        bases.append((value, evidence))

    servers = payload.get("servers")
    if isinstance(servers, list):
        for server in servers[:5]:
            if isinstance(server, Mapping) and server.get("url"):
                _add(str(server["url"]), f"{ADMIN_PATHS_FILE}:openapi servers[]")
    base_path = payload.get("basePath")
    if isinstance(base_path, str) and base_path:
        _add(base_path, f"{ADMIN_PATHS_FILE}:swagger basePath")
    host = payload.get("host")
    if isinstance(host, str) and host and base_path:
        schemes = payload.get("schemes") or ["https"]
        scheme = schemes[0] if isinstance(schemes, list) and schemes else "https"
        _add(f"{scheme}://{host}", f"{ADMIN_PATHS_FILE}:swagger host")
    return bases


_SAFE_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9_-]{1,63}(?<!-))+$"
)


def parse_crtsh_names(payload: Any, domain: str) -> list[str]:
    """Extract unique in-domain hostnames from a crt.sh JSON payload.

    crt.sh returns ``[{"common_name": ..., "name_value": "a\nb"}, ...]``; the
    ``name_value`` field is newline-separated and may contain wildcards.
    """
    domain = (domain or "").strip().lower().strip(".")
    if not isinstance(payload, list) or not domain:
        return []
    names: list[str] = []
    seen: set[str] = set()
    for entry in payload:
        if not isinstance(entry, Mapping):
            continue
        for field_name in ("common_name", "name_value"):
            raw = entry.get(field_name) or ""
            for line in str(raw).splitlines():
                value = line.strip().lower().strip(".")
                if value.startswith("*."):
                    value = value[2:]
                if not value or value == domain:
                    continue
                if not value.endswith("." + domain):
                    continue
                if any(ch in value for ch in " /@:") or value in seen:
                    continue
                seen.add(value)
                names.append(value)
    return names


def looks_like_json(resp: Any) -> bool:
    ctype = (getattr(resp, "content_type", "") or "").lower()
    if "json" in ctype:
        return True
    text = getattr(resp, "text", "") or ""
    return bool(_JSON_START_RE.match(text[:200])) and "html" not in ctype


def body_is_graphql(payload: Any) -> bool:
    """GraphQL servers answer with a ``data`` or ``errors`` object."""
    return isinstance(payload, Mapping) and ("data" in payload or "errors" in payload)


def classify_admin(resp: Any, category: str = "admin") -> SurfaceHit | None:
    """Classify an admin-panel candidate response."""
    status = getattr(resp, "status", None)
    if status not in (200, 401, 403):
        return None
    text = (getattr(resp, "text", "") or "")[:60_000]
    title = extract_response_title(text)
    ctype = (getattr(resp, "content_type", "") or "").lower()

    if status in (401, 403):
        # Authentication wall: the panel exists even when we cannot see a body.
        return SurfaceHit(
            category=category, url=resp.url, kind="admin_panel", status=status,
            title=title, content_type=ctype, confidence=0.8,
            meta={"auth_required": True},
        )

    if "html" not in ctype and ctype:
        return None
    plausible = bool(
        _ADMIN_BODY_RE.search(text[:20_000])
        or _ADMIN_TITLE_RE.search(title)
        or re.search(r"(login|password|username)\s*[:=]", text[:20_000], re.I)
    )
    if not plausible:
        return None
    return SurfaceHit(
        category=category, url=resp.url, kind="admin_panel", status=status,
        title=title, content_type=ctype, confidence=0.75,
        meta={"login_form": bool(re.search(r"<form|type=[\"']password", text, re.I))},
    )


def extract_response_title(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.I | re.S)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:200]


def classify_debug(path: str, resp: Any) -> SurfaceHit | None:
    """Classify a debug/actuator/monitoring response."""
    status = getattr(resp, "status", None)
    if status not in (200, 401, 403):
        return None
    text = (getattr(resp, "text", "") or "")[:200_000]
    ctype = (getattr(resp, "content_type", "") or "").lower()
    path_lower = (path or "").lower()
    title = extract_response_title(text)

    evidence_markers: list[str] = []
    if "actuator" in path_lower:
        payload = _try_json(text)
        if isinstance(payload, Mapping) and (
            "_links" in payload or "propertySources" in payload or "activeProfiles" in payload
            or "status" in payload or "components" in payload
        ):
            evidence_markers.append("spring-actuator payload")
    if "phpinfo" in path_lower and re.search(r"PHP Version|phpinfo\(\)|DOCUMENT_ROOT", text, re.I):
        evidence_markers.append("phpinfo output")
    if "server-status" in path_lower and re.search(r"Apache Server Status|Server Version|Total Accesses", text, re.I):
        evidence_markers.append("apache server-status output")
    if "server-info" in path_lower and re.search(r"Server Information|Server Version|DocumentRoot", text, re.I):
        evidence_markers.append("apache server-info output")
    if "metrics" in path_lower and re.search(r"^#\s*(HELP|TYPE)\s+\w+", text, re.M):
        evidence_markers.append("prometheus metrics")
    if "debug" in path_lower:
        payload = _try_json(text)
        if isinstance(payload, Mapping) and any(
            key in payload for key in ("env", "environment", "debug", "config", "sessions", "workers")
        ):
            evidence_markers.append("debug state payload")
        elif re.search(r"(goroutine|pprof|heap|debug vars)", text, re.I):
            evidence_markers.append("debug output")

    if not evidence_markers:
        if status in (401, 403) and any(h in path_lower for h in HIGH_VALUE_DEBUG_HINTS):
            evidence_markers.append(f"protected {path} ({status})")
        else:
            return None

    sensitive = bool(_SENSITIVE_BODY_RE.search(text))
    return SurfaceHit(
        category="debug",
        url=resp.url,
        kind="debug_interface",
        status=status,
        title=title,
        content_type=ctype,
        confidence=0.85 if len(evidence_markers) > 1 or sensitive else 0.7,
        meta={
            "markers": evidence_markers,
            "sensitive_content": sensitive,
            "high_value": any(h in path_lower for h in HIGH_VALUE_DEBUG_HINTS),
            "body_bytes": len(text),
        },
    )


def classify_documentation(path: str, resp: Any) -> SurfaceHit | None:
    status = getattr(resp, "status", None)
    if status != 200:
        return None
    text = (getattr(resp, "text", "") or "")[:200_000]
    payload = _try_json(text)
    path_lower = (path or "").lower()
    if isinstance(payload, Mapping):
        if "openapi" in payload or "swagger" in payload:
            version = str(payload.get("openapi") or payload.get("swagger") or "")
            title = ""
            info = payload.get("info")
            if isinstance(info, Mapping):
                title = str(info.get("title") or "")
            return SurfaceHit(
                category="documentation", url=resp.url, kind="documentation", status=status,
                title=title or f"API specification ({version})".strip(),
                content_type=getattr(resp, "content_type", "") or "", confidence=0.9,
                meta={"spec_version": version, "path_count": len(payload.get("paths") or {})},
            )
        return None
    if path_lower.endswith((".json", ".yaml", ".yml")):
        return None
    if re.search(r"(swagger-ui|SwaggerUIBundle|redoc|api documentation|<title>[^<]*(doc|api)[^<]*</title>)",
                 text, re.I):
        return SurfaceHit(
            category="documentation", url=resp.url, kind="documentation", status=status,
            title=extract_response_title(text), content_type=getattr(resp, "content_type", "") or "",
            confidence=0.7, meta={},
        )
    return None


def classify_api(path: str, resp: Any) -> SurfaceHit | None:
    if getattr(resp, "status", None) != 200:
        return None
    text = (getattr(resp, "text", "") or "")[:50_000]
    payload = _try_json(text)
    if payload is None:
        return None
    if body_is_graphql(payload) and any(h in (path or "").lower() for h in ("graphql", "gql")):
        return None
    return SurfaceHit(
        category="api", url=resp.url, kind="api", status=200,
        title=extract_response_title(text), content_type=getattr(resp, "content_type", "") or "",
        confidence=0.7, meta={"json_root": type(payload).__name__},
    )


def classify_upload(path: str, resp: Any) -> SurfaceHit | None:
    if getattr(resp, "status", None) not in (200, 401, 403):
        return None
    path_lower = (path or "").lower()
    text = (getattr(resp, "text", "") or "")[:60_000]
    ctype = (getattr(resp, "content_type", "") or "").lower()
    if "html" in ctype and _INDEX_LISTING_RE.search(text[:20_000]):
        return SurfaceHit(
            category="upload", url=resp.url, kind="upload_service", status=200,
            title=extract_response_title(text), content_type=ctype, confidence=0.85,
            meta={"directory_listing": True,
                  "entry_count": len(re.findall(r"<li>|<a\s+href=", text, re.I))},
        )
    if path_lower.rstrip("/") in {"/upload", "/uploads"} and getattr(resp, "status", None) in (200, 401, 403):
        return SurfaceHit(
            category="upload", url=resp.url, kind="upload_service", status=resp.status,
            title=extract_response_title(text), content_type=ctype, confidence=0.55, meta={},
        )
    return None


def classify_monitoring(path: str, resp: Any) -> SurfaceHit | None:
    if getattr(resp, "status", None) not in (200, 401, 403):
        return None
    text = (getattr(resp, "text", "") or "")[:200_000]
    payload = _try_json(text)
    path_lower = (path or "").lower()
    if isinstance(payload, Mapping):
        if any(k in payload for k in ("status", "version", "build", "commit")):
            return SurfaceHit(
                category="monitoring", url=resp.url, kind="monitoring", status=resp.status,
                title="", content_type=getattr(resp, "content_type", "") or "", confidence=0.7,
                meta={"keys": sorted(str(k) for k in payload)[:8]},
            )
    if re.search(r"^\s*#\s*(HELP|TYPE)\s+\w+", text, re.M):
        return SurfaceHit(
            category="monitoring", url=resp.url, kind="monitoring", status=resp.status,
            title="", content_type=getattr(resp, "content_type", "") or "", confidence=0.9,
            meta={"format": "prometheus"},
        )
    if any(h in path_lower for h in ("grafana", "kibana", "prometheus", "zabbix", "nagios")):
        if re.search(r"(grafana|kibana|prometheus|zabbix|nagios)", text, re.I):
            return SurfaceHit(
                category="monitoring", url=resp.url, kind="monitoring", status=resp.status,
                title=extract_response_title(text),
                content_type=getattr(resp, "content_type", "") or "", confidence=0.7, meta={},
            )
    return None


def classify_staging(path: str, resp: Any) -> SurfaceHit | None:
    """A staging/dev path is only reported when it actually serves a page."""
    if getattr(resp, "status", None) != 200:
        return None
    ctype = (getattr(resp, "content_type", "") or "").lower()
    text = (getattr(resp, "text", "") or "")[:60_000]
    if "html" not in ctype and not text.lstrip().startswith("<"):
        return None
    if len(text.strip()) < 40:
        return None
    return SurfaceHit(
        category="staging", url=resp.url, kind="staging", status=200,
        title=extract_response_title(text), content_type=ctype, confidence=0.6, meta={},
    )


def _try_json(text: str) -> Any:
    stripped = (text or "").strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return json.loads(stripped[:500_000])
    except (json.JSONDecodeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# Third-party / cloud references
# --------------------------------------------------------------------------- #

CLOUD_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("object_storage", "aws_s3",
     re.compile(r"https?://([a-z0-9][a-z0-9.\-]{1,62}\.s3(?:[.\-][a-z0-9\-]+)*\.amazonaws\.com)", re.I)),
    ("object_storage", "aws_s3_path",
     re.compile(r"https?://s3(?:[.\-][a-z0-9\-]+)*\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,62})", re.I)),
    ("object_storage", "azure_blob",
     re.compile(r"https?://([a-z0-9]{3,24}\.blob\.core\.windows\.net)", re.I)),
    ("object_storage", "gcs",
     re.compile(r"https?://storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,62})", re.I)),
    ("object_storage", "gcs_bucket",
     re.compile(r"https?://([a-z0-9][a-z0-9.\-]{1,62}\.storage\.googleapis\.com)", re.I)),
    ("object_storage", "digitalocean_spaces",
     re.compile(r"https?://([a-z0-9][a-z0-9.\-]{1,62}\.digitaloceanspaces\.com)", re.I)),
    ("object_storage", "r2",
     re.compile(r"https?://([a-z0-9][a-z0-9\-]{1,62}\.r2\.dev)", re.I)),
    ("cdn", "cloudfront",
     re.compile(r"https?://([a-z0-9]{6,20}\.cloudfront\.net)", re.I)),
    ("cdn", "cloudflare_r2_public",
     re.compile(r"https?://([a-z0-9][a-z0-9\-]{1,62}\.[a-z0-9\-]+\.r2\.cloudflarestorage\.com)", re.I)),
    ("cloud_reference", "firebase_hosting",
     re.compile(r"https?://([a-z0-9][a-z0-9\-]{1,62}\.firebaseapp\.com)", re.I)),
    ("cloud_reference", "firebase_realtime_db",
     re.compile(r"https?://([a-z0-9][a-z0-9\-]{1,62}\.(?:firebaseio\.com|firebasedatabase\.app))", re.I)),
    ("cloud_reference", "supabase",
     re.compile(r"https?://([a-z0-9][a-z0-9\-]{1,62}\.supabase\.co)", re.I)),
)

INTEGRATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google-analytics", re.compile(r"(google-analytics\.com|googletagmanager\.com/gtag|gtag\()", re.I)),
    ("google-tag-manager", re.compile(r"googletagmanager\.com/gtm\.js", re.I)),
    ("segment", re.compile(r"cdn\.segment\.(?:com|io)", re.I)),
    ("hotjar", re.compile(r"static\.hotjar\.(?:com|io)", re.I)),
    ("sentry", re.compile(r"(browser\.sentry-cdn\.com|ingest\.sentry\.io|sentry\.io/api)", re.I)),
    ("stripe", re.compile(r"js\.stripe\.com", re.I)),
    ("recaptcha", re.compile(r"(google\.com/recaptcha|gstatic\.com/recaptcha)", re.I)),
    ("hcaptcha", re.compile(r"hcaptcha\.com", re.I)),
    ("intercom", re.compile(r"widget\.intercom\.io", re.I)),
    ("hubspot", re.compile(r"(js\.hs-scripts\.com|js\.hsforms\.net|hs-analytics\.net)", re.I)),
    ("mixpanel", re.compile(r"cdn\.mxpnl\.com", re.I)),
    ("amplitude", re.compile(r"cdn\.amplitude\.com", re.I)),
    ("facebook-pixel", re.compile(r"connect\.facebook\.net/[a-z_]+/fbevents\.js", re.I)),
    ("linkedin-insight", re.compile(r"snap\.licdn\.com", re.I)),
    ("newrelic", re.compile(r"js-agent\.newrelic\.com", re.I)),
    ("datadog", re.compile(r"(datadoghq-browser-agent|www\.datadoghq\.com)", re.I)),
    ("zendesk", re.compile(r"(static\.zdassets\.com|zendesk\.com/embeddable)", re.I)),
    ("optimizely", re.compile(r"cdn\.optimizely\.com", re.I)),
    ("cloudflare-turnstile", re.compile(r"challenges\.cloudflare\.com/turnstile", re.I)),
    ("cloudflare-insights", re.compile(r"static\.cloudflareinsights\.com", re.I)),
    ("algolia", re.compile(r"cdn\.jsdelivr\.net/npm/algoliasearch|algolia\.net", re.I)),
    ("auth0", re.compile(r"cdn\.auth0\.com", re.I)),
    ("firebase-sdk", re.compile(r"gstatic\.com/firebasejs/", re.I)),
)

CDN_HEADER_RULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("Cloudflare", "cdn", ("cf-ray",)),
    ("Amazon CloudFront", "cdn", ("x-amz-cf-id",)),
    ("Akamai", "cdn", ("x-akamai-transformed", "x-akamai-request-id")),
    ("Fastly", "cdn", ("x-fastly-request-id",)),
    ("Azure Front Door", "cdn", ("x-azure-ref",)),
    ("Sucuri", "waf", ("x-sucuri-id",)),
    ("AWS WAF", "waf", ("x-amzn-waf-action",)),
    ("Varnish", "cdn", ("x-varnish",)),
)


@dataclass(frozen=True)
class Reference:
    kind: str
    provider: str
    value: str


def extract_cloud_references(text: str, limit: int = 40) -> list[Reference]:
    """Object-storage / CDN / hosting references embedded in a body."""
    if not text:
        return []
    found: list[Reference] = []
    seen: set[tuple[str, str]] = set()
    haystack = text[:400_000]
    for kind, provider, pattern in CLOUD_PATTERNS:
        for match in pattern.finditer(haystack):
            value = match.group(1).strip().strip("/")
            if not value:
                continue
            key = (provider, value.lower())
            if key in seen:
                continue
            seen.add(key)
            found.append(Reference(kind=kind, provider=provider, value=value))
            if len(found) >= limit:
                return found
    return found


def extract_integrations(asset_urls: Iterable[str], body: str = "", limit: int = 30) -> list[str]:
    """Third-party integration names referenced by script/link URLs or inline JS."""
    blob = "\n".join([*(str(u) for u in asset_urls), (body or "")[:200_000]])
    if not blob:
        return []
    found: list[str] = []
    for name, pattern in INTEGRATION_PATTERNS:
        if pattern.search(blob):
            found.append(name)
        if len(found) >= limit:
            break
    return found


def cdn_from_headers(headers: Mapping[str, str]) -> list[tuple[str, str]]:
    """``(provider, kind)`` pairs evidenced purely by response headers."""
    header_map = {str(k).lower(): str(v or "") for k, v in (headers or {}).items()}
    results: list[tuple[str, str]] = []
    for provider, kind, names in CDN_HEADER_RULES:
        if any(name in header_map for name in names):
            results.append((provider, kind))
    via = header_map.get("via", "").lower()
    if "cloudfront" in via and not any(p == "Amazon CloudFront" for p, _ in results):
        results.append(("Amazon CloudFront", "cdn"))
    server = header_map.get("server", "").lower()
    if server.startswith("cloudflare") and not any(p == "Cloudflare" for p, _ in results):
        results.append(("Cloudflare", "cdn"))
    return results


def is_staging_host(hostname: str) -> str | None:
    """Return the matching staging hint when the hostname looks non-production."""
    labels = (hostname or "").lower().split(".")
    for label in labels[:-2] or labels:
        for hint in STAGING_HOST_HINTS:
            if label == hint or label.startswith(hint + "-") or label.startswith(hint):
                if label == hint or label.startswith(hint + "-"):
                    return hint
    return None


def parse_ports_from_nmap_grepable(output: str) -> list[dict[str, Any]]:
    """Extract open TCP ports from ``nmap -oG`` output."""
    ports: list[dict[str, Any]] = []
    for line in (output or "").splitlines():
        if not line.startswith("Host:") or "Ports:" not in line:
            continue
        ports_field = line.split("Ports:", 1)[1].strip()
        for entry in ports_field.split(","):
            parts = entry.strip().split("/")
            if len(parts) < 5 or parts[1] != "open":
                continue
            try:
                port = int(parts[0])
            except ValueError:
                continue
            ports.append(
                {
                    "port": port,
                    "protocol": parts[2] or "tcp",
                    "service": parts[4] or "",
                }
            )
    return ports


__all__ = [
    "ADMIN_PATHS_FILE",
    "CATEGORY_CAP",
    "CLOUD_PATTERNS",
    "DEFAULT_ADMIN_PATHS",
    "INTEGRATION_PATTERNS",
    "Reference",
    "SurfaceHit",
    "api_bases_from_spec",
    "body_is_graphql",
    "build_probe_plan",
    "cdn_from_headers",
    "classify_admin",
    "classify_api",
    "classify_debug",
    "classify_documentation",
    "classify_monitoring",
    "classify_staging",
    "classify_upload",
    "extract_cloud_references",
    "extract_integrations",
    "extract_response_title",
    "is_staging_host",
    "load_admin_paths",
    "looks_like_json",
    "parse_crtsh_names",
    "parse_ports_from_nmap_grepable",
]
