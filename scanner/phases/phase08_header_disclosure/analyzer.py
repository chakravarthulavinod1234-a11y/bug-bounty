"""Pure analysis helpers for the header & metadata disclosure phase.

The phase collects :class:`~scanner.engine.http.HttpResponse` objects; this module turns
them into aggregated, per-origin issues.  Everything here is side-effect free so the
grouping/severity logic can be reasoned about (and unit tested) independently from the
HTTP layer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from scanner.engine.http import HttpResponse
from scanner.engine.records import Severity
from scanner.phases.phase08_header_disclosure.rules import HeaderRules

# --------------------------------------------------------------------------- #
# Severity helpers
# --------------------------------------------------------------------------- #

_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}


def severity_rank(value: str) -> int:
    return _RANK.get(str(value).lower(), 5)


def highest_severity(*values: str) -> str:
    """Return the most severe value of the given strings (``informational`` if empty)."""
    candidates = [v for v in values if v]
    if not candidates:
        return Severity.INFO.value
    return min(candidates, key=severity_rank)


# --------------------------------------------------------------------------- #
# Issue model
# --------------------------------------------------------------------------- #


@dataclass
class HeaderIssue:
    """One de-duplicated, aggregated header/metadata problem for a single origin."""

    kind: str
    title: str
    severity: str
    description: str
    impact: str
    remediation: str
    cwe: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    evidence_extra: dict[str, Any] = field(default_factory=dict)
    representative: HttpResponse | None = None
    confidence: float = 0.9


@dataclass
class CorsObservation:
    url: str
    acao: str = ""
    allows_credentials: bool = False
    allow_methods: str = ""
    allow_headers: str = ""
    expose_headers: str = ""
    vary: str = ""
    requested_origin: str = ""
    is_probe: bool = False
    response: HttpResponse | None = None

    @property
    def wildcard(self) -> bool:
        return self.acao.strip() == "*"

    @property
    def reflected(self) -> bool:
        return bool(self.requested_origin) and self.acao.strip() == self.requested_origin.strip()

    @property
    def null_origin(self) -> bool:
        return self.acao.strip().lower() == "null"


# --------------------------------------------------------------------------- #
# Small utilities
# --------------------------------------------------------------------------- #

def is_html(resp: HttpResponse) -> bool:
    ctype = (resp.content_type or "").lower()
    if "html" in ctype:
        return True
    body = (resp.text or "")[:400].lower()
    return body.lstrip().startswith("<!doctype html") or "<html" in body


def flatten_json(value: Any, prefix: str = "", depth: int = 0) -> list[tuple[str, Any]]:
    """Flatten a nested JSON structure into ``(dotted.key, scalar)`` pairs."""
    out: list[tuple[str, Any]] = []
    if depth > 6:
        return out
    if isinstance(value, dict):
        for key, item in value.items():
            dotted = f"{prefix}.{key}" if prefix else str(key)
            out.extend(flatten_json(item, dotted, depth + 1))
    elif isinstance(value, list):
        for index, item in enumerate(value[:25]):
            dotted = f"{prefix}[{index}]" if prefix else f"[{index}]"
            out.extend(flatten_json(item, dotted, depth + 1))
    else:
        out.append((prefix, value))
    return out


def parse_set_cookie(raw: str) -> list[dict[str, Any]]:
    """Parse one or more ``Set-Cookie`` header values into cookie dictionaries.

    ``HttpResponse.headers`` merges repeated header lines with ``", "`` which is
    ambiguous for cookies (``Expires`` also contains a comma), so this parser only
    splits on a comma that is followed by a ``name=`` token.
    """
    if not raw:
        return []
    parts = re.split(r",(?=\s*[A-Za-z0-9_.\-!#$%&'*+^`|~]+=)", raw)
    cookies: list[dict[str, Any]] = []
    for part in parts:
        chunk = part.strip()
        if not chunk or "=" not in chunk:
            continue
        pair, _, attr_blob = chunk.partition(";")
        name, _, value = pair.partition("=")
        name = name.strip()
        if not name:
            continue
        attributes: dict[str, str] = {}
        for raw_attr in attr_blob.split(";"):
            raw_attr = raw_attr.strip()
            if not raw_attr:
                continue
            attr_name, _, attr_value = raw_attr.partition("=")
            attributes[attr_name.strip().lower()] = attr_value.strip()
        cookies.append(
            {
                "name": name,
                "value": value.strip(),
                "attributes": attributes,
                "raw": chunk[:400],
            }
        )
    return cookies


_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}")


def looks_like_jwt(value: str) -> bool:
    return bool(_JWT_RE.search(value or ""))


def parse_csp(policy: str) -> dict[str, list[str]]:
    """Parse a CSP header value into ``{directive: [sources...]}``.

    Kept deliberately small: CSP is a ``;``-separated list of directives whose first
    token is the directive name and whose remaining tokens are source expressions.
    """
    directives: dict[str, list[str]] = {}
    for chunk in (policy or "").split(";"):
        tokens = chunk.strip().split()
        if not tokens:
            continue
        name = tokens[0].strip().lower()
        directives[name] = [t.strip() for t in tokens[1:]]
    return directives


def csp_weakness_keys(policy: str) -> list[str]:
    """Return the weakness keys (matching ``csp_weaknesses``) present in a policy."""
    directives = parse_csp(policy)
    found: list[str] = []
    all_sources = [source.lower() for sources in directives.values() for source in sources]
    if any("'unsafe-inline'" in s for s in all_sources):
        found.append("unsafe-inline")
    if any("'unsafe-eval'" in s for s in all_sources):
        found.append("unsafe-eval")
    script_sources = [
        s
        for name, sources in directives.items()
        if name in {"script-src", "default-src", "script-src-elem"}
        for s in sources
    ]
    if any(s.strip() == "*" for s in script_sources):
        found.append("wildcard_source")
    if any(s.lower().startswith("data:") for s in script_sources):
        found.append("data_source")
    if any(s.lower().startswith("http://") for s in all_sources):
        found.append("http_source")
    return found


# --------------------------------------------------------------------------- #
# Per-origin accumulator
# --------------------------------------------------------------------------- #


@dataclass
class OriginHeaderAnalysis:
    """Aggregates every header observation belonging to one origin."""

    origin: str
    rules: HeaderRules
    responses: list[HttpResponse] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    # header buckets: header -> {value -> {"urls": set, "count": int}}
    banners: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    internal_hosts: dict[str, dict[str, Any]] = field(default_factory=dict)
    debug_headers: dict[str, dict[str, Any]] = field(default_factory=dict)
    correlation_headers: dict[str, int] = field(default_factory=dict)
    session_headers: dict[str, str] = field(default_factory=dict)
    forwarded_headers: dict[str, str] = field(default_factory=dict)
    forwarded_echo: list[str] = field(default_factory=list)
    #: id(response) -> Origin header value used for that request (CORS reflection probes).
    probe_origins: dict[int, str] = field(default_factory=dict)

    cors_observations: list[CorsObservation] = field(default_factory=list)
    csp_observations: list[tuple[str, HttpResponse]] = field(default_factory=list)
    csp_report_only: list[HttpResponse] = field(default_factory=list)
    cache_candidates: list[tuple[HttpResponse, list[str], str]] = field(default_factory=list)
    hardening_missing: dict[str, int] = field(default_factory=dict)
    hardening_present: dict[str, int] = field(default_factory=dict)
    html_responses: int = 0
    #: (url, method, probe_origin) of every response already merged, so a URL requested
    #: twice (plain GET + forged-Origin probe) is counted once per distinct request.
    _seen: set[tuple[str, str, str]] = field(default_factory=set, repr=False)

    # ------------------------------------------------------------------ #
    def add(self, resp: HttpResponse) -> None:
        """Record every disclosing header of one response."""
        if not resp or resp.error or resp.status is None:
            return
        key = (resp.url, (resp.method or "GET").upper(), self._probe_origin_of(resp))
        if key in self._seen:
            return
        self._seen.add(key)
        self.responses.append(resp)
        if is_html(resp):
            self.html_responses += 1

        ignored = self.rules.ignored_headers
        for name, raw_value in (resp.headers or {}).items():
            header = str(name).lower()
            value = str(raw_value).strip()
            if not value:
                continue
            rule = self.rules.header_rule(header)
            bucket = str(rule.get("bucket") or "")

            if bucket == "banner":
                self._record_banner(header, value, resp.url, rule)
            elif bucket == "debug":
                self._record_debug(header, value, resp.url, rule)
            elif bucket == "session":
                self.session_headers.setdefault(header, value[:200])
            elif bucket == "correlation" or header in self.rules.request_id_headers:
                self.correlation_headers[header] = self.correlation_headers.get(header, 0) + 1

            if header not in ignored:
                self._record_internal(header, value, resp.url)

            if header in {"x-forwarded-for", "x-forwarded-host", "x-original-url", "x-rewrite-url",
                          "forwarded", "x-real-ip"}:
                self.forwarded_headers[header] = value[:200]

        self._record_cors(resp)
        self._record_csp(resp)
        self._record_cache(resp)
        self._record_hardening(resp)

    # ------------------------------ buckets ---------------------------- #
    def _record_banner(
        self, header: str, value: str, url: str, rule: dict[str, Any]
    ) -> None:
        per_header = self.banners.setdefault(header, {})
        entry = per_header.setdefault(value, {"urls": set(), "count": 0, "rule": rule})
        entry["urls"].add(url)
        entry["count"] += 1

    def _record_debug(
        self, header: str, value: str, url: str, rule: dict[str, Any]
    ) -> None:
        entry = self.debug_headers.setdefault(
            header, {"value": value, "urls": set(), "count": 0, "rule": rule}
        )
        entry["urls"].add(url)
        entry["count"] += 1

    def _record_internal(self, header: str, value: str, url: str) -> None:
        patterns = self.rules.internal_patterns
        found: list[tuple[str, str]] = []
        hostname_re = patterns.get("internal_hostname")
        ip_re = patterns.get("private_ipv4")
        if hostname_re:
            for match in re.finditer(hostname_re, value, re.IGNORECASE):
                found.append((match.group(0), "internal_hostname"))
        if ip_re:
            for match in re.finditer(ip_re, value):
                found.append((match.group(0), "private_ip"))
        # header-name based detection (X-Internal-Host: db01 without a dotted suffix)
        rule = self.rules.header_rule(header)
        if not found and str(rule.get("bucket")) == "internal":
            found.append((value[:120], "internal_header"))
        for needle, kind in found:
            entry = self.internal_hosts.setdefault(
                f"{header}:{needle.lower()}",
                {"header": header, "value": needle, "kind": kind, "urls": set(), "count": 0},
            )
            entry["urls"].add(url)
            entry["count"] += 1

    def _record_cors(self, resp: HttpResponse) -> None:
        acao = resp.header("access-control-allow-origin")
        acac = resp.header("access-control-allow-credentials")
        acam = resp.header("access-control-allow-methods")
        acah = resp.header("access-control-allow-headers")
        aceh = resp.header("access-control-expose-headers")
        if not any((acao, acac, acam, acah, aceh)):
            return
        requested = ""
        probe = self._probe_origin_of(resp)
        if probe:
            requested = probe
        self.cors_observations.append(
            CorsObservation(
                url=resp.url,
                acao=acao,
                allows_credentials=acac.strip().lower() == "true",
                allow_methods=acam,
                allow_headers=acah,
                expose_headers=aceh,
                vary=resp.header("vary"),
                requested_origin=requested,
                is_probe=bool(probe),
                response=resp,
            )
        )

    def _probe_origin_of(self, resp: HttpResponse) -> str:
        return self.probe_origins.get(id(resp), "")

    def register_probe_origin(self, resp: HttpResponse, origin: str) -> None:
        """Tell the analyser this specific response was fetched with a forged ``Origin``.

        Keyed by object identity so the same URL fetched twice (once with and once
        without the forged header) is not mis-attributed.
        """
        self.probe_origins[id(resp)] = origin

    def register_forwarded_echo(self, header: str, sent_value: str, seen_value: str) -> None:
        """Record that a proxy header value was echoed back by the application."""
        if sent_value and sent_value.lower() in (seen_value or "").lower():
            self.forwarded_echo.append(f"{header}: {seen_value[:120]}")

    def _record_csp(self, resp: HttpResponse) -> None:
        csp = resp.header("content-security-policy")
        report_only = resp.header("content-security-policy-report-only")
        if csp:
            self.csp_observations.append((csp, resp))
        if report_only:
            self.csp_report_only.append(resp)

    def _record_cache(self, resp: HttpResponse) -> None:
        if resp.status != 200:
            return
        ctype = (resp.content_type or "").lower()
        if "json" not in ctype:
            return
        payload = resp.json()
        if payload is None:
            return
        keys = [k.lower() for k, _ in flatten_json(payload)]
        joined = " ".join(keys)
        cache_rules = self.rules.cache
        markers = [m.lower() for m in (cache_rules.get("user_data_markers") or [])]
        strong = {
            "email", "e-mail", "account_number", "tenant_id", "account_id", "org_id",
            "customer_id", "balance", "ssn_last4", "card_last4", "permissions",
        }
        hits = sorted({m for m in markers if m in joined})
        strong_hits = sorted(h for h in strong if h in joined)
        if not strong_hits and len(hits) < 3:
            return
        cache_control = resp.header("cache-control")
        if any(entry[0].url == resp.url for entry in self.cache_candidates):
            return
        self.cache_candidates.append((resp, hits, cache_control))

    def _record_hardening(self, resp: HttpResponse) -> None:
        if resp.status in (301, 302, 307, 308):
            return
        for item in self.rules.missing_hardening:
            header = str(item.get("header") or "").lower()
            if not header:
                continue
            if header == "strict-transport-security" and not resp.url.startswith("https://"):
                continue
            if resp.header(header):
                self.hardening_present[header] = self.hardening_present.get(header, 0) + 1
            else:
                self.hardening_missing[header] = self.hardening_missing.get(header, 0) + 1

    # ------------------------------ issues ----------------------------- #
    def build_issues(self) -> list[HeaderIssue]:
        issues: list[HeaderIssue] = []
        issues.extend(self._banner_issue())
        issues.extend(self._debug_issue())
        issues.extend(self._internal_host_issue())
        issues.extend(self._correlation_issue())
        issues.extend(self._session_issue())
        issues.extend(self._cors_issue())
        issues.extend(self._csp_issues())
        issues.extend(self._cache_issues())
        issues.extend(self._forwarded_issue())
        issues.extend(self._hardening_issue())
        return issues

    # banner ------------------------------------------------------------ #
    def _banner_issue(self) -> list[HeaderIssue]:
        if not self.banners:
            return []
        versioned: list[dict[str, Any]] = []
        plain: list[dict[str, Any]] = []
        severities: list[str] = []
        for header, values in sorted(self.banners.items()):
            rule = self.rules.header_rule(header)
            base_severity = str(rule.get("severity") or "low")
            version_regex = str(rule.get("version_regex") or "")
            for value, entry in values.items():
                has_version = bool(version_regex) and bool(re.search(version_regex, value))
                severity = base_severity if has_version else min(
                    [base_severity, "informational"], key=severity_rank
                )
                severities.append(severity)
                item = {
                    "header": header,
                    "value": value[:200],
                    "severity": severity,
                    "has_version": has_version,
                    "occurrences": entry["count"],
                    "urls": sorted(entry["urls"])[:5],
                    "category": rule.get("category") or "technology_banner",
                }
                (versioned if has_version else plain).append(item)
        if not versioned and not plain:
            return []
        severity = highest_severity(*severities)
        exemplar = versioned[0] if versioned else plain[0]
        title = (
            "Technology banner disclosure (server/framework versions)"
            if versioned
            else "Technology banner disclosure (server/framework identified)"
        )
        listed = ", ".join(f"{i['header']}: {i['value']}" for i in (versioned + plain)[:8])
        description = (
            f"Responses from {self.origin} advertise software and version information in "
            f"{len(versioned) + len(plain)} header value(s): {listed}. "
            "An attacker can map the deployed stack to known CVEs and default/"
            "misconfigured paths without any authenticated access."
        )
        remediation = (
            "Suppress or genericise product/version headers at the edge proxy "
            "(nginx: server_tokens off; PHP: expose_php=Off; ASP.NET: "
            "enableVersionHeader=false; Rails: disable ActionDispatch::DebugExceptions in production)."
        )
        rep = self._representative_for_header(exemplar["header"])
        return [
            HeaderIssue(
                kind="technology_banner",
                title=title,
                severity=severity,
                description=description,
                impact=(
                    "Version-precise fingerprinting shortens the exploitation path: the attacker can "
                    "select public exploits and verification payloads for the exact release in use."
                ),
                remediation=remediation,
                cwe=["CWE-200"],
                tags=["headers", "information-disclosure", "fingerprinting"],
                meta={
                    "headers": {i["header"]: i["value"] for i in (versioned + plain)[:12]},
                    "details": (versioned + plain)[:12],
                    "versioned_headers": [i["header"] for i in versioned],
                    "occurrences": max(i["occurrences"] for i in (versioned + plain)),
                    "headers_reported": len(versioned) + len(plain),
                    "affected_urls": sorted({u for i in (versioned + plain) for u in i["urls"]})[:10],
                },
                evidence_extra={"header": exemplar["header"], "value": exemplar["value"]},
                representative=rep,
                confidence=0.95,
            )
        ]

    def _representative_for_header(self, header: str) -> HttpResponse | None:
        for resp in self.responses:
            if resp.header(header):
                return resp
        return self.responses[0] if self.responses else None

    # debug ------------------------------------------------------------- #
    def _debug_issue(self) -> list[HeaderIssue]:
        if not self.debug_headers:
            return []
        def _truthy(value: str) -> bool:
            return str(value).strip().lower() not in {"", "false", "0", "off", "no", "none"}

        def _is_signal(header: str) -> bool:
            return str(self.rules.header_rule(header).get("category")) == "debug_header"

        # Only a genuinely debug-ish header (X-Debug, X-Debug-Token, X-Timer, ...) can
        # raise the finding: a lone X-Environment: production is metadata, not evidence
        # that a debug code path is live.
        active = {
            header: entry
            for header, entry in self.debug_headers.items()
            if _is_signal(header) and _truthy(entry.get("value", ""))
        }
        if not active:
            return []
        environment = ""
        for resp in self.responses:
            environment = resp.header("x-environment") or resp.header("x-env") or ""
            if environment:
                break
        severities = [str(entry["rule"].get("severity") or "medium") for entry in active.values()]
        prod_markers = {"production", "prod", "live", "prd"}
        in_production = environment.strip().lower() in prod_markers
        if in_production:
            severities.append("medium")
        severity = highest_severity(*severities)
        detail = ", ".join(
            f"{h}: {e['value']}" for h, e in sorted(self.debug_headers.items())
        )
        env_note = f" alongside X-Environment={environment}" if environment else ""
        header = next(iter(active))
        return [
            HeaderIssue(
                kind="debug_header",
                title=(
                    "Debug mode advertised in production responses"
                    if in_production
                    else "Debug / profiler headers exposed"
                ),
                severity=severity,
                description=(
                    f"{self.origin} returns debug headers{env_note}: {detail}. "
                    "Debug headers indicate that development middleware, profiler hooks or verbose "
                    "error handling are enabled on the production deployment."
                ),
                impact=(
                    "Debug-flagged deployments frequently expose profiler tokens, verbose stack traces "
                    "and internal configuration; a profiler token can lead to a reachable "
                    "debug/profiler route that dumps request, session and environment data."
                ),
                remediation=(
                    "Disable debug mode and framework profilers in production, and remove X-Debug, "
                    "X-Debug-Token, X-Debug-Token-Link and X-Environment headers from public responses."
                ),
                cwe=["CWE-200", "CWE-489"],
                tags=["headers", "debug", "information-disclosure"],
                meta={
                    "headers": {h: e["value"] for h, e in sorted(self.debug_headers.items())},
                    "debug_signals": {h: e["value"] for h, e in active.items()},
                    "environment": environment,
                    "occurrences": max(int(e["count"]) for e in active.values()),
                    "affected_urls": sorted({u for e in active.values() for u in e["urls"]})[:10],
                },
                evidence_extra={"header": header, "value": active[header]["value"]},
                representative=self._representative_for_header(header),
                confidence=0.9,
            )
        ]

    # internal hosts ---------------------------------------------------- #
    def _internal_host_issue(self) -> list[HeaderIssue]:
        if not self.internal_hosts:
            return []
        entries = sorted(self.internal_hosts.values(), key=lambda e: -int(e["count"]))
        hostnames = sorted({e["value"] for e in entries})
        severity = "low"
        listed = ", ".join(f"{e['header']}: {e['value']}" for e in entries[:6])
        return [
            HeaderIssue(
                kind="internal_hostname",
                title="Internal hostnames / IP addresses disclosed in response headers",
                severity=severity,
                description=(
                    f"Response headers from {self.origin} leak internal infrastructure identifiers: "
                    f"{listed}. These names are not resolvable from the internet and describe the "
                    "private network topology behind the reverse proxy."
                ),
                impact=(
                    "Internal hostnames and RFC1918 addresses give an attacker a target list for "
                    "lateral movement, DNS-rebinding and SSRF chains, and often reveal the naming "
                    "scheme of database, cache and application tiers."
                ),
                remediation=(
                    "Strip internal host, backend, upstream and instance headers at the edge proxy so "
                    "only public hostnames reach clients."
                ),
                cwe=["CWE-200"],
                tags=["headers", "internal-topology", "information-disclosure"],
                meta={
                    "hosts": hostnames[:12],
                    "details": [
                        {"header": e["header"], "value": e["value"], "kind": e["kind"],
                         "occurrences": e["count"]}
                        for e in entries[:12]
                    ],
                    "occurrences": max(int(e["count"]) for e in entries),
                    "affected_urls": sorted({u for e in entries for u in e["urls"]})[:10],
                },
                evidence_extra={"header": entries[0]["header"], "value": entries[0]["value"]},
                representative=self._representative_for_header(entries[0]["header"]),
                confidence=0.95,
            )
        ]

    # correlation ids --------------------------------------------------- #
    def _correlation_issue(self) -> list[HeaderIssue]:
        if not self.correlation_headers:
            return []
        names = sorted(self.correlation_headers)
        return [
            HeaderIssue(
                kind="correlation_id",
                title="Request correlation / build identifiers exposed in headers",
                severity="informational",
                description=(
                    f"{self.origin} returns correlation-style headers: {', '.join(names)}. "
                    "On their own these are normal operational metadata; they become useful when a "
                    "log, trace or build endpoint can be reached anonymously using the identifier."
                ),
                impact=(
                    "An attacker who can correlate a request identifier with an anonymously reachable "
                    "log or trace viewer can enumerate request metadata (paths, user agents, tenant ids)."
                ),
                remediation=(
                    "Keep trace/correlation identifiers opaque and unpredictable, and require "
                    "authentication for any log or trace lookup that consumes them."
                ),
                cwe=["CWE-200"],
                tags=["headers", "metadata"],
                meta={
                    "headers": names,
                    "occurrences": max(self.correlation_headers.values()),
                    "affected_urls": [r.url for r in self.responses[:3]],
                },
                evidence_extra={"headers": names},
                representative=self._representative_for_header(names[0]),
                confidence=0.8,
            )
        ]

    # session headers --------------------------------------------------- #
    def _session_issue(self) -> list[HeaderIssue]:
        if not self.session_headers:
            return []
        names = sorted(h for h in self.session_headers if h != "set-cookie")
        if not names:
            return []
        values = {h: self.session_headers[h] for h in names}
        return [
            HeaderIssue(
                kind="session_header",
                title="Session identifier exposed in a response header",
                severity="low",
                description=(
                    f"{self.origin} returns session material in response headers: "
                    f"{', '.join(f'{h}: {v}' for h, v in values.items())}. Session identifiers "
                    "outside an HttpOnly cookie are readable by any script on the page."
                ),
                impact=(
                    "A session identifier in a response header is available to JavaScript (and to any "
                    "XSS payload), enabling session hijacking, and may be cached by intermediaries."
                ),
                remediation=(
                    "Deliver the session identifier in a Secure, HttpOnly, SameSite cookie and avoid "
                    "bespoke session headers on cacheable responses."
                ),
                cwe=["CWE-200", "CWE-539"],
                tags=["headers", "session"],
                meta={"headers": values, "affected_urls": [r.url for r in self.responses[:3]]},
                evidence_extra={"headers": values},
                representative=self._representative_for_header(names[0]),
                confidence=0.85,
            )
        ]

    # cors -------------------------------------------------------------- #
    def _cors_issue(self) -> list[HeaderIssue]:
        observations = [o for o in self.cors_observations if o.acao or o.allows_credentials]
        if not observations:
            return []
        cors_rules = self.rules.cors
        probe_origin = str(cors_rules.get("probe_origin") or "https://evil.example")
        probed = sorted({o.requested_origin for o in observations if o.is_probe})
        broad_methods = {m.upper() for m in (cors_rules.get("broad_methods") or [])}

        cases: list[dict[str, Any]] = []
        for obs in observations:
            kind = ""
            if obs.reflected and obs.is_probe and obs.allows_credentials:
                kind = "reflection_with_credentials"
            elif obs.reflected and obs.is_probe:
                kind = "reflection_without_credentials"
            elif obs.null_origin:
                kind = "null_origin"
            elif obs.wildcard and obs.allows_credentials:
                kind = "wildcard_with_credentials"
            elif obs.wildcard:
                kind = "wildcard_without_credentials"
            elif obs.allows_credentials:
                kind = "credentials_without_origin"
            if not kind:
                continue
            cases.append(
                {
                    "url": obs.url,
                    "kind": kind,
                    "acao": obs.acao,
                    "allows_credentials": obs.allows_credentials,
                    "severity": str(cors_rules.get("severity", {}).get(kind) or "informational"),
                    "requested_origin": obs.requested_origin,
                    "vary": obs.vary,
                    "observation": obs,
                }
            )
        if not cases:
            # Only overly broad method/header lists were observed.
            obs = observations[0]
            methods = {m.strip().upper() for m in (obs.allow_methods or "").split(",") if m.strip()}
            broad = sorted(methods & broad_methods)
            return [
                HeaderIssue(
                    kind="cors_broad",
                    title="Overly permissive CORS allow-lists",
                    severity="informational",
                    description=(
                        f"{self.origin} advertises broad CORS allow-lists "
                        f"(methods: {obs.allow_methods or 'n/a'}; headers: {obs.allow_headers or 'n/a'}). "
                        f"Cross-origin methods beyond the endpoint's needs are permitted"
                        f"{' (' + ', '.join(broad) + ')' if broad else ''}."
                    ),
                    impact=(
                        "Overly broad allow-lists widen the browser attack surface for any origin the "
                        "policy trusts; combined with a reflective policy they enable state-changing "
                        "cross-origin requests."
                    ),
                    remediation=str(cors_rules.get("remediation") or ""),
                    cwe=["CWE-942"],
                    tags=["headers", "cors"],
                    meta={
                        "allow_methods": obs.allow_methods,
                        "allow_headers": obs.allow_headers,
                        "broad_methods": broad,
                        "affected_urls": sorted({o.url for o in observations})[:10],
                    },
                    evidence_extra={"acao": obs.acao, "allow_methods": obs.allow_methods},
                    representative=obs.response,
                    confidence=0.7,
                )
            ]

        severity = highest_severity(*(c["severity"] for c in cases))
        best = min(cases, key=lambda c: severity_rank(c["severity"]))
        kinds = sorted({c["kind"] for c in cases})
        evidence_lines = [
            f"{c['url']} -> ACAO={c['acao']!r} ACAC={c['allows_credentials']}"
            + (f" (requested Origin: {c['requested_origin']})" if c["requested_origin"] else "")
            for c in cases[:6]
        ]
        if best["kind"] in {"reflection_with_credentials", "reflection_without_credentials"}:
            title = "CORS policy reflects arbitrary origins"
            description = (
                f"{self.origin} echoes any requested Origin in Access-Control-Allow-Origin"
                + (" while allowing credentials." if best["allows_credentials"] else ".")
                + " Verified by sending Origin: "
                + f"{best['requested_origin']} and observing the same value returned. "
                + "Occurrences: " + "; ".join(evidence_lines)
            )
        elif best["kind"] == "null_origin":
            title = "CORS policy trusts the null origin"
            description = (
                f"{self.origin} allows Access-Control-Allow-Origin: null, which is emitted by sandboxed "
                "iframes and file:// documents that an attacker can control. Occurrences: "
                + "; ".join(evidence_lines)
            )
        elif best["kind"] == "wildcard_with_credentials":
            title = "CORS: wildcard origin combined with credentials"
            description = (
                f"{self.origin} returns Access-Control-Allow-Origin: * together with "
                "Access-Control-Allow-Credentials: true. Browsers reject a literal wildcard for "
                "credentialed reads, so this configuration either breaks the intended flow or is "
                "handled by a proxy that echoes the caller's Origin - in both cases the policy is "
                "not the explicit allow-list it appears to be. Occurrences: " + "; ".join(evidence_lines)
            )
        elif best["kind"] == "wildcard_without_credentials":
            title = "CORS policy allows any origin (wildcard)"
            description = (
                f"{self.origin} allows every origin to read its responses "
                "(Access-Control-Allow-Origin: *). Occurrences: " + "; ".join(evidence_lines)
            )
        else:
            title = "CORS: credentials allowed without an origin allow-list"
            description = (
                f"{self.origin} sets Access-Control-Allow-Credentials without a usable "
                "Access-Control-Allow-Origin. Occurrences: " + "; ".join(evidence_lines)
            )

        return [
            HeaderIssue(
                kind="cors",
                title=title,
                severity=severity,
                description=description,
                impact=(
                    "A permissive CORS policy lets an attacker-controlled page read authenticated "
                    "responses from this origin with the victim's browser session, disclosing user "
                    "data and enabling cross-site data theft for any endpoint that relies on cookies "
                    "or ambient credentials instead of a token the browser will not attach."
                ),
                remediation=str(
                    cors_rules.get("remediation")
                    or "Return an explicit origin allow-list, disable credentials unless required, "
                       "and add Vary: Origin."
                ),
                cwe=list(cors_rules.get("cwe") or ["CWE-942"]),
                tags=["headers", "cors", "cross-origin"],
                meta={
                    "cases": [{k: v for k, v in c.items() if k != "observation"} for c in cases[:10]],
                    "kinds": kinds,
                    "reflected": any(c["kind"].startswith("reflection") for c in cases),
                    "allows_credentials": any(c["allows_credentials"] for c in cases),
                    "cors_probe": {"origin": probe_origin, "probed_origins": probed,
                                   "echoed": any(c["kind"].startswith("reflection") for c in cases)},
                    "affected_urls": sorted({c["url"] for c in cases})[:10],
                    "acao": best["acao"],
                },
                evidence_extra={
                    "acao": best["acao"],
                    "allows_credentials": best["allows_credentials"],
                    "requested_origin": best["requested_origin"],
                },
                representative=best["observation"].response,
                confidence=0.93 if best["kind"].startswith("reflection") else 0.9,
            )
        ]

    # csp --------------------------------------------------------------- #
    def _csp_issues(self) -> list[HeaderIssue]:
        issues: list[HeaderIssue] = []
        weaknesses = self.rules.csp_weaknesses
        if self.csp_observations:
            found: dict[str, dict[str, Any]] = {}
            for policy, resp in self.csp_observations:
                for key in csp_weakness_keys(policy):
                    found.setdefault(key, {"policy": policy[:600], "response": resp})

            if found:
                severities = [
                    str(weaknesses.get(key, {}).get("severity") or "low") for key in found
                ]
                details = {
                    key: {
                        "severity": str(weaknesses.get(key, {}).get("severity") or "low"),
                        "description": str(weaknesses.get(key, {}).get("description") or ""),
                    }
                    for key in found
                }
                first = next(iter(found.values()))
                issues.append(
                    HeaderIssue(
                        kind="csp_weakness",
                        title="Weak Content-Security-Policy directives",
                        severity=highest_severity(*severities),
                        description=(
                            f"The Content-Security-Policy served by {self.origin} contains "
                            f"weakening directives: {', '.join(sorted(found))}. Policy: "
                            f"{first['policy'][:300]}"
                        ),
                        impact=(
                            "A policy that allows inline script, eval() or wildcard sources does not "
                            "meaningfully constrain an injection: an XSS payload that lands in the page "
                            "still executes, so CSP stops being a working mitigation for XSS."
                        ),
                        remediation=" ".join(
                            str(weaknesses.get(key, {}).get("remediation") or "")
                            for key in sorted(found)
                        ).strip()
                        or "Replace unsafe-inline/unsafe-eval with nonces or hashes and allow-list sources.",
                        cwe=["CWE-79", "CWE-693"],
                        tags=["headers", "csp", "hardening"],
                        meta={
                            "directives": sorted(found),
                            "details": details,
                            "policy": first["policy"][:600],
                            "affected_urls": sorted({r.url for _, r in self.csp_observations})[:10],
                        },
                        evidence_extra={"policy": first["policy"][:600]},
                        representative=first["response"],
                        confidence=0.85,
                    )
                )
        elif self.csp_report_only:
            issues.append(
                HeaderIssue(
                    kind="csp_report_only",
                    title="Content-Security-Policy is report-only (not enforced)",
                    severity="informational",
                    description=(
                        f"{self.origin} sends Content-Security-Policy-Report-Only but no enforcing "
                        "Content-Security-Policy header. Browsers report violations and then load the "
                        "resource anyway."
                    ),
                    impact=(
                        "Violations are reported but never blocked, so an injected script still runs; "
                        "the policy provides monitoring only, not mitigation."
                    ),
                    remediation=(
                        "Promote the tested policy to an enforcing Content-Security-Policy header once "
                        "the report-only telemetry is clean."
                    ),
                    cwe=["CWE-693"],
                    tags=["headers", "csp", "hardening"],
                    meta={"affected_urls": [r.url for r in self.csp_report_only][:10]},
                    evidence_extra={"report_only": True},
                    representative=self.csp_report_only[0],
                    confidence=0.85,
                )
            )
        elif self.html_responses:
            html_resp = next((r for r in self.responses if is_html(r)), None)
            issues.append(
                HeaderIssue(
                    kind="csp_missing",
                    title="No Content-Security-Policy on HTML responses",
                    severity="informational",
                    description=(
                        f"HTML responses from {self.origin} carry no Content-Security-Policy (and no "
                        "report-only variant). The browser therefore applies no restriction on which "
                        "origins may provide scripts for the page."
                    ),
                    impact=(
                        "Without CSP there is no browser-side second line of defence: any script "
                        "injection, third-party compromise or malicious tag manager gains full execution "
                        "in the page context and can read the session."
                    ),
                    remediation=(
                        "Deploy a restrictive Content-Security-Policy (default-src 'self'; "
                        "script-src 'self' with nonces; object-src 'none'; base-uri 'self') and roll it "
                        "out in report-only mode first."
                    ),
                    cwe=["CWE-693"],
                    tags=["headers", "csp", "hardening"],
                    meta={"html_responses": self.html_responses},
                    evidence_extra={"csp": "missing"},
                    representative=html_resp,
                    confidence=0.8,
                )
            )
        return issues

    # cache ------------------------------------------------------------- #
    def _cache_issues(self) -> list[HeaderIssue]:
        if not self.cache_candidates:
            return []
        no_store = str(self.rules.cache.get("no_store") or "no-store").lower()
        private = str(self.rules.cache.get("private") or "private").lower()
        public = str(self.rules.cache.get("public") or "public").lower()
        max_age_re = str(self.rules.cache.get("max_age_regex") or r"max-age=\s*(\d+)")

        unprotected: list[dict[str, Any]] = []
        publicly_cached: list[dict[str, Any]] = []
        for resp, markers, cache_control in self.cache_candidates:
            lowered = (cache_control or "").lower()
            entry = {
                "url": resp.url,
                "cache_control": cache_control,
                "markers": markers[:6],
                "vary": resp.header("vary"),
            }
            if public in lowered and not private in lowered:
                match = re.search(max_age_re, lowered)
                age = int(match.group(1)) if match and match.group(1).isdigit() else 0
                if age > 0 or not match:
                    publicly_cached.append({**entry, "max_age": age})
                    continue
            if no_store not in lowered and private not in lowered:
                unprotected.append(entry)

        issues: list[HeaderIssue] = []
        if publicly_cached:
            first = publicly_cached[0]
            resp = self._response_by_url(first["url"])
            issues.append(
                HeaderIssue(
                    kind="cache_public_user_data",
                    title="User data served with a public, cacheable Cache-Control policy",
                    severity="medium",
                    description=(
                        f"{first['url']} returns account/user data while declaring "
                        f"Cache-Control: {first['cache_control']}. Shared caches and proxies may store "
                        "the response and serve it to a different client."
                    ),
                    impact=(
                        "A shared or CDN cache keyed without user identity can hand one user's profile, "
                        "billing or session data to another user (cache deception-style disclosure)."
                    ),
                    remediation=(
                        "Use Cache-Control: private, no-store (and Vary: Cookie or Authorization) for "
                        "responses that contain per-user data."
                    ),
                    cwe=list(self.rules.cache.get("cwe") or ["CWE-524"]),
                    tags=["headers", "cache", "information-disclosure"],
                    meta={
                        "endpoints": publicly_cached[:10],
                        "affected_urls": [e["url"] for e in publicly_cached][:10],
                    },
                    evidence_extra={"cache_control": first["cache_control"]},
                    representative=resp,
                    confidence=0.85,
                )
            )
        if unprotected:
            first = unprotected[0]
            resp = self._response_by_url(first["url"])
            issues.append(
                HeaderIssue(
                    kind="cache_no_store_missing",
                    title="User data response is cacheable (no Cache-Control: no-store)",
                    severity="low",
                    description=(
                        f"{len(unprotected)} endpoint(s) returned per-user data without "
                        "Cache-Control: no-store/private, e.g. " + ", ".join(
                            e["url"] for e in unprotected[:5]
                        ) + f" (Cache-Control: {first['cache_control'] or 'absent'})."
                    ),
                    impact=(
                        "Browser, proxy and CDN caches may retain the response after logout or store it "
                        "on shared infrastructure, exposing profile/account fields to other users of the "
                        "same device or cache."
                    ),
                    remediation=str(
                        self.rules.cache.get("remediation")
                        or "Send Cache-Control: no-store on per-user responses."
                    ),
                    cwe=list(self.rules.cache.get("cwe") or ["CWE-525"]),
                    tags=["headers", "cache"],
                    meta={
                        "endpoints": unprotected[:10],
                        "affected_urls": [e["url"] for e in unprotected][:10],
                    },
                    evidence_extra={
                        "cache_control": first["cache_control"] or "absent",
                        "user_data_markers": first["markers"],
                    },
                    representative=resp,
                    confidence=0.8,
                )
            )
        return issues

    def _response_by_url(self, url: str) -> HttpResponse | None:
        for resp in self.responses:
            if resp.url == url:
                return resp
        return self.responses[0] if self.responses else None

    # forwarded / proxy ------------------------------------------------- #
    def _forwarded_issue(self) -> list[HeaderIssue]:
        if not self.forwarded_headers and not self.forwarded_echo:
            return []
        details = dict(self.forwarded_headers)
        echoed = bool(self.forwarded_echo)
        return [
            HeaderIssue(
                kind="proxy_header",
                title=(
                    "Forwarded-Host value reflected in the response"
                    if echoed
                    else "Proxy/forwarding headers exposed"
                ),
                severity="low" if echoed else "informational",
                description=(
                    f"{self.origin} exposes forwarding/proxy headers: "
                    f"{', '.join(sorted(details)) or 'reflected X-Forwarded-Host'}. "
                    + (
                        "A value injected via X-Forwarded-Host was echoed back, which indicates the "
                        "application trusts the header for URL or link construction."
                        if echoed
                        else "Presence alone is normal for proxied deployments."
                    )
                ),
                impact=(
                    "When an application trusts X-Forwarded-Host/X-Original-URL, an attacker can "
                    "poison password-reset links, cache keys and routing, enabling host-header "
                    "injection and cache poisoning."
                ),
                remediation=(
                    "Pin the canonical host at the edge proxy, overwrite client-supplied forwarding "
                    "headers, and do not build absolute URLs from them."
                ),
                cwe=["CWE-644", "CWE-200"],
                tags=["headers", "proxy"],
                meta={"headers": details, "echoed": self.forwarded_echo[:5]},
                evidence_extra={"headers": details},
                representative=self.responses[0] if self.responses else None,
                confidence=0.7,
            )
        ]

    # hardening --------------------------------------------------------- #
    def _hardening_issue(self) -> list[HeaderIssue]:
        missing = {
            header: count
            for header, count in self.hardening_missing.items()
            if header != "content-security-policy"
        }
        if not missing:
            return []
        notes = {
            str(item.get("header") or "").lower(): str(item.get("note") or "")
            for item in self.rules.missing_hardening
        }
        cwe: list[str] = []
        for item in self.rules.missing_hardening:
            if str(item.get("header") or "").lower() in missing:
                cwe.extend(str(c) for c in (item.get("cwe") or []))
        listed = ", ".join(sorted(missing))
        https_seen = any(str(r.url).startswith("https://") for r in self.responses)
        return [
            HeaderIssue(
                kind="missing_hardening",
                title="Missing standard security hardening headers (aggregated)",
                severity="informational",
                description=(
                    f"{self.origin} omits {len(missing)} standard hardening header(s) across "
                    f"{max(missing.values())} response(s): {listed}. "
                    + " ".join(f"{h}: {notes[h]}" for h in sorted(missing) if notes.get(h))
                ).strip(),
                impact=(
                    "Each omission removes a browser-side protection that costs nothing to enable: "
                    "clickjacking protection, MIME-sniffing protection, referrer leakage control, "
                    "feature policy and HTTPS pinning. Individually they are hardening gaps; together "
                    "they lower the cost of client-side attacks such as UI redress and content sniffing."
                ),
                remediation=(
                    "Add the missing headers at the reverse proxy or application middleware: "
                    "Strict-Transport-Security: max-age=31536000; includeSubDomains, "
                    "X-Content-Type-Options: nosniff, X-Frame-Options: DENY, "
                    "Referrer-Policy: strict-origin-when-cross-origin, "
                    "Permissions-Policy: geolocation=(), camera=(), microphone=()."
                ),
                cwe=sorted(set(cwe)) or ["CWE-693"],
                tags=["headers", "hardening", "informational"],
                meta={
                    "missing": sorted(missing),
                    "missing_counts": missing,
                    "present": sorted(self.hardening_present),
                    "responses_analysed": len(self.responses),
                    "hsts_applicable": https_seen,
                    "hsts_missing": "strict-transport-security" in missing,
                },
                evidence_extra={"missing": sorted(missing)},
                representative=self.responses[0] if self.responses else None,
                confidence=0.95,
            )
        ]

    # ------------------------------------------------------------------ #
    def stats(self) -> dict[str, Any]:
        return {
            "responses": len(self.responses),
            "banner_values": sum(len(v) for v in self.banners.values()),
            "internal_hosts": len(self.internal_hosts),
            "cors_observations": len(self.cors_observations),
            "cors_reflection": any(
                o.reflected and o.is_probe for o in self.cors_observations
            ),
            "cache_candidates": len(self.cache_candidates),
            "html_responses": self.html_responses,
        }
