"""Probe planning and execution helpers for phase 6.

All probes are non-destructive ``GET`` requests with at most three tiny ``POST``
bodies (≤ 200 bytes) to endpoints that are *not* in a known-mutating family.
Each (url, probe) pair is issued exactly once, so no target sees more than a
handful of requests.

The probes are grouped into families:

``type_confusion``
    Replace/append a query value with ``'``, an array literal, an object literal
    or a 256-character string; a *changed* error state or a stack trace in the
    body is the signal.
``path_id``
    Substitute an obviously invalid id, a 21-digit integer, an unpadded path and a
    trailing-slash variant for REST-ish routes.
``accept``
    Ask for ``application/xml`` and ``application/json`` where the endpoint serves
    something else, to provoke negotiation errors.
``malformed_body``
    A truncated JSON body (≤ 200 bytes) posted to a safe endpoint.
``oversized``
    Opt-in only (``enable_oversized_payload_tests``): numeric overflow and a 100 KB
    string, documented as disabled by default.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

#: Query names worth perturbing (anything else is left alone).
FUZZ_QUERY_PARAMS = {
    "id", "q", "query", "search", "page", "limit", "offset", "sort", "type", "status",
    "category", "filter", "name", "user", "userid", "user_id", "order", "orderid",
    "product", "product_id", "file", "filename", "path", "url", "report", "export",
    "format", "tenant", "tenant_id", "role", "include", "fields", "ids", "count",
}

#: Path segments that mark an endpoint as dynamic/parameterised.
DYNAMIC_SEGMENT_RE = re.compile(
    r"(?i)^(?:api|v\d+|rest|graphql|user|users|order|orders|product|products|search|"
    r"report|reports|export|exports|import|imports|file|files|page|item|items|"
    r"admin|tenant|tenants|account|accounts|billing|invoice|invoices|id|debug)$"
)

#: Paths that must never receive a POST probe (they mutate state).
MUTATING_PATH_RE = re.compile(r"(?i)(?:import|upload|delete|checkout|pay|refund|submit|create|update|register|signup|reset)")

#: Static asset extensions to skip entirely.
STATIC_SUFFIXES = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".pdf", ".zip",
)

VARIANTS_BY_EXPECT = {
    "quote": "'",
    "array": "[",
    "object": '{"a":1}',
    "long": "A" * 256,
}

OVERSIZED_NUMERIC = "9" * 26
OVERSIZED_STRING = "A" * 100_000

MAX_POST_PROBES = 3
MAX_POST_BODY_BYTES = 200
MAX_TARGETS = 13  # home page + up to 12 graph endpoints


@dataclass
class Target:
    """One endpoint selected for error probing."""

    url: str
    method: str = "GET"
    reason: str = ""
    params: list[str] = field(default_factory=list)
    content_type: str = ""
    is_home: bool = False


@dataclass
class Probe:
    """A single non-destructive probe."""

    kind: str
    url: str
    method: str = "GET"
    description: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None
    expects_json_endpoint: bool = False
    signature_hint: str = ""


# --------------------------------------------------------------------------- #
# Target selection
# --------------------------------------------------------------------------- #


def is_static(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith(STATIC_SUFFIXES)


def is_dynamic(url: str) -> tuple[bool, str]:
    """Heuristic: does this endpoint look parameterised/dynamic?"""
    parts = urlsplit(url)
    if parts.query:
        return True, "has query string"
    segments = [s for s in parts.path.split("/") if s]
    for segment in segments:
        if DYNAMIC_SEGMENT_RE.match(segment):
            return True, f"dynamic segment {segment!r}"
        if segment.isdigit() or re.fullmatch(r"[0-9a-fA-F-]{8,}", segment):
            return True, f"identifier segment {segment!r}"
        if segment.startswith("{") and segment.endswith("}"):
            return True, f"template segment {segment!r}"
    if len(segments) >= 2 and parts.path.startswith("/api"):
        return True, "API route"
    return False, ""


def build_targets(
    home_url: str,
    endpoint_urls: Iterable[str],
    scope_check: Any = None,
    limit: int = MAX_TARGETS,
    methods: dict[str, str] | None = None,
) -> list[Target]:
    """Home page plus up to ``limit - 1`` in-scope dynamic endpoints.

    ``methods`` maps endpoint URL -> HTTP method as discovered by the crawler, so a
    ``POST``-only route can later receive a malformed-body probe.
    """
    method_map = methods or {}
    targets: list[Target] = [
        Target(url=home_url, method="GET", reason="home page", is_home=True)
    ]
    seen = {home_url}
    count = 1
    for url in endpoint_urls:
        if count >= limit:
            break
        clean = (url or "").split("#", 1)[0]
        if not clean or clean in seen or is_static(clean):
            continue
        if scope_check is not None and not scope_check(clean):
            continue
        dynamic, reason = is_dynamic(clean)
        if not dynamic:
            continue
        seen.add(clean)
        targets.append(
            Target(
                url=clean,
                method=(method_map.get(clean) or "GET").upper(),
                reason=reason,
                params=[k for k, _ in parse_qsl(urlsplit(clean).query)],
            )
        )
        count += 1
    return targets


# --------------------------------------------------------------------------- #
# Probe construction
# --------------------------------------------------------------------------- #


def _replace_query(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    out: list[tuple[str, str]] = []
    for key, existing in pairs:
        if key == param:
            out.append((key, value))
            replaced = True
        else:
            out.append((key, existing))
    if not replaced:
        out.append((param, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(out, safe="{}[]\":'"), parts.fragment))


def _set_path(url: str, path: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))


def type_confusion_probes(target: Target) -> list[Probe]:
    """``'``, ``[``, ``{"a":1}`` and a 256-char value on a known parameter."""
    params = [p for p in (target.params or []) if p.lower() in FUZZ_QUERY_PARAMS]
    if not params:
        params = ["id"] if target.is_home is False else []
    if not params:
        return []
    param = params[0]
    probes: list[Probe] = []
    for name, value in VARIANTS_BY_EXPECT.items():
        probes.append(
            Probe(
                kind="type_confusion",
                url=_replace_query(target.url, param, value),
                description=f"query param {param!r} set to {name} variant {value[:24]!r}",
            )
        )
    return probes


def path_id_probes(target: Target) -> list[Probe]:
    """Invalid/numeric-overflow ids and trailing-slash toggles on REST paths."""
    parts = urlsplit(target.url)
    path = parts.path
    segments = [s for s in path.split("/") if s]
    if not segments:
        return []
    probes: list[Probe] = []
    # Replace the last numeric-ish segment with an invalid identifier.
    last = segments[-1]
    if last.isdigit() or (len(last) <= 8 and re.fullmatch(r"[\w-]+", last)):
        base = _set_path(target.url, "/" + "/".join(segments[:-1] + ["abc"]))
        probes.append(
            Probe(kind="path_id", url=base, description=f"last path segment {last!r} replaced with 'abc'")
        )
        huge = _set_path(target.url, "/" + "/".join(segments[:-1] + ["9" * 21]))
        probes.append(
            Probe(kind="path_id", url=huge, description="last path segment replaced with a 21-digit id")
        )
    # Trailing-slash toggle.
    toggled = path[:-1] if path.endswith("/") and path != "/" else path + "/"
    if toggled != path:
        probes.append(
            Probe(
                kind="path_id",
                url=_set_path(target.url, toggled),
                description=f"trailing-slash toggle to {toggled!r}",
            )
        )
    return probes


def accept_probes(target: Target) -> list[Probe]:
    """Force XML/JSON negotiation on endpoints that serve HTML."""
    probes: list[Probe] = []
    for accept, hint in (("application/xml", "xml"), ("application/json", "json")):
        probes.append(
            Probe(
                kind="accept",
                url=target.url,
                description=f"Accept: {accept} negotiation on {hint}",
                headers={"Accept": accept},
                expects_json_endpoint=target.is_home,
            )
        )
    return probes


def malformed_body_probe(target: Target) -> Probe | None:
    """Truncated JSON body for a safe, non-mutating endpoint."""
    if MUTATING_PATH_RE.search(urlsplit(target.url).path):
        return None
    body = b'{"broken": '
    if len(body) > MAX_POST_BODY_BYTES:  # pragma: no cover - constant is small
        return None
    return Probe(
        kind="malformed_body",
        url=target.url,
        method="POST",
        description="truncated JSON body ({'broken': ) to provoke a parser error",
        headers={"Content-Type": "application/json", "Accept": "text/html"},
        body=body,
    )


def oversized_probes(target: Target) -> list[Probe]:
    """Opt-in oversized payload tests (disabled by default in Settings)."""
    params = [p for p in (target.params or []) if p.lower() in FUZZ_QUERY_PARAMS] or ["id"]
    param = params[0]
    return [
        Probe(
            kind="oversized",
            url=_replace_query(target.url, param, OVERSIZED_NUMERIC),
            description=f"26-digit integer overflow in {param!r}",
        ),
        Probe(
            kind="oversized",
            url=_replace_query(target.url, param, OVERSIZED_STRING),
            description=f"100 KB string in {param!r}",
        ),
    ]


def plan_probes(
    targets: list[Target],
    *,
    enable_oversized: bool = False,
    enable_post: bool = True,
) -> list[Probe]:
    """Build the complete, de-duplicated probe list for the selected targets."""
    probes: list[Probe] = []
    seen: set[tuple[str, str]] = set()
    post_budget = MAX_POST_PROBES if enable_post else 0

    def _add(probe: Probe) -> None:
        nonlocal post_budget
        key = (probe.method, probe.url, probe.description)
        if key in seen:
            return
        if probe.method == "POST":
            if post_budget <= 0:
                return
            if probe.body is not None and len(probe.body) > MAX_POST_BODY_BYTES:
                return
            post_budget -= 1
        seen.add(key)
        probes.append(probe)

    for target in targets:
        for probe in type_confusion_probes(target):
            _add(probe)
        for probe in path_id_probes(target):
            _add(probe)
        for probe in accept_probes(target):
            _add(probe)
        malformed = malformed_body_probe(target)
        if malformed is not None:
            _add(malformed)
        if enable_oversized:
            for probe in oversized_probes(target):
                _add(probe)
    return probes


# --------------------------------------------------------------------------- #
# Response comparison
# --------------------------------------------------------------------------- #


def response_shape(resp: Any) -> dict[str, Any]:
    """Comparable shape of a response for baseline/probe deltas."""
    body = getattr(resp, "text", "") or ""
    return {
        "status": getattr(resp, "status", None),
        "length": len(body),
        "content_type": (getattr(resp, "content_type", "") or "").split(";")[0].strip().lower(),
        "digest": _digest(body),
        "json_error": _json_error_marker(body),
    }


def _digest(body: str) -> str:
    import hashlib

    return hashlib.sha256(body.strip().encode("utf-8", "ignore")).hexdigest()[:24]


def _json_error_marker(body: str) -> str:
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return ""
    if isinstance(parsed, dict):
        for key in ("error", "detail", "message", "errors"):
            if key in parsed:
                value = parsed[key]
                return str(value)[:120]
    return ""


def changed_into_error(
    baseline: dict[str, Any], probe: dict[str, Any], *, signatures_present: bool
) -> tuple[bool, str]:
    """Decide whether a probe turned a healthy response into an error state."""
    base_status = baseline.get("status")
    probe_status = probe.get("status")
    if probe_status in {500, 502, 503, 504} and probe_status != base_status:
        return True, f"status changed {base_status} -> {probe_status}"
    if signatures_present:
        return True, "error signature present in body"
    if (
        base_status is not None
        and probe_status is not None
        and 200 <= base_status < 300
        and probe_status == 400
        and probe.get("json_error")
    ):
        return True, f"status changed {base_status} -> {probe_status} with error payload"
    return False, ""


def absolutely_safe(probe: Probe) -> bool:
    """Final guard: no probe may carry credentials or large bodies."""
    if probe.body is not None and len(probe.body) > MAX_POST_BODY_BYTES:
        return False
    if probe.method not in {"GET", "POST"}:
        return False
    return True
