"""Rule loading for the header & metadata disclosure phase.

The authoritative data lives in ``intelligence/rules/headers_rules.json``.  A compact
built-in fallback keeps the phase functional (never crashing) when that file is
missing or malformed, which matters because the file is owned by this phase but the
scanner must still run from a partial checkout.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from scanner.detection import intel

logger = logging.getLogger(__name__)

RULES_PATH = "rules/headers_rules.json"

#: Minimal fallback: only what the analysers strictly require.
FALLBACK_RULES: dict[str, Any] = {
    "headers": {
        "server": {
            "bucket": "banner",
            "category": "technology_banner",
            "severity": "low",
            "description": "The Server header advertises the web server product and version.",
            "version_regex": "\\d+\\.\\d+",
            "cwe": ["CWE-200"],
            "remediation": "Mask the server version.",
        },
        "x-powered-by": {
            "bucket": "banner",
            "category": "technology_banner",
            "severity": "low",
            "description": "X-Powered-By discloses the runtime version.",
            "version_regex": "\\d+\\.\\d+",
            "cwe": ["CWE-200"],
            "remediation": "Remove the X-Powered-By header.",
        },
        "x-aspnet-version": {
            "bucket": "banner",
            "category": "technology_banner",
            "severity": "low",
            "description": "X-AspNet-Version reveals the ASP.NET runtime version.",
            "version_regex": "\\d+\\.\\d+",
            "cwe": ["CWE-200"],
            "remediation": "Disable enableVersionHeader.",
        },
        "x-debug": {
            "bucket": "debug",
            "category": "debug_header",
            "severity": "medium",
            "description": "X-Debug signals that debug mode is active.",
            "version_regex": "",
            "cwe": ["CWE-200"],
            "remediation": "Disable debug mode in production.",
        },
        "x-internal-host": {
            "bucket": "internal",
            "category": "internal_host",
            "severity": "low",
            "description": "X-Internal-Host discloses an internal hostname.",
            "version_regex": "",
            "cwe": ["CWE-200"],
            "remediation": "Remove internal host headers.",
        },
    },
    "internal_host_patterns": {
        "private_ipv4": (
            "\\b(?:10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}"
            "|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3})\\b"
        ),
        "internal_hostname": (
            "\\b[a-z0-9][a-z0-9._-]*\\.(?:local|internal|intranet|lan|corp|localdomain"
            "|home|svc|consul|nomad)\\b"
        ),
        "ignored_headers": ["date", "content-length", "content-type", "etag"],
    },
    "cors": {
        "origin_allow_all": "*",
        "probe_origin": "https://evil.example",
        "null_origin": "null",
        "broad_methods": ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"],
        "severity": {
            "wildcard_with_credentials": "medium",
            "reflection_with_credentials": "high",
            "reflection_without_credentials": "low",
            "null_origin": "medium",
            "wildcard_without_credentials": "low",
            "credentials_without_origin": "informational",
            "broad_methods": "informational",
            "broad_headers": "informational",
        },
        "cwe": ["CWE-942"],
        "remediation": "Allow-list trusted origins and never combine wildcards with credentials.",
    },
    "missing_hardening": [
        {"header": "strict-transport-security", "cwe": ["CWE-319"], "note": "HTTPS pinning."},
        {"header": "x-content-type-options", "cwe": ["CWE-693"], "note": "No MIME sniffing."},
        {"header": "x-frame-options", "cwe": ["CWE-1021"], "note": "No clickjacking."},
        {"header": "referrer-policy", "cwe": ["CWE-200"], "note": "Limit referrer leakage."},
        {"header": "permissions-policy", "cwe": ["CWE-693"], "note": "Restrict browser features."},
        {"header": "content-security-policy", "cwe": ["CWE-693"], "note": "Constrain script origins."},
    ],
    "csp_weaknesses": {
        "unsafe-inline": {"severity": "low", "description": "Inline script allowed.", "cwe": ["CWE-79"]},
        "unsafe-eval": {"severity": "low", "description": "eval() allowed.", "cwe": ["CWE-79"]},
        "wildcard_source": {"severity": "low", "description": "Wildcard source allowed.", "cwe": ["CWE-79"]},
    },
    "cache": {
        "user_data_markers": [
            "email", "role", "roles", "tenant", "tenant_id", "account_id", "account_number",
            "org_id", "customer_id", "balance", "permissions", "internal_notes", "user", "profile",
        ],
        "no_store": "no-store",
        "private": "private",
        "public": "public",
        "max_age_regex": "max-age=\\s*(\\d+)",
        "cwe": ["CWE-524", "CWE-525"],
        "remediation": "Send Cache-Control: no-store on user data.",
    },
    "request_id_headers": [
        "x-request-id", "x-trace-id", "x-correlation-id", "x-build-id", "x-amzn-trace-id",
    ],
}

#: Header names that are never interesting for internal-host scanning.
DEFAULT_IGNORED_HEADERS: frozenset[str] = frozenset(
    {"date", "content-length", "content-type", "etag", "last-modified", "expires", "age", "connection"}
)


@dataclass
class HeaderRules:
    """Typed accessor over the header rule data."""

    raw: dict[str, Any] = field(default_factory=dict)

    # ---------------------------- accessors ---------------------------- #
    @property
    def headers(self) -> dict[str, dict[str, Any]]:
        return self.raw.get("headers", {}) or {}

    @property
    def cors(self) -> dict[str, Any]:
        return self.raw.get("cors", {}) or {}

    @property
    def cache(self) -> dict[str, Any]:
        return self.raw.get("cache", {}) or {}

    @property
    def csp_weaknesses(self) -> dict[str, dict[str, Any]]:
        return self.raw.get("csp_weaknesses", {}) or {}

    @property
    def missing_hardening(self) -> list[dict[str, Any]]:
        return self.raw.get("missing_hardening", []) or []

    @property
    def request_id_headers(self) -> list[str]:
        return [h.lower() for h in (self.raw.get("request_id_headers") or [])]

    @property
    def internal_patterns(self) -> dict[str, Any]:
        return self.raw.get("internal_host_patterns", {}) or {}

    @property
    def ignored_headers(self) -> frozenset[str]:
        configured = self.internal_patterns.get("ignored_headers") or []
        return DEFAULT_IGNORED_HEADERS.union({str(h).lower() for h in configured})

    # ---------------------------- lookups ------------------------------ #
    def header_rule(self, name: str) -> dict[str, Any]:
        return self.headers.get(name.lower(), {}) or {}

    def cors_severity(self, kind: str, default: str = "informational") -> str:
        return (self.cors.get("severity") or {}).get(kind, default)

    def bucket_of(self, name: str) -> str:
        return str(self.header_rule(name).get("bucket") or "other")

    def banner_headers(self) -> dict[str, dict[str, Any]]:
        return {
            name: rule
            for name, rule in self.headers.items()
            if str(rule.get("bucket")) in {"banner", "internal", "debug"}
        }

    def summary(self) -> dict[str, Any]:
        return {
            "header_rules": len(self.headers),
            "missing_hardening_checks": len(self.missing_hardening),
            "csp_weakness_checks": len(self.csp_weaknesses),
        }


def load_header_rules() -> HeaderRules:
    """Load ``headers_rules.json`` merged over the built-in fallback."""
    data = intel.load(RULES_PATH, default=None)
    if not isinstance(data, dict) or not data.get("headers"):
        logger.warning("headers_rules.json unavailable or empty - using built-in fallback")
        return HeaderRules(raw=FALLBACK_RULES)

    merged: dict[str, Any] = {}
    for key, fallback_value in FALLBACK_RULES.items():
        live = data.get(key)
        if isinstance(fallback_value, dict) and isinstance(live, dict):
            combined = dict(fallback_value)
            combined.update(live)
            merged[key] = combined
        elif live is not None:
            merged[key] = live
        else:
            merged[key] = fallback_value
    for key, value in data.items():
        merged.setdefault(key, value)
    rules = HeaderRules(raw=merged)
    logger.debug("header rules loaded: %s", rules.summary())
    return rules
