"""Rule loading for the authentication & authorization disclosure phase.

Authoritative data: ``intelligence/rules/auth_rules.json``.  A compact fallback keeps
Phase 7 working from a partial checkout without ever inventing fields.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from scanner.detection import intel

logger = logging.getLogger(__name__)

RULES_PATH = "rules/auth_rules.json"

FALLBACK_RULES: dict[str, Any] = {
    "endpoints": [
        {"path": "/api/v1/me", "label": "current user (v1)", "expect": "user_object", "priority": 1},
        {"path": "/api/me", "label": "current user", "expect": "user_object", "priority": 2},
        {"path": "/api/whoami", "label": "whoami", "expect": "identity", "priority": 2},
        {"path": "/api/v1/users/1", "label": "user record 1", "expect": "user_object", "priority": 1},
        {"path": "/api/v1/users/2", "label": "user record 2", "expect": "user_object", "priority": 2},
        {"path": "/api/session", "label": "session", "expect": "session_object", "priority": 3},
        {"path": "/api/profile", "label": "profile", "expect": "user_object", "priority": 3},
        {"path": "/me", "label": "me", "expect": "user_object", "priority": 4},
    ],
    "pii_fields": [
        {"field": "email", "label": "email address", "severity": "medium", "cwe": ["CWE-200", "CWE-359"]},
        {"field": "phone", "label": "phone number", "severity": "medium", "cwe": ["CWE-200", "CWE-359"]},
        {"field": "ssn_last4", "label": "last four digits of the SSN", "severity": "medium",
         "cwe": ["CWE-200", "CWE-359"]},
        {"field": "card_last4", "label": "last four digits of a payment card", "severity": "medium",
         "cwe": ["CWE-200", "CWE-359"]},
        {"field": "name", "label": "full name", "severity": "low", "cwe": ["CWE-200", "CWE-359"]},
        {"field": "balance", "label": "account balance", "severity": "medium",
         "cwe": ["CWE-200", "CWE-359"]},
    ],
    "identifier_fields": [
        {"field": "internal_notes", "label": "internal notes", "severity": "low", "cwe": ["CWE-200"]},
        {"field": "tenant_id", "label": "tenant identifier", "severity": "low", "cwe": ["CWE-200"]},
        {"field": "account_id", "label": "account identifier", "severity": "low", "cwe": ["CWE-200"]},
        {"field": "org_id", "label": "organisation identifier", "severity": "low", "cwe": ["CWE-200"]},
        {"field": "permissions", "label": "permission list", "severity": "low", "cwe": ["CWE-200"]},
        {"field": "session_id", "label": "session identifier", "severity": "low", "cwe": ["CWE-200"]},
        {"field": "debug", "label": "debug object", "severity": "low", "cwe": ["CWE-200"]},
    ],
    "role_downgrade_guard": {"note": "never claim an authorization bypass"},
    "cookie_rules": {
        "session_name_regex": "(?i)(sess|session|sid|auth|jwt|token|remember|login)",
        "missing_secure_severity": "low",
        "missing_httponly_severity": "low",
        "samesite_none_without_secure_severity": "medium",
        "missing_samesite_severity": "informational",
        "cwe": {
            "missing_secure": ["CWE-614"],
            "missing_httponly": ["CWE-1004"],
            "samesite_none_without_secure": ["CWE-1275"],
            "missing_samesite": ["CWE-1275"],
            "jwt_cookie": ["CWE-539"],
            "sequential_id": ["CWE-330"],
        },
        "remediation": "Set Secure, HttpOnly and SameSite on every session cookie.",
    },
    "jwt_claims_of_interest": ["role", "roles", "admin", "tenant", "tenant_id", "permissions", "sub", "email"],
    "jwt_privileged_values": ["admin", "superuser", "root", "owner"],
    "session_metadata_fields": ["session_id", "sessionId", "sid", "X-Session-Id"],
    "id_reference_patterns": {
        "numeric_path_id": "/(?:users|accounts|orders|invoices|customers)/\\d+",
    },
    "request_budget": {"max_probes_per_origin": 12, "max_optional_account_endpoints": 8},
}


@dataclass
class AuthRules:
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def endpoint_specs(self) -> list[dict[str, Any]]:
        specs = [s for s in (self.raw.get("endpoints") or []) if isinstance(s, dict) and s.get("path")]
        return sorted(specs, key=lambda s: int(s.get("priority") or 99))

    @property
    def pii_fields(self) -> dict[str, dict[str, Any]]:
        return {
            str(item.get("field")).lower(): item
            for item in (self.raw.get("pii_fields") or [])
            if isinstance(item, dict) and item.get("field")
        }

    @property
    def identifier_fields(self) -> dict[str, dict[str, Any]]:
        return {
            str(item.get("field")).lower(): item
            for item in (self.raw.get("identifier_fields") or [])
            if isinstance(item, dict) and item.get("field")
        }

    @property
    def cookie_rules(self) -> dict[str, Any]:
        return self.raw.get("cookie_rules") or {}

    @property
    def jwt_claims(self) -> list[str]:
        return [str(c) for c in (self.raw.get("jwt_claims_of_interest") or [])]

    @property
    def jwt_privileged_values(self) -> list[str]:
        return [str(v).lower() for v in (self.raw.get("jwt_privileged_values") or [])]

    @property
    def session_metadata_fields(self) -> list[str]:
        return [str(f) for f in (self.raw.get("session_metadata_fields") or [])]

    @property
    def max_probes(self) -> int:
        return int((self.raw.get("request_budget") or {}).get("max_probes_per_origin") or 12)

    @property
    def max_account_endpoints(self) -> int:
        return int((self.raw.get("request_budget") or {}).get("max_optional_account_endpoints") or 8)

    def summary(self) -> dict[str, Any]:
        return {
            "candidate_endpoints": len(self.endpoint_specs),
            "pii_fields": len(self.pii_fields),
            "identifier_fields": len(self.identifier_fields),
            "jwt_claims": len(self.jwt_claims),
        }


def load_auth_rules() -> AuthRules:
    data = intel.load(RULES_PATH, default=None)
    if not isinstance(data, dict) or not data.get("endpoints"):
        logger.warning("auth_rules.json unavailable or empty - using built-in fallback")
        return AuthRules(raw=FALLBACK_RULES)

    merged: dict[str, Any] = {}
    for key, fallback_value in FALLBACK_RULES.items():
        live = data.get(key)
        merged[key] = live if live is not None else fallback_value
    for key, value in data.items():
        merged.setdefault(key, value)
    rules = AuthRules(raw=merged)
    logger.debug("auth rules loaded: %s", rules.summary())
    return rules
