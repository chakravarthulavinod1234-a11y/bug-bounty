"""Pure analysis helpers for the authentication & authorization disclosure phase.

Everything here operates on already-fetched responses and on JWT/asset strings, so the
anonymous-data assessment can be unit tested without network access.

Design constraints
------------------
* Only fields that are **actually present** are reported - nothing is inferred from the
  endpoint name.
* The phase never claims an authorization bypass: it reports *disclosure* and marks
  object-reference candidates ``needs_manual_verification``.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from scanner.engine.http import HttpResponse
from scanner.engine.records import Severity
from scanner.phases.phase07_auth_disclosure.rules import AuthRules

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
    candidates = [v for v in values if v]
    if not candidates:
        return Severity.INFO.value
    return min(candidates, key=severity_rank)


# --------------------------------------------------------------------------- #
# JSON helpers
# --------------------------------------------------------------------------- #


def flatten(value: Any, prefix: str = "", depth: int = 0) -> list[tuple[str, Any]]:
    """Flatten nested JSON into ``(dotted.key, scalar)`` pairs (bounded)."""
    out: list[tuple[str, Any]] = []
    if depth > 6:
        return out
    if isinstance(value, dict):
        for key, item in value.items():
            dotted = f"{prefix}.{key}" if prefix else str(key)
            out.extend(flatten(item, dotted, depth + 1))
    elif isinstance(value, list):
        for index, item in enumerate(value[:25]):
            dotted = f"{prefix}[{index}]" if prefix else f"[{index}]"
            out.extend(flatten(item, dotted, depth + 1))
    else:
        out.append((prefix, value))
    return out


def leaf_key(dotted: str) -> str:
    """``debug.session_id`` -> ``session_id``."""
    tail = dotted.rsplit(".", 1)[-1]
    return tail.split("[", 1)[0].strip().lower()


def iter_dicts(value: Any, depth: int = 0) -> Iterable[dict[str, Any]]:
    if depth > 5:
        return
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from iter_dicts(item, depth + 1)
    elif isinstance(value, list):
        for item in value[:40]:
            yield from iter_dicts(item, depth + 1)


def string_values(value: Any, depth: int = 0) -> list[str]:
    out: list[str] = []
    if depth > 5:
        return out
    if isinstance(value, dict):
        for item in value.values():
            out.extend(string_values(item, depth + 1))
    elif isinstance(value, list):
        for item in value[:40]:
            out.extend(string_values(item, depth + 1))
    elif isinstance(value, str):
        out.append(value)
    return out


# --------------------------------------------------------------------------- #
# JWT helpers
# --------------------------------------------------------------------------- #

JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}")


def _b64url_decode(segment: str) -> str:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return ""
    return raw.decode("utf-8", "replace")


@dataclass
class JwtObservation:
    token_prefix: str
    header: dict[str, Any]
    claims: dict[str, Any]
    source: str
    url: str
    snippet: str = ""

    @property
    def interesting_claims(self) -> dict[str, Any]:
        keys = {
            "role", "roles", "scope", "scopes", "admin", "is_admin", "isadmin", "superuser",
            "tenant", "tenant_id", "tid", "org", "org_id", "account_id", "customer_id",
            "permissions", "groups", "email", "sub", "uid", "user_id", "iss", "aud",
        }
        return {k: v for k, v in self.claims.items() if str(k).lower() in keys}

    def privileged_values(self, privileged: list[str]) -> list[str]:
        found: list[str] = []
        for key, value in self.claims.items():
            candidates: list[str] = []
            if isinstance(value, str):
                candidates = [value]
            elif isinstance(value, (list, tuple)):
                candidates = [str(v) for v in value]
            elif isinstance(value, bool) and value and str(key).lower() in {
                "admin", "is_admin", "isadmin", "superuser"
            }:
                candidates = ["true"]
            for candidate in candidates:
                lowered = candidate.strip().lower()
                if lowered in privileged or (
                    lowered in {"true"} and str(key).lower() in {"admin", "is_admin", "isadmin", "superuser"}
                ):
                    found.append(f"{key}={candidate}")
        return found


def decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Decode a JWT header/payload without verifying the signature.

    Returns ``None`` when the token is not a decodable three-part JWT.  The token is
    never used for authentication - decoding only reveals which claims are public.
    """
    parts = (token or "").split(".")
    if len(parts) != 3:
        return None
    header_raw = _b64url_decode(parts[0])
    payload_raw = _b64url_decode(parts[1])
    if not header_raw or not payload_raw:
        return None
    try:
        header = json.loads(header_raw)
        claims = json.loads(payload_raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    return header, claims


def find_jwts(text: str, limit: int = 12) -> list[str]:
    seen: list[str] = []
    for match in JWT_PATTERN.finditer(text or ""):
        token = match.group(0)
        if token not in seen:
            seen.append(token)
        if len(seen) >= limit:
            break
    return seen


def mask_token(token: str) -> str:
    if len(token) <= 24:
        return token[:6] + "***"
    return f"{token[:12]}...{token[-6:]}"


# --------------------------------------------------------------------------- #
# Cookie helpers
# --------------------------------------------------------------------------- #

_COOKIE_SPLIT = re.compile(r",(?=\s*[A-Za-z0-9_.\-!#$%&'*+^`|~]+=)")


def parse_set_cookie(raw: str) -> list[dict[str, Any]]:
    """Parse merged ``Set-Cookie`` header values (Expires contains commas)."""
    if not raw:
        return []
    cookies: list[dict[str, Any]] = []
    for part in _COOKIE_SPLIT.split(raw):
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
        cookies.append({"name": name, "value": value.strip(), "attributes": attributes, "raw": chunk[:300]})
    return cookies


_SEQUENTIAL_ID = re.compile(r"^(?:\d{1,10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
_NUMERIC_PATH_ID = re.compile(r"/(?:users|accounts|orders|invoices|customers|profiles|tenants|orgs|documents)/\d+")


# --------------------------------------------------------------------------- #
# Per-origin accumulator
# --------------------------------------------------------------------------- #


@dataclass
class AnonymousProbe:
    """One probed candidate auth endpoint."""

    url: str
    label: str
    status: int | None
    content_type: str
    payload: Any
    response: HttpResponse
    expectation: str = ""


@dataclass
class CookieObservation:
    url: str
    name: str
    attributes: dict[str, str]
    value: str
    raw: str
    problems: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)


@dataclass
class OriginAuthAnalysis:
    """Aggregates the anonymous metadata surface of one origin."""

    origin: str
    rules: AuthRules
    probes: list[AnonymousProbe] = field(default_factory=list)
    unauth_probes: list[AnonymousProbe] = field(default_factory=list)
    missing_probes: list[str] = field(default_factory=list)
    # field -> {"label", "severity", "cwe", "urls": set, "samples": [..]}
    pii_hits: dict[str, dict[str, Any]] = field(default_factory=dict)
    identifier_hits: dict[str, dict[str, Any]] = field(default_factory=dict)
    session_metadata: dict[str, dict[str, Any]] = field(default_factory=dict)
    cookies: list[CookieObservation] = field(default_factory=list)
    jwts: list[JwtObservation] = field(default_factory=list)
    sequential_refs: list[dict[str, Any]] = field(default_factory=list)
    cacheable_user_responses: list[dict[str, Any]] = field(default_factory=list)
    role_model: dict[str, list[str]] = field(default_factory=dict)
    account_diff: list[dict[str, Any]] = field(default_factory=list)
    set_cookie_seen: int = 0
    responses_seen: int = 0

    # ------------------------------------------------------------------ #
    def add_probe(self, probe: AnonymousProbe) -> None:
        self.probes.append(probe)
        if probe.status in (401, 403):
            self.unauth_probes.append(probe)
            return
        if probe.status != 200:
            return
        self.responses_seen += 1
        self.set_cookie_seen += len(parse_set_cookie(probe.response.header("set-cookie")))
        self._scan_payload(probe)
        self._scan_headers(probe.response)
        self._scan_cookies(probe.response)
        self._scan_sequential(probe)
        self._scan_cacheability(probe)

    # --------------------------- payload ------------------------------- #
    def _scan_payload(self, probe: AnonymousProbe) -> None:
        payload = probe.payload
        if payload is None:
            return
        pii = self.rules.pii_fields
        identifiers = self.rules.identifier_fields
        session_fields = {f.lower() for f in self.rules.session_metadata_fields}

        for dotted, value in flatten(payload):
            key = leaf_key(dotted)
            if not key or value in (None, "", [], {}):
                continue
            if key in session_fields and isinstance(value, (str, int)):
                entry = self.session_metadata.setdefault(
                    key, {"field": key, "samples": [], "urls": set()}
                )
                entry["samples"].append(str(value)[:80])
                entry["urls"].add(probe.url)
            if key in pii and isinstance(value, (str, int, float, bool)):
                spec = pii[key]
                entry = self.pii_hits.setdefault(
                    key,
                    {
                        "field": key,
                        "label": spec.get("label") or key,
                        "severity": str(spec.get("severity") or "low"),
                        "cwe": list(spec.get("cwe") or []),
                        "urls": set(),
                        "samples": [],
                    },
                )
                entry["urls"].add(probe.url)
                entry.setdefault("paths", []).append(dotted)
                if len(entry["samples"]) < 3:
                    # raw short value; the description adds the field name itself
                    entry["samples"].append(_short(value))
            if key in identifiers and isinstance(value, (str, int, float, bool)):
                spec = identifiers[key]
                entry = self.identifier_hits.setdefault(
                    key,
                    {
                        "field": key,
                        "label": spec.get("label") or key,
                        "severity": str(spec.get("severity") or "low"),
                        "cwe": list(spec.get("cwe") or []),
                        "urls": set(),
                        "samples": [],
                    },
                )
                entry["urls"].add(probe.url)
                entry.setdefault("paths", []).append(dotted)
                if len(entry["samples"]) < 3:
                    # raw short value; the description adds the field name itself
                    entry["samples"].append(_short(value))

        self._scan_role_model(payload)
        self._scan_jwts_in_body(payload, probe)

    def _scan_role_model(self, payload: Any) -> None:
        for node in iter_dicts(payload):
            for key, value in node.items():
                lowered = str(key).lower()
                if lowered in {"role", "roles", "permissions", "scopes", "groups"}:
                    values: list[str] = []
                    if isinstance(value, str):
                        values = [value]
                    elif isinstance(value, (list, tuple)):
                        values = [str(v) for v in value if isinstance(v, (str, int))]
                    if values:
                        bucket = self.role_model.setdefault(lowered, [])
                        for item in values[:10]:
                            if item not in bucket:
                                bucket.append(item)

    def _scan_jwts_in_body(self, payload: Any, probe: AnonymousProbe) -> None:
        for text in string_values(payload):
            for token in find_jwts(text, limit=4):
                self._add_jwt(token, source="response_body", url=probe.url)

    def _add_jwt(self, token: str, source: str, url: str, snippet: str = "") -> None:
        decoded = decode_jwt(token)
        if decoded is None:
            return
        header, claims = decoded
        prefix = mask_token(token)
        if any(o.token_prefix == prefix for o in self.jwts):
            return
        self.jwts.append(
            JwtObservation(
                token_prefix=prefix,
                header={k: v for k, v in header.items() if k in {"alg", "typ", "kid"}},
                claims=claims,
                source=source,
                url=url,
                snippet=snippet[:400],
            )
        )

    # --------------------------- headers ------------------------------- #
    def _scan_headers(self, resp: HttpResponse) -> None:
        session_fields = {f.lower() for f in self.rules.session_metadata_fields}
        for name, value in (resp.headers or {}).items():
            header = str(name).lower()
            if header in session_fields:
                entry = self.session_metadata.setdefault(
                    header, {"field": header, "samples": [], "urls": set()}
                )
                entry["samples"].append(str(value)[:80])
                entry["urls"].add(resp.url)
            if header in {"authorization", "x-auth-token", "x-access-token"}:
                for token in find_jwts(str(value), limit=2):
                    self._add_jwt(token, source=f"header:{header}", url=resp.url)

    def _scan_cookies(self, resp: HttpResponse) -> None:
        rules = self.rules.cookie_rules
        session_re = re.compile(str(rules.get("session_name_regex") or "(?i)session"))
        for cookie in parse_set_cookie(resp.header("set-cookie")):
            attrs = cookie["attributes"]
            problems: list[str] = []
            severities: list[str] = []
            is_session = bool(session_re.search(cookie["name"]))
            secure = "secure" in attrs
            httponly = "httponly" in attrs
            samesite = (attrs.get("samesite") or "").strip().lower()

            if not secure:
                problems.append("missing Secure attribute")
                severities.append(str(rules.get("missing_secure_severity") or "low"))
            if is_session and not httponly:
                problems.append("missing HttpOnly on a session-like cookie")
                severities.append(str(rules.get("missing_httponly_severity") or "low"))
            if samesite == "none" and not secure:
                problems.append("SameSite=None without Secure (cookie is rejected by browsers)")
                severities.append(str(rules.get("samesite_none_without_secure_severity") or "medium"))
            if is_session and not samesite:
                problems.append("session cookie has no explicit SameSite attribute")
                severities.append(str(rules.get("missing_samesite_severity") or "informational"))
            if decode_jwt(cookie["value"]) is not None:
                problems.append("cookie value is a JWT (claims are readable client-side)")
                severities.append("informational")
            elif re.fullmatch(r"(?:sess|sid|session)[-_]?\d{1,8}", cookie["value"] or "", re.I):
                problems.append("cookie value looks sequential/predictable")
                severities.append("informational")

            if problems:
                self.cookies.append(
                    CookieObservation(
                        url=resp.url,
                        name=cookie["name"],
                        attributes=attrs,
                        value=mask_token(cookie["value"]),
                        raw=cookie["raw"],
                        problems=problems,
                        severities=severities,
                    )
                )
            if decode_jwt(cookie["value"]) is not None:
                self._add_jwt(cookie["value"], source=f"cookie:{cookie['name']}", url=resp.url)

    # ------------------------- object refs ----------------------------- #
    def _scan_sequential(self, probe: AnonymousProbe) -> None:
        payload = probe.payload
        if payload is None:
            return
        # (a) links/paths containing numeric object ids
        linked: list[str] = []
        for text in string_values(payload):
            for match in _NUMERIC_PATH_ID.findall(text):
                if match not in linked:
                    linked.append(match)
        if len(linked) >= 2:
            self.sequential_refs.append(
                {"kind": "linked_object_ids", "urls": [probe.url], "ids": linked[:10]}
            )
        # (b) collections whose records carry a sequential numeric id
        for node in iter_dicts(payload):
            for key, value in node.items():
                if not isinstance(value, list) or len(value) < 2:
                    continue
                ids = [item.get("id") for item in value if isinstance(item, dict)]
                if len(ids) < 2 or not all(isinstance(i, (int, str)) for i in ids):
                    continue
                numeric = [int(i) for i in ids if str(i).isdigit()]
                if len(numeric) >= 2 and len(numeric) == len(ids):
                    ordered = sorted(numeric)
                    if all(b - a == 1 for a, b in zip(ordered, ordered[1:])):
                        self.sequential_refs.append(
                            {
                                "kind": "sequential_collection",
                                "urls": [probe.url],
                                "ids": numeric[:10],
                                "field": str(key),
                            }
                        )
                        return

    def _scan_cacheability(self, probe: AnonymousProbe) -> None:
        resp = probe.response
        cache_control = resp.header("cache-control").lower()
        vary = resp.header("vary").lower()
        has_user_data = bool(self.pii_hits) or bool(self.identifier_hits)
        if not has_user_data:
            return
        if ("public" in cache_control or "max-age" in cache_control) and "private" not in cache_control:
            self.cacheable_user_responses.append(
                {
                    "url": resp.url,
                    "cache_control": resp.header("cache-control"),
                    "vary": resp.header("vary"),
                    "vary_cookie": "cookie" in vary,
                }
            )

    # ------------------------------------------------------------------ #
    def add_asset_jwts(self, documents: list[tuple[str, str]]) -> None:
        """Collect JWTs found in already-cached public documents (``(url, text)``)."""
        for url, text in documents:
            for token in find_jwts(text, limit=4):
                index = text.find(token)
                start = max(0, index - 80) if index >= 0 else 0
                snippet = text[start:start + 320] if index >= 0 else ""
                self._add_jwt(token, source="public_asset", url=url, snippet=snippet)

    # ---------------------------- issues ------------------------------- #
    def build_issues(self) -> list[dict[str, Any]]:
        issues: list[dict[str, Any]] = []
        issues.extend(self._pii_issue())
        issues.extend(self._identifier_issue())
        issues.extend(self._session_issue())
        issues.extend(self._cookie_issue())
        issues.extend(self._jwt_issue())
        issues.extend(self._idor_issue())
        issues.extend(self._cache_issue())
        issues.extend(self._account_diff_issue())
        return issues

    def _all_200_urls(self) -> list[str]:
        return [p.url for p in self.probes if p.status == 200]

    def _pii_issue(self) -> list[dict[str, Any]]:
        if not self.pii_hits:
            return []
        fields = sorted(self.pii_hits.values(), key=lambda e: severity_rank(e["severity"]))
        severity = highest_severity(*(e["severity"] for e in fields))
        cwe: list[str] = []
        for entry in fields:
            for item in entry["cwe"]:
                if item not in cwe:
                    cwe.append(item)
        listed = ", ".join(f"{e['label']} ({e['field']})" for e in fields[:10])
        detail = " | ".join(
            f"{e['field']} via {', '.join(sorted(e['urls']))}" for e in fields[:6]
        )
        return [
            {
                "kind": "anonymous_pii_exposure",
                "title": "Personal data returned to anonymous callers",
                "severity": severity,
                "description": (
                    f"Unauthenticated GET requests to {self.origin} return personal data fields: "
                    f"{listed}. Observed without any credential, cookie or token present: {detail}."
                ),
                "impact": (
                    "Anyone who can reach the endpoint can harvest regulated personal data "
                    "(email/phone/address/identity fragments) at scale, which is both a privacy "
                    "breach and useful reconnaissance for phishing and account enumeration."
                ),
                "attack_scenario": (
                    "The attacker scripts requests to the endpoint, iterates the object identifiers "
                    "and collects a list of names, emails and account fragments without logging in."
                ),
                "remediation": (
                    "Require authentication on endpoints that return personal data and return only "
                    "the fields the caller owns (field-level projection plus ownership checks)."
                ),
                "cwe": cwe or ["CWE-200", "CWE-359"],
                "tags": ["auth", "pii", "information-disclosure"],
                "meta": {
                    "fields": {e["field"]: {"label": e["label"], "severity": e["severity"],
                                            "urls": sorted(e["urls"])[:6],
                                            "samples": e["samples"],
                                            "json_paths": sorted(set(e.get("paths") or []))[:4]}
                               for e in fields[:12]},
                    "affected_urls": sorted({u for e in fields for u in e["urls"]})[:10],
                    "field_count": len(fields),
                },
                "evidence_urls": [u for e in fields for u in sorted(e["urls"])][:3],
                "evidence_extra": {"fields": [e["field"] for e in fields[:10]]},
                "confidence": 0.93,
            }
        ]

    def _identifier_issue(self) -> list[dict[str, Any]]:
        session_fields = {f.lower() for f in self.rules.session_metadata_fields}
        fields_all = {
            key: entry
            for key, entry in self.identifier_hits.items()
            # session identifiers get their own finding - do not list them twice
            if key not in session_fields
        }
        if not fields_all:
            return []
        fields = sorted(fields_all.values(), key=lambda e: severity_rank(e["severity"]))
        severity = highest_severity(*(e["severity"] for e in fields))
        cwe: list[str] = []
        for entry in fields:
            for item in entry["cwe"]:
                if item not in cwe:
                    cwe.append(item)
        listed = ", ".join(f"{e['field']}" for e in fields[:12])
        return [
            {
                "kind": "anonymous_internal_identifier",
                "title": "Internal identifiers and authorization metadata exposed anonymously",
                "severity": severity,
                "description": (
                    f"Anonymous responses from {self.origin} expose internal identifiers / "
                    f"authorization metadata: {listed}. Values observed: "
                    + "; ".join(f"{e['field']}={e['samples'][0]}" for e in fields[:6] if e["samples"])
                    + ". These fields describe tenant, account and permission structure that an "
                      "unauthenticated caller has no need to see."
                ),
                "impact": (
                    "Tenant/account/organisation identifiers and permission or role arrays let an "
                    "attacker map the multi-tenancy model, guess identifiers for other tenants and "
                    "learn which privileged roles exist - the reconnaissance needed to aim "
                    "object-level authorization tests."
                ),
                "attack_scenario": (
                    "The attacker collects tenant_id/account_id values from anonymous responses and "
                    "then uses them to guess API parameters or headers that select a tenant."
                ),
                "remediation": (
                    "Strip internal identifiers, permission arrays, debug objects and staff-only notes "
                    "from public responses; return a minimal public projection and keep the rest behind "
                    "an authenticated, owner-scoped endpoint."
                ),
                "cwe": cwe or ["CWE-200"],
                "tags": ["auth", "metadata", "information-disclosure"],
                "meta": {
                    "fields": {e["field"]: {"label": e["label"], "severity": e["severity"],
                                            "urls": sorted(e["urls"])[:6],
                                            "samples": e["samples"]}
                               for e in fields[:15]},
                    "affected_urls": sorted({u for e in fields for u in e["urls"]})[:10],
                    "role_model": self.role_model,
                    "field_count": len(fields),
                },
                "evidence_urls": [u for e in fields for u in sorted(e["urls"])][:3],
                "evidence_extra": {"fields": [e["field"] for e in fields[:12]]},
                "confidence": 0.92,
            }
        ]

    def _session_issue(self) -> list[dict[str, Any]]:
        if not self.session_metadata:
            return []
        entries = self.session_metadata
        samples = {
            field: entry["samples"][0] if entry["samples"] else ""
            for field, entry in entries.items()
        }
        return [
            {
                "kind": "session_metadata",
                "title": "Session metadata disclosed to anonymous callers",
                "severity": "low",
                "description": (
                    f"{self.origin} returns session identifiers / debug metadata in public "
                    "responses: "
                    + ", ".join(f"{f}={v}" for f, v in sorted(samples.items()))
                    + ". The value is not bound to any credential the caller presented."
                ),
                "impact": (
                    "A predictable or exposed session identifier gives an attacker a value to replay "
                    "or to use in session-fixation and cache-key attacks against the session store."
                ),
                "attack_scenario": (
                    "The attacker records the disclosed session id, then replays it against "
                    "authenticated endpoints to see whether it is honoured."
                ),
                "remediation": (
                    "Do not emit session identifiers to unauthenticated callers; if a correlation id "
                    "is needed, use a random opaque value that is not the session key."
                ),
                "cwe": ["CWE-200", "CWE-539"],
                "tags": ["auth", "session", "information-disclosure"],
                "meta": {
                    "fields": {f: {"samples": e["samples"][:3], "urls": sorted(e["urls"])[:5]}
                               for f, e in entries.items()},
                    "affected_urls": sorted({u for e in entries.values() for u in e["urls"]})[:10],
                },
                "evidence_urls": sorted({u for e in entries.values() for u in e["urls"]})[:3],
                "evidence_extra": {"fields": sorted(entries)},
                "confidence": 0.85,
            }
        ]

    def _cookie_issue(self) -> list[dict[str, Any]]:
        if not self.cookies:
            return []
        rules = self.rules.cookie_rules
        cwe_map = rules.get("cwe") or {}
        cwe: list[str] = []
        for cookie in self.cookies:
            for problem in cookie.problems:
                if problem.startswith("missing Secure"):
                    cwe.extend(cwe_map.get("missing_secure") or [])
                elif problem.startswith("missing HttpOnly"):
                    cwe.extend(cwe_map.get("missing_httponly") or [])
                elif problem.startswith("SameSite=None"):
                    cwe.extend(cwe_map.get("samesite_none_without_secure") or [])
                elif problem.startswith("session cookie has no explicit SameSite"):
                    cwe.extend(cwe_map.get("missing_samesite") or [])
                elif "JWT" in problem:
                    cwe.extend(cwe_map.get("jwt_cookie") or [])
                elif "sequential" in problem:
                    cwe.extend(cwe_map.get("sequential_id") or [])
        severities = [s for cookie in self.cookies for s in cookie.severities]
        listed = "; ".join(
            f"{c.name}: {', '.join(c.problems)}" for c in self.cookies[:8]
        )
        return [
            {
                "kind": "cookie_attributes",
                "title": "Session cookie attribute weaknesses",
                "severity": highest_severity(*severities),
                "description": (
                    f"Cookies issued by {self.origin} have missing or weak attributes: {listed}."
                ),
                "impact": (
                    "A cookie without Secure can be sent over plaintext HTTP, without HttpOnly it is "
                    "readable by injected script, and SameSite=None without Secure is dropped by "
                    "current browsers - each weakens session integrity or availability."
                ),
                "attack_scenario": (
                    "A network attacker on a plaintext hop, or an XSS payload, captures the session "
                    "cookie and replays it to impersonate the user."
                ),
                "remediation": str(rules.get("remediation") or "Set Secure, HttpOnly and SameSite."),
                "cwe": sorted(set(cwe)) or ["CWE-614", "CWE-1004"],
                "tags": ["auth", "cookies", "session"],
                "meta": {
                    "cookies": [
                        {
                            "name": c.name,
                            "attributes": c.attributes,
                            "problems": c.problems,
                            "value": c.value,
                            "url": c.url,
                        }
                        for c in self.cookies[:12]
                    ],
                    "affected_urls": sorted({c.url for c in self.cookies})[:10],
                },
                "evidence_urls": sorted({c.url for c in self.cookies})[:3],
                "evidence_extra": {"cookies": [c.name for c in self.cookies[:8]]},
                "confidence": 0.9,
            }
        ]

    def _jwt_issue(self) -> list[dict[str, Any]]:
        if not self.jwts:
            return []
        privileged = self.rules.jwt_privileged_values
        public = [j for j in self.jwts if j.source == "public_asset"]
        chosen = public[0] if public else self.jwts[0]
        privileged_hits: list[str] = []
        for jwt in self.jwts:
            privileged_hits.extend(jwt.privileged_values(privileged))
        severity = "low" if privileged_hits else "informational"
        claims = {j.source: j.interesting_claims for j in self.jwts[:6]}
        sources = sorted({j.source for j in self.jwts})
        return [
            {
                "kind": "jwt_exposure",
                "title": (
                    "JWT with privileged claims exposed in a public asset"
                    if public and privileged_hits
                    else "JWT exposed in a publicly readable asset"
                    if public
                    else "JWT returned to anonymous callers"
                ),
                "severity": severity,
                "description": (
                    f"A JSON Web Token is readable by anonymous clients from {chosen.url} "
                    f"(source: {chosen.source}). Header: {json.dumps(chosen.header, sort_keys=True)}. "
                    f"Claims (decoded without verifying the signature): "
                    f"{json.dumps(chosen.claims, sort_keys=True)[:400]}."
                    + (
                        f" Privileged claim values present: {', '.join(sorted(set(privileged_hits)))}."
                        if privileged_hits
                        else ""
                    )
                ),
                "impact": (
                    "Anyone can read the token's claims (identity, role, tenant) and reuse the token "
                    "until it expires; a token carrying an administrative role is a direct path to "
                    "privileged API calls if the signature is ever weak or the key leaks."
                ),
                "attack_scenario": (
                    "The attacker copies the token from the public bundle, replays it against the API "
                    "and enumerates what the embedded role is allowed to do."
                ),
                "remediation": (
                    "Never embed long-lived JWTs in public JavaScript or unauthenticated responses; "
                    "issue short-lived, audience-restricted tokens after login and keep them in memory "
                    "or an HttpOnly cookie."
                ),
                "cwe": ["CWE-200", "CWE-522"],
                "tags": ["auth", "jwt", "token"],
                "meta": {
                    "tokens": len(self.jwts),
                    "sources": sources,
                    "token_prefix": chosen.token_prefix,
                    "header": chosen.header,
                    "claims": chosen.claims,
                    "interesting_claims": claims,
                    "privileged_claims": sorted(set(privileged_hits)),
                    "affected_urls": sorted({j.url for j in self.jwts})[:10],
                },
                "evidence_urls": [chosen.url],
                "evidence_extra": {
                    "token_prefix": chosen.token_prefix,
                    "header": chosen.header,
                    "claims": chosen.claims,
                    "source": chosen.source,
                    "snippet": chosen.snippet,
                    "asset_url": chosen.url,
                },
                "evidence_kind": "asset",
                "confidence": 0.9,
            }
        ]

    def _idor_issue(self) -> list[dict[str, Any]]:
        ok_urls = [p for p in self.probes if p.status == 200]
        numeric_ok = []
        for probe in ok_urls:
            if _NUMERIC_PATH_ID.search(probe.url.split("?", 1)[0] + "/"):
                numeric_ok.append(probe.url)
        if len(numeric_ok) < 2 and not self.sequential_refs:
            return []
        evidence_urls = numeric_ok[:4] or sorted({u for r in self.sequential_refs for u in r["urls"]})[:4]
        return [
            {
                "kind": "object_reference_candidate",
                "title": "Object reference candidate - sequential ids retrievable anonymously",
                "severity": "informational",
                "description": (
                    f"Object records addressed by sequential numeric identifiers are returned to "
                    f"anonymous callers: {', '.join(evidence_urls[:4])}. "
                    + (
                        "Returned payloads also reference further numeric object ids: "
                        + "; ".join(
                            f"{', '.join(r['ids'][:6])} (from {', '.join(r['urls'])[:120]})"
                            for r in self.sequential_refs[:3]
                        )
                        + ". "
                        if self.sequential_refs
                        else ""
                    )
                    + "Whether a caller may read *another* owner's object cannot be decided from "
                      "the public response alone."
                ),
                "impact": (
                    "Sequential identifiers make object enumeration cheap; if the endpoint does not "
                    "check ownership, an attacker can walk the id space and read other users' records."
                ),
                "attack_scenario": (
                    "The attacker increments the numeric id and compares responses to see whether the "
                    "returned record changes owner - a manual confirmation step."
                ),
                "remediation": (
                    "Enforce per-object ownership checks on every read, and prefer unpredictable "
                    "identifiers (UUIDv4) so enumeration is not trivial."
                ),
                "cwe": ["CWE-639", "CWE-200"],
                "tags": ["auth", "idor-candidate", "needs-manual-verification"],
                "validation_status": "needs_manual_verification",
                "meta": {
                    "endpoints": evidence_urls,
                    "sequential_refs": self.sequential_refs[:5],
                    "note": "IDOR candidate - manual verification recommended; no cross-user object was requested.",
                },
                "evidence_urls": evidence_urls[:3],
                "evidence_extra": {"endpoints": evidence_urls[:6]},
                "confidence": 0.6,
            }
        ]

    def _cache_issue(self) -> list[dict[str, Any]]:
        if not self.cacheable_user_responses:
            return []
        entries = self.cacheable_user_responses
        missing_vary = [e for e in entries if not e["vary_cookie"]]
        if not missing_vary:
            return []
        first = missing_vary[0]
        return [
            {
                "kind": "cacheable_user_response",
                "title": "User-data response is publicly cacheable without Vary: Cookie",
                "severity": "low",
                "description": (
                    f"{first['url']} returns user data with Cache-Control: {first['cache_control']} "
                    f"and no Vary: Cookie, so caches cannot distinguish callers."
                ),
                "impact": (
                    "A shared cache may serve one user's response to another caller, or retain the "
                    "response after logout."
                ),
                "attack_scenario": (
                    "The attacker requests the endpoint through a shared proxy cache and reads the "
                    "cached response belonging to a previous visitor."
                ),
                "remediation": (
                    "Send Cache-Control: private, no-store and Vary: Cookie (or Authorization) on any "
                    "response that depends on the caller's identity."
                ),
                "cwe": ["CWE-525", "CWE-524"],
                "tags": ["auth", "cache"],
                "meta": {
                    "endpoints": entries[:10],
                    "affected_urls": [e["url"] for e in entries][:10],
                },
                "evidence_urls": [first["url"]],
                "evidence_extra": {"cache_control": first["cache_control"]},
                "confidence": 0.8,
            }
        ]

    def _account_diff_issue(self) -> list[dict[str, Any]]:
        if not self.account_diff:
            return []
        return [
            {
                "kind": "role_comparison",
                "title": "Role comparison across supplied accounts (manual review required)",
                "severity": "informational",
                "description": (
                    f"Endpoints on {self.origin} were replayed with {len(self.account_diff)} "
                    "owner-supplied account(s) and the response bodies were diffed. Differences in "
                    "returned objects are recorded for manual privilege review."
                ),
                "impact": (
                    "A lower-privileged account receiving data that belongs to a privileged scope is a "
                    "sign of broken object-level authorization; the diff is a lead, not proof."
                ),
                "attack_scenario": (
                    "An analyst replays the differing request with the low-privilege account and checks "
                    "whether the returned object belongs to another tenant."
                ),
                "remediation": (
                    "Verify each endpoint enforces object- and tenant-level authorization server-side "
                    "for every authenticated role."
                ),
                "cwe": ["CWE-639", "CWE-863"],
                "tags": ["auth", "bola-candidate", "needs-manual-verification"],
                "validation_status": "needs_manual_verification",
                "meta": {"diffs": self.account_diff[:8]},
                "evidence_urls": [d["url"] for d in self.account_diff[:3]],
                "evidence_extra": {"diffs": self.account_diff[:4]},
                "confidence": 0.5,
            }
        ]

    # ------------------------------------------------------------------ #
    def stats(self) -> dict[str, Any]:
        return {
            "probes": len(self.probes),
            "anonymous_data_endpoints": len(self._all_200_urls()),
            "auth_required_endpoints": len(self.unauth_probes),
            "pii_fields": len(self.pii_hits),
            "identifier_fields": len(self.identifier_hits),
            "cookies_flagged": len(self.cookies),
            "set_cookie_observed": self.set_cookie_seen,
            "jwt_tokens_found": len(self.jwts),
        }


def _short(value: Any) -> str:
    text = str(value)
    return text if len(text) <= 60 else text[:57] + "..."
