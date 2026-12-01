"""Content validation for phase 5 (common disclosure locations).

A ``200 OK`` response is never enough: single-page applications answer every
unknown path with the home page, catch-all routers return the marketing site for
``/.env`` and reverse proxies happily serve an HTML error page with status 200.
Every probe therefore has to pass a *content* check before it becomes a finding.

The checks live in :class:`DisclosureValidator`, driven by
``intelligence/rules/disclosure_rules.json`` so operators can tune them without
touching code.  Everything here is pure (no I/O) which keeps it unit-testable.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

# --------------------------------------------------------------------------- #
# Result / baseline containers
# --------------------------------------------------------------------------- #


@dataclass
class ValidationOutcome:
    """Outcome of validating one response against one wordlist entry."""

    ok: bool
    reason: str = ""
    confidence: float = 0.0
    keys: list[str] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def rejected(cls, reason: str, **detail: Any) -> "ValidationOutcome":
        return cls(ok=False, reason=reason, detail=detail)


@dataclass
class OriginBaseline:
    """Per-origin reference used to recognise soft-404 / SPA fallback pages."""

    origin: str
    home_url: str
    status: int | None = None
    length: int = 0
    title: str = ""
    digest: str = ""
    is_html: bool = False
    app_markers: list[str] = field(default_factory=list)

    @property
    def established(self) -> bool:
        return bool(self.digest) and self.length > 0


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_HTML_RE = re.compile(r"(?is)^\s*(?:<!doctype\s+html|<html[\s>]|<head[\s>])")
_META_RE = re.compile(r"(?i)<meta\s+name=[\"'](?:generator|application-name)[\"']")
_ROOT_MARKERS = ("data-reactroot", "id=\"root\"", "id=\"app\"", "__next_data__", "ng-version", "__nuxt__")


def html_title(body: str) -> str:
    match = _TITLE_RE.search(body or "")
    return (match.group(1).strip()[:200] if match else "")


def body_digest(body: str) -> str:
    return hashlib.sha256((body or "").strip().encode("utf-8", "ignore")).hexdigest()[:32]


def looks_like_html(body: str, content_type: str = "") -> bool:
    if "html" in (content_type or "").lower():
        return True
    return bool(_HTML_RE.match(body or ""))


def build_baseline(origin: str, home_url: str, resp: Any) -> OriginBaseline:
    """Derive the soft-404 reference from the origin's home page response."""
    body = getattr(resp, "text", "") or ""
    baseline = OriginBaseline(
        origin=origin,
        home_url=home_url,
        status=getattr(resp, "status", None),
        length=len(body),
        title=html_title(body),
        digest=body_digest(body),
        is_html=looks_like_html(body, getattr(resp, "content_type", "")),
    )
    lowered = body.lower()
    baseline.app_markers = [marker for marker in _ROOT_MARKERS if marker in lowered]
    return baseline


# --------------------------------------------------------------------------- #
# Validator
# --------------------------------------------------------------------------- #

# Predicate helpers for path overrides --------------------------------------- #


def _truncate_body(body: str, limit: int) -> str:
    return body[:limit] if limit and len(body) > limit else body


class DisclosureValidator:
    """Validate a probe response against the disclosure rule book."""

    def __init__(self, rules: dict[str, Any] | None = None) -> None:
        self.rules = rules or {}
        self.defaults: dict[str, Any] = self.rules.get("defaults", {})
        self.content_types: dict[str, list[str]] = self.rules.get("content_types", {})
        self.groups: dict[str, dict[str, Any]] = self.rules.get("groups", {})
        self.overrides: dict[str, dict[str, Any]] = self.rules.get("path_overrides", {})
        self.tolerance = float(self.defaults.get("soft_404_length_tolerance_pct", 10)) / 100.0
        self.compare_chars = int(self.defaults.get("soft_404_compare_body_chars", 4000))
        self.min_text_bytes = int(self.defaults.get("min_text_bytes", 24))

    # ------------------------------------------------------------------ #
    # Public entry point
    # ------------------------------------------------------------------ #
    def validate(
        self,
        *,
        path: str,
        expect: str,
        body: str,
        content_type: str,
        status: int | None,
        baseline: OriginBaseline | None = None,
        truncated: bool = False,
    ) -> ValidationOutcome:
        body = body or ""
        ctype = (content_type or "").lower()
        group = self.groups.get(expect, {})
        override = self._override_for(path)

        if status is None:
            return ValidationOutcome.rejected("no response")
        if status != 200:
            # 206 is a legitimate partial response for a ranged archive probe.
            if status == 206 and override.get("accept_partial"):
                pass
            else:
                return ValidationOutcome.rejected(f"status {status}", status=status)

        # 1. Content-type gate -------------------------------------------
        allowed = self.content_types.get(expect)
        if allowed and not _content_type_allowed(ctype, allowed):
            return ValidationOutcome.rejected(
                f"content-type {ctype or 'unknown'} not valid for {expect}"
            )

        # 2. Soft-404 / SPA fallback (before any content assertion, because a
        #    fallback page can satisfy a weak marker by accident) -----------
        soft, soft_reason = self._soft_404(path, expect, body, ctype, baseline)
        if soft:
            return ValidationOutcome.rejected(soft_reason, soft_404=True)

        # 3. Path-specific override - the most precise evidence available, so it
        #    runs before generic shape gates (a valid `.git/HEAD` is only ~20
        #    bytes and would otherwise trip the generic "body too short" rule).
        if override:
            ok, reason = self._check_predicates(override, body, ctype)
            if not ok:
                return ValidationOutcome.rejected(f"path rule failed: {reason}")
            confidence = float(override.get("confidence", group.get("confidence", 0.85)))
            return ValidationOutcome(
                ok=True,
                reason=f"path rule matched ({confidence:.2f} confidence)",
                confidence=min(0.99, confidence),
                keys=self._extract_keys(expect, body),
                detail={"rule": "path_override", "matched": True},
            )

        # 4. Generic body shape gates ------------------------------------
        if group.get("reject_html") and looks_like_html(body, ctype):
            return ValidationOutcome.rejected("HTML body where structured content expected")
        if len(body.strip()) < self.min_text_bytes and expect not in {"binary", "archive"}:
            return ValidationOutcome.rejected(f"body too short ({len(body)} bytes)")

        # 5. Group-level structural validation ---------------------------
        return self._check_group(expect, group, body, ctype, truncated=truncated)

    # ------------------------------------------------------------------ #
    # Rule lookups
    # ------------------------------------------------------------------ #
    def _override_for(self, path: str) -> dict[str, Any]:
        if not path:
            return {}
        if path in self.overrides:
            return self.overrides[path]
        normalised = path if path.startswith("/") else f"/{path}"
        if normalised in self.overrides:
            return self.overrides[normalised]
        stripped = normalised.rstrip("/") or "/"
        return self.overrides.get(stripped, {})

    def max_bytes_for(self, expect: str, entry_max: int | None) -> int:
        fallback = self.defaults.get("max_bytes_by_expect", {}).get(expect, 200_000)
        if entry_max is None:
            return int(fallback)
        return int(entry_max)

    def head_only(self, expect: str) -> bool:
        return expect in set(self.defaults.get("head_only_expect", ["archive", "binary"]))

    # ------------------------------------------------------------------ #
    # Soft 404 detection
    # ------------------------------------------------------------------ #
    def _soft_404(
        self,
        path: str,
        expect: str,
        body: str,
        content_type: str,
        baseline: OriginBaseline | None,
    ) -> tuple[bool, str]:
        """Detect an SPA/soft-404 fallback that answers every path with the home page.

        HTML-expecting paths (``/.git/``, ``/backups/`` ...) are checked with the
        *strong* signals only - identical body, identical ``<title>``, or a home
        page application marker - because real directory listings and debug pages
        legitimately have roughly the home page's length.
        """
        if baseline is None or not baseline.established or not body:
            return False, ""
        is_html = looks_like_html(body, content_type)

        # Exact same body as the home page.
        if body_digest(body) == baseline.digest:
            return True, "body identical to home page (SPA fallback)"

        if is_html:
            title = html_title(body)
            if baseline.title and title and title == baseline.title:
                return True, f"same <title> as home page ({title!r}) - SPA fallback"
            for marker in baseline.app_markers:
                if marker in body.lower():
                    return True, f"home-page app marker {marker!r} present - SPA fallback"

        # The length heuristic only makes sense for non-HTML expectations: a real
        # HTML page (directory listing, phpinfo) can share the home page's size.
        if expect != "html" and is_html and baseline.length > 0:
            delta = abs(len(body) - baseline.length) / baseline.length
            if delta <= self.tolerance:
                return True, (
                    f"body length within {int(self.tolerance * 100)}% of home page "
                    f"({len(body)} vs {baseline.length} bytes) - possible SPA fallback"
                )
        return False, ""

    # ------------------------------------------------------------------ #
    # Predicate evaluation (path overrides)
    # ------------------------------------------------------------------ #
    def _check_predicates(
        self, override: dict[str, Any], body: str, content_type: str
    ) -> tuple[bool, str]:
        for predicate in override.get("all_of", []) or []:
            ok, reason = self._predicate(predicate, body, content_type)
            if not ok:
                return False, f"all_of {predicate.get('kind')}={predicate.get('value')!r} ({reason})"
        any_of = override.get("any_of") or []
        if any_of:
            failures: list[str] = []
            for predicate in any_of:
                ok, reason = self._predicate(predicate, body, content_type)
                if ok:
                    return True, "ok"
                failures.append(reason)
            return False, "any_of: " + "; ".join(failures[:3])
        return True, "ok"

    def _predicate(self, predicate: dict[str, Any], body: str, content_type: str) -> tuple[bool, str]:
        kind = predicate.get("kind", "literal")
        value = predicate.get("value", "")
        if kind == "literal":
            return (value in body), f"{value!r} not present"
        if kind == "regex":
            try:
                return bool(re.search(value, body, re.MULTILINE)), f"{value!r} not matched"
            except re.error:
                return False, "invalid regex"
        if kind == "json":
            parsed = _json_load(body)
            return (parsed is not None), "body is not valid JSON"
        if kind == "magic_text":
            offset = int(predicate.get("offset", 0))
            return body[offset : offset + len(value)] == value, f"magic {value!r} not at offset {offset}"
        if kind == "html":
            return looks_like_html(body, content_type), "not HTML"
        if kind == "non_html":
            return not looks_like_html(body, content_type), "is HTML"
        return False, f"unknown predicate kind {kind!r}"

    # ------------------------------------------------------------------ #
    # Group validation
    # ------------------------------------------------------------------ #
    def _check_group(
        self,
        expect: str,
        group: dict[str, Any],
        body: str,
        content_type: str,
        *,
        truncated: bool,
    ) -> ValidationOutcome:
        base_conf = float(group.get("confidence", 0.7))

        if expect == "env":
            keys = self._env_keys(body)
            minimum = int(group.get("min_distinct_keys", 2))
            if body.lstrip().startswith(("<", "{", "[")):
                return ValidationOutcome.rejected("env body starts with a structural character")
            if len(keys) < minimum:
                return ValidationOutcome.rejected(
                    f"only {len(keys)} dotenv key(s) found (need {minimum})"
                )
            return ValidationOutcome(
                ok=True,
                reason=f"{len(keys)} dotenv keys",
                confidence=base_conf,
                keys=keys,
                detail={"keys": len(keys)},
            )

        if expect == "json":
            parsed = _json_load(body)
            if parsed is None:
                return ValidationOutcome.rejected("invalid JSON")
            if group.get("require_container", True) and not isinstance(parsed, (dict, list)):
                return ValidationOutcome.rejected("JSON is not an object/array")
            size = len(parsed) if isinstance(parsed, (dict, list)) else 1
            if size < int(group.get("min_items", 1)):
                return ValidationOutcome.rejected("JSON document is empty")
            return ValidationOutcome(
                ok=True,
                reason=f"valid JSON ({type(parsed).__name__}, {size} entries)",
                confidence=base_conf,
                keys=list(parsed)[:40] if isinstance(parsed, dict) else [],
                detail={"json_type": type(parsed).__name__, "json_size": size},
            )

        if expect == "html":
            if not looks_like_html(body, content_type):
                return ValidationOutcome.rejected("no HTML structure")
            return ValidationOutcome(
                ok=True, reason="HTML document", confidence=base_conf, detail={"title": html_title(body)}
            )

        if expect == "xml":
            if not re.search(r"(?i)<\?xml\s|<[a-z][\w:-]*[\s>]", body):
                return ValidationOutcome.rejected("no XML markup")
            return ValidationOutcome(ok=True, reason="XML markup present", confidence=base_conf)

        if expect == "yaml":
            yaml_lines = [
                line
                for line in body.splitlines()
                if re.match(r"^\s*(?:-\s+)?[A-Za-z_][\w./-]{0,80}\s*:", line)
            ]
            if len(yaml_lines) < int(group.get("min_yaml_lines", 1)):
                return ValidationOutcome.rejected("no YAML key/value structure")
            return ValidationOutcome(
                ok=True,
                reason=f"{len(yaml_lines)} YAML keys",
                confidence=base_conf,
                keys=[line.split(":", 1)[0].strip() for line in yaml_lines[:40]],
            )

        if expect == "sql":
            keywords = [kw for kw in group.get("keywords", []) if kw.lower() in body.lower()]
            if len(keywords) < int(group.get("min_keywords", 1)):
                return ValidationOutcome.rejected("no SQL dump keywords")
            return ValidationOutcome(
                ok=True,
                reason=f"SQL keywords: {', '.join(keywords[:4])}",
                confidence=base_conf,
                detail={"keywords": keywords[:6]},
            )

        if expect == "config":
            lines = [line for line in body.splitlines() if re.match(group.get("key_pattern", r"="), line)]
            if len(lines) < int(group.get("min_key_lines", 2)):
                return ValidationOutcome.rejected(
                    f"only {len(lines)} configuration line(s)"
                )
            keys = [re.split(r"[=:]", line, 1)[0].strip() for line in lines[:40]]
            return ValidationOutcome(
                ok=True,
                reason=f"{len(lines)} configuration lines",
                confidence=base_conf,
                keys=[k for k in keys if k],
            )

        if expect == "git":
            return self._check_git(body, base_conf)

        if expect == "lockfile":
            return self._check_lockfile(body, base_conf)

        if expect == "dockerfile":
            regexes = group.get("require_regex", [])
            if not all(re.search(rx, body, re.MULTILINE) for rx in regexes):
                return ValidationOutcome.rejected("Dockerfile instructions missing")
            return ValidationOutcome(
                ok=True,
                reason="Dockerfile instructions present",
                confidence=base_conf,
                detail={"instructions": re.findall(r"(?m)^\s*(FROM|CMD|RUN|ENTRYPOINT|WORKDIR|COPY|ENV)\b", body)[:6]},
            )

        if expect == "archive":
            return self._check_archive(body, content_type, group, base_conf, truncated)

        if expect == "binary":
            if not body and not truncated:
                return ValidationOutcome.rejected("empty binary payload")
            return ValidationOutcome(ok=True, reason="binary payload", confidence=base_conf)

        if expect == "text":
            return ValidationOutcome(
                ok=True,
                reason="plain-text document",
                confidence=base_conf,
                detail={"lines": body.count("\n") + 1},
            )

        return ValidationOutcome.rejected(f"unsupported expect {expect!r}")

    # ------------------------------------------------------------------ #
    # Kind specific checks
    # ------------------------------------------------------------------ #
    def _check_git(self, body: str, confidence: float) -> ValidationOutcome:
        if "[core]" in body:
            return ValidationOutcome(
                ok=True, reason="git config [core] section", confidence=confidence,
                detail={"marker": "[core]"},
            )
        if re.match(r"^ref: refs/[^\s]+\s*$", body.strip()):
            return ValidationOutcome(
                ok=True, reason=f"git ref pointer ({body.strip()[:80]})", confidence=confidence,
                detail={"marker": "HEAD"},
            )
        if re.match(r"^[0-9a-f]{40}\s*$", body.strip()):
            return ValidationOutcome(
                ok=True, reason="git object SHA", confidence=confidence, detail={"marker": "sha"}
            )
        if body.startswith("DIRC"):
            return ValidationOutcome(
                ok=True, reason="git index magic (DIRC)", confidence=confidence,
                detail={"magic": "DIRC"},
            )
        if re.search(r"(?m)^[0-9a-f]{40} [0-9a-f]{40} ", body):
            return ValidationOutcome(
                ok=True, reason="git reflog entry", confidence=confidence, detail={"marker": "reflog"}
            )
        if "# pack-refs" in body:
            return ValidationOutcome(
                ok=True, reason="git packed-refs header", confidence=confidence,
                detail={"marker": "# pack-refs"},
            )
        if re.search(r"(?m)^[0-9a-f]{40}\s+refs/", body):
            return ValidationOutcome(
                ok=True, reason="git ref list", confidence=confidence, detail={"marker": "refs"}
            )
        if "[remote " in body or "[branch " in body:
            return ValidationOutcome(
                ok=True, reason="git config sections", confidence=confidence - 0.1,
                detail={"marker": "section"},
            )
        return ValidationOutcome.rejected("git metadata markers absent")

    def _check_lockfile(self, body: str, confidence: float) -> ValidationOutcome:
        markers = [
            ("_readme", "Composer lockfile"),
            ("lockfileVersion", "npm lockfile"),
            ("\"packages\"", "npm/composer package list"),
            ("\"default\"", "Pipfile.lock default group"),
            ("[[package]]", "Cargo lockfile"),
            ("GEM", "Bundler lockfile"),
            ("# yarn lockfile", "Yarn lockfile"),
            ("[packages]", "Pipfile packages section"),
        ]
        for marker, label in markers:
            if marker in body:
                return ValidationOutcome(
                    ok=True, reason=label, confidence=confidence, detail={"marker": marker}
                )
        if re.search(r"(?m)^\s*[A-Za-z0-9_.\-]+\s*(?:==|>=|<=|~=|!=|>|<|\[)", body):
            return ValidationOutcome(
                ok=True, reason="python requirements spec", confidence=confidence - 0.05,
                detail={"marker": "requirements"},
            )
        if re.search(r"(?m)^[\w./\-]+ v[\w.\-]+ h1:", body):
            return ValidationOutcome(
                ok=True, reason="go.sum entries", confidence=confidence, detail={"marker": "go.sum"}
            )
        if re.search(r"(?m)^ {4}[\w.\-]+ \(", body):
            return ValidationOutcome(
                ok=True, reason="Bundler GEM specs", confidence=confidence - 0.05,
                detail={"marker": "Gemfile.lock"},
            )
        if _json_load(body) is not None and ("dependencies" in body or "devDependencies" in body):
            return ValidationOutcome(
                ok=True, reason="package manifest JSON", confidence=confidence - 0.1,
                detail={"marker": "manifest"},
            )
        return ValidationOutcome.rejected("no recognised dependency manifest markers")

    def _check_archive(
        self,
        body: str,
        content_type: str,
        group: dict[str, Any],
        confidence: float,
        truncated: bool,
    ) -> ValidationOutcome:
        magic_name = ""
        head = body[:600]
        for magic in group.get("magic", []):
            literal = bytes.fromhex(magic["hex"]).decode("latin-1")
            if head.startswith(literal):
                magic_name = magic["name"]
                break
            # gzip magic (\x1f\x8b) is not valid UTF-8: the second byte decodes
            # to U+FFFD, so accept a lone 0x1f prefix for that case.
            if magic["name"] == "gzip" and head.startswith("\x1f"):
                magic_name = "gzip"
                break
        if not magic_name:
            for item in group.get("literal_at", []):
                offset = int(item["offset"])
                if body[offset : offset + len(item["value"])] == item["value"]:
                    magic_name = item["name"]
                    break
        ctype_ok = any(token in content_type for token in ("zip", "gzip", "tar", "rar", "7z", "octet-stream"))
        if magic_name:
            return ValidationOutcome(
                ok=True, reason=f"archive magic ({magic_name})", confidence=confidence,
                detail={"magic": magic_name},
            )
        if ctype_ok and not looks_like_html(body, content_type):
            return ValidationOutcome(
                ok=True, reason=f"archive content-type {content_type}", confidence=confidence - 0.15,
                detail={"content_type": content_type},
            )
        if truncated and not looks_like_html(body, content_type):
            return ValidationOutcome(
                ok=True, reason="truncated binary response (partial download)",
                confidence=confidence - 0.25, detail={"truncated": True},
            )
        return ValidationOutcome.rejected("no archive signature")

    # ------------------------------------------------------------------ #
    # Key extraction (names only - values are never reported)
    # ------------------------------------------------------------------ #
    def _extract_keys(self, expect: str, body: str) -> list[str]:
        if expect == "env":
            return self._env_keys(body)
        if expect == "json":
            parsed = _json_load(body)
            if isinstance(parsed, dict):
                return [str(k) for k in list(parsed)[:40]]
            return []
        keys: list[str] = []
        for line in body.splitlines():
            match = re.match(r"^\s*([A-Za-z_][\w.\-]{0,60})\s*[=:]", line)
            if match:
                keys.append(match.group(1))
            if len(keys) >= 40:
                break
        return keys

    def _env_keys(self, body: str) -> list[str]:
        pattern = re.compile(self.groups.get("env", {}).get(
            "key_pattern", r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,80})\s*="
        ), re.MULTILINE)
        keys: list[str] = []
        seen: set[str] = set()
        for match in pattern.finditer(body or ""):
            key = match.group(1)
            if key not in seen:
                seen.add(key)
                keys.append(key)
        return keys


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def _content_type_allowed(content_type: str, allowed: list[str]) -> bool:
    if not content_type:
        # Some hardened servers omit the header; fall back to body validation.
        return True
    if not allowed:
        return True
    for token in allowed:
        token = token.lower().strip()
        if token.endswith("/*"):
            if content_type.startswith(token[:-1]):
                return True
        elif token in content_type:
            return True
    return False


def _json_load(body: str) -> Any:
    body = (body or "").strip()
    if not body or body[0] not in "{[":
        return None
    try:
        return json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None


def path_group_of(entry: dict[str, Any]) -> str:
    """Category used for reporting/severity assignment."""
    return str(entry.get("category") or "other")


def url_for_path(origin: str, path: str) -> str:
    return origin.rstrip("/") + path


def redacted_assignment(key: str) -> str:
    """``DATABASE_URL=***`` - key names are reported, values never."""
    return f"{key}=***"


def short_path(url: str) -> str:
    try:
        parts = urlsplit(url)
        return parts.path + (f"?{parts.query}" if parts.query else "")
    except ValueError:  # pragma: no cover - defensive
        return url
