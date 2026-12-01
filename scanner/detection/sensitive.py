"""Non-secret sensitive-information detection engine.

``secrets.py`` answers "is there a credential here?".  This engine answers the wider
question "what does this public body tell an attacker about the internals?" — private
address space, internal DNS names, SQL/ORM/stack-trace error detail, absolute filesystem
paths, developer comments, CI/CD references, business identifiers and default passwords.

Patterns live in ``intelligence/patterns/sensitive_info.json``; a compact built-in
fallback keeps the engine usable if that file is missing.  Every pattern is compiled once
and validated at load time.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from scanner.detection.intel import load
from scanner.engine.http import mask_secret, redact

logger = logging.getLogger(__name__)

PATTERNS_PATH = "patterns/sensitive_info.json"

MAX_TEXT_CHARS = 400_000
MAX_MATCHES_PER_PATTERN = 25
MAX_TOTAL_MATCHES = 250
CONTEXT_WINDOW = 90

INTERNAL_TLDS: tuple[str, ...] = (
    "local",
    "internal",
    "lan",
    "corp",
    "intranet",
    "localdomain",
    "intra",
    "priv",
)

#: Kinds that represent a real exposure of internal detail (vs. informational inventory).
STRUCTURAL_KINDS: frozenset[str] = frozenset(
    {
        "internal_hostname",
        "private_ipv4",
        "internal_url",
        "sql_error",
        "orm_error",
        "verbose_error",
        "stack_trace",
        "absolute_path",
        "sensitive_comment",
        "ci_cd_iac",
        "internal_email",
        "tenant_identifier",
        "financial_data",
        "debug_flag",
        "backup_dump",
        "default_credentials",
        "hardcoded_password",
        "source_code",
    }
)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


# --------------------------------------------------------------------------- #
# Built-in fallback (used only when the JSON pattern file is unavailable)
# --------------------------------------------------------------------------- #
FALLBACK_SENSITIVE_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "internal_hostname_internal_tld", "kind": "internal_hostname",
        "name": "Internal Hostname", "severity": "low", "confidence": 0.75,
        "pattern": r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+(?:local|internal|lan|corp|intranet)\b",
        "validator": "internal_hostname", "category": "Internal Network Disclosure",
        "description": "An internal DNS name is disclosed.", "cwe": ["CWE-200"], "tags": ["dns"],
    },
    {
        "id": "private_ipv4", "kind": "private_ipv4", "name": "Private IPv4 Address",
        "severity": "low", "confidence": 0.78,
        "pattern": r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
        "validator": "private_ipv4", "category": "Internal Network Disclosure",
        "description": "An RFC1918 address is disclosed.", "cwe": ["CWE-200"], "tags": ["network"],
    },
    {
        "id": "internal_url_internal_host", "kind": "internal_url", "name": "Internal URL",
        "severity": "low", "confidence": 0.72,
        "pattern": r"\bhttps?://(?:[A-Za-z0-9\-]+\.)+(?:local|internal|lan|corp|intranet)(?::\d{1,5})?(?:/[^\s\"'<>()\}}\]]*)?",
        "category": "Internal Network Disclosure", "description": "An internal URL is disclosed.",
        "cwe": ["CWE-200"], "tags": ["url"],
    },
    {
        "id": "sql_error_fragment", "kind": "sql_error", "name": "SQL Error Message",
        "severity": "medium", "confidence": 0.85,
        "pattern": r"(?:SQLSTATE\[[0-9A-Z]{5}\]|ORA-\d{4,5}|You have an error in your SQL syntax|PDOException|SQLException|ERROR:\s+relation\s+\"[^\"]+\"\s+does not exist)",
        "ignore_case": True, "category": "Error Disclosure",
        "description": "A raw SQL error is returned.", "cwe": ["CWE-209"], "tags": ["error", "sql"],
    },
    {
        "id": "stack_trace_generic", "kind": "stack_trace", "name": "Stack Trace",
        "severity": "low", "confidence": 0.8,
        "pattern": r"(?:Traceback \(most recent call last\)|(?:\n|\\n)\s+at\s+[\w$.\[\]<>@./\-]+:\d+:\d+\)?|\bat\s+(?:[a-z][\w$]*\.){2,}\w+\(\w*\.java:\d+\))",
        "category": "Error Disclosure", "description": "A stack trace is returned.",
        "cwe": ["CWE-209"], "tags": ["error", "stacktrace"],
    },
    {
        "id": "absolute_path_unix", "kind": "absolute_path", "name": "Absolute Filesystem Path",
        "severity": "low", "confidence": 0.7,
        "pattern": r"(?<![\w.\-])/(?:var|srv|etc|home/[A-Za-z0-9_.\-]+|usr|opt|root|data|www|mnt|tmp)(?:/[A-Za-z0-9_.\-]+)+(?:\.\w+)?",
        "category": "Internal Path Disclosure", "description": "An absolute path is disclosed.",
        "cwe": ["CWE-200"], "tags": ["path"],
    },
    {
        "id": "sensitive_comment_todo", "kind": "sensitive_comment", "name": "Sensitive Developer Comment",
        "severity": "low", "confidence": 0.65,
        "pattern": r"(?:TODO|FIXME|HACK|XXX|DEPRECATED|BUG|TEMP)[^\n]{0,160}?(?:password|passwd|secret|token|api[_ \-]?key|credential|admin|debug|disable|insecure|hardcod|remove before|do not ship|temporarily)",
        "ignore_case": True, "category": "Information Disclosure",
        "description": "A developer comment mentions credentials or debug state.",
        "cwe": ["CWE-615"], "tags": ["comment"],
    },
    {
        "id": "internal_email", "kind": "internal_email", "name": "Internal Email Address",
        "severity": "low", "confidence": 0.7,
        "pattern": r"\b[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+(?:local|internal|lan|corp|intranet)\b",
        "category": "Information Disclosure", "description": "An internal email address is disclosed.",
        "cwe": ["CWE-200"], "tags": ["email"],
    },
    {
        "id": "hardcoded_password", "kind": "hardcoded_password", "name": "Hardcoded Password",
        "severity": "medium", "confidence": 0.55, "mask": True,
        "pattern": r"\b(?:password|passwd|pwd|pass)\b\"?\s*[:=]\s*\"?([^\s\"',;&<>{}]{6,128})\"?",
        "value_group": 1, "ignore_case": True, "category": "Credentials",
        "description": "A password literal is present.", "cwe": ["CWE-798"], "tags": ["password"],
    },
]


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class SensitivePattern:
    """One compiled sensitive-information pattern."""

    id: str
    kind: str
    name: str
    pattern: str
    severity: str = "low"
    confidence: float = 0.65
    value_group: int = 0
    ignore_case: bool = False
    multiline: bool = True
    mask: bool = False
    context_keywords: tuple[str, ...] = ()
    validator: str = ""
    min_value_len: int = 0
    category: str = "Sensitive Information"
    description: str = ""
    remediation: str = ""
    cwe: tuple[str, ...] = ("CWE-200",)
    tags: tuple[str, ...] = ()
    regex: re.Pattern[str] | None = field(default=None, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SensitivePattern":
        return cls(
            id=str(data.get("id") or "").strip(),
            kind=str(data.get("kind") or "other").strip(),
            name=str(data.get("name") or data.get("id") or "Sensitive Data").strip(),
            pattern=str(data.get("pattern") or ""),
            severity=str(data.get("severity") or "low").strip().lower(),
            confidence=float(data.get("confidence") or 0.65),
            value_group=int(data.get("value_group") or 0),
            ignore_case=bool(data.get("ignore_case")),
            multiline=bool(data.get("multiline", True)),
            mask=bool(data.get("mask")),
            context_keywords=tuple(str(k).lower() for k in (data.get("context_keywords") or [])),
            validator=str(data.get("validator") or ""),
            min_value_len=int(data.get("min_value_len") or 0),
            category=str(data.get("category") or "Sensitive Information"),
            description=str(data.get("description") or ""),
            remediation=str(data.get("remediation") or ""),
            cwe=tuple(str(c) for c in (data.get("cwe") or ["CWE-200"])),
            tags=tuple(str(t) for t in (data.get("tags") or [])),
        )

    def compile(self) -> bool:
        if not self.pattern or self.regex is not None:
            return self.regex is not None
        flags = re.MULTILINE if self.multiline else 0
        if self.ignore_case:
            flags |= re.IGNORECASE
        try:
            self.regex = re.compile(self.pattern, flags)
        except re.error as exc:
            logger.warning("skipping invalid sensitive pattern %r: %s", self.id, exc)
            self.regex = None
            return False
        return True


@dataclass
class SensitiveMatch:
    """One detected non-secret sensitive-data occurrence."""

    kind: str
    name: str
    severity: str
    matched_value: str
    masked_value: str
    context: str
    confidence: float
    source_url: str = ""
    remediation: str = ""
    cwe: tuple[str, ...] = ("CWE-200",)
    tags: tuple[str, ...] = ()
    pattern_id: str = ""
    category: str = "Sensitive Information"
    description: str = ""
    span: tuple[int, int] = (0, 0)
    line: int = 1

    def to_dict(self, include_raw: bool = False) -> dict[str, Any]:
        data = {
            "kind": self.kind,
            "name": self.name,
            "severity": self.severity,
            "masked_value": self.masked_value,
            "confidence": round(self.confidence, 4),
            "source_url": self.source_url,
            "pattern_id": self.pattern_id,
            "line": self.line,
            "cwe": list(self.cwe),
            "tags": list(self.tags),
        }
        if include_raw:
            data["matched_value"] = self.matched_value
        return data


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
class SensitiveDataScanner:
    """Compiled sensitive-information scanner."""

    def __init__(self, patterns: list[dict[str, Any]] | None = None) -> None:
        raw = patterns
        if raw is None:
            payload = load(PATTERNS_PATH, None)
            if isinstance(payload, dict):
                raw = payload.get("patterns") or []
            elif isinstance(payload, list):
                raw = payload
            else:
                raw = []
            if not raw:
                logger.warning(
                    "intelligence/%s unavailable or empty - using built-in fallback patterns",
                    PATTERNS_PATH,
                )
                raw = FALLBACK_SENSITIVE_PATTERNS
        self.patterns: list[SensitivePattern] = []
        self._load_errors: list[str] = []
        for entry in raw:
            if not isinstance(entry, dict) or not entry.get("id") or not entry.get("pattern"):
                self._load_errors.append(f"malformed sensitive pattern: {entry!r}"[:200])
                continue
            pattern = SensitivePattern.from_dict(entry)
            if not pattern.compile():
                self._load_errors.append(f"invalid regex: {pattern.id}")
                continue
            self.patterns.append(pattern)
        self.patterns.sort(key=lambda p: (_SEVERITY_ORDER.get(p.severity, 4), p.id))
        logger.info("sensitive-data scanner ready with %d patterns", len(self.patterns))

    # ------------------------------------------------------------------ #
    @property
    def pattern_count(self) -> int:
        return len(self.patterns)

    @property
    def load_errors(self) -> list[str]:
        return list(self._load_errors)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _valid_internal_tld(host: str) -> bool:
        host = (host or "").strip(".").lower()
        if not host or "." not in host:
            return False
        tld = host.rsplit(".", 1)[-1]
        return tld in INTERNAL_TLDS

    @staticmethod
    def _valid_private_ipv4(value: str) -> bool:
        try:
            address = ipaddress.IPv4Address(value.strip())
        except ValueError:
            return False
        if address.is_private or address.is_loopback or address.is_link_local:
            return True
        # 100.64.0.0/10 is CGNAT: neither is_private nor is_global in every Python build.
        return int(address) >> 22 == int(ipaddress.IPv4Address("100.64.0.0")) >> 22

    def _validator_ok(self, validator: str, value: str) -> bool:
        if validator in ("", "none"):
            return True
        if validator == "internal_hostname":
            return self._valid_internal_tld(value)
        if validator == "private_ipv4":
            return self._valid_private_ipv4(value)
        if validator == "public_email":
            domain = value.rsplit("@", 1)[-1].lower()
            return bool(domain) and domain.rsplit(".", 1)[-1] not in INTERNAL_TLDS
        logger.debug("unknown validator %r - accepting match", validator)
        return True

    # ------------------------------------------------------------------ #
    def scan_text(self, text: str, source_url: str = "", content_type: str = "") -> list[SensitiveMatch]:
        """Scan one body and return scored, de-duplicated sensitive matches."""
        if not text:
            return []
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS]
        matches: list[SensitiveMatch] = []
        total = 0
        for pattern in self.patterns:
            regex = pattern.regex
            if regex is None:
                continue
            hits = 0
            for found in regex.finditer(text):
                if hits >= MAX_MATCHES_PER_PATTERN:
                    break
                group = pattern.value_group or 0
                try:
                    start, end = found.span(group)
                except IndexError:  # pragma: no cover - validated at load
                    start, end = found.span(0)
                if start < 0 or end <= start:
                    continue
                value = text[start:end].strip()
                if not value:
                    continue
                if pattern.min_value_len and len(value) < pattern.min_value_len:
                    continue
                if not self._validator_ok(pattern.validator, value):
                    continue
                match = self._build_match(pattern, value, text, start, end, source_url, content_type)
                if match is None:
                    continue
                matches.append(match)
                hits += 1
                total += 1
                if total >= MAX_TOTAL_MATCHES:
                    logger.debug("sensitive scan hit match cap on %s", source_url)
                    break
            if total >= MAX_TOTAL_MATCHES:
                break
        return self._dedupe(matches)

    def _build_match(
        self,
        pattern: SensitivePattern,
        value: str,
        text: str,
        start: int,
        end: int,
        source_url: str,
        content_type: str,
    ) -> SensitiveMatch | None:
        confidence = self._score(pattern, value, text, start, end, content_type)
        if confidence <= 0:
            return None
        masked = mask_secret(value) if pattern.mask else value
        return SensitiveMatch(
            kind=pattern.kind,
            name=pattern.name,
            severity=pattern.severity,
            matched_value=value,
            masked_value=masked,
            context=self._context(text, start, end, masked if pattern.mask else None),
            confidence=confidence,
            source_url=source_url or "",
            remediation=pattern.remediation,
            cwe=pattern.cwe,
            tags=pattern.tags,
            pattern_id=pattern.id,
            category=pattern.category,
            description=pattern.description,
            span=(start, end),
            line=self._line_of(text, start),
        )

    def _score(
        self,
        pattern: SensitivePattern,
        value: str,
        text: str,
        start: int,
        end: int,
        content_type: str,
    ) -> float:
        score = float(pattern.confidence)
        if pattern.context_keywords:
            window = text[max(0, start - CONTEXT_WINDOW) : min(len(text), end + CONTEXT_WINDOW)].lower()
            if any(kw and kw in window for kw in pattern.context_keywords):
                score += 0.12
            else:
                score -= 0.12
        lowered = value.lower()
        if any(token in lowered for token in ("example.com", "localhost", "127.0.0.1", "0.0.0.0")):
            score -= 0.1
        if value in {"undefined", "null", "none", "NaN"}:
            score -= 0.25
        if pattern.kind == "internal_hostname" and value.count(".") == 1 and len(value) < 8:
            score -= 0.15
        if pattern.kind == "absolute_path" and len(value) < 6:
            score -= 0.2
        if content_type and "html" in content_type.lower() and pattern.kind in {"stack_trace", "sql_error"}:
            score += 0.03
        return max(0.05, min(0.98, round(score, 4)))

    # ------------------------------------------------------------------ #
    @staticmethod
    def _context(text: str, start: int, end: int, replacement: str | None = None, window: int = CONTEXT_WINDOW) -> str:
        """±``window`` characters of context; ``replacement`` swaps the matched span."""
        left = max(0, start - window)
        right = min(len(text), end + window)
        prefix = text[left:start]
        suffix = text[end:right]
        middle = text[start:end] if replacement is None or start < 0 else replacement
        snippet = f"{prefix}{middle}{suffix}".replace("\r", " ").replace("\n", "\\n")
        return redact(snippet, max(140, min(560, len(snippet) + 40)))

    @staticmethod
    def _line_of(text: str, offset: int) -> int:
        return text.count("\n", 0, max(0, offset)) + 1

    @staticmethod
    def _dedupe(matches: Iterable[SensitiveMatch]) -> list[SensitiveMatch]:
        best: dict[tuple[str, str], SensitiveMatch] = {}
        for match in matches:
            key = (match.kind, match.matched_value)
            current = best.get(key)
            if current is None or match.confidence > current.confidence:
                best[key] = match
        return list(best.values())

    # ------------------------------------------------------------------ #
    def scan_documents(self, documents: Sequence[Any]) -> list[SensitiveMatch]:
        """Synchronous scan over a list of objects exposing ``url``/``text``/``content_type``."""
        out: list[SensitiveMatch] = []
        seen: set[tuple[str, str]] = set()
        for document in documents:
            for match in self.scan_text(
                getattr(document, "text", "") or "",
                source_url=getattr(document, "url", "") or "",
                content_type=getattr(document, "content_type", "") or "",
            ):
                key = (match.kind, match.matched_value)
                if key in seen:
                    continue
                seen.add(key)
                out.append(match)
        out.sort(key=lambda m: (_SEVERITY_ORDER.get(m.severity, 4), -m.confidence))
        return out


__all__ = [
    "SensitiveDataScanner",
    "SensitivePattern",
    "SensitiveMatch",
    "FALLBACK_SENSITIVE_PATTERNS",
    "INTERNAL_TLDS",
    "STRUCTURAL_KINDS",
]
