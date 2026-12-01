"""Signature-based secret detection engine.

The engine is deliberately data-driven: every signature lives in
``intelligence/signatures/secrets.json`` and is compiled once.  Detection quality is
protected by real confidence scoring (keyword proximity, Shannon entropy, placeholder
penalties, type-aware length floors) instead of "regex matched, therefore critical".

Guarantees
----------
* patterns are compiled once, invalid patterns are skipped with a warning,
* every match is scored between 0.05 and 0.99 and the score is explained by
  :attr:`SecretMatch.confidence_factors`,
* identical ``(signature_id, matched_value)`` pairs are de-duplicated per text,
* the raw value is only exposed through :class:`SecretMatch`; callers persist the masked
  form (``mask_secret``) and never the raw secret,
* scanning is bounded by document count and per-document character budget.
"""

from __future__ import annotations

import logging
import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from scanner.detection.intel import FALLBACK_SECRET_PATTERNS, load
from scanner.engine.http import mask_secret, redact

logger = logging.getLogger(__name__)

SIGNATURES_PATH = "signatures/secrets.json"

#: Absolute limits so a hostile document can never make the engine quadratic.
MAX_TEXT_CHARS = 400_000
MAX_MATCHES_PER_SIGNATURE_PER_TEXT = 40
MAX_TOTAL_MATCHES_PER_TEXT = 400
CONTEXT_WINDOW = 120

#: Tokens that mean "this is a documentation placeholder, not a credential".
PLACEHOLDER_TOKENS: tuple[str, ...] = (
    "example",
    "sample",
    "placeholder",
    "changeme",
    "change_me",
    "your_",
    "your-",
    "yourtoken",
    "dummy",
    "test",
    "testing",
    "fake",
    "xxxx",
    "0000",
    "1111",
    "redacted",
    "todo",
    "none",
    "null",
    "undefined",
    "insert",
    "replace",
    "tbd",
    "abcdef",
    "123456",
    "secret_here",
    "key_here",
)

#: Minimum plausible length of the secret value per signature family.  A value shorter
#: than this is almost always a template variable (``${API_KEY}``) rather than a secret.
MIN_VALUE_LENGTHS: dict[str, int] = {
    "aws_access_key": 20,
    "aws_secret_access_key": 40,
    "aws_session_token": 40,
    "aws_mws_auth_token": 30,
    "azure_storage_account_key": 60,
    "azure_storage_connection_string": 60,
    "google_api_key": 39,
    "gcp_service_account_private_key_id": 40,
    "gcp_oauth_client_secret": 30,
    "github_token": 40,
    "github_oauth_token": 40,
    "github_app_token": 40,
    "github_refresh_token": 40,
    "github_fine_grained_pat": 30,
    "gitlab_pat": 20,
    "npm_token": 40,
    "pypi_token": 60,
    "sendgrid_api_key": 40,
    "mailgun_api_key": 36,
    "slack_bot_token": 20,
    "slack_user_token": 20,
    "stripe_secret": 20,
    "stripe_restricted_key": 20,
    "twilio_auth_token": 32,
    "digitalocean_token": 60,
    "vault_token": 24,
    "openai_api_key": 20,
    "anthropic_api_key": 24,
    "firebase_server_key": 50,
    "private_key": 20,
    "jwt": 30,
    "bearer_token": 16,
    "postgres_url_credentials": 14,
    "mysql_url_credentials": 14,
    "mongodb_url_credentials": 14,
    "redis_url_credentials": 12,
}

#: Signature families where a high entropic value matters most.
ENTROPY_SENSITIVE_FAMILIES: frozenset[str] = frozenset(
    {
        "aws_secret_access_key",
        "azure_storage_account_key",
        "generic_api_key",
        "generic_secret_assignment",
        "generic_token_assignment",
        "oauth_access_token",
        "oauth_refresh_token",
        "oauth_client_secret",
        "session_token",
        "jwt_secret",
        "hmac_secret",
        "encryption_key",
        "webhook_secret",
        "password_reset_token",
        "private_key",
        "bearer_token",
        "client_secret",
    }
)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


# --------------------------------------------------------------------------- #
# Maths helpers (unit-testable)
# --------------------------------------------------------------------------- #
def shannon_entropy(value: str) -> float:
    """Shannon entropy of ``value`` in bits per character.

    ``shannon_entropy("aaaaaaaa")`` is ``0.0``; a 32 character random-looking
    alphanumeric token scores above ``3.5``.
    """
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = float(len(value))
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def looks_like_placeholder(value: str, hints: Sequence[str] = ()) -> str | None:
    """Return the placeholder token found in ``value`` (or ``None``)."""
    lowered = (value or "").lower()
    for token in tuple(hints) + PLACEHOLDER_TOKENS:
        token = (token or "").lower().strip()
        if token and token in lowered:
            return token
    return None


def _type_min_length(signature_id: str, name: str, raw_length: int) -> int:
    """Type-appropriate minimum length for a signature id."""
    if signature_id in MIN_VALUE_LENGTHS:
        return MIN_VALUE_LENGTHS[signature_id]
    # Heuristic for the generic families and anything new added to the JSON file.
    lowered = f"{signature_id} {name}".lower()
    if "private key" in lowered or "pgp" in lowered:
        return 20
    if "url" in lowered or "connection" in lowered:
        return 14
    if any(word in lowered for word in ("password", "passwd", "secret", "token", "key", "sid")):
        return 8
    # Length floors must never exceed what the signature can plausibly match.
    return min(8, max(4, raw_length // 3))


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class SecretSignature:
    """A compiled secret signature (one row of ``secrets.json``)."""

    id: str
    name: str
    category: str
    pattern: str
    severity: str = "high"
    confidence: float = 0.8
    entropy_min: float = 0.0
    value_group: int = 0
    keywords: tuple[str, ...] = ()
    false_positive_hints: tuple[str, ...] = ()
    remediation: str = ""
    cwe: tuple[str, ...] = ("CWE-798",)
    impact: str = ""
    tags: tuple[str, ...] = ()
    regex: re.Pattern[str] | None = field(default=None, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecretSignature":
        return cls(
            id=str(data.get("id") or "").strip(),
            name=str(data.get("name") or data.get("id") or "Secret").strip(),
            category=str(data.get("category") or "Credentials").strip(),
            pattern=str(data.get("pattern") or ""),
            severity=str(data.get("severity") or "high").strip().lower(),
            confidence=float(data.get("confidence") or 0.8),
            entropy_min=float(data.get("entropy_min") or 0.0),
            value_group=int(data.get("value_group") or 0),
            keywords=tuple(str(k).lower() for k in (data.get("keywords") or [])),
            false_positive_hints=tuple(str(k).lower() for k in (data.get("false_positive_hints") or [])),
            remediation=str(data.get("remediation") or ""),
            cwe=tuple(str(c) for c in (data.get("cwe") or ["CWE-798"])),
            impact=str(data.get("impact") or ""),
            tags=tuple(str(t) for t in (data.get("tags") or [])),
        )

    def compile(self) -> bool:
        if not self.pattern or self.regex is not None:
            return self.regex is not None
        try:
            self.regex = re.compile(self.pattern, re.MULTILINE)
        except re.error as exc:
            logger.warning("skipping invalid secret pattern %r: %s", self.id, exc)
            self.regex = None
            return False
        return True

    @property
    def severity_rank(self) -> int:
        return _SEVERITY_ORDER.get(self.severity, 4)


@dataclass
class SecretMatch:
    """One detected secret occurrence."""

    signature_id: str
    name: str
    category: str
    severity: str
    matched_value: str
    masked_value: str
    span: tuple[int, int]
    context: str
    confidence: float
    entropy: float
    remediation: str = ""
    cwe: tuple[str, ...] = ()
    impact: str = ""
    tags: tuple[str, ...] = ()
    source_url: str = ""
    line: int = 1
    confidence_factors: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, include_raw: bool = False) -> dict[str, Any]:
        data = {
            "signature_id": self.signature_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "masked_value": self.masked_value,
            "span": list(self.span),
            "confidence": round(self.confidence, 4),
            "entropy": self.entropy,
            "cwe": list(self.cwe),
            "tags": list(self.tags),
            "source_url": self.source_url,
            "line": self.line,
            "context": self.context,
        }
        if include_raw:
            data["matched_value"] = self.matched_value
        return data


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
class SecretScanner:
    """Compiled, cached secret signature scanner."""

    def __init__(self, signatures: list[dict[str, Any]] | None = None) -> None:
        raw = signatures
        if raw is None:
            raw = load(SIGNATURES_PATH, None) or []
            if not raw:
                logger.warning(
                    "intelligence/%s unavailable or empty - using built-in fallback signatures",
                    SIGNATURES_PATH,
                )
                raw = FALLBACK_SECRET_PATTERNS
        self.signatures: list[SecretSignature] = []
        self._load_errors: list[str] = []
        for entry in raw:
            if not isinstance(entry, dict) or not entry.get("id") or not entry.get("pattern"):
                self._load_errors.append(f"malformed signature entry: {entry!r}"[:200])
                continue
            signature = SecretSignature.from_dict(entry)
            if not signature.compile():
                self._load_errors.append(f"invalid regex: {signature.id}")
                continue
            self.signatures.append(signature)
        # Highest severity first so the best explanation of a repeated value wins.
        self.signatures.sort(key=lambda s: (s.severity_rank, s.id))
        logger.info("secret scanner ready with %d signatures", len(self.signatures))

    # ------------------------------------------------------------------ #
    @property
    def signature_count(self) -> int:
        return len(self.signatures)

    @property
    def load_errors(self) -> list[str]:
        return list(self._load_errors)

    def signature_ids(self) -> list[str]:
        return [s.id for s in self.signatures]

    # ------------------------------------------------------------------ #
    def scan_text(
        self,
        text: str,
        source_url: str = "",
        content_type: str = "",
        *,
        min_confidence: float = 0.0,
    ) -> list[SecretMatch]:
        """Scan one body and return scored, de-duplicated matches."""
        if not text:
            return []
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS]
        matches: list[SecretMatch] = []
        total = 0
        for signature in self.signatures:
            regex = signature.regex
            if regex is None:
                continue
            hits = 0
            for found in regex.finditer(text):
                if hits >= MAX_MATCHES_PER_SIGNATURE_PER_TEXT:
                    break
                match = self._build_match(signature, found, text, source_url, content_type)
                if match is None:
                    continue
                if match.confidence < min_confidence:
                    continue
                matches.append(match)
                hits += 1
                total += 1
                if total >= MAX_TOTAL_MATCHES_PER_TEXT:
                    logger.debug("secret scan hit per-text match cap on %s", source_url)
                    break
            if total >= MAX_TOTAL_MATCHES_PER_TEXT:
                break
        return self._dedupe(matches)

    def _build_match(
        self,
        signature: SecretSignature,
        found: re.Match[str],
        text: str,
        source_url: str,
        content_type: str,
    ) -> SecretMatch | None:
        group = signature.value_group or 0
        try:
            start, end = found.span(group)
        except IndexError:  # pragma: no cover - guarded at load time
            start, end = found.span(0)
        if start < 0 or end <= start:
            return None
        value = text[start:end]
        if not value.strip():
            return None
        score, factors = self.score_value(signature, value, text, start, end, content_type)
        if score <= 0:
            return None
        return SecretMatch(
            signature_id=signature.id,
            name=signature.name,
            category=signature.category,
            severity=signature.severity,
            matched_value=value,
            masked_value=mask_secret(value),
            span=(start, end),
            context=self._context(text, start, end, value),
            confidence=score,
            entropy=shannon_entropy(value),
            remediation=signature.remediation,
            cwe=signature.cwe,
            impact=signature.impact,
            tags=signature.tags,
            source_url=source_url or "",
            line=self._line_of(text, start),
            confidence_factors=factors,
        )

    # ------------------------------------------------------------------ #
    def score_value(
        self,
        signature: SecretSignature,
        value: str,
        text: str,
        start: int,
        end: int,
        content_type: str = "",
    ) -> tuple[float, dict[str, Any]]:
        """Defensible confidence score in ``[0.05, 0.99]`` with its explanation."""
        score = float(signature.confidence)
        factors: dict[str, Any] = {"base": round(score, 4)}

        # 1. keyword proximity -------------------------------------------- #
        if signature.keywords:
            window = text[max(0, start - CONTEXT_WINDOW) : min(len(text), end + CONTEXT_WINDOW)].lower()
            hits = sum(1 for kw in signature.keywords if kw and kw in window)
            if hits:
                boost = min(0.16, 0.06 * hits)
                score += boost
                factors["keyword_boost"] = round(boost, 4)
            else:
                penalty = 0.14
                score -= penalty
                factors["keyword_penalty"] = round(-penalty, 4)

        # 2. entropy ------------------------------------------------------ #
        entropy = shannon_entropy(value)
        factors["entropy"] = entropy
        if entropy >= 3.5:
            score += 0.08
            factors["entropy_boost"] = 0.08
        elif entropy >= 2.75:
            score += 0.04
            factors["entropy_boost"] = 0.04
        elif signature.id in ENTROPY_SENSITIVE_FAMILIES and entropy < 2.5:
            score -= 0.08
            factors["low_entropy_penalty"] = -0.08
        if signature.entropy_min and entropy < signature.entropy_min:
            score -= 0.25
            factors["below_signature_entropy_floor"] = -0.25

        # 3. placeholder / false positive hints --------------------------- #
        placeholder = looks_like_placeholder(value, signature.false_positive_hints)
        if placeholder:
            score -= 0.22
            factors["placeholder_penalty"] = -0.22
            factors["placeholder_token"] = placeholder

        # 4. obviously templated values ----------------------------------- #
        stripped = value.strip()
        if stripped.startswith(("${", "{{", "<%", "%%")) or stripped.endswith(("}", "%>")):
            score -= 0.3
            factors["template_penalty"] = -0.3
        if re.fullmatch(r"[xX*.\-_0]+", stripped):
            score -= 0.25
            factors["repeated_char_penalty"] = -0.25
        if re.search(r"(?i)(?:^|[^a-z])(?:your|my)[_\- ]?(?:api|secret|token|key|password)", stripped):
            score -= 0.2
            factors["owned_by_doc_penalty"] = -0.2

        # 5. type-aware minimum length ------------------------------------ #
        floor = _type_min_length(signature.id, signature.name, len(stripped))
        if len(stripped) < floor:
            score -= 0.15
            factors["short_value_penalty"] = -0.15

        # 6. JSON/HTML context sanity ------------------------------------- #
        if content_type and "json" in content_type.lower() and stripped.endswith((",", ":", "{")):
            score -= 0.1
            factors["json_fragment_penalty"] = -0.1

        clamped = max(0.05, min(0.99, round(score, 4)))
        factors["final"] = clamped
        return clamped, factors

    # ------------------------------------------------------------------ #
    @staticmethod
    def _context(
        text: str,
        start: int,
        end: int,
        value: str = "",
        window: int = CONTEXT_WINDOW,
    ) -> str:
        """±``window`` characters of context with the matched secret masked in place.

        The detected value itself is replaced by its masked form *before* the snippet is
        truncated, so a stored context can never contain the raw credential.
        """
        left = max(0, start - window)
        right = min(len(text), end + window)
        prefix = text[left:start]
        suffix = text[end:right]
        masked = mask_secret(value) if value else ""
        snippet = f"{prefix}{masked}{suffix}".replace("\r", " ").replace("\n", "\\n")
        return redact(snippet, max(160, min(600, len(snippet) + 40)))

    @staticmethod
    def _line_of(text: str, offset: int) -> int:
        return text.count("\n", 0, max(0, offset)) + 1

    @staticmethod
    def _dedupe(matches: Iterable[SecretMatch]) -> list[SecretMatch]:
        """Collapse exact duplicates and same-span overlaps.

        Two signatures can describe the same bytes (``private_key`` covers every PEM
        header while ``rsa_private_key`` targets the RSA one).  Identical spans are the
        same evidence, so only the stronger match is kept instead of reporting the same
        key twice.
        """
        best: dict[tuple[str, str], SecretMatch] = {}
        for match in matches:
            key = (match.signature_id, match.matched_value)
            current = best.get(key)
            if current is None or match.confidence > current.confidence:
                best[key] = match

        by_span: dict[tuple[int, int], SecretMatch] = {}
        for match in sorted(
            best.values(),
            key=lambda m: (-round(m.confidence, 4), len(m.signature_id), m.signature_id),
        ):
            by_span.setdefault(match.span, match)
        # Preserve deterministic ordering by span so output is stable across runs.
        return sorted(by_span.values(), key=lambda m: (m.span[0], m.span[1], m.signature_id))

    # ------------------------------------------------------------------ #
    async def scan_documents(
        self,
        ctx: Any,
        *,
        max_documents: int = 150,
        max_chars_per_document: int = MAX_TEXT_CHARS,
        min_confidence: float = 0.0,
    ) -> dict[str, Any]:
        """Scan ``ctx.graph.documents`` and return matches grouped by signature.

        The graph keeps full bodies in memory only; nothing here persists raw secrets.
        """
        documents = list(ctx.graph.documents.values())[:max_documents]
        matches: list[SecretMatch] = []
        by_signature: dict[str, int] = {}
        scanned = 0
        seen: set[tuple[str, str]] = set()
        skipped: list[str] = []

        for index, document in enumerate(documents):
            if index % 20 == 0:
                await ctx.checkpoint()
            text = (document.text or "")[:max_chars_per_document]
            if not text.strip():
                skipped.append(document.url)
                continue
            scanned += 1
            for match in self.scan_text(
                text,
                source_url=document.url,
                content_type=document.content_type or "",
                min_confidence=min_confidence,
            ):
                dedupe_key = (match.signature_id, match.matched_value)
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                matches.append(match)
                by_signature[match.signature_id] = by_signature.get(match.signature_id, 0) + 1

        matches.sort(key=lambda m: (_SEVERITY_ORDER.get(m.severity, 4), -m.confidence))
        return {
            "matches": matches,
            "by_signature": dict(sorted(by_signature.items(), key=lambda kv: -kv[1])),
            "scanned": scanned,
            "skipped": skipped,
        }

    # ------------------------------------------------------------------ #
    async def scan_document_list(
        self,
        ctx: Any,
        documents: Sequence[Any],
        *,
        min_confidence: float = 0.0,
    ) -> list[SecretMatch]:
        """Scan an explicit document list (used when the phase widens its corpus)."""
        matches: list[SecretMatch] = []
        seen: set[tuple[str, str]] = set()
        for index, document in enumerate(documents):
            if index % 20 == 0:
                await ctx.checkpoint()
            for match in self.scan_text(
                document.text or "",
                source_url=getattr(document, "url", "") or "",
                content_type=getattr(document, "content_type", "") or "",
                min_confidence=min_confidence,
            ):
                key = (match.signature_id, match.matched_value)
                if key in seen:
                    continue
                seen.add(key)
                matches.append(match)
        return matches


__all__ = [
    "SecretScanner",
    "SecretSignature",
    "SecretMatch",
    "shannon_entropy",
    "looks_like_placeholder",
    "MIN_VALUE_LENGTHS",
    "PLACEHOLDER_TOKENS",
    "MAX_TEXT_CHARS",
]
