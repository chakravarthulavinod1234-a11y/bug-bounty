"""Finding construction for phase 5.

Turns a validated probe into a :class:`FindingRecord` through ``ctx.add_finding``
while enforcing two report-quality rules:

* **Severity is driven by what actually leaked.**  Category baseline severity is
  raised to critical only when the body carries a *live-looking* provider
  credential (an ``AKIA...`` key, a PEM block, a live Stripe key...) - and
  placeholder values such as the fixture's ``EXAMPLE`` keys deliberately do not
  qualify, so a demo repo is not reported as critical.
* **Metadata is collapsed.**  ``README.md``/``LICENSE``/``robots.txt`` and friends
  are interesting but not individually actionable, so one informational finding
  per origin lists them instead of eight noise rows.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from scanner.engine.base import ScanContext
from scanner.engine.http import redact
from scanner.engine.records import Severity, ValidationStatus

MAX_SCAN_BODY_CHARS = 120_000

#: Categories whose bodies are inspected for live credentials (critical promotion).
CREDENTIAL_CATEGORIES = {"environment", "backups", "infrastructure", "version_control"}


@dataclass
class DisclosureHit:
    """A validated disclosure, ready for reporting."""

    url: str
    path: str
    category: str
    severity: str
    expect: str
    confidence: float
    keys: list[str] = field(default_factory=list)
    content_length: int = 0
    status: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    credential_hit: str = ""
    resp: Any = None  # HttpResponse used for evidence
    truncated: bool = False


class CredentialPromoter:
    """Detect live-looking credentials so a disclosure can be graded critical.

    Promotion requires a *credential assignment* whose value is not placeholder-like:
    a recognisable provider token, a structured JSON credential field, or a
    ``KEY=value`` / ``KEY: value`` credential line. A placeholder token anywhere in
    the value window (the fixture's ``AKIAIOSFODNN7EXAMPLE``,
    ``smtp-test-password``, ``Sup3rS3cretTestPw!``) disqualifies it, so a test
    fixture's synthetic configuration stays High and only genuinely
    production-looking material reaches Critical.
    """

    #: Context window after a provider-token match used for placeholder checks,
    #: so ``AKIAIOSFODNN7EXAMPLE`` and a PEM block followed by ``examplefakekind``
    #: are both recognised as placeholders.
    PLACEHOLDER_WINDOW = 160

    def __init__(self, rules: dict[str, Any] | None = None) -> None:
        cfg = (rules or {}).get("credential_promotion", {})
        self.patterns = [re.compile(p) for p in cfg.get("provider_patterns", [])]
        self.placeholders = [t.lower() for t in cfg.get("placeholder_tokens", [])]
        self.key_re = re.compile(
            cfg.get("credential_key_regex", r"(?i)\b(?:password|secret|api[_-]?key|token)\b")
        )

    def _is_placeholder(self, text: str) -> bool:
        lowered = (text or "").lower()
        return any(token in lowered for token in self.placeholders)

    def detect(self, body: str) -> str:
        """Return the matched credential shape (empty when only placeholders exist)."""
        body = body or ""
        for pattern in self.patterns:
            for match in pattern.finditer(body):
                window = body[match.start() : match.end() + self.PLACEHOLDER_WINDOW]
                if self._is_placeholder(window):
                    continue
                return pattern.pattern[:60]
        structured = self._from_json(body)
        if structured:
            return structured
        return self._from_key_value_lines(body)

    def _from_json(self, body: str) -> str:
        """Structured check: a JSON object with a credential-like scalar value."""
        head = body.lstrip()
        if not head.startswith(("{", "[")):
            return ""
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            return ""
        stack: list[Any] = [parsed]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key, value in node.items():
                    if isinstance(value, (dict, list)):
                        stack.append(value)
                        continue
                    if not isinstance(value, str) or len(value) < 6:
                        continue
                    if not self.key_re.search(str(key)):
                        continue
                    if self._is_placeholder(value):
                        continue
                    if value.lower() in {"true", "false", "null", "none", "production", "development"}:
                        continue
                    return str(key)
            elif isinstance(node, list):
                stack.extend(node)
        return ""

    def _from_key_value_lines(self, body: str) -> str:
        """Assignment check: a ``KEY=value`` / ``KEY: value`` credential line."""
        for line in body.splitlines()[:1000]:
            if not self.key_re.search(line):
                continue
            match = re.match(r"\s*(?:export\s+)?([A-Za-z_][\w.\-]{0,60})\s*[=:]\s*(\S{6,})", line)
            if not match:
                continue
            value = match.group(2).strip("\"'")
            if self._is_placeholder(value):
                continue
            if value.lower() in {"true", "false", "null", "none", "production", "development"}:
                continue
            return match.group(1)
        return ""


def severity_for(category: str, base: str, credential_hit: str, promote_enabled: bool) -> Severity:
    """Category baseline severity, promoted to critical for live credentials."""
    if credential_hit and promote_enabled:
        return Severity.CRITICAL
    return Severity(base)


def describe(hit: DisclosureHit, rules: dict[str, Any]) -> tuple[str, str]:
    """Build the (title, description) pair - key names only, never values."""
    display = (rules.get("categories", {}).get(hit.category, {}) or {}).get("display", hit.category)
    path = hit.path
    size = hit.content_length
    if hit.category == "metadata":
        title = f"Public metadata file exposed at {path}"
    elif hit.category == "api_docs":
        title = f"API specification exposed at {path}"
    elif hit.category == "debug":
        title = f"Debug/diagnostics endpoint exposed at {path}"
    elif hit.category == "version_control":
        title = f"Version control metadata exposed at {path}"
    elif hit.category == "backups":
        title = f"Backup or database dump exposed at {path}"
    elif hit.category == "infrastructure":
        title = f"Infrastructure definition exposed at {path}"
    elif hit.category == "dependencies":
        title = f"Dependency manifest exposed at {path}"
    elif hit.category == "environment":
        title = f"Configuration file exposed at {path}"
    else:
        title = f"{display} exposed at {path}"

    parts: list[str] = [
        f"GET {path} returned {hit.status} with {size} bytes of {hit.expect} content "
        f"and passed structural validation ({hit.detail.get('reason', 'content rule matched')})."
    ]
    if hit.keys:
        shown = ", ".join(hit.keys[:12])
        more = f" (+{len(hit.keys) - 12} more)" if len(hit.keys) > 12 else ""
        parts.append(f"Exposed key names (values redacted): {shown}{more}.")
    if hit.credential_hit:
        parts.append(
            f"The body contains a live-looking credential matching {hit.credential_hit!r}, "
            "which is why this is graded critical."
        )
    if hit.truncated:
        parts.append("The response was truncated at the configured byte budget.")
    if not hit.keys and hit.expect in {"env", "config", "json"}:
        parts.append("No key names could be extracted from the body.")
    return title, " ".join(parts)


def build_finding(ctx: ScanContext, hit: DisclosureHit, rules: dict[str, Any]) -> bool:
    """Create one finding from a validated hit. Returns True when it was added."""
    categories = rules.get("categories", {})
    meta_category = categories.get(hit.category, {}) or {}
    promote = bool(meta_category.get("critical_promotion", False))
    severity = severity_for(hit.category, str(hit.severity), hit.credential_hit, promote)
    title, description = describe(hit, rules)

    evidence = []
    if hit.resp is not None:
        evidence.append(
            ctx.http_evidence(
                hit.resp,
                extra={
                    "path": hit.path,
                    "expect": hit.expect,
                    "validation": hit.detail.get("reason", ""),
                    "keys": hit.keys[:25],
                    "credential_promoted": bool(hit.credential_hit),
                },
            )
        )

    record = ctx.add_finding(
        title=title,
        category=str(meta_category.get("display", hit.category)),
        severity=severity,
        description=description,
        affected_url=hit.url,
        affected_asset=hit.url,
        phase=5,
        detection_method=f"disclosure location probe ({hit.category}/{hit.expect}, validated)",
        confidence=round(hit.confidence, 3),
        evidence=evidence,
        impact=str(meta_category.get("impact", "")),
        attack_scenario=str(meta_category.get("attack_scenario", "")),
        remediation=str(meta_category.get("remediation", "")),
        validation_status=ValidationStatus.CONFIRMED if hit.confidence >= 0.85 else ValidationStatus.SUSPECTED,
        cwe=list(meta_category.get("cwe", ["CWE-200"])),
        phase_key="disclosure_locations",
        tags=["disclosure", hit.category, f"expect:{hit.expect}"],
        meta={
            "path": hit.path,
            "category": hit.category,
            "status": hit.status,
            "content_length": hit.content_length,
            "keys": hit.keys[:40],
            "expect": hit.expect,
            "validation": hit.detail.get("reason", ""),
            "truncated": hit.truncated,
            "credential_promoted": bool(hit.credential_hit),
        },
    )
    return record is not None


def build_metadata_finding(
    ctx: ScanContext, origin: str, hits: list[DisclosureHit], rules: dict[str, Any]
) -> bool:
    """Collapse low-value metadata files into a single informational finding."""
    if not hits:
        return False
    paths = sorted(hit.path for hit in hits)
    title = f"Public metadata files exposed on {origin}"
    description = (
        f"{len(hits)} public metadata file(s) were served on {origin}: "
        f"{', '.join(paths[:20])}{' ...' if len(paths) > 20 else ''}. "
        "Individually low risk, but together they fingerprint the stack, build "
        "identifiers and contact addresses."
    )
    evidence = [
        ctx.http_evidence(hit.resp, extra={"path": hit.path, "expect": hit.expect})
        for hit in hits[:5]
        if hit.resp is not None
    ]
    meta = rules.get("categories", {}).get("metadata", {}) or {}
    record = ctx.add_finding(
        title=title,
        category=str(meta.get("display", "Metadata Disclosure")),
        severity=Severity.INFO,
        description=description,
        affected_url=origin,
        affected_asset=origin,
        phase=5,
        detection_method="disclosure location probe (metadata files, collapsed)",
        confidence=0.8,
        evidence=evidence,
        impact=str(meta.get("impact", "")),
        attack_scenario=str(meta.get("attack_scenario", "")),
        remediation=str(meta.get("remediation", "")),
        validation_status=ValidationStatus.CONFIRMED,
        cwe=list(meta.get("cwe", ["CWE-200"])),
        phase_key="disclosure_locations",
        tags=["disclosure", "metadata", "collapsed"],
        meta={"category": "metadata", "paths": paths, "count": len(paths)},
    )
    return record is not None


def store_document(ctx: ScanContext, hit: DisclosureHit, source: str = "phase5:disclosure") -> None:
    """Hand the body to the shared corpus so phase 4 can run its secret engine."""
    resp = hit.resp
    if resp is None or not getattr(resp, "text", ""):
        return
    if hit.expect == "archive":
        return
    ctx.remember(resp, source=source)


def register_endpoint(ctx: ScanContext, hit: DisclosureHit) -> None:
    """Record the discovered URL as an endpoint for downstream phases."""
    from scanner.engine.records import EndpointRecord

    ctx.graph.add_endpoint(
        EndpointRecord(
            url=hit.url,
            method="GET",
            status_code=hit.status,
            content_type=hit.expect,
            source="phase5:disclosure",
            meta={"category": hit.category, "validated": True, "confidence": hit.confidence},
        )
    )


def scan_text_for_findings(body: str) -> str:
    """Redacted body snippet safe to embed in a description if ever needed."""
    return redact(body[:400])
