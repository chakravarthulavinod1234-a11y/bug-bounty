"""Error-signature matching for phase 6.

Loads ``intelligence/patterns/error_signatures.json`` and matches response bodies
against the compiled patterns.  Two deliberate behaviours keep the output honest:

* Only *concrete* signatures become findings.  A generic marker
  ("Stack trace:") never outranks a specific one ("PDOException ... SQLSTATE") on
  the same response, so one broken page yields the few useful rows instead of
  eight synonyms.
* Severity is calibrated against what the body actually contains: a "low" generic
  framework error is raised to medium when the same body also leaks an absolute
  filesystem path or an internal hostname.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}

#: Signatures that only restate a finding established by a more specific match.
GENERIC_SIGNATURE_IDS = {
    "generic_stack_trace_marker",
    "sqlstate_generic",
    "internal_hostname",
    "request_trace_id",
    "http_error_header",
}

#: Tags that mark a signature as an interactive debug console (High severity).
DEBUG_CONSOLE_TAGS = {"debug-console", "rce"}

#: Signatures that prove an absolute path or internal topology leak.
PATH_SIGNATURE_IDS = {
    "unix_app_path",
    "windows_app_path",
    "python_site_packages",
    "dotnet_stack_frame",
    "dotnet_inetpub_path",
    "go_source_path",
    "node_modules_path",
}

#: Never report more than this many signatures for one target URL.
MAX_SIGNATURES_PER_TARGET = 4


@dataclass
class SignatureMatch:
    """One signature matched against one response body."""

    id: str
    name: str
    category: str
    severity: str
    confidence: float
    cwe: list[str]
    remediation: str
    impact: str
    tags: list[str]
    matched_text: str
    detail: dict[str, Any] = field(default_factory=dict)


class SignatureLibrary:
    """Compiled view of the error signature intelligence file."""

    def __init__(self, raw: Iterable[dict[str, Any]] | None = None) -> None:
        self.entries: list[dict[str, Any]] = []
        self._compiled: list[tuple[dict[str, Any], re.Pattern[str]]] = []
        for item in raw or []:
            if not isinstance(item, dict):
                continue
            pattern = item.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                continue
            try:
                compiled = re.compile(pattern, re.MULTILINE)
            except re.error:  # pragma: no cover - guarded by the data test
                continue
            self.entries.append(item)
            self._compiled.append((item, compiled))

    def __len__(self) -> int:
        return len(self._compiled)

    @property
    def ids(self) -> set[str]:
        return {item.get("id", "") for item in self.entries}

    # ------------------------------------------------------------------ #
    def match(self, body: str, limit: int = 12) -> list[SignatureMatch]:
        """All signatures present in ``body``, most significant first."""
        if not body:
            return []
        found: list[SignatureMatch] = []
        for item, pattern in self._compiled:
            match = pattern.search(body)
            if not match:
                continue
            text = _clean(match.group(0))
            found.append(
                SignatureMatch(
                    id=str(item.get("id", "")),
                    name=str(item.get("name", item.get("id", ""))),
                    category=str(item.get("category", "generic")),
                    severity=str(item.get("severity", "low")),
                    confidence=float(item.get("confidence", 0.7)),
                    cwe=[str(c) for c in item.get("cwe", [])],
                    remediation=str(item.get("remediation", "")),
                    impact=str(item.get("impact", "")),
                    tags=[str(t) for t in item.get("tags", [])],
                    matched_text=text,
                )
            )
            if len(found) >= limit:
                break
        return found

    # ------------------------------------------------------------------ #
    def analyse(self, body: str) -> list[SignatureMatch]:
        """Match, calibrate severity, drop restatements and cap per response."""
        matches = self.match(body)
        if not matches:
            return []
        has_path_leak = any(m.id in PATH_SIGNATURE_IDS for m in matches)
        for m in matches:
            m.severity = calibrate_severity(m, body, has_path_leak)
        matches.sort(key=lambda m: (SEVERITY_RANK.get(m.severity, 9), -m.confidence))

        # A specific diagnostic (PDOException, a stack frame, an ORA- code) already
        # implies the weaker observations, so generic markers only stand alone.
        strong = [m for m in matches if m.id not in GENERIC_SIGNATURE_IDS]
        pool = strong or matches
        kept: list[SignatureMatch] = []
        for m in pool:
            if len(kept) >= MAX_SIGNATURES_PER_TARGET:
                break
            if m.id in {k.id for k in kept}:
                continue
            kept.append(m)
        return kept


def calibrate_severity(match: SignatureMatch, body: str, has_path_leak: bool) -> str:
    """Apply the phase's severity rules to one signature match.

    * framework debug consoles (Werkzeug, Django DEBUG)      -> high
    * stack traces that also leak paths/internal hostnames   -> medium
    * everything else keeps the intelligence-file severity
    """
    if DEBUG_CONSOLE_TAGS & set(match.tags):
        return "high"
    severity = match.severity if match.severity in SEVERITY_RANK else "low"
    if severity == "low" and (has_path_leak or match.category in {"filesystem", "internals"}):
        return "medium"
    return severity


def _clean(text: str, limit: int = 300) -> str:
    collapsed = " ".join((text or "").split())
    return collapsed[:limit]


def signature_hint(matches: list[SignatureMatch]) -> str:
    """Short human summary used in descriptions, e.g. 'PDO / SQLSTATE exception'."""
    return ", ".join(m.name for m in matches[:3])


def has_error_signature(matches: list[SignatureMatch]) -> bool:
    """True when at least one match is a real error signature (not a trace id)."""
    return any(m.id not in {"request_trace_id"} for m in matches)


def is_error_status(status: int | None) -> bool:
    return status in {500, 502, 503, 504}
