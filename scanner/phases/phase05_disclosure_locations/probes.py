"""Probe planning for phase 5.

This module owns the *policy* half of disclosure probing - which paths to try,
in which order, with which HTTP verb and how many bytes may be read - while
``phase.py`` owns the asynchronous I/O.  Keeping the two apart makes the budget
arithmetic and the HEAD-first strategy directly testable.

Key rules encoded here:

* The global request budget is ``min(400, 60 * len(origins))``; when it is
  exhausted the phase reports ``partial`` with the exact number of unprobed
  paths instead of silently truncating.
* Entries are probed highest-severity first so a small budget still covers the
  paths that matter (``.env``, ``.git/config``, database dumps).
* ``archive``/``binary`` findings never download a body: they are validated from
  ``HEAD`` headers and, only when the server refuses ``HEAD``, from a bounded
  512-byte prefix needed to read the magic bytes.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Iterable

from scanner.phases.phase05_disclosure_locations.validators import DisclosureValidator

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}

#: Hard ceiling on phase-5 requests regardless of how many origins were found.
GLOBAL_REQUEST_CAP = 400
#: Per-origin allowance used to scale the budget with the number of live hosts.
REQUESTS_PER_ORIGIN = 60
#: Bytes read when a server does not implement HEAD but the body is not needed.
HEAD_SUBSTITUTE_BYTES = 512

VALID_EXPECT = {
    "env", "json", "text", "html", "yaml", "xml", "sql", "archive", "binary",
    "config", "git", "lockfile", "dockerfile",
}


@dataclass
class ProbeSpec:
    """How a single wordlist entry must be requested."""

    url: str
    path: str
    category: str
    severity: str
    expect: str
    verb: str  # "HEAD" | "GET"
    max_bytes: int
    #: True when a ``HEAD`` answer is sufficient and no body should be fetched.
    head_only: bool
    #: Set when a bounded prefix fetch is allowed as a HEAD substitute.
    head_substitute: bool = False
    entry: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProbeStats:
    """Coverage counters reported in ``PhaseResult.stats``."""

    paths_considered: int = 0
    paths_probed: int = 0
    paths_skipped_budget: int = 0
    requests: int = 0
    head_requests: int = 0
    get_requests: int = 0
    responses_ok: int = 0
    request_errors: int = 0
    soft404_rejected: int = 0
    validation_rejected: int = 0
    found: int = 0
    budget: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "paths_considered": self.paths_considered,
            "paths_probed": self.paths_probed,
            "paths_skipped_budget": self.paths_skipped_budget,
            "requests": self.requests,
            "head_requests": self.head_requests,
            "get_requests": self.get_requests,
            "responses_ok": self.responses_ok,
            "request_errors": self.request_errors,
            "soft404_rejected": self.soft404_rejected,
            "validation_rejected": self.validation_rejected,
            "found": self.found,
            "budget": self.budget,
        }


def request_budget(origin_count: int, entry_count: int = 0) -> int:
    """Global request budget for the phase.

    The safety ceiling is 400 requests (``GLOBAL_REQUEST_CAP``) with a documented
    floor of 60 requests per origin, but the budget never exceeds what was
    actually planned. Probing a single host therefore spends up to
    ``min(400, entries)`` requests - a 60-request ceiling would silently skip the
    medium/low-severity half of the wordlist - while a fan-out across ten hosts is
    still capped at 400 total.
    """
    origins = max(1, int(origin_count))
    entries = max(1, int(entry_count or 1))
    planned = origins * entries
    floor = REQUESTS_PER_ORIGIN * origins
    return max(1, min(GLOBAL_REQUEST_CAP, planned, max(floor, planned)))


def per_origin_allowance(origin_count: int, entry_count: int) -> int:
    """Fair share of the global cap for one origin (never above the wordlist size)."""
    origins = max(1, int(origin_count))
    shared = GLOBAL_REQUEST_CAP // origins
    allowance = max(REQUESTS_PER_ORIGIN, shared)
    return max(1, min(int(entry_count), allowance))


def normalise_entry(raw: dict[str, Any], validator: DisclosureValidator) -> dict[str, Any] | None:
    """Validate and fill in defaults for one wordlist entry."""
    if not isinstance(raw, dict):
        return None
    path = str(raw.get("path") or "").strip()
    if not path.startswith("/"):
        return None
    expect = str(raw.get("expect") or "text").strip().lower()
    if expect not in VALID_EXPECT:
        return None
    severity = str(raw.get("severity") or "low").strip().lower()
    if severity not in SEVERITY_ORDER:
        severity = "low"
    max_bytes = raw.get("max_bytes")
    try:
        max_bytes = int(max_bytes) if max_bytes is not None else None
    except (TypeError, ValueError):
        max_bytes = None
    max_bytes = validator.max_bytes_for(expect, max_bytes)
    method = str(raw.get("method") or "GET").upper()
    if method not in {"GET", "HEAD"}:
        method = "GET"
    return {
        "path": path,
        "category": str(raw.get("category") or "metadata"),
        "severity": severity,
        "expect": expect,
        "max_bytes": max_bytes,
        "method": method,
    }


def load_entries(
    wordlist: Iterable[dict[str, Any]], validator: DisclosureValidator
) -> list[dict[str, Any]]:
    """Normalise a wordlist and order it by severity then path depth."""
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in wordlist or []:
        entry = normalise_entry(raw, validator)
        if entry is None or entry["path"] in seen:
            continue
        seen.add(entry["path"])
        entries.append(entry)
    entries.sort(
        key=lambda e: (
            SEVERITY_ORDER.get(e["severity"], 9),
            e["path"].count("/"),
            e["path"],
        )
    )
    return entries


def plan(spec_entry: dict[str, Any], origin: str, validator: DisclosureValidator) -> ProbeSpec:
    """Decide verb and byte budget for one entry on one origin."""
    path = spec_entry["path"]
    expect = spec_entry["expect"]
    url = origin.rstrip("/") + path
    head_only = validator.head_only(expect) or spec_entry["method"] == "HEAD"
    if head_only:
        return ProbeSpec(
            url=url,
            path=path,
            category=spec_entry["category"],
            severity=spec_entry["severity"],
            expect=expect,
            verb="HEAD",
            max_bytes=0,
            head_only=True,
            head_substitute=True,
            entry=spec_entry,
        )
    return ProbeSpec(
        url=url,
        path=path,
        category=spec_entry["category"],
        severity=spec_entry["severity"],
        expect=expect,
        verb="GET",
        max_bytes=int(spec_entry["max_bytes"]),
        head_only=False,
        entry=spec_entry,
    )


def head_fallback_allowed(status: int | None, validator: DisclosureValidator) -> bool:
    """Whether a refused ``HEAD`` should be retried as a bounded ``GET``."""
    if status is None:
        return False
    statuses = set(int(s) for s in validator.defaults.get("head_fallback_statuses", [405, 501, 403]))
    return int(status) in statuses


@dataclass
class RequestBudget:
    """Cancellation-safe global request budget shared by all origin workers.

    Every individual HTTP call (including a HEAD->GET fallback) reserves one slot
    before it is issued, so parallel workers can never overshoot the cap.
    """

    limit: int
    used: int = 0
    denial_count: int = 0
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    async def reserve(self) -> bool:
        async with self._lock:
            if self.used >= self.limit:
                self.denial_count += 1
                return False
            self.used += 1
            return True

    @property
    def exhausted(self) -> bool:
        return self.used >= self.limit


def category_display(rules: dict[str, Any], category: str) -> dict[str, Any]:
    categories = (rules or {}).get("categories", {})
    return categories.get(category, {})
