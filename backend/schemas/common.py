"""Shared schema helpers for the Nexus HTTP API.

Response bodies are plain dicts taken from the ORM ``to_dict()`` methods (see
CONTRACTS.md section 6) so the API never drifts from the models.  Pydantic lives
here for *inputs* (validation, numeric ranges, enums) plus a handful of typed
documentation models.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

#: Severity values used across findings and dashboard aggregates.
SeverityName = Literal["critical", "high", "medium", "low", "informational"]
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "informational")

#: Report formats supported by CONTRACTS section 9.
ReportFormat = Literal["html", "pdf", "json", "csv"]
REPORT_FORMATS: tuple[str, ...] = ("html", "pdf", "json", "csv")

#: Scan statuses (CONTRACTS section 5).
ScanStatus = Literal["pending", "running", "completed", "partial", "failed", "cancelled"]
SCAN_STATUSES: tuple[str, ...] = (
    "pending",
    "running",
    "completed",
    "partial",
    "failed",
    "cancelled",
)

#: Statuses that mean "this scan is not going to produce more results by itself".
FINISHED_STATUSES: frozenset[str] = frozenset({"completed", "partial", "failed", "cancelled"})


class APIModel(BaseModel):
    """Base model: strict-ish, no silent string coercion of nested objects."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Message(BaseModel):
    """Generic single-message response used by a few endpoints."""

    detail: str


class Pagination(BaseModel):
    total: int = 0
    limit: int = 0
    offset: int = 0


def severity_counts() -> dict[str, int]:
    """Zero-filled severity counter (all five buckets always present)."""
    return {name: 0 for name in SEVERITIES}


LimitParam = Annotated[int, Field(default=50, ge=1, le=500)]
OffsetParam = Annotated[int, Field(default=0, ge=0)]


__all__ = [
    "APIModel",
    "FINISHED_STATUSES",
    "LimitParam",
    "Message",
    "OffsetParam",
    "Pagination",
    "REPORT_FORMATS",
    "ReportFormat",
    "SCAN_STATUSES",
    "SEVERITIES",
    "ScanStatus",
    "SeverityName",
    "severity_counts",
]
