"""Pydantic v2 request/response models for the Nexus HTTP API."""

from __future__ import annotations

from backend.schemas.common import (
    FINISHED_STATUSES,
    REPORT_FORMATS,
    SCAN_STATUSES,
    SEVERITIES,
    Message,
    Pagination,
    ReportFormat,
    ScanStatus,
    SeverityName,
    severity_counts,
)
from backend.schemas.scans import (
    ReportCreateRequest,
    ScanCreateRequest,
    ScanDeleteResponse,
    ScanStartResponse,
    ScanStopResponse,
    ScopeApproveRequest,
    normalize_target_url,
)
from backend.schemas.settings import SettingsUpdate

__all__ = [
    "FINISHED_STATUSES",
    "Message",
    "Pagination",
    "REPORT_FORMATS",
    "ReportCreateRequest",
    "ReportFormat",
    "SCAN_STATUSES",
    "SEVERITIES",
    "ScanCreateRequest",
    "ScanDeleteResponse",
    "ScanStartResponse",
    "ScanStatus",
    "ScanStopResponse",
    "ScopeApproveRequest",
    "SettingsUpdate",
    "SeverityName",
    "normalize_target_url",
    "severity_counts",
]
