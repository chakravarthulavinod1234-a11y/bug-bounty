"""Response/query schemas for the read-only listing endpoints.

Bodies are still plain dicts assembled from the ORM ``to_dict()`` methods; these
models document the shapes in OpenAPI and are used where they add validation
(query parameters).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from backend.schemas.common import APIModel, SeverityName


class HealthResponse(APIModel):
    status: str = "ok"
    version: str = "1.0.0"
    database: str = "ok"


class PhaseMetadata(APIModel):
    number: int
    key: str
    name: str
    description: str


class PhaseListResponse(APIModel):
    phases: list[PhaseMetadata]


class ScanListResponse(APIModel):
    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int


class FindingsResponse(APIModel):
    items: list[dict[str, Any]]
    total: int
    counts: dict[str, int]


class EndpointsResponse(APIModel):
    items: list[dict[str, Any]]
    total: int


class AssetsResponse(APIModel):
    items: list[dict[str, Any]]
    hosts: list[dict[str, Any]]
    subdomains: list[dict[str, Any]]
    technologies: list[dict[str, Any]]
    dns: list[dict[str, Any]]
    total: int


class JavascriptResponse(APIModel):
    items: list[dict[str, Any]]
    api_routes: list[dict[str, Any]]
    total: int


class LogsResponse(APIModel):
    items: list[dict[str, Any]]


class ReportsResponse(APIModel):
    items: list[dict[str, Any]]


class ProgressResponse(APIModel):
    scan_id: str
    status: str
    progress: int
    current_phase: int | None = None
    phases: list[dict[str, Any]]
    summary: dict[str, Any]
    queue: dict[str, Any] = Field(default_factory=dict)


class SettingsResponse(APIModel):
    settings: dict[str, Any]
    integrations: list[dict[str, Any]] = Field(default_factory=list)


class ToolsResponse(APIModel):
    integrations: list[dict[str, Any]]


class ScopeResponse(APIModel):
    scope: dict[str, Any]


class DashboardStatsResponse(APIModel):
    total_scans: int
    completed_scans: int
    running_scans: int
    failed_scans: int
    total_assets: int
    total_endpoints: int
    total_findings: int
    severity_counts: dict[str, int]
    recent_scans: list[dict[str, Any]]
    severity_by_scan: list[dict[str, Any]]
    findings_by_category: list[dict[str, Any]]
    findings_by_phase: list[dict[str, Any]]
    assets_by_kind: list[dict[str, Any]]


class SeverityQuery(APIModel):
    """Repeatable ``severity`` query parameter for the findings endpoints."""

    severity: list[SeverityName] = Field(default_factory=list)


ScanSortField = Literal["created_at", "started_at", "finished_at", "status", "progress"]


__all__ = [
    "AssetsResponse",
    "DashboardStatsResponse",
    "EndpointsResponse",
    "FindingsResponse",
    "HealthResponse",
    "JavascriptResponse",
    "LogsResponse",
    "PhaseListResponse",
    "PhaseMetadata",
    "ProgressResponse",
    "ReportsResponse",
    "ScanListResponse",
    "ScanSortField",
    "ScopeResponse",
    "SettingsResponse",
    "SeverityQuery",
    "ToolsResponse",
]
