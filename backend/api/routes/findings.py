"""Findings endpoints: per-scan listing and the cross-scan aggregate.

Both return ``counts`` per severity computed over the *filtered scan scope*
(ignoring pagination and the severity filter itself), which is what the dashboard
chips need.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Query

from backend.api.exceptions import BadRequestError
from backend.api.routes import common
from backend.api.routes.deps import DbSession, ScanId, load_scan
from backend.schemas.common import SEVERITIES

logger = logging.getLogger(__name__)

router = APIRouter(tags=["findings"])


def _severities(values: list[str] | None) -> list[str]:
    if not values:
        return []
    cleaned = [value.strip().lower() for value in values if value and value.strip()]
    unknown = [value for value in cleaned if value not in SEVERITIES]
    if unknown:
        raise BadRequestError(
            f"unknown severity {unknown[0]!r}; expected one of {', '.join(SEVERITIES)}"
        )
    return cleaned


@router.get("/scans/{scan_id}/findings", summary="Findings for one scan")
def scan_findings(
    scan_id: ScanId,
    db: DbSession,
    severity: list[str] | None = Query(
        default=None,
        description="Repeatable severity filter (critical/high/medium/low/informational)",
    ),
    search: str | None = Query(default=None, max_length=common.MAX_SEARCH_LENGTH),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    load_scan(db, scan_id)
    items, total, counts = common.list_findings(
        db,
        scan_id=scan_id,
        severities=_severities(severity),
        search=search,
        limit=limit,
        offset=offset,
    )
    return {
        "items": items,
        "total": total,
        "counts": counts,
        "limit": limit,
        "offset": offset,
    }


@router.get("/findings", summary="Findings across scans (aggregate view)")
def aggregate_findings(
    db: DbSession,
    severity: list[str] | None = Query(default=None),
    scan_id: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=common.MAX_SEARCH_LENGTH),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Same shape as the per-scan endpoint but optionally spanning all scans."""
    if scan_id:
        load_scan(db, scan_id)
    wanted = _severities(severity)
    items, total, counts = common.list_findings(
        db,
        scan_id=scan_id,
        severities=wanted,
        search=search,
        limit=limit,
        offset=offset,
    )
    return {
        "items": items,
        "total": total,
        "counts": counts,
        "limit": limit,
        "offset": offset,
    }


__all__ = ["router"]
