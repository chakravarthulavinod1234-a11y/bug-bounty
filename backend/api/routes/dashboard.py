"""``GET /api/dashboard/stats`` - the numbers behind the overview page.

One query set, all server-side aggregation, no Python-side scans over full tables.
Severity buckets are always zero-filled so the frontend can index them directly.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from backend.api.routes.deps import DbSession
from backend.models.models import Asset, Endpoint, Finding, Scan
from backend.schemas.common import SEVERITIES

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

_RECENT_SCAN_LIMIT = 10
_BREAKDOWN_LIMIT = 25


def _scalar(db, stmt) -> int:
    return int(db.scalar(stmt) or 0)


@router.get("/stats", summary="Aggregate dashboard statistics")
def dashboard_stats(db: DbSession) -> dict[str, Any]:
    severity_counts = {name: 0 for name in SEVERITIES}
    for severity, count in db.execute(
        select(Finding.severity, func.count()).group_by(Finding.severity)
    ).all():
        if severity in severity_counts:
            severity_counts[severity] = int(count)
        else:  # unknown value written by an older phase: fold into informational
            severity_counts["informational"] += int(count)

    status_counts: dict[str, int] = {}
    for status_value, count in db.execute(
        select(Scan.status, func.count()).group_by(Scan.status)
    ).all():
        status_counts[str(status_value)] = int(count)

    recent = db.scalars(
        select(Scan)
        .options(selectinload(Scan.phases))
        .order_by(Scan.created_at.desc())
        .limit(_RECENT_SCAN_LIMIT)
    ).all()

    severity_by_scan = [
        {
            "scan_id": scan_id,
            "target_url": target_url or "",
            **{name: severity_counts_for_scan.get(name, 0) for name in SEVERITIES},
        }
        for scan_id, target_url, severity_counts_for_scan in _severity_by_scan(db)
    ]

    findings_by_category = [
        {"category": category or "other", "count": int(count)}
        for category, count in db.execute(
            select(Finding.category, func.count())
            .group_by(Finding.category)
            .order_by(func.count().desc())
            .limit(_BREAKDOWN_LIMIT)
        ).all()
    ]

    findings_by_phase = [
        {"phase": int(phase or 0), "count": int(count)}
        for phase, count in db.execute(
            select(Finding.phase, func.count())
            .group_by(Finding.phase)
            .order_by(Finding.phase)
        ).all()
    ]

    assets_by_kind = [
        {"kind": kind or "other", "count": int(count)}
        for kind, count in db.execute(
            select(Asset.kind, func.count())
            .group_by(Asset.kind)
            .order_by(func.count().desc())
            .limit(_BREAKDOWN_LIMIT)
        ).all()
    ]

    return {
        "total_scans": _scalar(db, select(func.count()).select_from(Scan)),
        "completed_scans": status_counts.get("completed", 0) + status_counts.get("partial", 0),
        "running_scans": status_counts.get("running", 0) + status_counts.get("pending", 0),
        "failed_scans": status_counts.get("failed", 0),
        "total_assets": _scalar(db, select(func.count()).select_from(Asset)),
        "total_endpoints": _scalar(db, select(func.count()).select_from(Endpoint)),
        "total_findings": _scalar(db, select(func.count()).select_from(Finding)),
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "recent_scans": [scan.to_dict(include_phases=False) for scan in recent],
        "severity_by_scan": severity_by_scan,
        "findings_by_category": findings_by_category,
        "findings_by_phase": findings_by_phase,
        "assets_by_kind": assets_by_kind,
    }


def _severity_by_scan(db) -> list[tuple[str, str, dict[str, int]]]:
    """Per-scan severity buckets for the most recent scans that have findings."""
    rows = db.execute(
        select(Finding.scan_id, Finding.severity, func.count())
        .group_by(Finding.scan_id, Finding.severity)
    ).all()
    buckets: dict[str, dict[str, int]] = {}
    for scan_id, severity, count in rows:
        bucket = buckets.setdefault(str(scan_id), {name: 0 for name in SEVERITIES})
        if severity in bucket:
            bucket[severity] = int(count)
        else:
            bucket["informational"] += int(count)
    if not buckets:
        return []

    targets = dict(
        db.execute(select(Scan.id, Scan.target_url).where(Scan.id.in_(list(buckets)))).all()
    )
    ordered = sorted(
        buckets.items(),
        key=lambda item: (-sum(item[1].values()), targets.get(item[0], "")),
    )[:_BREAKDOWN_LIMIT]
    return [(scan_id, targets.get(scan_id) or "", counts) for scan_id, counts in ordered]


__all__ = ["router"]
