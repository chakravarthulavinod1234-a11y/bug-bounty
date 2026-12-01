"""Scope endpoints: ``GET /api/scans/{scan_id}/scope`` and ``POST .../scope/approve``.

The stored scope is the ``ScopeManager.summary()`` dict persisted on the scan row.
Approving a host merges it into ``approved_hosts`` (idempotently), drops it from
``rejected_hosts`` and persists the JSON column, so the next scan run and the
dashboard both see the operator's decision.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.api.exceptions import NotFoundError
from backend.api.routes.deps import DbSession, ScanId, load_scan
from backend.models.models import Scan, ScanSetting
from backend.schemas.scans import ScopeApproveRequest

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scans", tags=["scope"])

#: ``scan_settings`` key holding operator-approved hosts across scans.
APPROVED_HOSTS_KEY = "approved_hosts"
MAX_APPROVED_HOSTS = 500


def _merge_host(scope: dict[str, Any], host: str) -> dict[str, Any]:
    merged: dict[str, Any] = dict(scope or {})
    approved = {str(item).lower().strip(".") for item in (merged.get("approved_hosts") or []) if item}
    approved.add(host)
    merged["approved_hosts"] = sorted(approved)
    merged["rejected_hosts"] = [
        item for item in (merged.get("rejected_hosts") or []) if item != host
    ]
    merged["scope_rules"] = dict(merged.get("scope_rules") or {})
    # Round-trip through JSON text so SQLAlchemy always sees a new object graph.
    return json.loads(json.dumps(merged))


def _remember_host(db: Session, host: str) -> None:
    """Persist approvals under ``scan_settings`` so they survive this scan."""
    try:
        row = db.scalars(select(ScanSetting).where(ScanSetting.key == APPROVED_HOSTS_KEY)).first()
        hosts = {str(item).lower() for item in ((row.value or {}).get("hosts") or [])} if row else set()
        hosts.add(host)
        value = {"hosts": sorted(hosts)[-MAX_APPROVED_HOSTS:]}
        if row is None:
            db.add(ScanSetting(key=APPROVED_HOSTS_KEY, value=value))
        else:
            row.value = value
        db.commit()
    except Exception:  # noqa: BLE001 - the scan row already carries the decision
        logger.warning("could not persist approved host %s", host, exc_info=True)
        db.rollback()


def _approve_sync(db: Session, scan_id: str, host: str) -> dict[str, Any]:
    db.expire_all()
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError(f"scan {scan_id} not found", extra={"scan_id": scan_id})
    scan.scope = _merge_host(dict(scan.scope or {}), host)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scope = dict(scan.scope or {})
    _remember_host(db, host)
    return scope


@router.get("/{scan_id}/scope", summary="Stored scan scope")
def get_scope(scan_id: ScanId, db: DbSession) -> dict[str, Any]:
    scan = load_scan(db, scan_id)
    return {"scope": dict(scan.scope or {})}


@router.post("/{scan_id}/scope/approve", summary="Approve an extra host in the scan scope")
async def approve_scope_host(
    scan_id: ScanId, payload: ScopeApproveRequest, db: DbSession
) -> dict[str, Any]:
    load_scan(db, scan_id)
    scope = await run_in_threadpool(_approve_sync, db, scan_id, payload.host)
    return {"scope": scope}


__all__ = ["APPROVED_HOSTS_KEY", "router"]
