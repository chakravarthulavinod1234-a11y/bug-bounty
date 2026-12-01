"""Scan lifecycle endpoints (CONTRACTS section 6).

Creation, listing, detail, start/stop/delete, progress and the read-only
sub-resources that belong to a scan (endpoints, javascript, logs).  Assets and
scope live in their own modules; findings and reports likewise.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Query, status
from starlette.concurrency import run_in_threadpool

from backend.api.exceptions import (
    BadRequestError,
    ConflictError,
    NotFoundError,
    UnprocessableEntityError,
)
from backend.api.routes import common
from backend.api.routes.deps import DbSession, QueueDep, ScanId, load_scan
from backend.api.websocket.events import bus
from backend.core.scan_manager import scan_manager
from backend.core.task_queue import ScanAlreadyQueued
from backend.models.models import Scan, ScanLog, ScanPhase
from backend.schemas.common import SCAN_STATUSES
from backend.schemas.scans import ScanCreateRequest, normalize_target_url

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scans", tags=["scans"])

#: How long we wait for DNS before accepting a target (seconds).
RESOLVE_TIMEOUT = 3.0

_FINISHED = frozenset({"completed", "partial", "failed", "cancelled"})
_SETTLED_PHASE = frozenset(
    {"completed", "partially_completed", "failed", "skipped", "unsupported"}
)


# --------------------------------------------------------------------------- #
# Creation
# --------------------------------------------------------------------------- #
def _resolves(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        return True
    except (socket.gaierror, UnicodeError, OSError):
        return False


async def ensure_resolvable(target_url: str) -> None:
    """Reject a target whose host does not resolve at all (422).

    A DNS *timeout* is treated as "unknown, accept": the scanner reports the real
    failure later, and refusing to queue work because of a slow resolver would be
    worse than letting a scan record an honest error.
    """
    host = (urlsplit(target_url).hostname or "").strip()
    if not host:
        raise UnprocessableEntityError("target_url must include a host")
    try:
        resolved = await asyncio.wait_for(
            run_in_threadpool(_resolves, host), timeout=RESOLVE_TIMEOUT
        )
    except (asyncio.TimeoutError, TimeoutError):
        logger.warning("DNS for %s timed out after %.1fs; accepting target", host, RESOLVE_TIMEOUT)
        return
    if not resolved:
        raise UnprocessableEntityError(
            f"target_url host {host!r} does not resolve",
            extra={"field": "target_url"},
        )


@router.post("", status_code=status.HTTP_201_CREATED, summary="Create a scan")
async def create_scan(payload: ScanCreateRequest, db: DbSession, queue: QueueDep) -> dict[str, Any]:
    """Validate, create the scan row, and start it unless ``auto_start`` is false."""
    await ensure_resolvable(payload.target_url)

    try:
        scan = await run_in_threadpool(
            scan_manager.create_scan,
            db,
            payload.target_url,
            label=payload.label,
            authorization_confirmed=True,
            config=payload.config,
            auto_start=payload.auto_start,
        )
    except PermissionError as exc:
        raise UnprocessableEntityError(str(exc), extra={"field": "authorization_confirmed"}) from exc
    except ValueError as exc:
        raise UnprocessableEntityError(str(exc), extra={"field": "target_url"}) from exc

    scan_id = scan.id
    created = scan.to_dict(include_phases=True)

    if payload.auto_start:
        try:
            await queue.enqueue(scan_id)
        except ScanAlreadyQueued:  # pragma: no cover - fresh id, defensive only
            logger.warning("scan %s was already queued", scan_id)
        except Exception as exc:  # noqa: BLE001 - the row already exists, report honestly
            logger.exception("could not enqueue scan %s", scan_id)
            await run_in_threadpool(mark_scan_failed, scan_id, exc)

    refreshed = await run_in_threadpool(common.get_scan_dict, db, scan_id)
    return refreshed or created


# --------------------------------------------------------------------------- #
# Listing / detail / delete
# --------------------------------------------------------------------------- #
@router.get("", summary="List scans (newest first)")
def list_scans(
    db: DbSession,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    search: str | None = Query(default=None, max_length=common.MAX_SEARCH_LENGTH),
) -> dict[str, Any]:
    if status_filter and status_filter not in SCAN_STATUSES:
        raise BadRequestError(
            f"unknown status {status_filter!r}; expected one of {', '.join(SCAN_STATUSES)}"
        )
    items, total = common.list_scans(
        db, status=status_filter, search=search, limit=limit, offset=offset
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{scan_id}", summary="Scan detail including per-phase results")
def get_scan(scan_id: ScanId, db: DbSession) -> dict[str, Any]:
    data = common.get_scan_dict(db, scan_id)
    if data is None:
        raise NotFoundError(f"scan {scan_id} not found", extra={"scan_id": scan_id})
    return data


@router.delete("/{scan_id}", summary="Delete a scan and everything derived from it")
async def delete_scan(scan_id: ScanId, db: DbSession, queue: QueueDep) -> dict[str, Any]:
    load_scan(db, scan_id)
    try:
        await queue.cancel(scan_id)
    except Exception:  # noqa: BLE001 - deletion must still succeed
        logger.warning("could not stop scan %s before deleting it", scan_id, exc_info=True)
    await run_in_threadpool(delete_scan_rows, db, scan_id)
    bus.clear(scan_id)
    return {"deleted": True}


# --------------------------------------------------------------------------- #
# Lifecycle
# --------------------------------------------------------------------------- #
@router.post("/{scan_id}/start", summary="Start (or retry) a scan")
async def start_scan(scan_id: ScanId, db: DbSession, queue: QueueDep) -> dict[str, Any]:
    scan = load_scan(db, scan_id)
    if scan.status == "running" or queue.is_active(scan.id) or queue.is_queued(scan.id):
        raise ConflictError(f"scan {scan.id} is already running", extra={"scan_id": scan.id})

    try:
        await queue.enqueue(scan.id)
    except ScanAlreadyQueued as exc:
        raise ConflictError(str(exc), extra={"scan_id": scan.id}) from exc
    except KeyError as exc:
        raise NotFoundError(f"scan {scan.id} not found") from exc

    return {"scan_id": scan.id, "status": "running"}


@router.post("/{scan_id}/stop", summary="Cancel a running or queued scan")
async def stop_scan(scan_id: ScanId, db: DbSession, queue: QueueDep) -> dict[str, Any]:
    """Always answers; works whether or not a live process owns the scan."""
    scan = load_scan(db, scan_id)
    current = await run_in_threadpool(current_status, db, scan.id)
    live = queue.is_active(scan.id) or queue.is_queued(scan.id)
    if current in _FINISHED and not live:
        return {"scan_id": scan.id, "status": current}

    await queue.cancel(scan.id)
    return {"scan_id": scan.id, "status": "cancelling"}


# --------------------------------------------------------------------------- #
# Progress
# --------------------------------------------------------------------------- #
@router.get("/{scan_id}/progress", summary="Live progress, phase list and summary")
async def scan_progress(scan_id: ScanId, db: DbSession, queue: QueueDep) -> dict[str, Any]:
    load_scan(db, scan_id)
    phases, status_value, summary, current_phase, stored_progress = await run_in_threadpool(
        progress_snapshot, db, scan_id
    )

    progress = stored_progress
    if status_value in {"completed", "partial"}:
        progress = 100
    elif status_value == "running" or queue.is_active(scan_id):
        progress = max(progress, progress_from_phases(phases))
    elif queue.is_queued(scan_id):
        progress = 0

    if current_phase is None:
        running = [phase for phase in phases if phase.get("status") == "running"]
        if running:
            current_phase = running[0]["number"]

    return {
        "scan_id": scan_id,
        "status": status_value,
        "progress": int(progress),
        "current_phase": current_phase,
        "phases": phases,
        "summary": summary,
    }


# --------------------------------------------------------------------------- #
# Sub-resources that are pure listings of scan-owned rows
# --------------------------------------------------------------------------- #
@router.get("/{scan_id}/endpoints", summary="Discovered endpoints")
def scan_endpoints(
    scan_id: ScanId,
    db: DbSession,
    search: str | None = Query(default=None, max_length=common.MAX_SEARCH_LENGTH),
    method: str | None = Query(default=None, max_length=12),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    load_scan(db, scan_id)
    return common.endpoints_payload(
        db, scan_id, search=search, method=method, limit=limit, offset=offset
    )


@router.get("/{scan_id}/javascript", summary="Discovered JavaScript files and API routes")
def scan_javascript(scan_id: ScanId, db: DbSession) -> dict[str, Any]:
    load_scan(db, scan_id)
    return common.javascript_payload(db, scan_id)


@router.get("/{scan_id}/logs", summary="Scan log lines (oldest first)")
def scan_logs(
    scan_id: ScanId, db: DbSession, limit: int = Query(default=200, ge=1, le=2000)
) -> dict[str, Any]:
    load_scan(db, scan_id)
    return common.logs_payload(db, scan_id, limit=limit)


# --------------------------------------------------------------------------- #
# Helpers run in the threadpool (all of them touch the DB or the filesystem)
# --------------------------------------------------------------------------- #
def current_status(db, scan_id: str) -> str:
    """Freshly read a scan status, bypassing the session identity map."""
    db.expire_all()
    scan = db.get(Scan, scan_id)
    return scan.status if scan is not None else "unknown"


def progress_snapshot(
    db, scan_id: str
) -> tuple[list[dict[str, Any]], str, dict[str, Any], int | None, int]:
    from sqlalchemy import select

    db.expire_all()
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError(f"scan {scan_id} not found", extra={"scan_id": scan_id})
    phases = db.scalars(
        select(ScanPhase).where(ScanPhase.scan_id == scan_id).order_by(ScanPhase.number)
    ).all()
    return (
        [phase.to_dict() for phase in phases],
        scan.status,
        dict(scan.summary or {}),
        scan.current_phase,
        int(scan.progress or 0),
    )


def progress_from_phases(phases: list[dict[str, Any]]) -> int:
    if not phases:
        return 0
    done = sum(1 for phase in phases if phase.get("status") in _SETTLED_PHASE)
    return int(round(done / len(phases) * 100))


def mark_scan_failed(scan_id: str, exc: BaseException) -> None:
    """Fallback: record that a scan could not even be queued."""
    from backend.database.session import get_session_factory

    db = get_session_factory()()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "failed"
        scan.error = f"{type(exc).__name__}: {exc}"
        db.add(ScanLog(scan_id=scan_id, level="error", message=f"scan could not be queued: {exc}"))
        db.commit()
    except Exception:  # pragma: no cover - defensive
        logger.exception("could not mark scan %s failed", scan_id)
        db.rollback()
    finally:
        db.close()


def delete_scan_rows(db, scan_id: str) -> None:
    """Delete the scan and every child row explicitly (portable across engines)."""
    from sqlalchemy import delete, select

    from backend.models.models import (
        ApiRoute,
        Asset,
        DnsRecordModel,
        Endpoint,
        Evidence,
        Finding,
        Host,
        JsFile,
        Parameter,
        Report,
        ScanLog,
        ScanPhase,
        Subdomain,
        Technology,
    )

    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError(f"scan {scan_id} not found", extra={"scan_id": scan_id})

    finding_ids = list(db.scalars(select(Finding.id).where(Finding.scan_id == scan_id)))
    if finding_ids:
        db.execute(delete(Evidence).where(Evidence.finding_id.in_(finding_ids)))
    for model in (
        Finding,
        ApiRoute,
        Parameter,
        JsFile,
        Endpoint,
        Asset,
        Technology,
        DnsRecordModel,
        Subdomain,
        Host,
        ScanLog,
        ScanPhase,
        Report,
    ):
        db.execute(delete(model).where(model.scan_id == scan_id))
    db.delete(scan)
    db.commit()


__all__ = [
    "ensure_resolvable",
    "normalize_target_url",
    "router",
]
