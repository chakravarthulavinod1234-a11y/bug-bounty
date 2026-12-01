"""Shared FastAPI dependencies for the routes package.

Everything the route modules need from the application is reachable through here:

* ``get_db`` - a per-request SQLAlchemy session (closed afterwards),
* ``get_queue`` - the process-wide :class:`ScanTaskQueue`,
* ``get_manager`` - the process-wide :class:`ScanManager`,
* small ``load_scan`` / ``load_scan_or_404`` helpers that also validate ids.

No mutable request state lives on the app object beyond the two singletons, which
are created once at startup.
"""

from __future__ import annotations

from typing import Annotated, Iterator

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from backend.api.exceptions import BadRequestError, ScanNotFound
from backend.core.scan_manager import ScanManager, scan_manager
from backend.core.task_queue import ScanTaskQueue, default_queue
from backend.database.session import get_db as _get_db
from backend.models.models import Scan

UuidStr = Annotated[str, "scan id"]

MAX_ID_LENGTH = 64


def get_db() -> Iterator[Session]:
    """Request-scoped database session."""
    yield from _get_db()


DbSession = Annotated[Session, Depends(get_db)]


def _queue_from_app(request: Request) -> ScanTaskQueue:
    queue = getattr(request.app.state, "scan_queue", None)
    return queue if isinstance(queue, ScanTaskQueue) else default_queue


def _manager_from_app(request: Request) -> ScanManager:
    manager = getattr(request.app.state, "scan_manager", None)
    return manager if isinstance(manager, ScanManager) else scan_manager


def get_queue(request: Request) -> ScanTaskQueue:
    return _queue_from_app(request)


def get_manager(request: Request) -> ScanManager:
    return _manager_from_app(request)


QueueDep = Annotated[ScanTaskQueue, Depends(get_queue)]
ManagerDep = Annotated[ScanManager, Depends(get_manager)]


def validate_scan_id(scan_id: str) -> str:
    """Reject obviously malformed ids before touching the database."""
    candidate = (scan_id or "").strip()
    if not candidate or len(candidate) > MAX_ID_LENGTH:
        raise BadRequestError("invalid scan id")
    if any(ch in candidate for ch in "/\\?# "):
        raise BadRequestError("invalid scan id")
    return candidate


def load_scan(db: Session, scan_id: str) -> Scan:
    """Load a scan row or raise :class:`ScanNotFound`."""
    clean = validate_scan_id(scan_id)
    scan = db.get(Scan, clean)
    if scan is None:
        raise ScanNotFound(clean)
    return scan


def scan_id_dep(scan_id: str) -> str:
    """Path-parameter dependency validating ``{scan_id}``."""
    return validate_scan_id(scan_id)


ScanId = Annotated[str, Depends(scan_id_dep)]


def is_finished(status: str | None) -> bool:
    return (status or "") in {"completed", "partial", "failed", "cancelled"}


__all__ = [
    "DbSession",
    "ManagerDep",
    "QueueDep",
    "ScanId",
    "get_db",
    "get_manager",
    "get_queue",
    "is_finished",
    "load_scan",
    "scan_id_dep",
    "validate_scan_id",
]
