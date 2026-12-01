"""Bounded, in-process task queue used to run scans.

``ScanManager`` already knows how to start a single scan, but it does not limit how
many scans run at the same time: a burst of ``POST /api/scans`` calls would start
every orchestrator at once and saturate the target and the machine.  This module
adds the missing admission control:

* at most ``max_concurrency`` scans execute simultaneously (default ``2``),
* additional scans wait in a FIFO queue while their ``Scan`` row stays ``pending``,
* a queued scan can be cancelled before it ever starts,
* the API can report queue state through :meth:`ScanTaskQueue.stats`.

Everything is single-threaded asyncio.  The bookkeeping structures are only ever
mutated without an ``await`` in between, which makes the check-then-set sequences
atomic on the event loop and avoids a lock that would bind to one loop.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

from backend.core.scan_manager import ScanAlreadyRunning, ScanManager, scan_manager
from backend.models.models import Scan, ScanLog

logger = logging.getLogger(__name__)

#: Statuses a queued scan may be cancelled from.
_CANCELLABLE_STATUSES = {"pending", "running"}


class ScanQueueError(RuntimeError):
    """Base class for queue failures."""


class ScanAlreadyQueued(ScanQueueError):
    """Raised when a scan is already enqueued, queued or running."""


class ScanTaskQueue:
    """Admission control on top of :class:`~backend.core.scan_manager.ScanManager`."""

    def __init__(self, manager: ScanManager | None = None, max_concurrency: int = 2) -> None:
        self._manager: ScanManager = manager or scan_manager
        self._max_concurrency = max(1, int(max_concurrency))
        self._semaphore: asyncio.Semaphore | None = None
        self._semaphore_loop: asyncio.AbstractEventLoop | None = None
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._queued: list[str] = []
        self._active: set[str] = set()
        self._cancelled: set[str] = set()

    # ------------------------------------------------------------------ #
    @property
    def manager(self) -> ScanManager:
        return self._manager

    @property
    def max_concurrency(self) -> int:
        return self._max_concurrency

    def _get_semaphore(self) -> asyncio.Semaphore:
        """Create the semaphore lazily inside the running loop."""
        loop = asyncio.get_running_loop()
        if self._semaphore is None or self._semaphore_loop is not loop:
            self._semaphore = asyncio.Semaphore(self._max_concurrency)
            self._semaphore_loop = loop
        return self._semaphore

    # ------------------------------------------------------------------ #
    async def enqueue(self, scan_id: str, *, wait: bool = False) -> str:
        """Schedule ``scan_id`` for execution.

        Returns ``"running"`` when a slot was free and the orchestrator started,
        ``"queued"`` when the scan is waiting for a slot.  With ``wait=True`` the
        call returns only once the scan has finished.
        """
        if scan_id in self._active or scan_id in self._queued:
            raise ScanAlreadyQueued(f"scan {scan_id} is already queued")
        if self._manager.is_running(scan_id):
            raise ScanAlreadyQueued(f"scan {scan_id} is already running")

        self._cancelled.discard(scan_id)
        self._queued.append(scan_id)
        task = asyncio.create_task(self._run(scan_id), name=f"scan-queue-{scan_id[:8]}")
        self._tasks[scan_id] = task

        # Yield once so the worker can grab a free slot before we answer.
        await asyncio.sleep(0)
        if wait:
            await asyncio.gather(task, return_exceptions=True)
        return "running" if scan_id in self._active else "queued"

    async def _run(self, scan_id: str) -> None:
        semaphore = self._get_semaphore()
        try:
            async with semaphore:
                if scan_id in self._queued:
                    self._queued.remove(scan_id)
                if scan_id in self._cancelled:
                    logger.info("scan %s cancelled before it started", scan_id)
                    self._mark_cancelled(scan_id)
                    return
                self._active.add(scan_id)
                try:
                    await self._manager.start(scan_id)
                except ScanAlreadyRunning:
                    logger.info("scan %s was already running when its slot opened", scan_id)
                except Exception as exc:  # noqa: BLE001 - never lose a queue worker
                    logger.exception("could not start scan %s", scan_id)
                    self._mark_failed(scan_id, exc)
                    return
                try:
                    await self._manager.wait(scan_id)
                except asyncio.CancelledError:
                    raise
                except Exception:  # pragma: no cover - defensive
                    logger.exception("scan %s task raised", scan_id)
        except asyncio.CancelledError:  # pragma: no cover - shutdown path
            raise
        finally:
            self._active.discard(scan_id)
            if scan_id in self._queued:
                self._queued.remove(scan_id)
            self._cancelled.discard(scan_id)
            current = self._tasks.get(scan_id)
            if current is asyncio.current_task():
                self._tasks.pop(scan_id, None)

    # ------------------------------------------------------------------ #
    async def cancel(self, scan_id: str) -> bool:
        """Cancel a queued or running scan.  Returns ``True`` if anything happened."""
        queued = scan_id in self._queued
        active = scan_id in self._active
        if queued and not active:
            self._cancelled.add(scan_id)
            if scan_id in self._queued:
                self._queued.remove(scan_id)
            task = self._tasks.pop(scan_id, None)
            if task is not None and not task.done():
                task.cancel()
            self._mark_cancelled(scan_id)
            return True
        self._cancelled.add(scan_id)
        return await self._manager.stop(scan_id)

    def is_queued(self, scan_id: str) -> bool:
        return scan_id in self._queued

    def is_active(self, scan_id: str) -> bool:
        return scan_id in self._active

    def stats(self) -> dict[str, Any]:
        """Small, JSON-friendly view of the queue for the dashboard."""
        return {
            "max_concurrency": self._max_concurrency,
            "running": len(self._active),
            "queued": len(self._queued),
            "available_slots": max(0, self._max_concurrency - len(self._active)),
            "running_scans": sorted(self._active),
            "queued_scans": list(self._queued),
        }

    async def shutdown(self) -> None:
        """Cancel queue bookkeeping (the manager shuts the scans themselves down)."""
        tasks = [task for task in self._tasks.values() if not task.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self._active.clear()
        self._queued.clear()
        self._cancelled.clear()

    # ------------------------------------------------------------------ #
    def _mark_cancelled(self, scan_id: str) -> None:
        self._update_row(scan_id, status="cancelled", message="scan cancelled before it started")

    def _mark_failed(self, scan_id: str, exc: BaseException) -> None:
        self._update_row(
            scan_id,
            status="failed",
            message=f"scan could not start: {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
        )

    def _update_row(
        self,
        scan_id: str,
        *,
        status: str,
        message: str,
        error: str | None = None,
    ) -> None:
        """Best-effort DB update; never let bookkeeping errors escape."""
        from backend.database.session import get_session_factory

        try:
            factory = get_session_factory()
        except Exception:  # pragma: no cover - engine not initialised yet
            logger.warning("task queue: no database session available for %s", scan_id)
            return
        db = factory()
        try:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status not in _CANCELLABLE_STATUSES:
                if scan is not None and status == "cancelled":
                    return
            if scan is None:
                return
            scan.status = status
            if error is not None:
                scan.error = error
            if status in {"cancelled", "failed"}:
                scan.finished_at = datetime.now(timezone.utc)
            db.add(ScanLog(scan_id=scan_id, level="warning", message=message))
            db.commit()
        except Exception:  # pragma: no cover - defensive
            logger.exception("task queue: could not update scan %s", scan_id)
            db.rollback()
        finally:
            db.close()


#: Process-wide queue used by the HTTP API (created once in ``create_app``).
default_queue = ScanTaskQueue(scan_manager, max_concurrency=2)

__all__ = [
    "ScanAlreadyQueued",
    "ScanQueueError",
    "ScanTaskQueue",
    "default_queue",
]
