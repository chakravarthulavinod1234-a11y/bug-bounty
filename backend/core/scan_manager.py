"""Scan manager: DB-backed scan lifecycle + background task registry.

The API/CLI call :class:`ScanManager`; it creates the scan row, spawns the
orchestrator, forwards events to the websocket bus, and supports cancellation.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.api.websocket.events import bus
from backend.core.orchestrator import ScanOrchestrator
from backend.database.session import get_session_factory
from backend.models.models import Scan, ScanLog
from backend.repositories.persistence import ScanPersister
from scanner.engine.config import Settings, settings as global_settings
from scanner.engine.registry import PHASE_SPECS
from scanner.engine.scope import ScopeManager, base_domain

logger = logging.getLogger(__name__)


class ScanAlreadyRunning(RuntimeError):
    pass


class ScanManager:
    """Singleton-ish manager owning running scans for this process."""

    def __init__(self) -> None:
        self._running: dict[str, ScanOrchestrator] = {}
        self._tasks: dict[str, asyncio.Task] = {}

    # ------------------------------------------------------------ #
    def create_scan(
        self,
        db: Session,
        target_url: str,
        *,
        label: str = "",
        authorization_confirmed: bool = True,
        config: dict[str, Any] | None = None,
        auto_start: bool = True,
    ) -> Scan:
        if not authorization_confirmed:
            raise PermissionError("Target authorization confirmation is required.")
        scope_check = ScopeManager(target_url, global_settings, authorized=True)
        scan = Scan(
            target_url=target_url,
            root_domain=scope_check.root_domain,
            label=label or target_url,
            status="pending",
            authorization_confirmed=True,
            config=config or {},
            scope=scope_check.summary(),
            summary={},
            progress=0,
        )
        db.add(scan)
        db.flush()
        persister = ScanPersister(db, scan.id)
        persister.ensure_phases([(s.number, s.key, s.name) for s in PHASE_SPECS])
        persister.log(f"scan created for {target_url}", "info")
        db.commit()
        db.refresh(scan)
        return scan

    # ------------------------------------------------------------ #
    async def start(self, scan_id: str) -> None:
        if scan_id in self._running:
            raise ScanAlreadyRunning(f"scan {scan_id} already running")
        factory = get_session_factory()
        db = factory()
        try:
            scan = db.get(Scan, scan_id)
            if scan is None:
                raise KeyError(f"unknown scan {scan_id}")
            if scan.status == "running":
                raise ScanAlreadyRunning(f"scan {scan_id} already running")
            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            scan.finished_at = None
            scan.error = None
            scan.progress = 0
            db.commit()

            effective = Settings().apply(scan.config or {})
            scope = ScopeManager(scan.target_url, effective, authorized=True)
            persister = ScanPersister(db, scan.id)
            orchestrator = ScanOrchestrator(
                scan_id=scan.id,
                target_url=scan.target_url,
                settings=effective,
                options=scan.config or {},
                scope=scope,
                persister=persister,
                progress_sink=lambda payload: bus.publish(scan.id, payload),
            )
        finally:
            # keep the same Session open for the lifetime of the scan
            pass

        self._running[scan_id] = orchestrator

        async def _runner() -> None:
            try:
                outcome = await orchestrator.run()
                logger.info("scan %s finished: %s", scan_id, outcome["status"])
            except Exception as exc:  # pragma: no cover
                logger.exception("scan %s crashed", scan_id)
                try:
                    scan_row = db.get(Scan, scan_id)
                    if scan_row:
                        scan_row.status = "failed"
                        scan_row.error = f"{type(exc).__name__}: {exc}"
                        db.commit()
                except Exception:
                    db.rollback()
            finally:
                self._running.pop(scan_id, None)
                self._tasks.pop(scan_id, None)
                try:
                    db.close()
                except Exception:
                    pass

        task = asyncio.create_task(_runner(), name=f"scan-{scan_id[:8]}")
        self._tasks[scan_id] = task
        await bus.publish(scan_id, {"event": "scan_queued", "scan_id": scan_id, "target": scan.target_url})

    # ------------------------------------------------------------ #
    async def stop(self, scan_id: str) -> bool:
        orchestrator = self._running.get(scan_id)
        if orchestrator is None:
            # mark a stale running scan as cancelled
            factory = get_session_factory()
            db = factory()
            try:
                scan = db.get(Scan, scan_id)
                if scan and scan.status == "running":
                    scan.status = "cancelled"
                    db.add(ScanLog(scan_id=scan_id, level="warning", message="scan marked cancelled (no live process)"))
                    db.commit()
                    await bus.publish(scan_id, {"event": "scan_cancelled", "scan_id": scan_id})
                    return True
            finally:
                db.close()
            return False
        orchestrator.cancel()
        await bus.publish(scan_id, {"event": "scan_cancelling", "scan_id": scan_id})
        return True

    def is_running(self, scan_id: str) -> bool:
        return scan_id in self._running

    def running_ids(self) -> list[str]:
        return list(self._running.keys())

    async def wait(self, scan_id: str, timeout: float | None = None) -> None:
        task = self._tasks.get(scan_id)
        if task:
            await asyncio.wait_for(task, timeout=timeout) if timeout else await task

    async def shutdown(self) -> None:
        """Cancel live scans owned by *this* event loop.

        ``scan_manager`` is a process-wide singleton, but a test client, a CLI run
        or a reloaded server may each own a different event loop.  Awaiting a task
        that belongs to a loop which is no longer running raises ``CancelledError``,
        so only tasks attached to the current loop are gathered; stale references
        are dropped.
        """
        for orchestrator in list(self._running.values()):
            orchestrator.cancel()
        if not self._tasks:
            return
        try:
            current = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover - no loop to await in
            self._tasks.clear()
            return
        own: list[asyncio.Task] = []
        for task in list(self._tasks.values()):
            if task.done():
                continue
            if task.get_loop() is current:
                own.append(task)
        if own:
            await asyncio.gather(*own, return_exceptions=True)
        for scan_id, task in list(self._tasks.items()):
            if task.done() or task.get_loop() is not current:
                self._tasks.pop(scan_id, None)


scan_manager = ScanManager()
