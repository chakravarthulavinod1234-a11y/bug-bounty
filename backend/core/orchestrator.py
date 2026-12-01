"""Central scan orchestrator.

Owns the full lifecycle: scope init -> phase 1..11 -> persistence -> report.
Phases are independent modules; this class only sequences them, streams progress
and guarantees that each phase's true status reaches the database.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from scanner.engine.base import BasePhase, ScanCancelled, ScanContext
from scanner.engine.config import EVIDENCE_DIR, Settings, settings as global_settings
from scanner.engine.graph import DiscoveryGraph
from scanner.engine.http import HttpEngine
from scanner.engine.records import PhaseResult, PhaseStatus
from scanner.engine.registry import PHASE_SPECS, load_phase_classes
from scanner.engine.scope import ScopeManager

logger = logging.getLogger(__name__)

ProgressSink = Callable[[dict[str, Any]], Any]


class ScanOrchestrator:
    """Runs one scan to completion, reporting progress and persisting results."""

    def __init__(
        self,
        scan_id: str,
        target_url: str,
        *,
        settings: Settings | None = None,
        options: dict[str, Any] | None = None,
        scope: ScopeManager | None = None,
        progress_sink: ProgressSink | None = None,
        persister: Any = None,
        phases: list[BasePhase] | None = None,
        evidence_dir: Path | None = None,
    ) -> None:
        self.scan_id = scan_id
        self.target_url = target_url
        self.settings = settings or global_settings
        self.options = options or {}
        self.scope = scope
        self.progress_sink = progress_sink
        self.persister = persister
        self.graph = DiscoveryGraph()
        self.cancel_event = asyncio.Event()
        self.evidence_dir = (evidence_dir or EVIDENCE_DIR) / scan_id
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger(f"nexus.scan.{scan_id[:8]}")
        self.phases: list[BasePhase] = phases if phases is not None else [
            cls() for cls in load_phase_classes()
        ]
        self.current_phase: int | None = None
        self.results: dict[int, PhaseResult] = {}
        self.start_time: float | None = None
        self.end_time: float | None = None
        self.error: str | None = None
        self.cancelled = False
        self.total_requests = 0
        self.total_bytes = 0
        self._graph_flusher_task: asyncio.Task | None = None

    # ------------------------------------------------------------ #
    async def _emit(self, event: dict[str, Any]) -> None:
        if self.progress_sink is None:
            return
        try:
            result = self.progress_sink(event)
            if asyncio.iscoroutine(result):
                await result
        except Exception as exc:  # pragma: no cover - never break a scan for UI issues
            logger.warning("progress sink failed: %s", exc)

    async def emit_event(self, event: str, **data: Any) -> None:
        await self._emit({"event": event, "scan_id": self.scan_id, **data})

    async def _progress_callback(self, payload: dict[str, Any]) -> None:
        await self._emit(payload)

    # ------------------------------------------------------------ #
    async def run(self) -> dict[str, Any]:
        self.start_time = time.time()
        if self.scope is None:
            self.scope = ScopeManager(self.target_url, self.settings, authorized=True)

        await self.emit_event(
            "scan_started",
            target=self.target_url,
            scope=self.scope.summary(),
            phases=[{"number": s.number, "key": s.key, "name": s.name} for s in PHASE_SPECS],
        )

        async with HttpEngine(self.settings, self.scope) as http:
            ctx = ScanContext(
                scan_id=self.scan_id,
                target_url=self.target_url,
                settings=self.settings,
                scope=self.scope,
                http=http,
                graph=self.graph,
                evidence_dir=self.evidence_dir,
                logger=self.logger,
                progress=self._progress_callback,
                cancel_event=self.cancel_event,
                options=self.options,
            )

            self._graph_flusher_task = asyncio.create_task(self._periodic_flush())
            try:
                for index, phase in enumerate(self.phases):
                    if self.cancel_event.is_set():
                        self.cancelled = True
                        break
                    await self._run_phase(phase, ctx, index)
            except ScanCancelled:
                self.cancelled = True
            except Exception as exc:  # pragma: no cover - orchestrator resilience
                logger.exception("scan %s failed: %s", self.scan_id, exc)
                self.error = f"{type(exc).__name__}: {exc}"
            finally:
                self._stop_flusher()
                self.total_requests = getattr(http, "request_count", 0)
                self.total_bytes = getattr(http, "bytes_read", 0)
                await http.close()
                final_flush = self._flush(final=True)
                if self.persister:
                    self.persister.log(
                        f"scan finished; discovery graph: {self.graph.summary()}", "info"
                    )

        self.end_time = time.time()
        status = self._final_status()
        summary = self.graph.summary()
        summary.update(
            {
                "requests": getattr(self, "total_requests", 0),
                "bytes_transferred": getattr(self, "total_bytes", 0),
                "duration_seconds": round((self.end_time or self.start_time) - self.start_time, 2),
                "limitations": {k: v for k, v in self.graph.limitations.items()},
                "cancelled": self.cancelled,
            }
        )
        if self.cancelled:
            # Un-run phases are recorded as skipped so the report and UI never show a
            # pending phase inside a finished (cancelled) scan.
            self._mark_unrun_phases_skipped()

        if self.persister:
            self.persister.finalize_scan(
                status, summary, error=self.error
            )

        await self.emit_event(
            "scan_finished",
            status=status,
            summary=summary,
            error=self.error,
            duration=summary["duration_seconds"],
        )
        return {"scan_id": self.scan_id, "status": status, "summary": summary, "error": self.error}

    def _final_status(self) -> str:
        if self.error:
            return "failed"
        if self.cancelled:
            return "cancelled"
        statuses = [r.status for r in self.results.values()]
        if not statuses:
            return "failed"
        if all(s in {PhaseStatus.COMPLETED, PhaseStatus.SKIPPED} for s in statuses):
            return "completed"
        if all(s == PhaseStatus.FAILED for s in statuses):
            return "failed"
        return "partial"

    def _mark_unrun_phases_skipped(self) -> None:
        """Record skipped for phases that never started because of cancellation."""
        persister = self.persister
        for phase in self.phases:
            if phase.number in self.results:
                continue
            result = PhaseResult(
                PhaseStatus.SKIPPED,
                message="scan cancelled before this phase ran",
            )
            self.results[phase.number] = result
            if persister is not None:
                persister.phase_finished(phase.number, result, 0)

    async def _run_phase(self, phase: BasePhase, ctx: ScanContext, index: int) -> None:
        self.current_phase = phase.number
        started = time.time()
        await self.emit_event(
            "phase_started",
            phase=phase.key,
            number=phase.number,
            name=phase.name,
            index=index,
            total=len(self.phases),
        )
        if self.persister:
            self.persister.phase_started(phase.number)
            self.persister.log(f"phase {phase.number} started: {phase.name}", "info", phase.key)
        ctx.check_cancelled()

        result: PhaseResult
        try:
            result = await phase.run(ctx)
            if not isinstance(result, PhaseResult):
                result = PhaseResult.completed("phase returned no result object")
        except ScanCancelled:
            self.cancelled = True
            result = PhaseResult(
                PhaseStatus.SKIPPED, message="scan cancelled during phase"
            )
        except Exception as exc:
            self.logger.exception("phase %s failed", phase.key)
            result = PhaseResult.failed(f"phase error: {type(exc).__name__}", error=str(exc))

        result.requests_made = getattr(ctx.http, "request_count", 0)
        for limitation in result.limitations:
            ctx.graph.add_limitation(phase.key, limitation)
        for limitation in ctx.graph.limitations.get(phase.key, []):
            if limitation not in result.limitations:
                result.limitations.append(limitation)

        self.results[phase.number] = result
        findings_count = len(self.graph.findings_by_phase(phase.number))
        duration = round(time.time() - started, 2)

        if self.persister:
            self._flush(final=True)
            self.persister.phase_finished(phase.number, result, findings_count)
            self.persister.log(
                f"phase {phase.number} {result.status.value}: {result.message}", "info", phase.key
            )

        delta = self.graph.summary()
        await self.emit_event(
            "phase_finished",
            phase=phase.key,
            number=phase.number,
            name=phase.name,
            status=result.status.value,
            message=result.message,
            stats=result.stats,
            limitations=result.limitations,
            findings=findings_count,
            duration=duration,
            progress=self._overall_progress(),
            assets=delta,
        )

    def _overall_progress(self) -> int:
        total = max(1, len(self.phases))
        done = len(self.results)
        return int(round(done / total * 100))

    # ------------------------------------------------------------ #
    def _flush(self, final: bool = False) -> dict[str, int]:
        if not self.persister:
            return {}
        counts = self.persister.flush_graph(self.graph, full=final)
        if any(counts.values()) and self.persister:
            try:
                self.persister.db.commit()
            except Exception:  # pragma: no cover
                self.persister.db.rollback()
        return counts

    async def _periodic_flush(self) -> None:
        """Persist discoveries during long phases so the UI updates live."""
        try:
            while True:
                await asyncio.sleep(2.5)
                self._flush()
                await self.emit_event(
                    "assets_update",
                    assets=self.graph.summary(),
                    progress=self._overall_progress(),
                )
        except asyncio.CancelledError:
            return

    def _stop_flusher(self) -> None:
        if self._graph_flusher_task and not self._graph_flusher_task.done():
            self._graph_flusher_task.cancel()

    # ------------------------------------------------------------ #
    def cancel(self) -> None:
        self.cancel_event.set()
        self.logger.info("cancellation requested for scan %s", self.scan_id)

    @staticmethod
    def new_scan_id() -> str:
        return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
