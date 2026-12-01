"""Phase contract: base class, shared scan context, cancellation and helpers."""

from __future__ import annotations

import abc
import asyncio
import hashlib
import inspect
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from scanner.engine.config import Settings
from scanner.engine.graph import DiscoveryGraph, DocumentRecord
from scanner.engine.http import HttpEngine, redact, request_summary, response_excerpt
from scanner.engine.records import (
    EvidenceRecord,
    FindingRecord,
    PhaseResult,
    PhaseStatus,
    Severity,
    ValidationStatus,
)
from scanner.engine.scope import ScopeManager


class ScanCancelled(Exception):
    """Raised when the operator stops the scan."""


ProgressCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


@dataclass
class ScanContext:
    scan_id: str
    target_url: str
    settings: Settings
    scope: ScopeManager
    http: HttpEngine
    graph: DiscoveryGraph
    evidence_dir: Path
    logger: logging.Logger
    progress: ProgressCallback | None = None
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    options: dict[str, Any] = field(default_factory=dict)
    started_at: float = field(default_factory=time.time)

    # ---------------------------- progress --------------------------- #
    async def emit(self, event: str, **data: Any) -> None:
        if self.progress is None:
            return
        payload = {"event": event, "scan_id": self.scan_id, "ts": time.time(), **data}
        result = self.progress(payload)
        if inspect.isawaitable(result):
            await result

    def check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise ScanCancelled("scan cancelled by operator")

    async def checkpoint(self) -> None:
        """Await point that also honours cancellation."""
        if self.cancel_event.is_set():
            raise ScanCancelled("scan cancelled by operator")
        await asyncio.sleep(0)

    # ---------------------------- evidence --------------------------- #
    def save_evidence(self, name: str, content: str | bytes, subdir: str = "") -> str:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:120]
        folder = self.evidence_dir / subdir if subdir else self.evidence_dir
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / safe
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8", errors="replace")
        return str(target)

    def cache_key(self, *parts: Any) -> str:
        return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:16]

    def remember(self, resp, source: str = "") -> None:
        """Store a fetched response so later phases can analyse it without refetching."""
        text = resp.text or ""
        if not text:
            return
        self.graph.add_document(
            DocumentRecord(
                url=resp.url,
                status=resp.status,
                content_type=resp.content_type,
                text=text,
                headers=dict(resp.headers or {}),
                source=source,
            )
        )

    async def fetch_and_remember(self, url: str, source: str = "", **kwargs: Any):
        resp = await self.http.fetch(url, **kwargs)
        if resp.ok and resp.text:
            self.remember(resp, source)
        return resp

    # ---------------------------- findings --------------------------- #
    def add_finding(
        self,
        *,
        title: str,
        category: str,
        severity: Severity | str,
        description: str,
        affected_url: str = "",
        affected_asset: str = "",
        phase: int,
        detection_method: str,
        confidence: float = 0.6,
        evidence: list[EvidenceRecord] | None = None,
        impact: str = "",
        attack_scenario: str = "",
        remediation: str = "",
        validation_status: ValidationStatus | str = ValidationStatus.NEEDS_MANUAL,
        cvss_score: float | None = None,
        cwe: list[str] | None = None,
        cve: list[str] | None = None,
        phase_key: str = "",
        tags: list[str] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> FindingRecord | None:
        record = FindingRecord(
            title=title,
            category=category,
            severity=severity,
            description=description,
            affected_url=affected_url,
            affected_asset=affected_asset or affected_url,
            phase=phase,
            detection_method=detection_method,
            confidence=confidence,
            evidence=evidence or [],
            impact=impact,
            attack_scenario=attack_scenario,
            remediation=remediation,
            validation_status=validation_status,
            cvss_score=cvss_score,
            cwe=cwe or [],
            cve=cve or [],
            detection_phase_key=phase_key,
            tags=tags or [],
            meta=meta or {},
        )
        added = self.graph.add_finding(record)
        if added:
            self.logger.info(
                "finding [%s] %s (%s)", record.severity.value, record.title, affected_url
            )
        return record if added else None

    def http_evidence(self, resp, extra: dict[str, Any] | None = None) -> EvidenceRecord:
        return EvidenceRecord(
            type="http_exchange",
            request=request_summary(resp),
            response=response_excerpt(resp),
            meta={"status": resp.status, "url": resp.url, **(extra or {})},
        )

    def note(self, message: str) -> None:
        self.graph.notes.append(redact(message, 300))
        self.logger.info(message)


class BasePhase(abc.ABC):
    """All eleven scanning phases implement this contract."""

    number: int = 0
    key: str = ""
    name: str = ""
    description: str = ""

    @abc.abstractmethod
    async def run(self, ctx: ScanContext) -> PhaseResult:
        """Execute the phase and return its true status."""

    # Small shared conveniences --------------------------------------- #
    async def _say(self, ctx: ScanContext, message: str) -> None:
        await ctx.emit("phase_log", phase=self.key, message=message)

    def _origin(self, ctx: ScanContext) -> str:
        return ctx.scope.origin

    def _home(self, ctx: ScanContext) -> str:
        return ctx.target_url


def as_result(status: PhaseStatus, message: str, **kw: Any) -> PhaseResult:
    return PhaseResult(status=status, message=message, **kw)
