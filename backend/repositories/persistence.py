"""Persistence bridge: converts discovery records into database rows.

Kept separate from the orchestrator so the orchestrator stays pure logic and both
the CLI and the API reuse the same write path.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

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
    Scan,
    ScanLog,
    ScanPhase,
    Subdomain,
    Technology,
)
from scanner.engine.graph import DiscoveryGraph
from scanner.engine.http import redact_any
from scanner.engine.records import FindingRecord, PhaseResult

logger = logging.getLogger(__name__)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()


class ScanPersister:
    """Writes one scan's discovery state to the database."""

    def __init__(self, db: Session, scan_id: str) -> None:
        self.db = db
        self.scan_id = scan_id
        self._seen: dict[str, set[str]] = {}
        self._finding_ids: dict[str, str] = {}

    # ------------------------------------------------------------ #
    def log(self, message: str, level: str = "info", phase_key: str | None = None) -> None:
        self.db.add(
            ScanLog(scan_id=self.scan_id, level=level, phase_key=phase_key, message=message[:4000])
        )

    def ensure_phases(self, phases: Iterable[tuple[int, str, str]]) -> None:
        existing = {
            p.number
            for p in self.db.scalars(select(ScanPhase).where(ScanPhase.scan_id == self.scan_id))
        }
        for number, key, name in phases:
            if number in existing:
                continue
            self.db.add(
                ScanPhase(scan_id=self.scan_id, number=number, key=key, name=name, status="pending")
            )
        self.db.flush()

    def phase_started(self, number: int) -> None:
        phase = self._get_phase(number)
        if phase:
            phase.status = "running"
            phase.started_at = _now()
        self.db.commit()

    def phase_finished(self, number: int, result: PhaseResult, findings_count: int) -> None:
        phase = self._get_phase(number)
        if phase:
            phase.status = result.status.value
            phase.message = result.message
            phase.stats = result.stats
            phase.limitations = result.limitations
            phase.error = result.error
            phase.requests_made = result.requests_made
            phase.findings_count = findings_count
            phase.finished_at = _now()
            if phase.started_at:
                started = phase.started_at
                if started.tzinfo is None:
                    started = started.replace(tzinfo=timezone.utc)
                phase.duration_seconds = round((_now() - started).total_seconds(), 2)
        self.db.commit()

    def _get_phase(self, number: int) -> ScanPhase | None:
        return self.db.scalars(
            select(ScanPhase).where(
                ScanPhase.scan_id == self.scan_id, ScanPhase.number == number
            )
        ).first()

    # ------------------------------------------------------------ #
    def flush_graph(self, graph: DiscoveryGraph, full: bool = False) -> dict[str, int]:
        """Persist new discovery records. Returns counts of newly inserted rows."""
        counts = {"hosts": 0, "subdomains": 0, "endpoints": 0, "js_files": 0,
                  "api_routes": 0, "assets": 0, "technologies": 0, "parameters": 0,
                  "dns_records": 0, "findings": 0}
        try:
            counts["hosts"] = self._flush_hosts(graph)
            counts["subdomains"] = self._flush_subdomains(graph)
            counts["dns_records"] = self._flush_dns(graph)
            counts["assets"] = self._flush_assets(graph)
            counts["technologies"] = self._flush_technologies(graph)
            counts["endpoints"] = self._flush_endpoints(graph)
            counts["js_files"] = self._flush_js(graph)
            counts["api_routes"] = self._flush_api_routes(graph)
            counts["parameters"] = self._flush_parameters(graph)
            counts["findings"] = self._flush_findings(graph)
            self.db.commit()
        except Exception as exc:  # pragma: no cover - never lose a scan to a write error
            logger.exception("graph flush failed: %s", exc)
            self.db.rollback()
        return counts

    # ---- individual flushers (arbitrary order, deduped) -------- #
    def _seen_set(self, key: str) -> set[str]:
        return self._seen.setdefault(key, set())

    def _flush_hosts(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("hosts")
        new = 0
        for hostname, rec in graph.hosts.items():
            key = hostname.lower()
            if key in seen:
                continue
            exists = self.db.scalars(
                select(Host).where(Host.scan_id == self.scan_id, Host.hostname == rec.hostname)
            ).first()
            if not exists:
                self.db.add(
                    Host(
                        scan_id=self.scan_id,
                        hostname=rec.hostname,
                        ip=rec.ip,
                        port=rec.port,
                        scheme=rec.scheme,
                        url=rec.url,
                        status_code=rec.status_code,
                        title=(rec.title or "")[:500] or None,
                        server=(rec.server or "")[:250] or None,
                        technologies=rec.technologies,
                        source=rec.source,
                        in_scope=rec.in_scope,
                        meta=rec.meta,
                    )
                )
                new += 1
            seen.add(key)
        return new

    def _flush_subdomains(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("subdomains")
        new = 0
        for name, rec in graph.subdomains.items():
            if name in seen:
                continue
            exists = self.db.scalars(
                select(Subdomain).where(Subdomain.scan_id == self.scan_id, Subdomain.name == rec.name)
            ).first()
            if not exists:
                self.db.add(
                    Subdomain(
                        scan_id=self.scan_id,
                        name=rec.name,
                        source=rec.source,
                        resolved=rec.resolved,
                        ips=rec.ips,
                        in_scope=rec.in_scope,
                        meta=rec.meta,
                    )
                )
                new += 1
            seen.add(name)
        return new

    def _flush_dns(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("dns")
        new = 0
        count = self.db.scalar(
            select(DnsRecordModel.id).where(DnsRecordModel.scan_id == self.scan_id).limit(1)
        )
        existing_all = bool(count)
        for key, rec in graph.dns_records.items():
            if key in seen:
                continue
            if existing_all:
                dup = self.db.scalars(
                    select(DnsRecordModel).where(
                        DnsRecordModel.scan_id == self.scan_id,
                        DnsRecordModel.name == rec.name,
                        DnsRecordModel.rtype == rec.rtype,
                        DnsRecordModel.value == rec.value,
                    )
                ).first()
                if dup:
                    seen.add(key)
                    continue
            self.db.add(
                DnsRecordModel(
                    scan_id=self.scan_id, name=rec.name, rtype=rec.rtype, value=rec.value,
                    ttl=rec.ttl, source=rec.source,
                )
            )
            seen.add(key)
            new += 1
        return new

    def _flush_assets(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("assets")
        new = 0
        for key, rec in graph.assets.items():
            if key in seen:
                continue
            exists = self.db.scalars(
                select(Asset).where(
                    Asset.scan_id == self.scan_id, Asset.kind == rec.kind, Asset.value == rec.value[:2000]
                )
            ).first()
            if not exists:
                self.db.add(
                    Asset(
                        scan_id=self.scan_id, kind=rec.kind, value=rec.value[:2000],
                        source=rec.source[:250], url=rec.url, meta=rec.meta,
                    )
                )
                new += 1
            seen.add(key)
        return new

    def _flush_technologies(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("tech")
        new = 0
        for hostname, host in graph.hosts.items():
            for tech in host.technologies:
                name = tech.split(" ")[0]
                version = tech.split(" ", 1)[1] if " " in tech else None
                key = f"{hostname}|{name}"
                if key in seen:
                    continue
                exists = self.db.scalars(
                    select(Technology).where(
                        Technology.scan_id == self.scan_id,
                        Technology.name == name,
                        Technology.hostname == host.hostname,
                    )
                ).first()
                if not exists:
                    self.db.add(
                        Technology(
                            scan_id=self.scan_id,
                            name=name[:120],
                            category=_tech_category(name),
                            version=version,
                            hostname=host.hostname,
                            confidence=0.75,
                            source="fingerprint",
                        )
                    )
                    new += 1
                seen.add(key)
        return new

    def _flush_endpoints(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("endpoints")
        new = 0
        for url, rec in graph.endpoints.items():
            uh = _hash(url)
            if uh in seen:
                continue
            exists = self.db.scalars(
                select(Endpoint).where(Endpoint.scan_id == self.scan_id, Endpoint.url_hash == uh)
            ).first()
            if not exists:
                self.db.add(
                    Endpoint(
                        scan_id=self.scan_id,
                        url=rec.url[:4000],
                        url_hash=uh,
                        method=rec.method,
                        path=(rec.path or "/")[:2000],
                        status_code=rec.status_code,
                        content_type=(rec.content_type or "")[:250] or None,
                        params=rec.params,
                        source=(rec.source or "")[:250],
                        requires_auth=rec.requires_auth,
                        meta=rec.meta,
                    )
                )
                new += 1
            seen.add(uh)
        return new

    def _flush_js(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("js")
        new = 0
        for url, rec in graph.js_files.items():
            uh = _hash(url)
            if uh in seen:
                continue
            exists = self.db.scalars(
                select(JsFile).where(JsFile.scan_id == self.scan_id, JsFile.url_hash == uh)
            ).first()
            if not exists:
                self.db.add(
                    JsFile(
                        scan_id=self.scan_id, url=rec.url[:4000], url_hash=uh, size=rec.size,
                        sha256=rec.sha256, source=rec.source[:120], meta=rec.meta,
                    )
                )
                new += 1
            seen.add(uh)
        return new

    def _flush_api_routes(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("api")
        new = 0
        for key, rec in graph.api_routes.items():
            if key in seen:
                continue
            dup = self.db.scalars(
                select(ApiRoute).where(
                    ApiRoute.scan_id == self.scan_id,
                    ApiRoute.method == rec.method,
                    ApiRoute.url == rec.url[:4000],
                    ApiRoute.kind == rec.kind,
                )
            ).first()
            if not dup:
                self.db.add(
                    ApiRoute(
                        scan_id=self.scan_id, url=rec.url[:4000], method=rec.method,
                        kind=rec.kind, source=rec.source[:120], meta=rec.meta,
                    )
                )
                new += 1
            seen.add(key)
        return new

    def _flush_parameters(self, graph: DiscoveryGraph) -> int:
        seen = self._seen_set("params")
        new = 0
        for key, rec in graph.parameters.items():
            if key in seen:
                continue
            dup = self.db.scalars(
                select(Parameter).where(
                    Parameter.scan_id == self.scan_id,
                    Parameter.name == rec.name[:250],
                    Parameter.location == rec.location,
                    Parameter.endpoint_url == (rec.endpoint_url or "")[:4000],
                )
            ).first()
            if not dup:
                self.db.add(
                    Parameter(
                        scan_id=self.scan_id, name=rec.name[:250], location=rec.location,
                        endpoint_url=(rec.endpoint_url or "")[:4000] or None,
                        sample=(rec.sample or "")[:500] or None, source=rec.source[:120],
                    )
                )
                new += 1
            seen.add(key)
        return new

    def _flush_findings(self, graph: DiscoveryGraph) -> int:
        new = 0
        for fp, rec in graph.findings.items():
            if fp in self._finding_ids:
                continue
            existing = self.db.scalars(
                select(Finding).where(Finding.scan_id == self.scan_id, Finding.fingerprint == fp)
            ).first()
            if existing:
                self._finding_ids[fp] = existing.id
                continue
            finding = Finding(
                scan_id=self.scan_id,
                fingerprint=fp,
                title=redact_any(rec.title, 500) or "",
                category=rec.category[:120],
                severity=rec.severity.value,
                confidence=rec.confidence,
                description=redact_any(rec.description) or "",
                affected_url=rec.affected_url[:4000],
                affected_asset=redact_any(rec.affected_asset, 2000) or "",
                phase=rec.phase,
                phase_key=rec.detection_phase_key,
                detection_method=redact_any(rec.detection_method, 250) or "",
                impact=redact_any(rec.impact) or "",
                attack_scenario=redact_any(rec.attack_scenario) or "",
                remediation=redact_any(rec.remediation) or "",
                validation_status=rec.validation_status.value,
                cvss_score=rec.cvss_score,
                cwe=rec.cwe,
                cve=rec.cve,
                tags=rec.tags,
                meta=_redact_obj(rec.meta),
                first_discovered_at=_now(),
                last_verified_at=_now() if rec.validation_status.value == "confirmed" else None,
            )
            self.db.add(finding)
            self.db.flush()
            for ev in rec.evidence:
                self.db.add(
                    Evidence(
                        finding_id=finding.id,
                        type=ev.type,
                        request=redact_any(ev.request),
                        response=redact_any(ev.response),
                        path=ev.path,
                        meta=_redact_obj(ev.meta),
                    )
                )
            self._finding_ids[fp] = finding.id
            new += 1
        return new

    # ------------------------------------------------------------ #
    def finalize_scan(self, status: str, summary: dict, error: str | None = None) -> None:
        scan = self.db.get(Scan, self.scan_id)
        if not scan:
            return
        scan.status = status
        scan.summary = summary
        scan.finished_at = _now()
        scan.error = error
        scan.progress = 100
        if scan.started_at:
            started = scan.started_at
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            scan.duration_seconds = round((_now() - started).total_seconds(), 2)
        self.db.commit()


def _redact_obj(value):
    """Recursively redact string values inside a JSON-ish structure."""
    if isinstance(value, str):
        return redact_any(value)
    if isinstance(value, list):
        return [_redact_obj(item) for item in value]
    if isinstance(value, dict):
        return {k: _redact_obj(v) for k, v in value.items()}
    return value


def _tech_category(name: str) -> str:
    lowered = name.lower()
    table = {
        "wordpress": "cms", "drupal": "cms", "joomla": "cms", "shopify": "cms",
        "react": "javascript", "vue": "javascript", "angular": "javascript",
        "next.js": "framework", "nuxt": "framework", "django": "framework",
        "flask": "framework", "fastapi": "framework", "rails": "framework",
        "laravel": "framework", "spring": "framework", "express": "framework",
        "nginx": "web server", "apache": "web server", "iis": "web server",
        "cloudflare": "cdn", "akamai": "cdn", "fastly": "cdn",
        "jquery": "javascript", "bootstrap": "css", "tailwind": "css",
        "php": "language", "python": "language", "node.js": "runtime",
        "graphql": "api", "mysql": "database", "postgresql": "database",
    }
    for key, cat in table.items():
        if key in lowered:
            return cat
    return "other"
