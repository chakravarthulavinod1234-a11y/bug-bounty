"""Repository helpers for reading scan data (used by API, reports and CLI)."""

from __future__ import annotations

from typing import Any, Iterable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models.models import (
    ApiRoute,
    Asset,
    DnsRecordModel,
    Endpoint,
    Finding,
    Host,
    JsFile,
    Parameter,
    Report,
    Scan,
    ScanLog,
    ScanPhase,
    Subdomain,
    Technology,
)

SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]


class ScanRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    # ------------------------------ scans ------------------------------ #
    def get(self, scan_id: str) -> Scan | None:
        return self.db.get(Scan, scan_id)

    def list(
        self,
        *,
        status: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Scan], int]:
        stmt = select(Scan)
        count_stmt = select(func.count(Scan.id))
        if status:
            stmt = stmt.where(Scan.status == status)
            count_stmt = count_stmt.where(Scan.status == status)
        if search:
            like = f"%{search}%"
            stmt = stmt.where(Scan.target_url.ilike(like) | Scan.label.ilike(like))
            count_stmt = count_stmt.where(Scan.target_url.ilike(like) | Scan.label.ilike(like))
        total = self.db.scalar(count_stmt) or 0
        rows = list(
            self.db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit).offset(offset))
        )
        return rows, int(total)

    def latest(self) -> Scan | None:
        return self.db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(1)).first()

    def phases(self, scan_id: str) -> list[ScanPhase]:
        return list(
            self.db.scalars(
                select(ScanPhase).where(ScanPhase.scan_id == scan_id).order_by(ScanPhase.number)
            )
        )

    # ------------------------------ assets ------------------------------ #
    def assets(self, scan_id: str, kind: str | None = None) -> list[Asset]:
        stmt = select(Asset).where(Asset.scan_id == scan_id)
        if kind:
            stmt = stmt.where(Asset.kind == kind)
        return list(self.db.scalars(stmt.order_by(Asset.kind, Asset.value)))

    def hosts(self, scan_id: str) -> list[Host]:
        return list(self.db.scalars(select(Host).where(Host.scan_id == scan_id).order_by(Host.hostname)))

    def subdomains(self, scan_id: str) -> list[Subdomain]:
        return list(
            self.db.scalars(select(Subdomain).where(Subdomain.scan_id == scan_id).order_by(Subdomain.name))
        )

    def dns(self, scan_id: str) -> list[DnsRecordModel]:
        return list(
            self.db.scalars(
                select(DnsRecordModel).where(DnsRecordModel.scan_id == scan_id).order_by(DnsRecordModel.name)
            )
        )

    def technologies(self, scan_id: str) -> list[Technology]:
        return list(
            self.db.scalars(
                select(Technology).where(Technology.scan_id == scan_id).order_by(Technology.name)
            )
        )

    def endpoints(
        self,
        scan_id: str,
        *,
        search: str | None = None,
        method: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[Endpoint], int]:
        stmt = select(Endpoint).where(Endpoint.scan_id == scan_id)
        count_stmt = select(func.count(Endpoint.id)).where(Endpoint.scan_id == scan_id)
        if search:
            like = f"%{search}%"
            stmt = stmt.where(Endpoint.url.ilike(like))
            count_stmt = count_stmt.where(Endpoint.url.ilike(like))
        if method:
            stmt = stmt.where(Endpoint.method == method.upper())
            count_stmt = count_stmt.where(Endpoint.method == method.upper())
        total = self.db.scalar(count_stmt) or 0
        rows = list(self.db.scalars(stmt.order_by(Endpoint.url).limit(limit).offset(offset)))
        return rows, int(total)

    def js_files(self, scan_id: str) -> list[JsFile]:
        return list(self.db.scalars(select(JsFile).where(JsFile.scan_id == scan_id).order_by(JsFile.url)))

    def api_routes(self, scan_id: str) -> list[ApiRoute]:
        return list(
            self.db.scalars(
                select(ApiRoute).where(ApiRoute.scan_id == scan_id).order_by(ApiRoute.kind, ApiRoute.url)
            )
        )

    def parameters(self, scan_id: str) -> list[Parameter]:
        return list(
            self.db.scalars(select(Parameter).where(Parameter.scan_id == scan_id).order_by(Parameter.name))
        )

    # ----------------------------- findings ---------------------------- #
    def findings(
        self,
        *,
        scan_id: str | None = None,
        severities: Iterable[str] | None = None,
        search: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[Finding], int]:
        stmt = select(Finding)
        count_stmt = select(func.count(Finding.id))
        if scan_id:
            stmt = stmt.where(Finding.scan_id == scan_id)
            count_stmt = count_stmt.where(Finding.scan_id == scan_id)
        if severities:
            sev = [s for s in severities if s]
            if sev:
                stmt = stmt.where(Finding.severity.in_(sev))
                count_stmt = count_stmt.where(Finding.severity.in_(sev))
        if search:
            like = f"%{search}%"
            cond = (
                Finding.title.ilike(like)
                | Finding.description.ilike(like)
                | Finding.affected_url.ilike(like)
                | Finding.category.ilike(like)
            )
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)
        total = self.db.scalar(count_stmt) or 0
        rows = list(
            self.db.scalars(
                stmt.order_by(Finding.severity, Finding.title).limit(limit).offset(offset)
            )
        )
        rows.sort(key=lambda f: SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 9)
        return rows, int(total)

    def severity_counts(self, scan_id: str | None = None) -> dict[str, int]:
        stmt = select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)
        if scan_id:
            stmt = stmt.where(Finding.scan_id == scan_id)
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for severity, count in self.db.execute(stmt):
            counts[severity or "informational"] = int(count)
        return counts

    # ------------------------------ reports ----------------------------- #
    def reports(self, scan_id: str) -> list[Report]:
        return list(
            self.db.scalars(
                select(Report).where(Report.scan_id == scan_id).order_by(Report.created_at.desc())
            )
        )

    def report(self, scan_id: str, report_id: str) -> Report | None:
        report = self.db.get(Report, report_id)
        if report and report.scan_id == scan_id:
            return report
        return None

    # ------------------------------- logs ------------------------------- #
    def logs(self, scan_id: str, limit: int = 200) -> list[ScanLog]:
        rows = list(
            self.db.scalars(
                select(ScanLog)
                .where(ScanLog.scan_id == scan_id)
                .order_by(ScanLog.created_at.desc())
                .limit(limit)
            )
        )
        return list(reversed(rows))

    # ------------------------------ summary ----------------------------- #
    def dashboard_stats(self) -> dict[str, Any]:
        scans, total_scans = self.list(limit=1)
        status_rows = self.db.execute(
            select(Scan.status, func.count(Scan.id)).group_by(Scan.status)
        ).all()
        by_status = {status: int(count) for status, count in status_rows}
        total_assets = self.db.scalar(select(func.count(Asset.id))) or 0
        total_endpoints = self.db.scalar(select(func.count(Endpoint.id))) or 0
        total_findings = self.db.scalar(select(func.count(Finding.id))) or 0
        severity_counts = self.severity_counts()

        recent = list(self.db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(10)))

        per_scan = self.db.execute(
            select(Finding.scan_id, Finding.severity, func.count(Finding.id))
            .group_by(Finding.scan_id, Finding.severity)
        ).all()
        severity_by_scan: dict[str, dict[str, int]] = {}
        scan_targets: dict[str, str] = {}
        for scan_id, severity, count in per_scan:
            severity_by_scan.setdefault(scan_id, {})
            severity_by_scan[scan_id][severity or "informational"] = int(count)
        if severity_by_scan:
            for scan_id, target in self.db.execute(
                select(Scan.id, Scan.target_url).where(Scan.id.in_(list(severity_by_scan.keys())))
            ).all():
                scan_targets[scan_id] = target

        by_category = [
            {"category": category or "other", "count": int(count)}
            for category, count in self.db.execute(
                select(Finding.category, func.count(Finding.id))
                .group_by(Finding.category)
                .order_by(func.count(Finding.id).desc())
                .limit(12)
            ).all()
        ]
        by_phase = [
            {"phase": int(phase or 0), "count": int(count)}
            for phase, count in self.db.execute(
                select(Finding.phase, func.count(Finding.id)).group_by(Finding.phase)
            ).all()
        ]
        assets_by_kind = [
            {"kind": kind, "count": int(count)}
            for kind, count in self.db.execute(
                select(Asset.kind, func.count(Asset.id)).group_by(Asset.kind)
            ).all()
        ]

        return {
            "total_scans": int(total_scans),
            "completed_scans": by_status.get("completed", 0),
            "running_scans": by_status.get("running", 0),
            "failed_scans": by_status.get("failed", 0),
            "partial_scans": by_status.get("partial", 0),
            "pending_scans": by_status.get("pending", 0),
            "cancelled_scans": by_status.get("cancelled", 0),
            "total_assets": int(total_assets),
            "total_endpoints": int(total_endpoints),
            "total_findings": int(total_findings),
            "severity_counts": severity_counts,
            "recent_scans": [s.to_dict() for s in recent],
            "severity_by_scan": [
                {"scan_id": sid, "target_url": scan_targets.get(sid, ""),
                 **{sev: sev_counts.get(sev, 0) for sev in SEVERITY_ORDER}}
                for sid, sev_counts in severity_by_scan.items()
            ][:20],
            "findings_by_category": by_category,
            "findings_by_phase": sorted(by_phase, key=lambda x: x["phase"]),
            "assets_by_kind": assets_by_kind,
            "status_counts": by_status,
        }
