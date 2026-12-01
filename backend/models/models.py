"""SQLAlchemy ORM models (SQLite default, PostgreSQL optional)."""

from __future__ import annotations

import datetime as dt
import json
import uuid
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _uuid() -> str:
    return str(uuid.uuid4())


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Base(DeclarativeBase):
    pass


class JsonMixin:
    def get_json(self, column: str, default: Any = None) -> Any:
        raw = getattr(self, column, None)
        if raw is None:
            return default
        if isinstance(raw, (dict, list)):
            return raw
        try:
            return json.loads(raw)
        except Exception:
            return default


class Scan(Base, JsonMixin):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    root_domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    label: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    # pending | running | completed | partial | failed | cancelled
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    scope: Mapped[dict] = mapped_column(JSON, default=dict)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    current_phase: Mapped[int | None] = mapped_column(Integer, nullable=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)  # 0-100
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    phases: Mapped[list["ScanPhase"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="ScanPhase.number"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    logs: Mapped[list["ScanLog"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    reports: Mapped[list["Report"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )

    def to_dict(self, include_phases: bool = False) -> dict[str, Any]:
        data = {
            "id": self.id,
            "target_url": self.target_url,
            "root_domain": self.root_domain,
            "label": self.label,
            "status": self.status,
            "authorization_confirmed": self.authorization_confirmed,
            "config": self.config or {},
            "scope": self.scope or {},
            "summary": self.summary or {},
            "current_phase": self.current_phase,
            "progress": self.progress or 0,
            "created_at": _iso(self.created_at),
            "started_at": _iso(self.started_at),
            "finished_at": _iso(self.finished_at),
            "duration_seconds": self.duration_seconds,
            "error": self.error,
        }
        if include_phases:
            data["phases"] = [p.to_dict() for p in self.phases]
        return data


class ScanPhase(Base, JsonMixin):
    __tablename__ = "scan_phases"
    __table_args__ = (UniqueConstraint("scan_id", "number", name="uq_scan_phase"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    key: Mapped[str] = mapped_column(String(64), default="")
    name: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(32), default="pending")
    message: Mapped[str] = mapped_column(Text, default="")
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    limitations: Mapped[list] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    requests_made: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="phases")

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "key": self.key,
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "stats": self.stats or {},
            "limitations": self.limitations or [],
            "error": self.error,
            "requests_made": self.requests_made,
            "findings_count": self.findings_count,
            "started_at": _iso(self.started_at),
            "finished_at": _iso(self.finished_at),
            "duration_seconds": self.duration_seconds,
        }


class Asset(Base, JsonMixin):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("scan_id", "kind", "value", name="uq_asset"),
        Index("ix_asset_scan_kind", "scan_id", "kind"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(48), default="other")
    value: Mapped[str] = mapped_column(String(2048), default="")
    source: Mapped[str] = mapped_column(String(255), default="")
    url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "value": self.value,
            "source": self.source,
            "url": self.url,
            "meta": self.meta or {},
        }


class Subdomain(Base):
    __tablename__ = "subdomains"
    __table_args__ = (UniqueConstraint("scan_id", "name", name="uq_subdomain"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    source: Mapped[str] = mapped_column(String(255), default="")
    resolved: Mapped[bool] = mapped_column(Boolean, default=False)
    ips: Mapped[list] = mapped_column(JSON, default=list)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "source": self.source,
            "resolved": self.resolved,
            "ips": self.ips or [],
            "in_scope": self.in_scope,
        }


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (UniqueConstraint("scan_id", "hostname", name="uq_host"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scheme: Mapped[str] = mapped_column(String(12), default="https")
    url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    server: Mapped[str | None] = mapped_column(String(255), nullable=True)
    technologies: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(255), default="")
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "hostname": self.hostname,
            "ip": self.ip,
            "port": self.port,
            "scheme": self.scheme,
            "url": self.url,
            "status_code": self.status_code,
            "title": self.title,
            "server": self.server,
            "technologies": self.technologies or [],
            "source": self.source,
            "in_scope": self.in_scope,
        }


class DnsRecordModel(Base):
    __tablename__ = "dns_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    rtype: Mapped[str] = mapped_column(String(16), default="A")
    value: Mapped[str] = mapped_column(String(1024), default="")
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="dns")

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "type": self.rtype, "value": self.value, "ttl": self.ttl, "source": self.source}


class Technology(Base):
    __tablename__ = "technologies"
    __table_args__ = (UniqueConstraint("scan_id", "name", "hostname", name="uq_tech"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128), default="")
    category: Mapped[str] = mapped_column(String(64), default="other")
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.7)
    source: Mapped[str] = mapped_column(String(64), default="fingerprint")
    meta: Mapped[dict] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "version": self.version,
            "hostname": self.hostname,
            "confidence": self.confidence,
            "source": self.source,
        }


class Endpoint(Base, JsonMixin):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("scan_id", "url_hash", name="uq_endpoint"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(4096), default="")
    url_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    method: Mapped[str] = mapped_column(String(12), default="GET")
    path: Mapped[str] = mapped_column(String(2048), default="/")
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(255), nullable=True)
    params: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(255), default="")
    requires_auth: Mapped[bool] = mapped_column(Boolean, default=False)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "url": self.url,
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "params": self.params or [],
            "source": self.source,
            "requires_auth": self.requires_auth,
        }


class Parameter(Base):
    __tablename__ = "parameters"
    __table_args__ = (UniqueConstraint("scan_id", "name", "location", "endpoint_url", name="uq_param"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    location: Mapped[str] = mapped_column(String(32), default="query")
    endpoint_url: Mapped[str | None] = mapped_column(String(4096), nullable=True)
    sample: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source: Mapped[str] = mapped_column(String(128), default="")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "location": self.location,
            "endpoint_url": self.endpoint_url,
            "sample": self.sample,
            "source": self.source,
        }


class JsFile(Base):
    __tablename__ = "js_files"
    __table_args__ = (UniqueConstraint("scan_id", "url_hash", name="uq_jsfile"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(4096), default="")
    url_hash: Mapped[str] = mapped_column(String(64), default="")
    size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(String(128), default="")
    meta: Mapped[dict] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "url": self.url, "size": self.size, "sha256": self.sha256, "source": self.source}


class ApiRoute(Base):
    __tablename__ = "api_routes"
    __table_args__ = (UniqueConstraint("scan_id", "method", "url", "kind", name="uq_apiroute"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(4096), default="")
    method: Mapped[str] = mapped_column(String(12), default="GET")
    kind: Mapped[str] = mapped_column(String(24), default="rest")
    source: Mapped[str] = mapped_column(String(128), default="")
    meta: Mapped[dict] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "url": self.url, "method": self.method, "kind": self.kind, "source": self.source}


class Finding(Base, JsonMixin):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "fingerprint", name="uq_finding"),
        Index("ix_finding_scan_sev", "scan_id", "severity"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), default="")
    title: Mapped[str] = mapped_column(String(512), default="")
    category: Mapped[str] = mapped_column(String(128), default="other", index=True)
    severity: Mapped[str] = mapped_column(String(16), default="informational", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.6)
    description: Mapped[str] = mapped_column(Text, default="")
    affected_url: Mapped[str] = mapped_column(String(4096), default="")
    affected_asset: Mapped[str] = mapped_column(String(2048), default="")
    phase: Mapped[int] = mapped_column(Integer, default=0)
    phase_key: Mapped[str] = mapped_column(String(64), default="")
    detection_method: Mapped[str] = mapped_column(String(255), default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    attack_scenario: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    validation_status: Mapped[str] = mapped_column(String(32), default="needs_manual_verification")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cwe: Mapped[list] = mapped_column(JSON, default=list)
    cve: Mapped[list] = mapped_column(JSON, default=list)
    tags: Mapped[list] = mapped_column(JSON, default=list)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    first_discovered_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )

    def to_dict(self, include_evidence: bool = True) -> dict[str, Any]:
        data = {
            "id": self.id,
            "scan_id": self.scan_id,
            "fingerprint": self.fingerprint,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "confidence_pct": int(round((self.confidence or 0) * 100)),
            "description": self.description,
            "affected_url": self.affected_url,
            "affected_asset": self.affected_asset,
            "phase": self.phase,
            "phase_key": self.phase_key,
            "detection_method": self.detection_method,
            "impact": self.impact,
            "attack_scenario": self.attack_scenario,
            "remediation": self.remediation,
            "validation_status": self.validation_status,
            "cvss_score": self.cvss_score,
            "cwe": self.cwe or [],
            "cve": self.cve or [],
            "tags": self.tags or [],
            "meta": self.meta or {},
            "first_discovered_at": _iso(self.first_discovered_at),
            "last_verified_at": _iso(self.last_verified_at),
        }
        if include_evidence:
            data["evidence"] = [e.to_dict() for e in self.evidence]
        return data


class Evidence(Base, JsonMixin):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(32), default="other")
    request: Mapped[str | None] = mapped_column(Text, nullable=True)
    response: Mapped[str | None] = mapped_column(Text, nullable=True)
    path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="evidence")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "request": self.request,
            "response": self.response,
            "path": self.path,
            "meta": self.meta or {},
        }


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(16), default="html")
    filename: Mapped[str] = mapped_column(String(255), default="")
    path: Mapped[str] = mapped_column(String(1024), default="")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan: Mapped[Scan] = relationship(back_populates="reports")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "format": self.format,
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "created_at": _iso(self.created_at),
            "download_url": f"/api/scans/{self.scan_id}/reports/{self.id}/download",
        }


class ScanSetting(Base):
    __tablename__ = "scan_settings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    key: Mapped[str] = mapped_column(String(128), unique=True, default="")
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ToolIntegration(Base):
    __tablename__ = "tool_integrations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(64), unique=True, default="")
    category: Mapped[str] = mapped_column(String(32), default="scanner")
    available: Mapped[bool] = mapped_column(Boolean, default=False)
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_checked: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "available": self.available,
            "path": self.path,
            "version": self.version,
            "last_checked": _iso(self.last_checked),
            "notes": self.notes,
        }


class ScanLog(Base):
    __tablename__ = "scan_logs"
    __table_args__ = (Index("ix_log_scan_created", "scan_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    level: Mapped[str] = mapped_column(String(16), default="info")
    phase_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan: Mapped[Scan] = relationship(back_populates="logs")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "level": self.level,
            "phase_key": self.phase_key,
            "message": self.message,
            "created_at": _iso(self.created_at),
        }


def _iso(value: dt.datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.isoformat()
