"""Query/serialization helpers shared by the route modules.

Kept free of FastAPI so they can be unit-tested directly.  All functions take a
SQLAlchemy ``Session`` and return plain dictionaries built from the ORM
``to_dict()`` methods (CONTRACTS section 6).
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session, selectinload

from backend.models.models import (
    ApiRoute,
    Asset,
    DnsRecordModel,
    Endpoint,
    Finding,
    Host,
    JsFile,
    Report,
    Scan,
    ScanLog,
    Subdomain,
    Technology,
)
from backend.schemas.common import SEVERITIES

MAX_SEARCH_LENGTH = 200

_FINDING_SEARCH_COLUMNS = (
    Finding.title,
    Finding.description,
    Finding.affected_url,
    Finding.affected_asset,
    Finding.category,
    Finding.detection_method,
)


def clean_search(value: str | None) -> str | None:
    """Normalize a free-text search term; ``None``/empty means 'no filter'."""
    if value is None:
        return None
    term = value.strip()
    if not term:
        return None
    return term[:MAX_SEARCH_LENGTH]


def _like(term: str) -> str:
    # Escape LIKE wildcards so a literal '%' does not turn into a wildcard search.
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #
def scan_query(
    *,
    status: str | None = None,
    search: str | None = None,
    include_phases: bool = True,
) -> Select[tuple[Scan]]:
    stmt: Select[tuple[Scan]] = select(Scan)
    if include_phases:
        stmt = stmt.options(selectinload(Scan.phases))
    if status:
        stmt = stmt.where(Scan.status == status)
    term = clean_search(search)
    if term:
        pattern = _like(term)
        stmt = stmt.where(
            or_(
                Scan.target_url.ilike(pattern, escape="\\"),
                Scan.label.ilike(pattern, escape="\\"),
                Scan.root_domain.ilike(pattern, escape="\\"),
            )
        )
    return stmt


def list_scans(
    db: Session,
    *,
    status: str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    stmt = scan_query(status=status, search=search)
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).all()
    return [_scan_dict(scan) for scan in rows], total


def _scan_dict(scan: Scan, include_phases: bool = True) -> dict[str, Any]:
    return scan.to_dict(include_phases=include_phases)


def get_scan_dict(db: Session, scan_id: str) -> dict[str, Any] | None:
    scan = db.scalars(
        select(Scan).options(selectinload(Scan.phases)).where(Scan.id == scan_id)
    ).first()
    if scan is None:
        return None
    return scan.to_dict(include_phases=True)


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
def findings_query(
    *,
    scan_id: str | None = None,
    severities: Sequence[str] | None = None,
    search: str | None = None,
    category: str | None = None,
    phase: int | None = None,
) -> Select[tuple[Finding]]:
    stmt: Select[tuple[Finding]] = select(Finding).options(selectinload(Finding.evidence))
    if scan_id:
        stmt = stmt.where(Finding.scan_id == scan_id)
    wanted = [sev for sev in (severities or ()) if sev in SEVERITIES]
    if wanted:
        stmt = stmt.where(Finding.severity.in_(wanted))
    if category:
        stmt = stmt.where(Finding.category == category)
    if phase is not None:
        stmt = stmt.where(Finding.phase == phase)
    term = clean_search(search)
    if term:
        pattern = _like(term)
        stmt = stmt.where(
            or_(*[column.ilike(pattern, escape="\\") for column in _FINDING_SEARCH_COLUMNS])
        )
    return stmt


def severity_counts_for(
    db: Session,
    *,
    scan_id: str | None = None,
    search: str | None = None,
    category: str | None = None,
    phase: int | None = None,
) -> dict[str, int]:
    """Counts per severity for the filtered scope, ignoring pagination/severity filters."""
    base = findings_query(scan_id=scan_id, search=search, category=category, phase=phase)
    subquery = base.with_only_columns(Finding.severity).subquery()
    rows = db.execute(
        select(subquery.c.severity, func.count()).group_by(subquery.c.severity)
    ).all()
    counts = {name: 0 for name in SEVERITIES}
    for severity, count in rows:
        if severity in counts:
            counts[severity] = int(count)
    return counts


def list_findings(
    db: Session,
    *,
    scan_id: str | None = None,
    severities: Sequence[str] | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    stmt = findings_query(scan_id=scan_id, severities=severities, search=search)
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = db.scalars(
        order_findings(stmt).limit(limit).offset(offset)
    ).all()
    counts = severity_counts_for(db, scan_id=scan_id, search=search)
    return [finding.to_dict() for finding in rows], total, counts


def order_findings(stmt: Select[tuple[Finding]]) -> Select[tuple[Finding]]:
    """Highest severity first, then newest."""
    severity_rank = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "informational": 4,
    }
    from sqlalchemy import case

    return stmt.order_by(
        case(severity_rank, value=Finding.severity, else_=99),
        Finding.first_discovered_at.desc(),
    )


# --------------------------------------------------------------------------- #
# Assets / endpoints / javascript / logs / reports
# --------------------------------------------------------------------------- #
def assets_payload(db: Session, scan_id: str, *, kind: str | None = None) -> dict[str, Any]:
    asset_stmt = select(Asset).where(Asset.scan_id == scan_id)
    if kind:
        asset_stmt = asset_stmt.where(Asset.kind == kind)
    assets = db.scalars(asset_stmt.order_by(Asset.kind, Asset.value)).all()
    hosts = db.scalars(select(Host).where(Host.scan_id == scan_id).order_by(Host.hostname)).all()
    subdomains = db.scalars(
        select(Subdomain).where(Subdomain.scan_id == scan_id).order_by(Subdomain.name)
    ).all()
    technologies = db.scalars(
        select(Technology).where(Technology.scan_id == scan_id).order_by(Technology.name)
    ).all()
    dns = db.scalars(
        select(DnsRecordModel).where(DnsRecordModel.scan_id == scan_id).order_by(DnsRecordModel.name)
    ).all()

    items = [asset.to_dict() for asset in assets]
    host_items = [host.to_dict() for host in hosts]
    subdomain_items = [subdomain.to_dict() for subdomain in subdomains]
    tech_items = [tech.to_dict() for tech in technologies]
    dns_items = [record.to_dict() for record in dns]
    total = len(items) + len(host_items) + len(subdomain_items) + len(tech_items) + len(dns_items)
    return {
        "items": items,
        "hosts": host_items,
        "subdomains": subdomain_items,
        "technologies": tech_items,
        "dns": dns_items,
        "total": total,
    }


def endpoints_payload(
    db: Session,
    scan_id: str,
    *,
    search: str | None = None,
    method: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    stmt = select(Endpoint).where(Endpoint.scan_id == scan_id)
    if method:
        stmt = stmt.where(Endpoint.method == method.upper())
    term = clean_search(search)
    if term:
        pattern = _like(term)
        stmt = stmt.where(
            or_(
                Endpoint.url.ilike(pattern, escape="\\"),
                Endpoint.path.ilike(pattern, escape="\\"),
                Endpoint.content_type.ilike(pattern, escape="\\"),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = db.scalars(stmt.order_by(Endpoint.path).limit(limit).offset(offset)).all()
    return {"items": [row.to_dict() for row in rows], "total": total}


def javascript_payload(db: Session, scan_id: str) -> dict[str, Any]:
    js_files = db.scalars(
        select(JsFile).where(JsFile.scan_id == scan_id).order_by(JsFile.url)
    ).all()
    api_routes = db.scalars(
        select(ApiRoute).where(ApiRoute.scan_id == scan_id).order_by(ApiRoute.url)
    ).all()
    items = [row.to_dict() for row in js_files]
    routes = [row.to_dict() for row in api_routes]
    return {"items": items, "api_routes": routes, "total": len(items) + len(routes)}


def logs_payload(db: Session, scan_id: str, *, limit: int = 200) -> dict[str, Any]:
    rows = db.scalars(
        select(ScanLog)
        .where(ScanLog.scan_id == scan_id)
        .order_by(ScanLog.created_at.desc())
        .limit(limit)
    ).all()
    items = [row.to_dict() for row in rows]
    items.reverse()  # chronological order, newest N entries
    return {"items": items}


def reports_payload(db: Session, scan_id: str) -> dict[str, Any]:
    rows = db.scalars(
        select(Report).where(Report.scan_id == scan_id).order_by(Report.created_at.desc())
    ).all()
    return {"items": [row.to_dict() for row in rows]}


def counts_by(db: Session, column, *, scan_id: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
    stmt = select(column, func.count().label("count"))
    if scan_id:
        stmt = stmt.where(Finding.scan_id == scan_id)
    stmt = stmt.group_by(column).order_by(func.count().desc()).limit(limit)
    return [
        {(column.key if hasattr(column, "key") else str(column)): key, "count": int(count)}
        for key, count in db.execute(stmt).all()
        if key is not None
    ]


def iter_tuples(rows: Iterable[Iterable[Any]]) -> list[tuple[Any, ...]]:
    """Small helper for tests/CLI reuse."""
    return [tuple(row) for row in rows]


__all__ = [
    "assets_payload",
    "clean_search",
    "counts_by",
    "endpoints_payload",
    "findings_query",
    "get_scan_dict",
    "javascript_payload",
    "list_findings",
    "list_scans",
    "logs_payload",
    "order_findings",
    "reports_payload",
    "scan_query",
    "severity_counts_for",
]
