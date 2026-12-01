"""Report generation and download endpoints.

``reporting.generators.ReportGenerator`` is written by another engineer (CONTRACTS
section 9).  It is imported **lazily inside the route** so a broken or missing
reporting package degrades to ``503 {"detail": "report generator unavailable"}``
instead of breaking the whole API at import time.

Generation runs in the threadpool: it writes files and touches the DB, so it must
not block the event loop.
"""

from __future__ import annotations

import logging
import mimetypes
import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query, status
from fastapi.responses import FileResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.api.exceptions import (
    BadRequestError,
    ReportNotFound,
    ServiceUnavailableError,
)
from backend.api.routes import common
from backend.api.routes.deps import DbSession, ScanId, load_scan
from backend.models.models import Report
from backend.schemas.scans import ReportCreateRequest
from scanner.engine.config import REPORT_DIR

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scans", tags=["reports"])

FORMATS = ("html", "pdf", "json", "csv")

_MEDIA_TYPES = {
    "html": "text/html",
    "pdf": "application/pdf",
    "json": "application/json",
    "csv": "text/csv",
}


# --------------------------------------------------------------------------- #
# Generator plumbing
# --------------------------------------------------------------------------- #
def _generator_class():
    """Import the reporting generator, raising 503 when it is unavailable."""
    try:
        from reporting.generators import ReportGenerator  # local import by design
    except ImportError as exc:
        logger.info("report generator unavailable: %s", exc)
        raise ServiceUnavailableError("report generator unavailable") from exc
    except Exception as exc:  # noqa: BLE001 - a broken package is also unavailable
        logger.warning("report generator import failed: %s", exc, exc_info=True)
        raise ServiceUnavailableError("report generator unavailable") from exc
    if ReportGenerator is None:  # pragma: no cover - defensive
        raise ServiceUnavailableError("report generator unavailable")
    return ReportGenerator


def _generate_report(db: Session, scan_id: str, fmt: str) -> Report:
    """Generate a report and return the persisted ``Report`` row."""
    generator_class = _generator_class()
    try:
        generator = generator_class(db)
        report = generator.generate(scan_id, fmt)
    except ServiceUnavailableError:
        raise
    except Exception as exc:  # noqa: BLE001 - surface generator bugs as 500 with detail
        logger.exception("report generation failed for %s (%s)", scan_id, fmt)
        raise BadRequestError(
            f"report generation failed: {type(exc).__name__}: {exc}",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        ) from exc

    if report is None:  # pragma: no cover - generator contract violation
        raise BadRequestError(
            "report generator returned no report",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
    db.commit()
    return report


def _report_path(report: Report) -> Path:
    """Resolve the on-disk path of a report row."""
    raw = (report.path or "").strip()
    candidates: list[Path] = []
    if raw:
        candidates.append(Path(raw))
        if not os.path.isabs(raw):
            candidates.append(REPORT_DIR / raw)
    if report.filename:
        candidates.append(REPORT_DIR / report.filename)
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate.resolve()
        except OSError:  # pragma: no cover - permission problems
            continue
    raise ReportNotFound(report.id)


def _file_response(path: Path, filename: str, fmt: str) -> FileResponse:
    media_type = _MEDIA_TYPES.get(fmt) or mimetypes.guess_type(filename)[0] or "application/octet-stream"
    return FileResponse(
        path,
        media_type=media_type,
        filename=filename,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _export_sync(db: Session, scan_id: str, fmt: str) -> tuple[Path, str]:
    report = _generate_report(db, scan_id, fmt)
    path = _report_path(report)
    return path, report.filename or f"nexus-{scan_id[:8]}.{fmt}"


def _report_or_404(db: Session, scan_id: str, report_id: str) -> Report:
    report = db.get(Report, report_id)
    if report is None or report.scan_id != scan_id:
        raise ReportNotFound(report_id)
    return report


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@router.get("/{scan_id}/reports", summary="List generated reports for a scan")
def list_reports(scan_id: ScanId, db: DbSession) -> dict[str, Any]:
    load_scan(db, scan_id)
    return common.reports_payload(db, scan_id)


@router.post(
    "/{scan_id}/reports",
    status_code=status.HTTP_201_CREATED,
    summary="Generate a report (html/pdf/json/csv)",
)
async def create_report(
    scan_id: ScanId, payload: ReportCreateRequest, db: DbSession
) -> dict[str, Any]:
    load_scan(db, scan_id)
    report = await run_in_threadpool(_generate_report, db, scan_id, payload.format)
    fresh = await run_in_threadpool(_report_dict, db, report.id)
    return fresh or report.to_dict()


@router.get(
    "/{scan_id}/reports/{report_id}/download",
    summary="Download a generated report",
    response_class=FileResponse,
)
def download_report(scan_id: ScanId, report_id: str, db: DbSession) -> Response:
    load_scan(db, scan_id)
    report = _report_or_404(db, scan_id, report_id)
    path = _report_path(report)
    filename = report.filename or path.name
    return _file_response(path, filename, report.format)


@router.get(
    "/{scan_id}/export/{format}",
    summary="Generate and stream a report in one call",
    response_class=FileResponse,
)
async def export_scan(
    scan_id: ScanId,
    format: str,  # noqa: A002 - the path parameter name is fixed by CONTRACTS section 6
    db: DbSession,
    download: bool = Query(default=True, description="Send as attachment"),
) -> Response:
    load_scan(db, scan_id)
    fmt = (format or "").strip().lower()
    if fmt not in FORMATS:
        raise BadRequestError(f"unsupported format {fmt!r}; expected one of {', '.join(FORMATS)}")
    path, filename = await run_in_threadpool(_export_sync, db, scan_id, fmt)
    response = _file_response(path, filename, fmt)
    if not download:
        response.headers["Content-Disposition"] = f'inline; filename="{filename}"'
    return response


def _report_dict(db: Session, report_id: str) -> dict[str, Any] | None:
    db.expire_all()
    row = db.scalars(select(Report).where(Report.id == report_id)).first()
    return row.to_dict() if row is not None else None


__all__ = ["FORMATS", "router"]
