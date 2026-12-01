"""Asset surface endpoints: ``GET /api/scans/{scan_id}/assets``."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Query

from backend.api.routes import common
from backend.api.routes.deps import DbSession, ScanId, load_scan

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scans", tags=["assets"])


@router.get(
    "/{scan_id}/assets",
    summary="Discovered assets, hosts, subdomains, technologies and DNS records",
)
def scan_assets(
    scan_id: ScanId,
    db: DbSession,
    kind: str | None = Query(
        default=None,
        max_length=48,
        description="Filter generic assets by kind (e.g. admin_panel, object_storage)",
    ),
) -> dict[str, Any]:
    """All discovery output that is not an endpoint or a finding.

    ``total`` counts every returned row across the five collections so the
    dashboard can show one headline number.
    """
    load_scan(db, scan_id)
    return common.assets_payload(db, scan_id, kind=kind)


__all__ = ["router"]
