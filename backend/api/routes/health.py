"""``GET /api/health`` and ``GET /api/phases``."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Response, status
from sqlalchemy import text

from backend.api.routes.deps import DbSession
from scanner.engine.config import APP_VERSION
from scanner.engine.registry import phase_metadata

logger = logging.getLogger(__name__)

router = APIRouter(tags=["system"])


@router.get("/health", summary="Service and database health")
def health(db: DbSession, response: Response) -> dict[str, Any]:
    """Return ``{"status","version","database"}``.

    ``database`` is ``ok`` only after a real ``SELECT 1`` succeeds, so this doubles
    as a readiness probe.  A broken database answers 503 with ``status=degraded``
    instead of raising, which keeps the dashboard usable for diagnosis.
    """
    database = "ok"
    try:
        result = db.execute(text("SELECT 1")).scalar_one()
        if int(result) != 1:  # pragma: no cover - defensive
            database = f"unexpected:{result}"
    except Exception as exc:  # noqa: BLE001 - health must never raise
        logger.warning("health: database check failed: %s", exc)
        database = "error"
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    payload: dict[str, Any] = {
        "status": "ok" if database == "ok" else "degraded",
        "version": APP_VERSION,
        "database": database,
    }
    if database != "ok":
        payload["detail"] = "database unreachable"
    return payload


@router.get("/phases", summary="Phase metadata (order, keys, descriptions)")
def phases() -> dict[str, list[dict[str, Any]]]:
    """The canonical phase list used by the dashboard's scan detail view."""
    return {"phases": phase_metadata()}
