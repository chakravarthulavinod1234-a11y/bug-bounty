"""Tool integration detection: ``GET /api/tools`` and ``POST /api/tools/refresh``.

Detection prefers ``scanner.integrations.detect_tools`` (written by T1).  If that
package is not importable yet, we fall back to ``shutil.which`` over the configured
paths so the endpoint always tells the truth about what is installed.

Results are upserted into ``tool_integrations`` (one row per tool name) and served
from there, so ``GET /api/tools`` is cheap and consistent with the settings page.
"""

from __future__ import annotations

import logging
import shutil
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.api.routes.deps import DbSession
from backend.models.models import ToolIntegration
from scanner.engine.config import Settings, settings as global_settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/tools", tags=["tools"])

#: Fallback inventory: (tool name, category, Settings attribute holding its path).
FALLBACK_TOOLS: tuple[tuple[str, str, str], ...] = (
    ("subfinder", "subdomain_enumeration", "subfinder_path"),
    ("httpx", "probing", "httpx_path"),
    ("katana", "crawling", "katana_path"),
    ("nmap", "port_scanning", "nmap_path"),
    ("amass", "subdomain_enumeration", "amass_path"),
    ("assetfinder", "subdomain_enumeration", "assetfinder_path"),
    ("findomain", "subdomain_enumeration", "findomain_path"),
    ("hakrawler", "crawling", "hakrawler_path"),
    ("gospider", "crawling", "gospider_path"),
    ("gau", "url_archive", "gau_path"),
    ("waybackurls", "url_archive", "waybackurls_path"),
    ("waymore", "url_archive", "waymore_path"),
)


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #
def detect_inventory(current: Settings) -> list[dict[str, Any]]:
    """Return ``[{name, category, available, path, version, notes}]``."""
    try:
        from scanner.integrations import detect_tools  # local import: optional package
    except ImportError:
        logger.info("scanner.integrations unavailable; using shutil.which fallback")
        return _fallback_inventory(current)

    try:
        raw = detect_tools(current)
    except Exception as exc:  # noqa: BLE001 - never break the settings page
        logger.warning("detect_tools failed (%s); using fallback inventory", exc)
        return _fallback_inventory(current)

    inventory: list[dict[str, Any]] = []
    for entry in raw or []:
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        path = entry.get("path") or ""
        inventory.append(
            {
                "name": name,
                "category": str(entry.get("category") or "scanner"),
                "available": bool(entry.get("available")),
                "path": path or None,
                "version": (str(entry.get("version")) if entry.get("version") else None),
                "notes": (str(entry.get("notes")) if entry.get("notes") else None),
            }
        )
    if not inventory:  # pragma: no cover - integration returned nothing usable
        return _fallback_inventory(current)
    return inventory


def _fallback_inventory(current: Settings) -> list[dict[str, Any]]:
    inventory: list[dict[str, Any]] = []
    for name, category, field in FALLBACK_TOOLS:
        configured = str(getattr(current, field, "") or name)
        resolved = shutil.which(configured) or shutil.which(name)
        inventory.append(
            {
                "name": name,
                "category": category,
                "available": bool(resolved),
                "path": resolved,
                "version": None,
                "notes": (
                    None
                    if resolved
                    else f"{name} not found (settings.{field}={configured!r})"
                ),
            }
        )
    return inventory


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #
def upsert_inventory(db: Session, inventory: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Insert/update one ``tool_integrations`` row per tool and return the rows."""
    now = datetime.now(timezone.utc)
    existing = {
        row.name: row for row in db.scalars(select(ToolIntegration)).all()
    }
    for entry in inventory:
        name = entry["name"][:64]
        row = existing.get(name)
        if row is None:
            row = ToolIntegration(name=name)
            db.add(row)
            existing[name] = row
        row.category = (entry.get("category") or "scanner")[:32]
        row.available = bool(entry.get("available"))
        row.path = (entry.get("path") or None) and str(entry["path"])[:512]
        row.version = (entry.get("version") or None) and str(entry["version"])[:128]
        row.notes = (entry.get("notes") or None) and str(entry["notes"])[:2000]
        row.last_checked = now
    db.commit()
    return integrations_payload(db)


def integrations_payload(db: Session, *, only_configured: bool = False) -> list[dict[str, Any]]:
    """Stored integrations, ordered by category then availability."""
    rows = db.scalars(select(ToolIntegration).order_by(ToolIntegration.category, ToolIntegration.name)).all()
    if only_configured:
        rows = [row for row in rows if row.available]
    return [row.to_dict() for row in rows]


def _refresh_sync(db: Session, current: Settings) -> list[dict[str, Any]]:
    return upsert_inventory(db, detect_inventory(current))


def ensure_integrations(db: Session, current: Settings | None = None) -> list[dict[str, Any]]:
    """Detect once if the table is empty, otherwise serve what is stored."""
    rows = integrations_payload(db)
    if rows:
        return rows
    return _refresh_sync(db, current or global_settings)


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@router.get("", summary="Detected external tool integrations")
async def list_tools(db: DbSession) -> dict[str, Any]:
    integrations = await run_in_threadpool(ensure_integrations, db)
    return {"integrations": integrations}


@router.post("/refresh", summary="Re-detect external tools")
async def refresh_tools(db: DbSession) -> dict[str, Any]:
    integrations = await run_in_threadpool(_refresh_sync, db, global_settings)
    return {"integrations": integrations}


__all__ = [
    "FALLBACK_TOOLS",
    "detect_inventory",
    "ensure_integrations",
    "integrations_payload",
    "router",
    "upsert_inventory",
]
