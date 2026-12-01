"""``GET/PUT /api/settings`` - runtime settings plus tool integrations.

``PUT`` does two things, in this order, inside one DB transaction boundary:

1. applies the partial dict to the process-wide ``settings`` singleton
   (``scanner.engine.config.settings``) so the next scan picks it up immediately,
2. persists the *effective, coerced* values into ``scan_settings`` (key ``global``)
   so a restart restores them.

``database_url`` is deliberately not written to the settings row: changing it at
runtime would need an engine rebind that belongs to the operator, not a form.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.api.routes.deps import DbSession
from backend.api.routes.tools import ensure_integrations
from backend.models.models import ScanSetting
from backend.schemas.settings import SettingsUpdate
from scanner.engine.config import Settings, settings as global_settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/settings", tags=["settings"])

GLOBAL_SETTINGS_KEY = "global"

#: Placeholder the serializer puts in place of a secret; sending it back is a no-op.
REDACTED_SECRET = "***set***"


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #
def load_persisted_settings(db: Session) -> dict[str, Any]:
    """Return the stored global settings dict (``{}`` when nothing is stored)."""
    row = db.scalars(select(ScanSetting).where(ScanSetting.key == GLOBAL_SETTINGS_KEY)).first()
    if row is None:
        return {}
    value = row.value or {}
    return dict(value) if isinstance(value, dict) else {}


def save_persisted_settings(db: Session, values: dict[str, Any]) -> dict[str, Any]:
    """Merge ``values`` into the ``scan_settings`` global row and return the result."""
    current = load_persisted_settings(db)
    merged = {**current, **values}
    row = db.scalars(select(ScanSetting).where(ScanSetting.key == GLOBAL_SETTINGS_KEY)).first()
    if row is None:
        db.add(ScanSetting(key=GLOBAL_SETTINGS_KEY, value=json.loads(json.dumps(merged))))
    else:
        row.value = json.loads(json.dumps(merged))
    db.commit()
    return merged


def apply_persisted_settings(db: Session, target: Settings | None = None) -> dict[str, Any]:
    """Load the stored settings and apply them to ``target`` (startup path)."""
    stored = load_persisted_settings(db)
    if not stored:
        return {}
    effective = target or global_settings
    try:
        effective.apply(stored)
    except Exception as exc:  # noqa: BLE001 - a bad row must not stop startup
        logger.warning("could not apply persisted settings: %s", exc, exc_info=True)
        return stored
    logger.info("applied %d persisted setting(s)", len(stored))
    return stored


# --------------------------------------------------------------------------- #
# Serialization
# --------------------------------------------------------------------------- #
def settings_payload(current: Settings | None = None) -> dict[str, Any]:
    return (current or global_settings).to_dict(redact=True)


def _apply_and_persist(db: Session, changes: dict[str, Any]) -> dict[str, Any]:
    writable = {k: v for k, v in changes.items() if k != "database_url"}
    # The GET response redacts the token to "***set***"; echoing that back must not
    # overwrite the real value with the placeholder.
    if writable.get("github_token") == REDACTED_SECRET:
        writable.pop("github_token")
    if not writable:
        return settings_payload(global_settings)
    global_settings.apply(writable)
    # Persist the coerced values actually stored on the singleton.
    persisted = {
        key: getattr(global_settings, key)
        for key in writable
        if hasattr(global_settings, key)
    }
    save_persisted_settings(db, persisted)
    return settings_payload(global_settings)


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@router.get("", summary="Current settings and detected integrations")
async def get_settings(db: DbSession) -> dict[str, Any]:
    integrations = await run_in_threadpool(ensure_integrations, db)
    return {"settings": settings_payload(), "integrations": integrations}


@router.put("", summary="Update settings (partial) and persist them")
async def update_settings(payload: SettingsUpdate, db: DbSession) -> dict[str, Any]:
    changes = payload.changes()
    unknown = payload.unknown_keys()
    if unknown:
        logger.info("ignoring unknown setting keys: %s", ", ".join(unknown))
    if not changes:
        return {"settings": settings_payload(), "applied": {}}

    result = await run_in_threadpool(_apply_and_persist, db, changes)
    return {"settings": result, "applied": sorted(changes)}


__all__ = [
    "GLOBAL_SETTINGS_KEY",
    "apply_persisted_settings",
    "load_persisted_settings",
    "router",
    "save_persisted_settings",
    "settings_payload",
]
