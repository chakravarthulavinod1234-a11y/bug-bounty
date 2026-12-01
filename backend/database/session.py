"""Database engine/session management plus schema bootstrap and lightweight migrations."""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from backend.models.models import Base
from scanner.engine.config import settings

logger = logging.getLogger(__name__)

_engine: Engine | None = None
_SessionLocal: sessionmaker | None = None


def _build_engine(url: str) -> Engine:
    kwargs: dict = {"future": True, "pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    else:
        kwargs.update({"pool_size": 10, "max_overflow": 20})
    eng = create_engine(url, **kwargs)

    if url.startswith("sqlite"):

        @event.listens_for(eng, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - driver hook
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.close()

    return eng


def get_engine(url: str | None = None) -> Engine:
    global _engine, _SessionLocal
    target = url or settings.database_url
    if _engine is None or str(_engine.url) != _normalize(target):
        _engine = _build_engine(target)
        _SessionLocal = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False, future=True)
    return _engine


def _normalize(url: str) -> str:
    return url


def get_session_factory() -> sessionmaker:
    if _SessionLocal is None:
        get_engine()
    assert _SessionLocal is not None
    return _SessionLocal


def session_scope() -> Iterator[Session]:
    factory = get_session_factory()
    db = factory()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


@contextmanager
def db_session() -> Iterator[Session]:
    gen = session_scope()
    yield from gen


def get_db() -> Iterator[Session]:
    """FastAPI dependency."""
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    finally:
        db.close()


# Columns added after v1.0 that may be missing in an older SQLite file.
_EXPECTED_COLUMNS: dict[str, dict[str, str]] = {
    "scans": {
        "label": "VARCHAR(255) DEFAULT ''",
        "summary": "JSON",
        "progress": "INTEGER DEFAULT 0",
        "current_phase": "INTEGER",
        "duration_seconds": "FLOAT",
        "scope": "JSON",
    },
    "findings": {"tags": "JSON", "phase_key": "VARCHAR(64) DEFAULT ''"},
    "scan_phases": {"findings_count": "INTEGER DEFAULT 0", "duration_seconds": "FLOAT"},
}


def init_db(url: str | None = None, create: bool = True) -> Engine:
    """Create tables and apply additive migrations (safe on existing databases)."""
    eng = get_engine(url)
    if create:
        Base.metadata.create_all(eng)
    _apply_additive_migrations(eng)
    return eng


def _apply_additive_migrations(eng: Engine) -> None:
    inspector = inspect(eng)
    existing_tables = set(inspector.get_table_names())
    for table, columns in _EXPECTED_COLUMNS.items():
        if table not in existing_tables:
            continue
        actual = {c["name"] for c in inspector.get_columns(table)}
        missing = {name: ddl for name, ddl in columns.items() if name not in actual}
        if not missing:
            continue
        with eng.begin() as conn:
            for name, ddl in missing.items():
                try:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
                    logger.info("migration: added %s.%s", table, name)
                except Exception as exc:  # pragma: no cover
                    logger.warning("migration failed for %s.%s: %s", table, name, exc)


def reset_engine() -> None:
    """Used by tests when the database URL changes."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None
