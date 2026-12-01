#!/usr/bin/env python3
"""Create (or reset) the Nexus database schema.

Usage
-----
    python scripts/setup_database.py                # create tables, keep data
    python scripts/setup_database.py --reset        # drop everything, recreate
    python scripts/setup_database.py --reset --yes  # no confirmation prompt
    python scripts/setup_database.py --url postgresql+psycopg2://user:pw@host/db

The schema is created from the SQLAlchemy metadata in
``backend/models/models.py`` and the additive "light migrations" in
``backend/database/session.py`` are applied afterwards, so this script is safe to
run repeatedly against an existing database (and against one created by an older
Nexus version).

Environment
-----------
``NEXUS_DATABASE_URL`` is honoured when ``--url`` is not given.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _redact(url: str) -> str:
    """Hide credentials in a database URL (``user:pw@host`` -> ``user:***@host``)."""
    if "://" not in url or "@" not in url:
        return url
    scheme, rest = url.split("://", 1)
    credentials, hostpart = rest.split("@", 1)
    user = credentials.split(":", 1)[0]
    return f"{scheme}://{user}:***@{hostpart}" if user else f"{scheme}://***@{hostpart}"


def _describe_target(url: str) -> str:
    if url.startswith("sqlite"):
        raw = url.split("///", 1)[-1]
        path = Path(raw)
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        return f"SQLite file: {path}"
    return f"Server database: {_redact(url)}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="setup_database.py",
        description="Create or reset the Nexus Security Scanner database schema.",
    )
    parser.add_argument(
        "--url",
        default=None,
        help="SQLAlchemy database URL (default: $NEXUS_DATABASE_URL or SQLite in storage/database).",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Drop every existing table before recreating the schema.",
    )
    parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Do not ask for confirmation when using --reset.",
    )
    args = parser.parse_args(argv)

    # Imported after the sys.path fix above so `python scripts/x.py` works from
    # any working directory.
    from sqlalchemy import inspect

    from backend.database.session import get_engine, init_db, reset_engine
    from scanner.engine.config import settings

    url = args.url or settings.database_url
    if args.url:
        # Make the override authoritative for every later import too.
        import os

        os.environ["NEXUS_DATABASE_URL"] = args.url
        settings.database_url = args.url
        reset_engine()

    print("=" * 72)
    print("Nexus Security Scanner — database setup")
    print("=" * 72)
    print(f"Database URL : {_redact(url)}")
    print(f"Target       : {_describe_target(url)}")
    print()

    if args.reset:
        engine = get_engine(url)
        existing = inspect(engine).get_table_names()
        if existing and not args.yes:
            print(f"About to DROP {len(existing)} table(s): {', '.join(sorted(existing))}")
            answer = input("Type 'yes' to continue: ").strip().lower()
            if answer not in {"yes", "y"}:
                print("Aborted — nothing was changed.")
                return 1
        from backend.models.models import Base

        Base.metadata.drop_all(engine)
        print(f"Dropped {len(existing)} table(s).")
        engine.dispose()
        reset_engine()

    engine = init_db(url)

    tables = sorted(inspect(engine).get_table_names())
    print(f"Schema ready — {len(tables)} table(s):")
    for name in tables:
        print(f"  - {name}")

    if url.startswith("sqlite"):
        db_path = Path(url.split("///", 1)[-1])
        if not db_path.is_absolute():
            db_path = (Path.cwd() / db_path).resolve()
        if db_path.exists():
            print(f"\nDatabase file: {db_path} ({db_path.stat().st_size:,} bytes)")
    print("\nDone. Start the server with:  bash scripts/start_linux.sh")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
