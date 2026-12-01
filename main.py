#!/usr/bin/env python3
"""Nexus Security Scanner - development/production entrypoint.

Usage::

    python main.py                          # 0.0.0.0:8000, dashboard on /
    python main.py --port 8000 --reload     # dev server with auto-reload
    python main.py --host 127.0.0.1 --port 9000 --log-level DEBUG

``--reload`` needs an import string rather than an app object, so the factory
``backend.api.app:create_app`` is passed to uvicorn with ``factory=True``; the
non-reload path builds the app once in-process so startup errors surface here with
a readable message instead of inside the uvicorn worker.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

# Make ``python /path/to/main.py`` work from any working directory.
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="nexus",
        description="Nexus Security Scanner - authorized attack-surface and disclosure scanner.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--host", default=None, help="Bind address (default: NEXUS_HOST or 0.0.0.0)")
    parser.add_argument(
        "--port", type=int, default=None, help="TCP port (default: NEXUS_PORT or 8000)"
    )
    parser.add_argument(
        "--reload", action="store_true", help="Auto-reload on code changes (development only)"
    )
    parser.add_argument(
        "--log-level",
        default=None,
        choices=["critical", "error", "warning", "info", "debug", "trace"],
        help="Log verbosity (default: NEXUS_LOG_LEVEL or info)",
    )
    parser.add_argument(
        "--no-frontend",
        action="store_true",
        help="Do not serve the built dashboard; expose the API only",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    import uvicorn

    from backend.api.app import create_app
    from backend.core.logging_config import setup_logging
    from backend.database.session import init_db
    from scanner.engine.config import APP_NAME, APP_VERSION, FRONTEND_DIST, settings

    args = parse_args(argv)

    host = args.host or settings.host
    port = int(args.port or settings.port)
    log_level = (args.log_level or settings.log_level or "info").lower()

    logger = setup_logging(log_level)
    os.environ.setdefault("NEXUS_LOG_LEVEL", log_level.upper())

    try:
        init_db()
    except Exception as exc:  # noqa: BLE001 - a clear message beats a traceback wall
        logger.error("database initialisation failed: %s", exc)
        logger.error("check NEXUS_DATABASE_URL (currently %s)", settings.to_dict()["database_url"])
        return 1

    base = f"http://{'127.0.0.1' if host in {'0.0.0.0', '::'} else host}:{port}"
    dashboard = FRONTEND_DIST / "index.html"
    logger.info("=" * 68)
    logger.info("%s v%s", APP_NAME, APP_VERSION)
    logger.info("API      : %s/api", base)
    logger.info("Docs     : %s/docs", base)
    logger.info(
        "Dashboard: %s",
        base if dashboard.is_file() else f"not built (run npm run build in dashboard/frontend)",
    )
    logger.info("Database : %s", settings.to_dict()["database_url"])
    logger.info("=" * 68)

    serve_frontend = not args.no_frontend
    if args.reload:
        # uvicorn needs an import string to re-import the factory on each change.
        os.environ["NEXUS_SERVE_FRONTEND"] = "1" if serve_frontend else "0"
        uvicorn.run(
            "backend.api.app:create_app",
            factory=True,
            host=host,
            port=port,
            reload=True,
            reload_dirs=[str(ROOT)],
            log_level=log_level,
        )
        return 0

    app = create_app(serve_frontend=serve_frontend)
    uvicorn.run(app, host=host, port=port, log_level=log_level, access_log=False)
    return 0


if __name__ == "__main__":  # pragma: no cover - process entrypoint
    raise SystemExit(main())
