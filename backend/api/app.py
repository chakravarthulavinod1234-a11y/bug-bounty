"""FastAPI application factory.

Assembles:

* lifespan (DB init, persisted settings, task-queue creation, graceful shutdown),
* CORS (all origins - local tool),
* request-id/timing middleware and the JSON error handlers,
* every ``/api`` router from :mod:`backend.api.routes`,
* the WebSocket router,
* the built SPA at ``/`` when ``dashboard/frontend/dist/index.html`` exists,
* a JSON index at ``/`` when the frontend has not been built yet.

Route order matters: API and WS routes are registered before the SPA catch-all so
``/api/...`` and ``/ws/...`` can never be shadowed.
"""

from __future__ import annotations

import contextlib
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from backend.api.middleware.errors import install_exception_handlers
from backend.api.middleware.request_context import RequestContextMiddleware
from backend.api.routes import ROUTER_MODULES
from backend.api.static import SPAStaticFiles
from backend.api.websocket import routes as websocket_routes
from backend.core.scan_manager import scan_manager
from backend.core.task_queue import ScanTaskQueue
from backend.database.session import get_session_factory, init_db
from scanner.engine.config import APP_NAME, APP_VERSION, FRONTEND_DIST, settings

logger = logging.getLogger(__name__)

API_PREFIX = "/api"
WS_PREFIX = "/ws"
#: Where the interactive docs live (kept in one place for the index payload).
API_DOCS_URL = "/docs"
#: Default in-process scan concurrency, overridable through ``NEXUS_QUEUE_CONCURRENCY``.
DEFAULT_QUEUE_CONCURRENCY = 2


def _sync_database_url() -> None:
    """Honour ``NEXUS_DATABASE_URL`` at startup (tests, containers, CLI overrides).

    ``Settings`` is built at import time, so an operator (or the test suite) that
    exports the variable *after* import would otherwise keep scanning the default
    database.  Syncing here makes the environment authoritative at boot.
    """
    env_url = (os.environ.get("NEXUS_DATABASE_URL") or "").strip()
    if env_url and env_url != settings.database_url:
        logger.info("database URL overridden by NEXUS_DATABASE_URL")
        settings.database_url = env_url


def _load_persisted_settings() -> None:
    """Apply the settings stored in ``scan_settings`` (key ``global``)."""
    from backend.api.routes.settings import apply_persisted_settings

    db = get_session_factory()()
    try:
        apply_persisted_settings(db, settings)
    except Exception:  # noqa: BLE001 - startup must not fail on a bad settings row
        logger.warning("could not load persisted settings", exc_info=True)
    finally:
        db.close()


def _queue_concurrency() -> int:
    import os

    try:
        return max(1, int(os.getenv("NEXUS_QUEUE_CONCURRENCY", DEFAULT_QUEUE_CONCURRENCY)))
    except (TypeError, ValueError):  # pragma: no cover - bad env value
        return DEFAULT_QUEUE_CONCURRENCY


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize the database, settings and queue; shut the manager down cleanly."""
    _sync_database_url()
    init_db()
    _load_persisted_settings()

    app.state.scan_manager = scan_manager
    if not isinstance(getattr(app.state, "scan_queue", None), ScanTaskQueue):
        app.state.scan_queue = ScanTaskQueue(scan_manager, max_concurrency=_queue_concurrency())

    app.state.started_at = datetime.now(timezone.utc)
    logger.info("%s %s ready", APP_NAME, APP_VERSION)
    try:
        yield
    finally:
        logger.info("shutting down: stopping scans")
        with contextlib.suppress(Exception):
            await app.state.scan_queue.shutdown()
        with contextlib.suppress(Exception):
            await scan_manager.shutdown()


def register_api_routes(app: FastAPI) -> None:
    """Mount every ``/api`` router (order-insensitive: paths are distinct)."""
    for module in ROUTER_MODULES:
        app.include_router(module.router, prefix=API_PREFIX)
    app.include_router(websocket_routes.router, prefix=WS_PREFIX)


def register_frontend(app: FastAPI, dist_dir: Path | None = None) -> None:
    """Serve the built SPA, or a JSON index when the frontend is absent."""
    directory = Path(dist_dir or FRONTEND_DIST)
    index_file = directory / "index.html"

    if index_file.is_file():
        app.mount("/", SPAStaticFiles(directory=directory, html=True), name="frontend")
        logger.info("serving dashboard from %s", directory)
        return

    @app.get("/", include_in_schema=False)
    def api_index() -> JSONResponse:
        """Friendly landing page when the dashboard has not been built."""
        return JSONResponse(
            {
                "name": APP_NAME,
                "version": APP_VERSION,
                "status": "ok",
                "message": "Nexus API is running. Build the dashboard (npm run build in "
                "dashboard/frontend) to serve it from this address.",
                "api": API_PREFIX,
                "docs": API_DOCS_URL,
                "openapi": "/openapi.json",
                "health": f"{API_PREFIX}/health",
                "frontend_dist": str(directory),
            }
        )

    logger.info("dashboard dist not found at %s; serving JSON index", directory)


def create_app(
    *, dist_dir: Path | None = None, serve_frontend: bool | None = None
) -> FastAPI:
    """Build the application.  Pure construction: no I/O beyond reading it."""
    if serve_frontend is None:
        serve_frontend = settings.serve_frontend
    app = FastAPI(
        title="Nexus Security Scanner API",
        description=(
            "Authorized, non-destructive web attack-surface and information-disclosure "
            "scanner. Create a scan, watch 11 phases stream over WebSocket, browse the "
            "discovered assets, findings and reports."
        ),
        version=APP_VERSION,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
        openapi_tags=[
            {"name": "system", "description": "Health and phase metadata"},
            {"name": "scans", "description": "Scan lifecycle and progress"},
            {"name": "assets", "description": "Discovered hosts, assets and technologies"},
            {"name": "findings", "description": "Security findings"},
            {"name": "dashboard", "description": "Aggregated dashboard data"},
            {"name": "settings", "description": "Runtime settings"},
            {"name": "tools", "description": "External tool integrations"},
            {"name": "reports", "description": "Report generation and download"},
            {"name": "scope", "description": "Scope visibility and host approval"},
            {"name": "websocket", "description": "Live scan progress stream"},
        ],
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,  # wildcard origin + credentials is invalid per spec
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID", "X-Process-Time-Ms", "Content-Disposition"],
        max_age=600,
    )
    app.add_middleware(RequestContextMiddleware)

    install_exception_handlers(app)
    register_api_routes(app)
    _register_queue_stats(app)

    if serve_frontend:
        register_frontend(app, dist_dir)

    @app.get("/api", include_in_schema=False)
    def api_root() -> dict[str, Any]:  # pragma: no cover - convenience only
        return {"name": APP_NAME, "version": APP_VERSION, "docs": API_DOCS_URL}

    return app


def _register_queue_stats(app: FastAPI) -> None:
    """Expose the in-process scan queue depth (useful for ops and the dashboard)."""

    @app.get(f"{API_PREFIX}/queue", tags=["system"], summary="Scan queue state")
    async def queue_stats(request: Request) -> dict[str, Any]:
        queue: ScanTaskQueue = request.app.state.scan_queue
        return queue.stats()


__all__ = [
    "API_PREFIX",
    "WS_PREFIX",
    "create_app",
    "lifespan",
    "register_api_routes",
    "register_frontend",
]
