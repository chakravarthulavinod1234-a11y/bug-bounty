"""SPA static file serving that never shadows the API.

``StaticFiles(html=True)`` alone returns 404 for client-side routes such as
``/scans/abc123`` because no such file exists.  :class:`SPAStaticFiles` adds the
standard single-page-app behaviour: when a requested path is not a real file it
serves ``index.html`` so the frontend router can handle it.

Safety rules:

* only ``GET``/``HEAD`` reach the handler (the mount is registered after ``/api``
  and ``/ws``, so those prefixes never arrive here),
* real files are served by Starlette with its path-traversal protection intact,
* ``/api/...`` or ``/ws/...`` requests that somehow fall through still 404 rather
  than receiving HTML, which keeps API mistakes debuggable.
"""

from __future__ import annotations

import logging
from pathlib import Path

from starlette.responses import Response
from starlette.staticfiles import StaticFiles
from starlette.types import Scope

logger = logging.getLogger(__name__)

#: Prefixes that must never be answered with ``index.html``.
RESERVED_PREFIXES = ("api/", "ws/", "openapi.json", "docs", "redoc")


class SPAStaticFiles(StaticFiles):
    """Static files with an ``index.html`` fallback for client-side routing."""

    def __init__(self, *, directory: str | Path, html: bool = True) -> None:
        super().__init__(directory=Path(directory), html=html, check_dir=False)
        self._index = Path(directory) / "index.html"

    def has_index(self) -> bool:
        return self._index.is_file()

    async def get_response(self, path: str, scope: Scope) -> Response:
        if self.has_index() and not self._is_reserved(path):
            try:
                return await super().get_response(path, scope)
            except Exception as exc:  # noqa: BLE001 - 404/405 -> SPA fallback
                status = getattr(exc, "status_code", None)
                if status not in (404, 405):
                    raise
                return await super().get_response("index.html", scope)
        return await super().get_response(path, scope)

    @staticmethod
    def _is_reserved(path: str) -> bool:
        cleaned = path.lstrip("/")
        return any(
            cleaned == prefix.rstrip("/") or cleaned.startswith(prefix)
            for prefix in RESERVED_PREFIXES
        )


__all__ = ["RESERVED_PREFIXES", "SPAStaticFiles"]
