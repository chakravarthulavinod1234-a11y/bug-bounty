"""Request id + timing middleware.

Pure ASGI middleware (no ``BaseHTTPMiddleware``) so it adds one context switch at
most and never interferes with WebSocket or streaming responses.

For every HTTP request it:

* reuses an inbound ``X-Request-ID`` (sanitized) or generates a new short id,
* stores it in a :mod:`contextvars` variable so log records and error handlers can
  reference it without threading it through every call signature,
* measures wall-clock duration and emits one structured access-log line,
* echoes ``X-Request-ID`` and ``X-Process-Time-Ms`` back to the client.
"""

from __future__ import annotations

import contextvars
import logging
import re
import time
import uuid
from typing import Any, Awaitable, Callable, MutableMapping

logger = logging.getLogger("nexus.api.access")

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_request_id_ctx: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "nexus_request_id", default=None
)

_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:\-]{1,64}$")
#: Paths we never want in the access log (too chatty / no signal).
_QUIET_PREFIXES = ("/static/", "/assets/", "/favicon.ico", "/ws/")


def current_request_id() -> str | None:
    """Request id of the in-flight request, if any."""
    return _request_id_ctx.get()


def get_request_id() -> str:
    """Request id of the in-flight request, falling back to a fresh one."""
    return _request_id_ctx.get() or "-"


def _sanitize_request_id(raw: str | None) -> str | None:
    if not raw:
        return None
    candidate = raw.strip()
    if not candidate or not _SAFE_REQUEST_ID.match(candidate):
        return None
    return candidate


class RequestContextMiddleware:
    """Attach a request id and log one line per HTTP request with its duration."""

    def __init__(self, app: ASGIApp, *, header_name: str = "X-Request-ID") -> None:
        self.app = app
        self.header_name = header_name
        self.header_key = header_name.lower().encode("latin-1")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        inbound: str | None = None
        for key, value in scope.get("headers") or ():
            if key.lower() == self.header_key:
                inbound = _sanitize_request_id(value.decode("latin-1", "replace"))
                break
        request_id = inbound or uuid.uuid4().hex[:16]

        token = _request_id_ctx.set(request_id)
        scope.setdefault("state", {})["request_id"] = request_id
        started = time.perf_counter()
        status_holder: dict[str, int] = {"status": 500}

        async def _send(message: Message) -> None:
            if message.get("type") == "http.response.start":
                status_holder["status"] = int(message.get("status", 0) or 0)
                headers = list(message.get("headers") or [])
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                headers.append((self.header_key, request_id.encode("latin-1")))
                headers.append((b"x-process-time-ms", f"{elapsed_ms:.2f}".encode("latin-1")))
                message["headers"] = headers
            await send(message)

        method = scope.get("method", "GET")
        path = scope.get("path", "/")
        try:
            await self.app(scope, receive, _send)
        except Exception:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            logger.exception(
                "request failed request_id=%s method=%s path=%s duration_ms=%.2f",
                request_id,
                method,
                path,
                elapsed_ms,
            )
            raise
        finally:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            if not path.startswith(_QUIET_PREFIXES):
                level = logging.WARNING if status_holder["status"] >= 500 else logging.INFO
                logger.log(
                    level,
                    "request request_id=%s method=%s path=%s status=%s duration_ms=%.2f",
                    request_id,
                    method,
                    path,
                    status_holder["status"],
                    elapsed_ms,
                )
            _request_id_ctx.reset(token)


__all__ = [
    "RequestContextMiddleware",
    "current_request_id",
    "get_request_id",
]
