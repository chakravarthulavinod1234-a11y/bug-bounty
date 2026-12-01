"""Exception handlers so every failure returns ``{"detail": ...}`` JSON.

Registered by :func:`install_exception_handlers` from ``create_app``.  Handled
cases:

* :class:`backend.api.exceptions.APIError` and its subclasses -> their status code,
* ``StarletteHTTPException`` (404 for unknown paths, 405, ...) -> same shape,
* ``RequestValidationError`` (Pydantic) -> 422 with a compact, frontend-friendly
  error list *and* a readable ``detail`` string,
* any unhandled exception -> 500 with the request id for correlation, never a
  traceback in the body.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse

from backend.api.exceptions import APIError
from backend.api.middleware.request_context import current_request_id

logger = logging.getLogger("nexus.api.errors")


def _field_errors(exc: RequestValidationError) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for error in exc.errors():
        location = [str(part) for part in error.get("loc", ()) if part not in ("body", "query")]
        out.append(
            {
                "field": ".".join(location) or "body",
                "message": str(error.get("msg", "invalid value")),
                "type": str(error.get("type", "value_error")),
            }
        )
    return out


def _summarize(field_errors: list[dict[str, Any]]) -> str:
    if not field_errors:
        return "validation failed"
    parts = [f"{err['field']}: {err['message']}" for err in field_errors[:5]]
    return "validation failed — " + "; ".join(parts)


def install_exception_handlers(app: FastAPI) -> None:
    """Attach every JSON error handler to ``app``."""

    @app.exception_handler(APIError)
    async def _api_error_handler(_request: Request, exc: APIError) -> JSONResponse:
        payload = exc.to_dict()
        request_id = current_request_id()
        if request_id:
            payload.setdefault("request_id", request_id)
        level = logging.ERROR if exc.status_code >= 500 else logging.INFO
        logger.log(level, "%s -> %s", exc.detail, exc.status_code)
        return JSONResponse(payload, status_code=exc.status_code)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        payload: dict[str, Any] = {"detail": detail}
        if exc.headers:
            return JSONResponse(payload, status_code=exc.status_code, headers=dict(exc.headers))
        return JSONResponse(payload, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def _validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        fields = _field_errors(exc)
        return JSONResponse(
            {"detail": _summarize(fields), "errors": fields},
            status_code=422,
        )

    @app.exception_handler(PermissionError)
    async def _permission_handler(_request: Request, exc: PermissionError) -> JSONResponse:
        return JSONResponse({"detail": str(exc) or "not authorized"}, status_code=403)

    @app.exception_handler(KeyError)
    async def _key_error_handler(_request: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse({"detail": f"not found: {exc.args[0] if exc.args else ''}"}, status_code=404)

    @app.exception_handler(Exception)
    async def _unhandled_handler(_request: Request, exc: Exception) -> JSONResponse:
        request_id = current_request_id()
        logger.exception("unhandled error (request_id=%s)", request_id)
        payload: dict[str, Any] = {
            "detail": f"internal server error: {type(exc).__name__}",
        }
        if request_id:
            payload["request_id"] = request_id
        return JSONResponse(payload, status_code=500)


__all__ = ["install_exception_handlers"]
