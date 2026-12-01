"""Application-level HTTP errors used by the route modules.

A single small hierarchy keeps status codes consistent across the API.  Every
error is rendered as ``{"detail": "<message>", ...extra}`` by the handlers in
:mod:`backend.api.middleware.errors`.
"""

from __future__ import annotations

from typing import Any


class APIError(Exception):
    """Base class for API errors rendered as JSON ``{"detail": ...}``."""

    status_code: int = 500
    default_detail: str = "internal server error"

    def __init__(
        self,
        detail: str | None = None,
        *,
        status_code: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        self.detail = detail or self.default_detail
        if status_code is not None:
            self.status_code = status_code
        self.extra = extra or {}
        super().__init__(self.detail)

    def to_dict(self) -> dict[str, Any]:
        return {"detail": self.detail, **self.extra}


class NotFoundError(APIError):
    status_code = 404
    default_detail = "resource not found"


class ConflictError(APIError):
    status_code = 409
    default_detail = "conflict"


class BadRequestError(APIError):
    status_code = 400
    default_detail = "bad request"


class ServiceUnavailableError(APIError):
    status_code = 503
    default_detail = "service unavailable"


class UnprocessableEntityError(APIError):
    status_code = 422
    default_detail = "validation failed"


class ScanNotFound(NotFoundError):
    """Unknown scan id."""

    def __init__(self, scan_id: str) -> None:
        super().__init__(f"scan {scan_id} not found", extra={"scan_id": scan_id})


class ReportNotFound(NotFoundError):
    """Unknown report id for a scan."""

    def __init__(self, report_id: str) -> None:
        super().__init__(f"report {report_id} not found", extra={"report_id": report_id})


__all__ = [
    "APIError",
    "BadRequestError",
    "ConflictError",
    "NotFoundError",
    "ReportNotFound",
    "ScanNotFound",
    "ServiceUnavailableError",
    "UnprocessableEntityError",
]
