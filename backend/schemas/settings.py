"""Pydantic model for ``PUT /api/settings``.

The writable keys mirror :class:`scanner.engine.config.Settings`.  Numeric ranges
are enforced here so the route can rely on validation having already happened; any
extra key is accepted (and simply ignored by ``Settings.apply``) so a newer
frontend cannot 500 against an older backend.
"""

from __future__ import annotations

from typing import Any

from pydantic import ConfigDict, Field, model_validator

from backend.schemas.common import APIModel

#: Documented numeric bounds (requirement in the T7 brief).
TIMEOUT_RANGE = (1.0, 120.0)
RATE_LIMIT_RANGE = (1, 100)
CONCURRENCY_RANGE = (1, 50)
CRAWL_DEPTH_RANGE = (1, 10)
MAX_RESPONSE_BYTES_RANGE = (10_000, 50_000_000)

#: Keys that must never be written through the API as ``null``.
_REQUIRED_NON_NULL = {"request_timeout", "rate_limit", "concurrency", "crawl_depth", "max_response_bytes"}


class SettingsUpdate(APIModel):
    """Partial settings update; every field is optional."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    # --- HTTP behaviour -------------------------------------------------
    request_timeout: float | None = Field(default=None, ge=TIMEOUT_RANGE[0], le=TIMEOUT_RANGE[1])
    connect_timeout: float | None = Field(default=None, ge=0.5, le=120)
    rate_limit: int | None = Field(default=None, ge=RATE_LIMIT_RANGE[0], le=RATE_LIMIT_RANGE[1])
    concurrency: int | None = Field(default=None, ge=CONCURRENCY_RANGE[0], le=CONCURRENCY_RANGE[1])
    max_response_bytes: int | None = Field(
        default=None, ge=MAX_RESPONSE_BYTES_RANGE[0], le=MAX_RESPONSE_BYTES_RANGE[1]
    )
    user_agent: str | None = Field(default=None, max_length=512)

    # --- Crawl limits ---------------------------------------------------
    crawl_depth: int | None = Field(default=None, ge=CRAWL_DEPTH_RANGE[0], le=CRAWL_DEPTH_RANGE[1])
    max_urls_per_host: int | None = Field(default=None, ge=1, le=10_000)
    max_total_endpoints: int | None = Field(default=None, ge=1, le=100_000)
    max_js_files: int | None = Field(default=None, ge=1, le=5_000)
    max_hosts: int | None = Field(default=None, ge=1, le=5_000)
    respect_robots: bool | None = None

    # --- Phase toggles --------------------------------------------------
    enable_subdomain_enum: bool | None = None
    enable_osint: bool | None = None
    enable_cloud_checks: bool | None = None
    enable_disclosure_probing: bool | None = None
    enable_error_probing: bool | None = None
    enable_js_analysis: bool | None = None
    enable_auth_checks: bool | None = None
    enable_oversized_payload_tests: bool | None = None
    enable_browser_rendering: bool | None = None

    # --- Integrations ---------------------------------------------------
    subfinder_path: str | None = Field(default=None, max_length=512)
    httpx_path: str | None = Field(default=None, max_length=512)
    katana_path: str | None = Field(default=None, max_length=512)
    nmap_path: str | None = Field(default=None, max_length=512)
    amass_path: str | None = Field(default=None, max_length=512)
    assetfinder_path: str | None = Field(default=None, max_length=512)
    findomain_path: str | None = Field(default=None, max_length=512)
    hakrawler_path: str | None = Field(default=None, max_length=512)
    gospider_path: str | None = Field(default=None, max_length=512)
    gau_path: str | None = Field(default=None, max_length=512)
    waybackurls_path: str | None = Field(default=None, max_length=512)
    waymore_path: str | None = Field(default=None, max_length=512)
    github_token: str | None = Field(default=None, max_length=512)
    crtsh_enabled: bool | None = None

    # --- Server ---------------------------------------------------------
    host: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65_535)
    log_level: str | None = Field(default=None, max_length=16)
    serve_frontend: bool | None = None

    @model_validator(mode="after")
    def _reject_explicit_nulls(self) -> "SettingsUpdate":
        for key in _REQUIRED_NON_NULL:
            if key in self.model_fields_set and getattr(self, key) is None:
                raise ValueError(f"{key} must not be null")
        return self

    def changes(self) -> dict[str, Any]:
        """Return only the keys the client actually sent, with ``None`` dropped."""
        sent = self.model_dump(exclude_unset=True, exclude_none=True)
        extra = self.__pydantic_extra__ or {}
        sent.update({k: v for k, v in extra.items() if v is not None})
        return sent

    def unknown_keys(self) -> list[str]:
        known = set(type(self).model_fields)
        return sorted(k for k in (self.__pydantic_extra__ or {}) if k not in known)


__all__ = [
    "CONCURRENCY_RANGE",
    "CRAWL_DEPTH_RANGE",
    "MAX_RESPONSE_BYTES_RANGE",
    "RATE_LIMIT_RANGE",
    "SettingsUpdate",
    "TIMEOUT_RANGE",
]
