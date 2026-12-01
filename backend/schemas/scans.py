"""Pydantic models for scan creation and queue/start responses."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from backend.schemas.common import APIModel

MAX_URL_LENGTH = 2048

# Deliberately permissive but structural: alnum/underscore/hyphen labels, at least one dot.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
    r"(?:\.(?!-)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$"
)

DEFAULT_PORTS = {"http": 80, "https": 443}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def build_netloc(host: str, port: int | None, scheme: str) -> str:
    """Rebuild an authority, keeping IPv6 brackets and dropping the scheme default port."""
    authority = f"[{host}]" if ":" in host and _is_ip(host) else host
    if port is not None and port != DEFAULT_PORTS.get(scheme):
        authority = f"{authority}:{port}"
    return authority


def normalize_target_url(value: str) -> str:
    """Validate a target URL structurally and return a normalized form.

    Rules: ``http``/``https`` only, a host is required and must be a hostname or
    IP literal, no whitespace, path and query preserved, fragment dropped.
    ``localhost`` and private addresses are explicitly allowed.
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("target_url is required")
    if len(raw) > MAX_URL_LENGTH:
        raise ValueError(f"target_url must be at most {MAX_URL_LENGTH} characters")
    if any(ch.isspace() for ch in raw):
        raise ValueError("target_url must not contain whitespace")

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ValueError("target_url must use the http or https scheme")
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:  # invalid port, e.g. 'http://host:abc'
        raise ValueError(f"invalid target_url authority: {exc}") from exc
    if not hostname:
        raise ValueError("target_url must include a host")

    host = hostname.lower().rstrip(".")
    if not _is_ip(host):
        if not _HOSTNAME_RE.match(host):
            raise ValueError("target_url host is not a valid hostname or IP address")

    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{build_netloc(host, port, scheme)}{path}{query}"


class ScanCreateRequest(APIModel):
    """Body of ``POST /api/scans``."""

    target_url: str = Field(..., description="Authorized target URL (http/https)")
    label: str = Field(default="", max_length=255, description="Human friendly scan label")
    authorization_confirmed: bool | None = Field(
        default=None, description="Operator confirms they are authorized to scan the target"
    )
    auto_start: bool = Field(default=True, description="Start the scan immediately")
    config: dict[str, Any] = Field(
        default_factory=dict, description="Per-scan overrides of the global settings"
    )

    @field_validator("target_url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        return normalize_target_url(value)

    @field_validator("label")
    @classmethod
    def _validate_label(cls, value: str) -> str:
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("label must not contain control characters")
        return value

    @field_validator("config")
    @classmethod
    def _validate_config(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > 200:
            raise ValueError("config may contain at most 200 keys")
        return value

    @model_validator(mode="after")
    def _require_authorization(self) -> "ScanCreateRequest":
        # Requirement: authorization_confirmed must be explicitly true (else 422).
        if self.authorization_confirmed is not True:
            raise ValueError("authorization_confirmed must be true before scanning a target")
        return self


class ScanStartResponse(APIModel):
    scan_id: str
    status: str


class ScanStopResponse(APIModel):
    scan_id: str
    status: str


class ScanDeleteResponse(APIModel):
    deleted: bool


class ScopeApproveRequest(APIModel):
    """Body of ``POST /api/scans/{scan_id}/scope/approve``."""

    host: str = Field(..., min_length=1, max_length=255)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        host = value.strip().lower().rstrip(".")
        if not host:
            raise ValueError("host is required")
        if any(ch.isspace() for ch in host) or "/" in host or "://" in host:
            raise ValueError("host must be a bare hostname (no scheme, path or spaces)")
        if not _is_ip(host) and not _HOSTNAME_RE.match(host):
            raise ValueError("host is not a valid hostname or IP address")
        return host


class ReportCreateRequest(APIModel):
    format: str = Field(default="html", description="html | pdf | json | csv")

    @field_validator("format")
    @classmethod
    def _validate_format(cls, value: str) -> str:
        fmt = (value or "").strip().lower()
        if fmt not in {"html", "pdf", "json", "csv"}:
            raise ValueError("format must be one of: html, pdf, json, csv")
        return fmt


__all__ = [
    "MAX_URL_LENGTH",
    "ReportCreateRequest",
    "ScanCreateRequest",
    "ScanDeleteResponse",
    "ScanStartResponse",
    "ScanStopResponse",
    "ScopeApproveRequest",
    "build_netloc",
    "normalize_target_url",
]
