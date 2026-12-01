"""Application configuration.

Values are read from environment variables (optionally a ``.env`` file) and may be
overridden at runtime by the persisted scan settings (``GET/PUT /api/settings``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

APP_NAME = "Nexus Security Scanner"
APP_VERSION = "1.0.0"

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STORAGE_DIR = Path(os.getenv("NEXUS_STORAGE_DIR", PROJECT_ROOT / "storage"))
DATABASE_DIR = STORAGE_DIR / "database"
EVIDENCE_DIR = STORAGE_DIR / "evidence"
REPORT_DIR = STORAGE_DIR / "reports"
LOG_DIR = Path(os.getenv("NEXUS_LOG_DIR", PROJECT_ROOT / "logs"))
INTELLIGENCE_DIR = PROJECT_ROOT / "intelligence"
FRONTEND_DIST = PROJECT_ROOT / "dashboard" / "frontend" / "dist"

for _d in (STORAGE_DIR, DATABASE_DIR, EVIDENCE_DIR, REPORT_DIR, LOG_DIR):
    _d.mkdir(parents=True, exist_ok=True)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


@dataclass
class Settings:
    """Runtime scan settings shared by the orchestrator, phases and the API."""

    database_url: str = field(
        default_factory=lambda: os.getenv(
            "NEXUS_DATABASE_URL", f"sqlite:///{DATABASE_DIR / 'nexus.db'}"
        )
    )
    # --- HTTP behaviour -----------------------------------------------------
    request_timeout: float = field(default_factory=lambda: _env_float("NEXUS_REQUEST_TIMEOUT", 12.0))
    connect_timeout: float = field(default_factory=lambda: _env_float("NEXUS_CONNECT_TIMEOUT", 8.0))
    rate_limit: int = field(default_factory=lambda: _env_int("NEXUS_RATE_LIMIT", 8))  # req/sec
    concurrency: int = field(default_factory=lambda: _env_int("NEXUS_CONCURRENCY", 8))
    max_response_bytes: int = field(default_factory=lambda: _env_int("NEXUS_MAX_RESPONSE_BYTES", 2_500_000))
    user_agent: str = field(
        default_factory=lambda: os.getenv(
            "NEXUS_USER_AGENT",
            f"NexusSecurityScanner/{APP_VERSION} (+authorized security assessment)",
        )
    )

    # --- Crawl limits -------------------------------------------------------
    crawl_depth: int = field(default_factory=lambda: _env_int("NEXUS_CRAWL_DEPTH", 3))
    max_urls_per_host: int = field(default_factory=lambda: _env_int("NEXUS_MAX_URLS_PER_HOST", 120))
    max_total_endpoints: int = field(default_factory=lambda: _env_int("NEXUS_MAX_TOTAL_ENDPOINTS", 800))
    max_js_files: int = field(default_factory=lambda: _env_int("NEXUS_MAX_JS_FILES", 60))
    max_hosts: int = field(default_factory=lambda: _env_int("NEXUS_MAX_HOSTS", 25))
    respect_robots: bool = field(default_factory=lambda: _env_bool("NEXUS_RESPECT_ROBOTS", True))

    # --- Phase toggles ------------------------------------------------------
    enable_subdomain_enum: bool = field(
        default_factory=lambda: _env_bool("NEXUS_ENABLE_SUBDOMAIN_ENUM", True)
    )
    enable_osint: bool = field(default_factory=lambda: _env_bool("NEXUS_ENABLE_OSINT", True))
    enable_cloud_checks: bool = field(default_factory=lambda: _env_bool("NEXUS_ENABLE_CLOUD_CHECKS", True))
    enable_disclosure_probing: bool = field(
        default_factory=lambda: _env_bool("NEXUS_ENABLE_DISCLOSURE_PROBING", True)
    )
    enable_error_probing: bool = field(default_factory=lambda: _env_bool("NEXUS_ENABLE_ERROR_PROBING", True))
    enable_js_analysis: bool = field(default_factory=lambda: _env_bool("NEXUS_ENABLE_JS_ANALYSIS", True))
    enable_auth_checks: bool = field(default_factory=lambda: _env_bool("NEXUS_ENABLE_AUTH_CHECKS", True))
    enable_oversized_payload_tests: bool = field(
        default_factory=lambda: _env_bool("NEXUS_ENABLE_OVERSIZED_PAYLOADS", False)
    )
    enable_browser_rendering: bool = field(
        default_factory=lambda: _env_bool("NEXUS_ENABLE_BROWSER_RENDERING", False)
    )

    # --- Integrations (optional external tools) ----------------------------
    subfinder_path: str = field(default_factory=lambda: os.getenv("NEXUS_SUBFINDER_PATH", "subfinder"))
    httpx_path: str = field(default_factory=lambda: os.getenv("NEXUS_HTTPX_PATH", "httpx"))
    katana_path: str = field(default_factory=lambda: os.getenv("NEXUS_KATANA_PATH", "katana"))
    nmap_path: str = field(default_factory=lambda: os.getenv("NEXUS_NMAP_PATH", "nmap"))
    amass_path: str = field(default_factory=lambda: os.getenv("NEXUS_AMASS_PATH", "amass"))
    assetfinder_path: str = field(default_factory=lambda: os.getenv("NEXUS_ASSETFINDER_PATH", "assetfinder"))
    findomain_path: str = field(default_factory=lambda: os.getenv("NEXUS_FINDOMAIN_PATH", "findomain"))
    hakrawler_path: str = field(default_factory=lambda: os.getenv("NEXUS_HAKRAWLER_PATH", "hakrawler"))
    gospider_path: str = field(default_factory=lambda: os.getenv("NEXUS_GOSPIDER_PATH", "gospider"))
    gau_path: str = field(default_factory=lambda: os.getenv("NEXUS_GAU_PATH", "gau"))
    waybackurls_path: str = field(default_factory=lambda: os.getenv("NEXUS_WAYBACKURLS_PATH", "waybackurls"))
    waymore_path: str = field(default_factory=lambda: os.getenv("NEXUS_WAYMORE_PATH", "waymore"))
    github_token: str = field(default_factory=lambda: os.getenv("NEXUS_GITHUB_TOKEN", ""))
    crtsh_enabled: bool = field(default_factory=lambda: _env_bool("NEXUS_CRTSH_ENABLED", True))

    # --- Server -------------------------------------------------------------
    host: str = field(default_factory=lambda: os.getenv("NEXUS_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _env_int("NEXUS_PORT", 8000))
    log_level: str = field(default_factory=lambda: os.getenv("NEXUS_LOG_LEVEL", "INFO"))
    serve_frontend: bool = field(default_factory=lambda: _env_bool("NEXUS_SERVE_FRONTEND", True))

    def to_dict(self, redact: bool = True) -> dict[str, Any]:
        data = {f.name: getattr(self, f.name) for f in fields(self)}
        if redact:
            data["github_token"] = "***set***" if data["github_token"] else ""
            data["database_url"] = _redact_db_url(data["database_url"])
        return data

    def apply(self, values: dict[str, Any]) -> "Settings":
        """Apply a partial update, coercing to each field's declared type."""
        known = {f.name: f.type for f in fields(self)}
        for key, value in values.items():
            if key not in known or value is None:
                continue
            current = getattr(self, key)
            if isinstance(current, bool):
                if isinstance(value, str):
                    value = value.strip().lower() in {"1", "true", "yes", "on"}
                else:
                    value = bool(value)
            elif isinstance(current, int) and not isinstance(current, bool):
                value = int(value)
            elif isinstance(current, float):
                value = float(value)
            else:
                value = str(value)
            setattr(self, key, value)
        return self

    @property
    def database_path(self) -> Path | None:
        if self.database_url.startswith("sqlite"):
            raw = self.database_url.split("///", 1)[-1]
            return Path(raw)
        return None


def _redact_db_url(url: str) -> str:
    if "@" in url and "://" in url:
        scheme, rest = url.split("://", 1)
        return f"{scheme}://***@{rest.split('@', 1)[1]}"
    return url


settings = Settings()
