"""Canonical record types exchanged between the orchestrator and scan phases.

Every phase mutates the :class:`~scanner.engine.graph.DiscoveryGraph` and returns a
:class:`PhaseResult`.  The orchestrator is the only writer to the database, so these
records are deliberately plain dataclasses with no ORM dependency.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable


class PhaseStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    UNSUPPORTED = "unsupported"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"

    @property
    def rank(self) -> int:
        return {
            "critical": 0,
            "high": 1,
            "medium": 2,
            "low": 3,
            "informational": 4,
        }[self.value]


class ValidationStatus(str, Enum):
    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"
    NEEDS_MANUAL = "needs_manual_verification"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


def fingerprint(*parts: Any) -> str:
    """Stable content fingerprint used for deduplication across phases and re-scans."""
    payload = "|".join(str(p).strip().lower() for p in parts if p is not None)
    return hashlib.sha256(payload.encode("utf-8", "ignore")).hexdigest()[:32]


# --------------------------------------------------------------------------- #
# Discovery records
# --------------------------------------------------------------------------- #


@dataclass
class HostRecord:
    hostname: str
    ip: str | None = None
    port: int | None = None
    scheme: str = "https"
    url: str | None = None
    status_code: int | None = None
    title: str | None = None
    server: str | None = None
    technologies: list[str] = field(default_factory=list)
    source: str = ""
    in_scope: bool = True
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class SubdomainRecord:
    name: str
    source: str = ""
    resolved: bool = False
    ips: list[str] = field(default_factory=list)
    in_scope: bool = True
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class DnsRecord:
    name: str
    rtype: str
    value: str
    ttl: int | None = None
    source: str = "dns"


@dataclass
class AssetRecord:
    """Generic asset: technology, service, cloud reference, IP, OSINT artifact..."""

    kind: str  # domain | subdomain | host | ip | technology | service | cloud_reference | osint_artifact | other
    value: str
    source: str = ""
    url: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class EndpointRecord:
    url: str
    method: str = "GET"
    path: str | None = None
    status_code: int | None = None
    content_type: str | None = None
    params: list[str] = field(default_factory=list)
    source: str = ""
    requires_auth: bool = False
    meta: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.method = (self.method or "GET").upper()
        if not self.path:
            try:
                from urllib.parse import urlsplit

                self.path = urlsplit(self.url).path or "/"
            except Exception:  # pragma: no cover - defensive
                self.path = "/"


@dataclass
class JsFileRecord:
    url: str
    size: int | None = None
    sha256: str | None = None
    source: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class ApiRouteRecord:
    url: str
    method: str = "GET"
    kind: str = "rest"  # rest | graphql | websocket | openapi | rpc
    source: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParameterRecord:
    name: str
    location: str = "query"  # query | body | path | header | cookie | json | form | multipart
    endpoint_url: str | None = None
    sample: str | None = None
    source: str = ""


@dataclass
class EvidenceRecord:
    type: str  # http_exchange | header | code_reference | command_output | artifact | other
    request: str | None = None
    response: str | None = None
    path: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class FindingRecord:
    title: str
    category: str
    severity: Severity
    description: str
    affected_url: str = ""
    affected_asset: str = ""
    phase: int = 0
    detection_method: str = ""
    confidence: float = 0.6  # 0.0 - 1.0
    evidence: list[EvidenceRecord] = field(default_factory=list)
    impact: str = ""
    attack_scenario: str = ""
    remediation: str = ""
    validation_status: ValidationStatus = ValidationStatus.NEEDS_MANUAL
    cvss_score: float | None = None
    cwe: list[str] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)
    detection_phase_key: str = ""
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.severity, str):
            self.severity = Severity(self.severity)
        if isinstance(self.validation_status, str):
            self.validation_status = ValidationStatus(self.validation_status)
        if not self.fingerprint:
            self.fingerprint = fingerprint(
                self.category, self.title, self.affected_url, self.affected_asset
            )
        self.confidence = max(0.0, min(1.0, float(self.confidence)))

    @property
    def confidence_pct(self) -> int:
        return int(round(self.confidence * 100))


@dataclass
class PhaseResult:
    status: PhaseStatus = PhaseStatus.COMPLETED
    message: str = ""
    stats: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    requests_made: int = 0
    error: str | None = None
    new_findings: int = 0

    @classmethod
    def completed(cls, message: str = "", **stats: Any) -> "PhaseResult":
        return cls(PhaseStatus.COMPLETED, message=message, stats=stats)

    @classmethod
    def partial(cls, message: str, limitations: Iterable[str] = (), **stats: Any) -> "PhaseResult":
        return cls(
            PhaseStatus.PARTIALLY_COMPLETED,
            message=message,
            stats=stats,
            limitations=list(limitations),
        )

    @classmethod
    def skipped(cls, message: str) -> "PhaseResult":
        return cls(PhaseStatus.SKIPPED, message=message)

    @classmethod
    def unsupported(cls, message: str, limitations: Iterable[str] = ()) -> "PhaseResult":
        return cls(PhaseStatus.UNSUPPORTED, message=message, limitations=list(limitations))

    @classmethod
    def failed(cls, message: str, error: str | None = None) -> "PhaseResult":
        return cls(PhaseStatus.FAILED, message=message, error=error or message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "message": self.message,
            "stats": self.stats,
            "limitations": self.limitations,
            "artifacts": self.artifacts,
            "requests_made": self.requests_made,
            "error": self.error,
        }
