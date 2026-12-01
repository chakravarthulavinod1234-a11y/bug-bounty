"""Mandatory scope and safety manager.

The scanner only sends requests to hosts that the operator has authorised.  The
original target is always in scope; every discovered host starts *out* of scope and
is only promoted (or rejected) by :meth:`ScopeManager.review_host`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from scanner.engine.config import Settings
from scanner.engine.records import PhaseResult
from scanner.engine.records import PhaseStatus

REGISTRABLE_SECOND_LEVEL = {
    # minimal public suffix handling for common ccTLD second-level domains
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "co.nz",
    "co.jp", "co.in", "com.br", "com.tr", "co.za", "com.sg", "com.mx", "co.kr",
    "com.cn", "com.hk", "com.tw", "co.il", "com.ar", "com.pl", "com.ua",
}

NON_HTTP_PORTS = {21, 22, 25, 53, 110, 143, 389, 445, 465, 587, 636, 993, 995, 3306, 5432, 6379, 27017}

THIRD_PARTY_HINTS = (
    "google", "gstatic", "googleapis", "facebook", "fbcdn", "twitter", "x.com",
    "linkedin", "youtube", "ytimg", "cloudflare", "jsdelivr", "unpkg", "cdnjs",
    "bootstrapcdn", "gravatar", "w3.org", "schema.org", "amazonaws.com",
    "azureedge", "akamai", "fastly", "fontawesome", "typekit", "hotjar",
    "segment", "sentry", "newrelic", "doubleclick", "adservice",
)


def base_domain(host: str) -> str:
    """Best-effort registrable domain (``a.b.example.co.uk`` -> ``example.co.uk``)."""
    host = (host or "").strip().lower().strip(".")
    if not host:
        return ""
    if _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in REGISTRABLE_SECOND_LEVEL and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@dataclass
class ScopeDecision:
    host: str
    allowed: bool
    reason: str
    requires_approval: bool = False


@dataclass
class ScopeManager:
    target_url: str
    settings: Settings
    authorized: bool = True
    approved_hosts: set[str] = field(default_factory=set)
    rejected_hosts: set[str] = field(default_factory=set)
    decisions: list[ScopeDecision] = field(default_factory=list)
    third_party: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if not self.authorized:
            raise PermissionError(
                "Explicit target authorization confirmation is required before scanning."
            )
        parts = urlsplit(self.target_url)
        if not parts.scheme or not parts.netloc:
            raise ValueError(f"Invalid target URL: {self.target_url!r}")
        self.root_host = (parts.hostname or "").lower()
        self.root_domain = base_domain(self.root_host)
        self.scheme = parts.scheme
        self.port = parts.port
        self.allowed_domains: set[str] = {self.root_host, self.root_domain}
        self.approved_hosts.update({self.root_host})

    # ------------------------------------------------------------------ #
    @property
    def origin(self) -> str:
        netloc = self.root_host if not self.port else f"{self.root_host}:{self.port}"
        return f"{self.scheme}://{netloc}"

    def in_scope_domain(self, host: str) -> bool:
        host = (host or "").lower().strip(".")
        if not host:
            return False
        if host in self.allowed_domains:
            return True
        if _is_ip(host):
            return host in self.approved_hosts
        return host == self.root_domain or host.endswith("." + self.root_domain)

    def is_third_party(self, host: str) -> bool:
        host = (host or "").lower()
        return not self.in_scope_domain(host)

    def is_third_party_cdn(self, host: str) -> bool:
        host = (host or "").lower()
        return any(hint in host for hint in THIRD_PARTY_HINTS)

    def review_host(self, host: str, source: str = "discovery") -> ScopeDecision:
        """Classify a discovered host; in-scope hosts are auto-approved."""
        host = (host or "").lower().strip(".")
        if host in self.rejected_hosts:
            return ScopeDecision(host, False, "previously rejected")
        if self.in_scope_domain(host):
            decision = ScopeDecision(host, True, f"in-scope ({self.root_domain})")
            self.approved_hosts.add(host)
        elif self.is_third_party_cdn(host):
            self.third_party.add(host)
            decision = ScopeDecision(host, False, "third-party CDN/integration reference", False)
        else:
            self.third_party.add(host)
            decision = ScopeDecision(
                host, False, "outside primary scope - approval required", True
            )
        self.decisions.append(decision)
        return decision

    def allow_host(self, host: str) -> None:
        """Explicitly approve an additional host (operator scope approval)."""
        host = host.lower().strip(".")
        self.approved_hosts.add(host)
        self.rejected_hosts.discard(host)
        self.allowed_domains.add(host)
        self.decisions.append(ScopeDecision(host, True, "explicitly approved by operator"))

    def reject_host(self, host: str) -> None:
        host = host.lower().strip(".")
        self.rejected_hosts.add(host)
        self.approved_hosts.discard(host)
        self.decisions.append(ScopeDecision(host, False, "explicitly rejected by operator"))

    def can_request(self, url: str) -> bool:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        if not host:
            return False
        if host in self.rejected_hosts:
            return False
        return host in self.approved_hosts or self.in_scope_domain(host)

    def normalize_url(self, url: str) -> str | None:
        """Return an absolute, in-scope URL (or ``None`` when it must not be fetched)."""
        url = (url or "").strip()
        if not url:
            return None
        if url.startswith("//"):
            url = f"{self.scheme}:{url}"
        elif url.startswith("/"):
            url = self.origin + url
        else:
            scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):", url)
            if scheme_match:
                if scheme_match.group(1).lower() not in {"http", "https"}:
                    return None  # mailto:, javascript:, data:, ftp: ...
                if not url.lower().startswith(("http://", "https://")):
                    return None  # opaque form such as http:foo
            else:
                url = f"{self.scheme}://{url.lstrip('/')}"
        try:
            parts = urlsplit(url)
        except ValueError:
            return None
        if parts.scheme not in {"http", "https"}:
            return None
        host = (parts.hostname or "").lower()
        if not host:
            return None
        if parts.port and parts.port in NON_HTTP_PORTS:
            return None
        if not self.can_request(url):
            return None
        clean = url.split("#", 1)[0]
        return clean

    # ------------------------------------------------------------------ #
    def summary(self) -> dict:
        return {
            "target": self.target_url,
            "root_host": self.root_host,
            "root_domain": self.root_domain,
            "approved_hosts": sorted(self.approved_hosts),
            "third_party_hosts": sorted(self.third_party)[:100],
            "rejected_hosts": sorted(self.rejected_hosts),
            "scope_rules": {
                "request_timeout": self.settings.request_timeout,
                "rate_limit_per_second": self.settings.rate_limit,
                "concurrency": self.settings.concurrency,
                "max_response_bytes": self.settings.max_response_bytes,
                "crawl_depth": self.settings.crawl_depth,
                "max_urls_per_host": self.settings.max_urls_per_host,
                "respect_robots": self.settings.respect_robots,
            },
            "safety": [
                "Non-destructive GET/HEAD requests only",
                "Rate limited, timeout bounded, response-size capped",
                "Third-party domains never scanned without approval",
                "No brute force, no exploitation, no credential use",
            ],
        }

    def phase_result(self) -> PhaseResult:
        return PhaseResult(
            PhaseStatus.COMPLETED,
            message=f"Scope initialised for {self.root_domain}",
            stats={
                "approved_hosts": len(self.approved_hosts),
                "third_party": len(self.third_party),
            },
        )
