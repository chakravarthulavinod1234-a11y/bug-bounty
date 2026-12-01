"""Shared discovery graph.

Every phase reads and mutates this single object, so later phases see what earlier
phases found.  The graph owns deduplication so no phase needs to track its own
collision bookkeeping.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from scanner.engine.records import (
    ApiRouteRecord,
    AssetRecord,
    DnsRecord,
    EndpointRecord,
    FindingRecord,
    HostRecord,
    JsFileRecord,
    ParameterRecord,
    SubdomainRecord,
    fingerprint,
)

MAX_DOCUMENT_CHARS = 400_000
MAX_DOCUMENTS = 600


@dataclass
class DocumentRecord:
    """A fetched public resource available for offline analysis by later phases."""

    url: str
    status: int | None = None
    content_type: str = ""
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    source: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class DiscoveryGraph:
    hosts: dict[str, HostRecord] = field(default_factory=dict)
    subdomains: dict[str, SubdomainRecord] = field(default_factory=dict)
    dns_records: dict[str, DnsRecord] = field(default_factory=dict)
    assets: dict[str, AssetRecord] = field(default_factory=dict)
    endpoints: dict[str, EndpointRecord] = field(default_factory=dict)
    js_files: dict[str, JsFileRecord] = field(default_factory=dict)
    api_routes: dict[str, ApiRouteRecord] = field(default_factory=dict)
    parameters: dict[str, ParameterRecord] = field(default_factory=dict)
    findings: dict[str, FindingRecord] = field(default_factory=dict)
    documents: dict[str, DocumentRecord] = field(default_factory=dict)
    phase_status: dict[str, dict[str, Any]] = field(default_factory=dict)
    limitations: dict[str, list[str]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    # ---------------------------- writers ---------------------------- #
    def add_host(self, record: HostRecord) -> HostRecord:
        key = (record.hostname or "").lower()
        if not key:
            return record
        existing = self.hosts.get(key)
        if existing is None:
            self.hosts[key] = record
            return record
        existing.ip = existing.ip or record.ip
        existing.port = existing.port or record.port
        existing.url = existing.url or record.url
        existing.status_code = existing.status_code or record.status_code
        existing.title = existing.title or record.title
        existing.server = existing.server or record.server
        for tech in record.technologies:
            if tech not in existing.technologies:
                existing.technologies.append(tech)
        existing.in_scope = existing.in_scope or record.in_scope
        existing.meta.update({k: v for k, v in record.meta.items() if k not in existing.meta})
        return existing

    def add_subdomain(self, record: SubdomainRecord) -> SubdomainRecord:
        key = (record.name or "").lower()
        existing = self.subdomains.get(key)
        if existing is None:
            self.subdomains[key] = record
            return record
        existing.resolved = existing.resolved or record.resolved
        for ip in record.ips:
            if ip not in existing.ips:
                existing.ips.append(ip)
        if record.source and record.source not in existing.source:
            existing.source = f"{existing.source},{record.source}".strip(",")
        return existing

    def add_dns(self, record: DnsRecord) -> None:
        key = fingerprint(record.name, record.rtype, record.value)
        self.dns_records.setdefault(key, record)

    def add_asset(
        self,
        kind: str,
        value: str,
        source: str = "",
        url: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        value = (value or "").strip()
        if not value:
            return
        key = fingerprint(kind, value)
        if key in self.assets:
            existing = self.assets[key]
            if source and source not in existing.source:
                existing.source = f"{existing.source},{source}".strip(",")
            return
        self.assets[key] = AssetRecord(
            kind=kind, value=value, source=source, url=url, meta=meta or {}
        )

    def add_endpoint(self, record: EndpointRecord) -> bool:
        """Returns True when the endpoint is new (feeds crawl queues)."""
        url = (record.url or "").strip()
        if not url:
            return False
        key = url.split("#", 1)[0]
        if key in self.endpoints:
            existing = self.endpoints[key]
            for param in record.params:
                if param not in existing.params:
                    existing.params.append(param)
                    self.add_parameter(
                        ParameterRecord(param, "query", key, source=record.source)
                    )
            if record.source and record.source not in existing.source:
                existing.source = f"{existing.source},{record.source}".strip(",")
            if record.status_code and not existing.status_code:
                existing.status_code = record.status_code
            return False
        self.endpoints[key] = record
        for param in record.params:
            self.add_parameter(ParameterRecord(param, "query", key, source=record.source))
        return True

    def add_js(self, record: JsFileRecord) -> bool:
        url = (record.url or "").strip()
        if not url or url in self.js_files:
            return False
        self.js_files[url] = record
        return True

    def add_api_route(self, record: ApiRouteRecord) -> bool:
        key = fingerprint(record.method, record.url, record.kind)
        if key in self.api_routes:
            return False
        self.api_routes[key] = record
        return True

    def add_parameter(self, record: ParameterRecord) -> None:
        key = fingerprint(record.name, record.location, record.endpoint_url)
        self.parameters.setdefault(key, record)

    def add_document(self, record: DocumentRecord) -> bool:
        if not record.url or not record.text:
            return False
        if record.url in self.documents:
            return False
        if len(self.documents) >= MAX_DOCUMENTS:
            return False
        if len(record.text) > MAX_DOCUMENT_CHARS:
            record.text = record.text[:MAX_DOCUMENT_CHARS]
        self.documents[record.url] = record
        return True

    def add_finding(self, record: FindingRecord) -> bool:
        if record.fingerprint in self.findings:
            existing = self.findings[record.fingerprint]
            if record.confidence > existing.confidence:
                existing.confidence = record.confidence
            if not existing.affected_url and record.affected_url:
                existing.affected_url = record.affected_url
            return False
        self.findings[record.fingerprint] = record
        return True

    def add_limitation(self, phase_key: str, message: str) -> None:
        bucket = self.limitations.setdefault(phase_key, [])
        if message not in bucket:
            bucket.append(message)

    # ---------------------------- readers ---------------------------- #
    def live_hosts(self) -> list[HostRecord]:
        return [h for h in self.hosts.values() if h.status_code is not None and h.in_scope]

    def live_origins(self) -> list[str]:
        origins: list[str] = []
        for host in self.live_hosts():
            if host.url:
                parts = urlsplit(host.url)
                origin = f"{parts.scheme}://{parts.netloc}"
                if origin not in origins:
                    origins.append(origin)
        return origins

    def js_urls(self) -> list[str]:
        return list(self.js_files.keys())

    def endpoint_urls(self) -> list[str]:
        return list(self.endpoints.keys())

    def findings_by_phase(self, phase: int) -> list[FindingRecord]:
        return [f for f in self.findings.values() if f.phase == phase]

    def documents_of(self, *content_types: str) -> list[DocumentRecord]:
        if not content_types:
            return list(self.documents.values())
        wanted = tuple(content_types)
        return [d for d in self.documents.values() if d.content_type.startswith(wanted)]

    def summary(self) -> dict[str, int]:
        sev_counts: dict[str, int] = {}
        for finding in self.findings.values():
            sev_counts[finding.severity.value] = sev_counts.get(finding.severity.value, 0) + 1
        return {
            "hosts": len(self.hosts),
            "live_hosts": len(self.live_hosts()),
            "subdomains": len(self.subdomains),
            "dns_records": len(self.dns_records),
            "assets": len(self.assets),
            "endpoints": len(self.endpoints),
            "js_files": len(self.js_files),
            "api_routes": len(self.api_routes),
            "parameters": len(self.parameters),
            "documents": len(self.documents),
            "findings": len(self.findings),
            **{f"findings_{k}": v for k, v in sev_counts.items()},
        }
