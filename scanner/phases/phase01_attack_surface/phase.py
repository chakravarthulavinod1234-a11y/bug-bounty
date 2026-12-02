"""Phase 1 - Attack Surface Enumeration.

Establishes the discovery foundation every later phase iterates:

* the root target itself as a :class:`HostRecord` (mandatory),
* DNS records for the root domain,
* subdomains from crt.sh and optional local binaries,
* live-host probing with status/title/server/technology capture,
* well-known surface paths (admin, staging, docs, GraphQL, API, debug,
  monitoring, uploads) classified into graph assets,
* cloud/CDN/integration references seen in headers and bodies,
* evidence-backed findings for exposed admin panels and debug interfaces.

Every network call goes through :class:`scanner.engine.http.HttpEngine`, every loop
is bounded by settings, and every unavailable external source is reported as an
explicit limitation instead of being silently skipped.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

import httpx

from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.records import (
    ApiRouteRecord,
    DnsRecord,
    HostRecord,
    PhaseResult,
    Severity,
    SubdomainRecord,
)
from scanner.integrations import (
    amass_domains,
    assetfinder_domains,
    findomain_domains,
    httpx_probe,
    run_tool,
    subfinder_domains,
    tool_path,
)
from scanner.phases.phase01_attack_surface.dns import (
    is_ip_literal,
    resolve_addresses,
    resolve_records,
)
from scanner.phases.phase01_attack_surface.fingerprints import (
    FingerprintLibrary,
    TechnologyHit,
    extract_asset_urls,
    extract_cookie_names,
    extract_title,
    generic_signals,
    merge_hits,
)
from scanner.phases.phase01_attack_surface.surface import (
    SurfaceHit,
    api_bases_from_spec,
    build_probe_plan,
    cdn_from_headers,
    classify_admin,
    classify_api,
    classify_debug,
    classify_documentation,
    classify_monitoring,
    classify_staging,
    classify_upload,
    extract_cloud_references,
    extract_integrations,
    is_staging_host,
    load_admin_paths,
    parse_crtsh_names,
    parse_ports_from_nmap_grepable,
)

#: Curated service ports (top ports plus common web/management ports a top-20
#: scan misses, e.g. 8080/8443/8899 used by staging apps and proxies).
NMAP_PORTS = (
    "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,1723,3000,3306,"
    "3389,5000,5432,5601,5900,6379,8000,8080,8443,8888,8899,9000,9090,9200,27017"
)
#: Total surface probes across all live origins (well-known path requests).
SURFACE_REQUEST_BUDGET = 120
#: GraphQL POST probes per origin.
GRAPHQL_PROBE_PATHS: tuple[str, ...] = ("/graphql", "/api/graphql", "/graphql/v1", "/gql")
#: Minimal introspection payload; a GraphQL server answers with ``data``/``errors``.
GRAPHQL_PROBE_PAYLOAD = '{"query":"{__typename}"}'
#: Body cap for surface probes - large enough to classify, small enough to be cheap.
SURFACE_MAX_BYTES = 250_000
#: Body cap when fingerprinting a host home page.
HOST_MAX_BYTES = 500_000
#: crt.sh certificate transparency endpoint.
CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
#: Timeouts for optional external enumeration tools (seconds).
SUBFINDER_TIMEOUT = 40.0
ASSETFINDER_TIMEOUT = 30.0
FINDDOMAIN_TIMEOUT = 45.0
AMASS_TIMEOUT = 60.0
HTTPX_TIMEOUT = 45.0
NMAP_TIMEOUT = 40.0
#: Maximum subdomains fed into probing (never bigger than settings.max_hosts).
MAX_SUBDOMAIN_CANDIDATES = 500
#: Leading labels that usually host interesting services; resolved first when the
#: candidate list is truncated so a bounded scan still finds real endpoints.
PRIORITY_LABELS: tuple[str, ...] = (
    "www", "api", "app", "admin", "portal", "dashboard", "dev", "staging", "stage",
    "test", "uat", "qa", "preprod", "beta", "demo", "sandbox", "mail", "smtp", "imap",
    "vpn", "auth", "sso", "login", "id", "accounts", "cdn", "static", "assets", "media",
    "files", "uploads", "docs", "developer", "graphql", "gateway", "internal", "intranet",
    "jenkins", "ci", "git", "gitlab", "grafana", "kibana", "prometheus", "metrics",
    "status", "monitor", "ops", "db", "mysql", "postgres", "redis", "cache", "queue",
    "worker", "cron", "backup", "old", "legacy", "m", "mobile", "shop", "store",
)


def rank_subdomain_candidates(names: Iterable[str]) -> list[str]:
    """Order candidates so high-signal labels are resolved before noise.

    ``subfinder`` routinely returns tens of thousands of junk names for a large
    domain; resolving them alphabetically burns the budget on ``0001.example.com``
    style entries.  Sorting is stable and deterministic (priority tier, label
    count, then name) so results are reproducible across runs.
    """
    priority = {label: index for index, label in enumerate(PRIORITY_LABELS)}

    def key(name: str) -> tuple[int, int, int, str]:
        labels = name.split(".")
        first = labels[0] if labels else ""
        tier = priority.get(first, len(priority))
        # Punycode and purely numeric labels are usually generated noise.
        noisy = 1 if first.startswith("xn--") or first.replace("-", "").isdigit() else 0
        return (tier, noisy, len(labels), name)

    return sorted(dict.fromkeys(names), key=key)


@dataclass
class SurfaceResult:
    """A classified surface together with the response used as evidence."""

    hit: SurfaceHit
    resp: Any = None
    category: str = ""


@dataclass
class PhaseStats:
    """Mutable counters reported through :class:`PhaseResult`."""

    subdomains: int = 0
    subdomain_sources: list[str] = field(default_factory=list)
    dns_records: int = 0
    hosts: int = 0
    live_hosts: int = 0
    hosts_probed: int = 0
    technologies: int = 0
    surface_probes: int = 0
    admin_panels: int = 0
    documentation: int = 0
    debug_interfaces: int = 0
    monitoring: int = 0
    api_bases: int = 0
    graphql_endpoints: int = 0
    upload_services: int = 0
    staging_environments: int = 0
    cloud_references: int = 0
    integrations: int = 0
    open_ports: int = 0
    findings: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "subdomains": self.subdomains,
            "dns_records": self.dns_records,
            "hosts": self.hosts,
            "live_hosts": self.live_hosts,
            "hosts_probed": self.hosts_probed,
            "technologies": self.technologies,
            "surface_probes": self.surface_probes,
            "admin_panels": self.admin_panels,
            "documentation": self.documentation,
            "debug_interfaces": self.debug_interfaces,
            "monitoring": self.monitoring,
            "api_bases": self.api_bases,
            "graphql_endpoints": self.graphql_endpoints,
            "upload_services": self.upload_services,
            "staging_environments": self.staging_environments,
            "cloud_references": self.cloud_references,
            "integrations": self.integrations,
            "open_ports": self.open_ports,
            "findings": self.findings,
        }


class Phase01AttackSurface(BasePhase):
    """Enumerate the outward-facing attack surface of the authorised target."""

    number = 1
    key = "attack_surface"
    name = "Attack Surface Enumeration"
    description = (
        "Subdomains, DNS, live hosts, technology fingerprints and "
        "admin/staging/API/debug surfaces"
    )

    # ------------------------------------------------------------------ #
    # Entry point
    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        self._reset()
        self.library = FingerprintLibrary.load()

        if self.library.is_fallback:
            self._limit(
                ctx,
                "Technology fingerprint database intelligence/fingerprints/technologies.json "
                "is missing or invalid; using the built-in minimal fingerprint set",
            )

        await ctx.emit("phase_log", phase=self.key, message="Registering root target")
        root_resp = await self._register_root(ctx)
        if root_resp is None or not root_resp.reachable:
            message = "Root target did not respond to a GET request"
            detail = getattr(root_resp, "error", None) or getattr(root_resp, "status", None)
            self._limit(ctx, f"{message} ({detail}); downstream phases have no live origin")
            self._write_artifact(ctx)
            return self._build_result(
                message,
                requests_made=ctx.http.request_count,
                artifacts=self._artifacts,
            )

        await self._resolve_dns(ctx)
        await self._enumerate_subdomains(ctx)
        await self._probe_subdomains(ctx)
        # Independent cross-check of every live origin (including a root-only target).
        await self._httpx_cross_check(ctx)
        await ctx.checkpoint()

        self._detect_staging_hosts(ctx)
        await self._discover_surfaces(ctx)
        await ctx.checkpoint()

        self._collect_references(ctx)
        await self._port_scan(ctx)
        self._raise_findings(ctx)

        self.stats.live_hosts = len(ctx.graph.live_hosts())
        self.stats.hosts = len(ctx.graph.hosts)
        self.stats.technologies = sum(1 for a in ctx.graph.assets.values() if a.kind == "technology")
        self.stats.findings = len(ctx.graph.findings_by_phase(self.number))

        self._write_artifact(ctx)
        message = (
            f"{self.stats.live_hosts} live host(s), "
            f"{self.stats.subdomains} subdomain(s), "
            f"{self.stats.admin_panels} admin panel(s), "
            f"{self.stats.debug_interfaces} debug interface(s), "
            f"{self.stats.findings} finding(s)"
        )
        return self._build_result(
            message,
            requests_made=ctx.http.request_count,
            artifacts=self._artifacts,
        )

    def _build_result(
        self, message: str, *, requests_made: int, artifacts: Sequence[str]
    ) -> PhaseResult:
        """Map accumulated state onto an honest :class:`PhaseResult`.

        ``partially_completed`` is reserved for capability loss recorded with
        ``incomplete=True``; planned reductions still travel in ``limitations`` so a
        report can show them without labelling a full run as partial.
        """
        if self.incomplete:
            result = PhaseResult.partial(
                message, limitations=self.limitations, **self.stats.as_dict()
            )
        else:
            result = PhaseResult.completed(message, **self.stats.as_dict())
            result.limitations = list(self.limitations)
        result.requests_made = requests_made
        result.artifacts = list(artifacts)
        return result

    # ------------------------------------------------------------------ #
    # Per-run state (installed by :meth:`_reset`)
    # ------------------------------------------------------------------ #
    _artifacts: list[str] = []
    _seen_surfaces: set[tuple[str, str]] = set()
    stats: PhaseStats
    limitations: list[str]
    surfaces: list[SurfaceResult]
    extra_evidence: dict[str, Any]
    library: FingerprintLibrary
    #: True when a check could not be performed as designed (missing tool, failed
    #: request, budget/cap hit). Settings-driven opt-outs and "not applicable" cases
    #: are recorded as limitations but leave the phase `completed`.
    incomplete: bool

    def _reset(self) -> None:
        """Install fresh per-run state so one instance can be reused safely."""
        self.stats = PhaseStats()
        self.limitations = []
        self.surfaces = []
        self.extra_evidence = {}
        self._artifacts = []
        self._seen_surfaces = set()
        self.incomplete = False

    def _limit(self, ctx: ScanContext, message: str, *, incomplete: bool = True) -> None:
        """Record a limitation; ``incomplete`` also downgrades the phase status.

        ``incomplete=False`` is for planned reductions (a setting the operator turned
        off, or a check that does not apply to this target) - they are still reported
        so no scan silently looks like full discovery.
        """
        if message not in self.limitations:
            self.limitations.append(message)
        if incomplete:
            self.incomplete = True
        ctx.graph.add_limitation(self.key, message)
        ctx.logger.info("phase01 limitation: %s", message)

    def _write_artifact(self, ctx: ScanContext) -> None:
        """Persist a bounded machine-readable summary of this phase's discovery."""
        payload = {
            "target": ctx.target_url,
            "root_domain": ctx.scope.root_domain,
            "stats": self.stats.as_dict(),
            "limitations": self.limitations,
            "fingerprint_source": self.library.source,
            "hosts": [
                {
                    "hostname": h.hostname,
                    "url": h.url,
                    "status_code": h.status_code,
                    "title": h.title,
                    "server": h.server,
                    "ip": h.ip,
                    "technologies": h.technologies,
                    "in_scope": h.in_scope,
                }
                for h in ctx.graph.hosts.values()
            ],
            "subdomains": [
                {"name": s.name, "source": s.source, "resolved": s.resolved, "ips": s.ips}
                for s in ctx.graph.subdomains.values()
            ],
            "surfaces": [
                {
                    "category": s.category,
                    "kind": s.hit.kind,
                    "url": s.hit.url,
                    "status": s.hit.status,
                    "title": s.hit.title,
                    "confidence": round(s.hit.confidence, 2),
                    "meta": s.hit.meta,
                }
                for s in self.surfaces
            ],
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "affected_url": f.affected_url,
                    "evidence_count": len(f.evidence),
                }
                for f in ctx.graph.findings_by_phase(self.number)
            ],
            "http": ctx.http.stats(),
        }
        try:
            path = ctx.save_evidence(
                "attack_surface.json",
                json.dumps(payload, indent=2, default=str),
                subdir="phase01",
            )
            self._artifacts = [path]
        except OSError as exc:  # evidence writing must never fail the phase
            ctx.logger.warning("phase01: could not write evidence artifact: %s", exc)

    # ------------------------------------------------------------------ #
    # 1. Root target
    # ------------------------------------------------------------------ #
    async def _register_root(self, ctx: ScanContext):
        """Fetch the target once and register it as the first in-scope host."""
        resp = await ctx.fetch_and_remember(ctx.target_url, source="phase01:root")
        hostname = ctx.scope.root_host
        technologies = self._fingerprint(resp, ctx, source="root-page")

        record = HostRecord(
            hostname=hostname,
            ip=hostname if is_ip_literal(hostname) else None,
            port=ctx.scope.port,
            scheme=ctx.scope.scheme,
            url=resp.url or ctx.target_url,
            status_code=resp.status if resp.reachable else None,
            title=extract_title(resp.text) if resp.text else None,
            server=resp.header("server") or None,
            technologies=[hit.label for hit in technologies],
            source="root-target",
            in_scope=True,
            meta={
                "target_url": ctx.target_url,
                "content_type": resp.content_type,
                "elapsed_ms": resp.elapsed_ms,
                "error": resp.error,
            },
        )
        ctx.graph.add_host(record)
        ctx.graph.add_asset("host", hostname, source="root-target", url=record.url)
        if not is_ip_literal(hostname):
            ctx.graph.add_asset("domain", ctx.scope.root_domain, source="root-target")

        for hit in technologies:
            self._add_technology(ctx, hit, source="root-page")

        ctx.logger.info(
            "phase01: root %s -> %s (%s ms) technologies=%s",
            ctx.target_url,
            resp.status,
            resp.elapsed_ms,
            [h.label for h in technologies],
        )
        await ctx.emit(
            "phase_log",
            phase=self.key,
            message=f"Root target responded {resp.status} with {len(technologies)} technology signal(s)",
        )
        return resp

    def _fingerprint(self, resp: Any, ctx: ScanContext, source: str = "") -> list[TechnologyHit]:
        """Fingerprint one response and return merged, evidence-backed hits."""
        if resp is None:
            return []
        headers = dict(getattr(resp, "headers", {}) or {})
        body = getattr(resp, "text", "") or ""
        set_cookie = []
        for key, value in headers.items():
            if key.lower() == "set-cookie":
                set_cookie.append(value)
        # httpx collapses multiple Set-Cookie headers; the raw map keeps the last one,
        # so also scan the body-less header map for cookie names.
        cookie_names = extract_cookie_names(set_cookie)
        asset_urls = extract_asset_urls(body)
        hits = merge_hits(
            self.library.match(
                headers=headers,
                cookies=cookie_names,
                body=body,
                asset_urls=asset_urls,
            ),
            generic_signals(headers, body),
        )
        if ctx.logger.isEnabledFor(10):  # DEBUG
            for hit in hits:
                ctx.logger.debug("phase01: fingerprint %s evidence=%s", hit.label, hit.evidence)
        return hits

    def _add_technology(self, ctx: ScanContext, hit: TechnologyHit, source: str) -> None:
        ctx.graph.add_asset(
            "technology",
            hit.name,
            source=source or hit.source,
            meta={
                "version": hit.version or "",
                "category": hit.category,
                "evidence": hit.evidence[:4],
                "confidence": round(hit.confidence, 2),
            },
        )

    # ------------------------------------------------------------------ #
    # 2. DNS
    # ------------------------------------------------------------------ #
    async def _resolve_dns(self, ctx: ScanContext) -> None:
        domain = ctx.scope.root_domain
        if not domain:
            self._limit(ctx, "Root domain could not be derived; DNS discovery skipped")
            return

        if is_ip_literal(domain):
            record = DnsRecord(name=domain, rtype="A" if ":" not in domain else "AAAA",
                               value=domain, source="local")
            ctx.graph.add_dns(record)
            ctx.graph.add_asset("ip", domain, source="target-url",
                                meta={"record": record.rtype, "name": domain})
            host = ctx.graph.hosts.get(ctx.scope.root_host)
            if host is not None and not host.ip:
                host.ip = domain
            self.stats.dns_records = len(ctx.graph.dns_records)
            ctx.logger.info("phase01: root is an IP literal (%s); DNS lookups not required", domain)
            return

        answers, error = await resolve_records(domain, timeout=ctx.settings.request_timeout)
        if error:
            self._limit(ctx, f"DNS discovery incomplete: {error}")
        for answer in answers:
            ctx.graph.add_dns(
                DnsRecord(name=domain, rtype=answer.rtype, value=answer.value,
                          ttl=answer.ttl, source="dns")
            )
            if answer.rtype in {"A", "AAAA"}:
                host = ctx.graph.hosts.get(ctx.scope.root_host)
                if host is not None and not host.ip:
                    host.ip = answer.value
                ctx.graph.add_asset("ip", answer.value, source="dns",
                                    meta={"record": answer.rtype, "name": domain})

        self.stats.dns_records = len(ctx.graph.dns_records)
        ctx.logger.info(
            "phase01: %s DNS records for %s (types=%s)",
            len(answers),
            domain,
            sorted({a.rtype for a in answers}),
        )
        await ctx.emit(
            "phase_log",
            phase=self.key,
            message=f"Resolved {len(answers)} DNS record(s) for {domain}",
        )

    # ------------------------------------------------------------------ #
    # 3. Subdomain enumeration
    # ------------------------------------------------------------------ #
    async def _enumerate_subdomains(self, ctx: ScanContext) -> None:
        domain = ctx.scope.root_domain
        if not ctx.settings.enable_subdomain_enum:
            self._limit(
                ctx,
                "Subdomain enumeration disabled by settings (enable_subdomain_enum=false); "
                "discovery is limited to the root target",
                incomplete=False,
            )
            return
        if is_ip_literal(domain):
            self._limit(
                ctx,
                "Target is an IP literal, so crt.sh/subfinder subdomain enumeration is "
                "not applicable and no subdomains were enumerated",
                incomplete=False,
            )
            return

        candidates: dict[str, set[str]] = {}

        # Subdomain enumeration and live-host probing both use the shared HTTP/S
        # budget; run the two cheap passive sources concurrently to keep the phase
        # from serialising a slow crt.sh query behind subfinder.
        crtsh_result, binary_result = await asyncio.gather(
            self._crtsh_subdomains(ctx, domain) if ctx.settings.crtsh_enabled
            else _skipped_crtsh(self, ctx),
            self._binary_subdomains(ctx, domain),
        )
        for name in crtsh_result:
            candidates.setdefault(name, set()).add("crt.sh")
        for source, names in binary_result.items():
            for name in names:
                candidates.setdefault(name, set()).add(source)

        if not candidates:
            self._limit(
                ctx,
                "No subdomain source returned data (crt.sh and local enumeration binaries were "
                "unavailable or empty); discovery is limited to the root target",
            )
            return

        ordered = rank_subdomain_candidates(candidates)
        capped = ordered[: min(MAX_SUBDOMAIN_CANDIDATES, max(1, ctx.settings.max_hosts * 20))]
        if len(capped) < len(ordered):
            self._limit(
                ctx,
                f"Subdomain candidate list capped at {len(capped)} of {len(ordered)} names "
                "for bounded resolution (high-signal labels prioritised)",
            )

        addresses = await resolve_addresses(
            [name for name in capped], timeout=3.0, concurrency=min(8, ctx.settings.concurrency * 2)
        )
        unresolved = 0
        for name in capped:
            ips = addresses.get(name, [])
            if not ips:
                unresolved += 1
            ctx.graph.add_subdomain(
                SubdomainRecord(
                    name=name,
                    source=",".join(sorted(candidates[name])),
                    resolved=bool(ips),
                    ips=ips[:5],
                    in_scope=ctx.scope.in_scope_domain(name),
                )
            )
            for ip in ips[:3]:
                ctx.graph.add_asset("ip", ip, source="subdomain-dns", meta={"name": name})

        self.stats.subdomains = len(ctx.graph.subdomains)
        self.stats.subdomain_sources = sorted({s for names in candidates.values() for s in names})
        ctx.logger.info(
            "phase01: %s subdomain(s) from %s (%s unresolved)",
            self.stats.subdomains,
            self.stats.subdomain_sources,
            unresolved,
        )
        await ctx.emit(
            "phase_log",
            phase=self.key,
            message=(
                f"Enumerated {self.stats.subdomains} subdomain(s) via "
                f"{', '.join(self.stats.subdomain_sources)}"
            ),
        )

    async def _crtsh_subdomains(self, ctx: ScanContext, domain: str) -> list[str]:
        """Query crt.sh certificate transparency logs (no API key needed)."""
        url = CRTSH_URL.format(domain=domain)
        # crt.sh is frequently cold for busy domains, so give it its own generous
        # timeout instead of the per-request default and retry once after a throttle.
        crtsh_timeout = max(20.0, float(ctx.settings.request_timeout) * 3)
        resp = await self._crtsh_fetch(ctx, url, crtsh_timeout)
        # crt.sh answers 429/502/503/504 under load; one short backoff usually clears it.
        if resp.status in (429, 502, 503, 504):
            await asyncio.sleep(2.0)
            resp = await self._crtsh_fetch(ctx, url, crtsh_timeout)
        if resp.error and "timeout" in str(resp.error).lower():
            self._limit(
                ctx,
                f"crt.sh did not answer within {crtsh_timeout:.0f}s ({resp.error}); "
                "certificate-transparency subdomains are missing (crt.sh is often slow "
                "for busy domains)",
            )
            return []
        if not resp.ok or resp.status is None:
            self._limit(ctx, f"crt.sh query failed ({resp.error or 'no response'}); "
                             "certificate-transparency subdomains are missing")
            return []
        if resp.status >= 400:
            self._limit(ctx, f"crt.sh returned HTTP {resp.status}; certificate-transparency "
                             "subdomains are missing")
            return []
        payload = resp.json()
        if not isinstance(payload, list):
            self._limit(ctx, f"crt.sh response for {domain} was not a JSON array; "
                             "no subdomains parsed from it")
            return []
        names = parse_crtsh_names(payload, domain)
        ctx.graph.add_asset("domain", domain, source="crt.sh")
        self.extra_evidence["crtsh"] = {"certificates": len(payload), "names": len(names)}
        ctx.logger.info("phase01: crt.sh returned %s name(s) (%s unique)", len(payload), len(names))
        return names

    async def _crtsh_fetch(self, ctx: ScanContext, url: str, timeout: float) -> Any:
        """Fetch crt.sh through the shared HTTP engine with a longer per-call timeout.

        ``HttpEngine`` builds its client with ``settings.request_timeout``; crt.sh
        needs longer for a cold query. The timeout is widened only for this call
        (the phase awaits it before further target traffic), so the request still
        goes through the engine's scope check, rate limiter, size cap and counters.
        """
        engine = ctx.http
        await engine.start()
        client = engine._client
        if client is None:  # pragma: no cover - start() always creates the client
            return await engine.fetch(url, allow_out_of_scope=True, max_bytes=1_500_000)
        original = client.timeout
        try:
            client.timeout = httpx.Timeout(timeout, connect=min(10.0, timeout))
            return await engine.fetch(
                url, allow_out_of_scope=True, max_bytes=1_500_000, use_cache=False
            )
        finally:
            client.timeout = original

    async def _binary_subdomains(self, ctx: ScanContext, domain: str) -> dict[str, list[str]]:
        """Run every available passive enumeration binary, recording limitations."""
        results: dict[str, list[str]] = {}
        plan: list[tuple[str, Any, float]] = (
            ("subfinder", subfinder_domains, SUBFINDER_TIMEOUT),
            ("assetfinder", assetfinder_domains, ASSETFINDER_TIMEOUT),
            ("findomain", findomain_domains, FINDDOMAIN_TIMEOUT),
            ("amass", amass_domains, AMASS_TIMEOUT),
        )
        missing: list[str] = []
        failed: list[str] = []
        for name, runner, timeout in plan:
            if tool_path(name, ctx.settings) is None:
                missing.append(name)
                continue
            try:
                names = await runner(domain, ctx.settings, timeout)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # a broken binary must not break the phase
                ctx.logger.warning("phase01: %s enumeration failed: %s", name, exc)
                failed.append(f"{name} ({type(exc).__name__})")
                continue
            if names is None:
                failed.append(name)
                continue
            results[name] = names
            ctx.logger.info("phase01: %s returned %s subdomain(s)", name, len(names))
            await ctx.emit("phase_log", phase=self.key,
                           message=f"{name} returned {len(names)} subdomain candidate(s)")
        if missing:
            self._limit(
                ctx,
                f"External enumeration tool(s) not installed: {', '.join(missing)} "
                "(subfinder/crt.sh results only; install them for deeper coverage)",
            )
        if failed:
            self._limit(
                ctx,
                f"External enumeration tool(s) ran but produced no usable output: "
                f"{', '.join(failed)}",
            )
        return results

    # ------------------------------------------------------------------ #
    # 4. Live host probing
    # ------------------------------------------------------------------ #
    async def _probe_subdomains(self, ctx: ScanContext) -> None:
        """Probe resolved in-scope subdomains for a live HTTP(S) service."""
        if not ctx.graph.subdomains:
            return
        resolved = [
            record.name
            for record in ctx.graph.subdomains.values()
            if record.resolved and record.in_scope and record.name not in ctx.graph.hosts
        ]
        budget = max(1, int(ctx.settings.max_hosts) - 1)  # root already probed
        if len(resolved) > budget:
            self._limit(
                ctx,
                f"Live host probing capped at {budget} of {len(resolved)} resolved subdomain(s) "
                "(settings.max_hosts); remaining hosts were not probed",
            )
            resolved = resolved[:budget]
        if not resolved:
            return
        self.stats.hosts_probed = len(resolved)

        sem = asyncio.Semaphore(max(1, ctx.settings.concurrency))

        async def _probe(hostname: str):
            async with sem:
                last = None
                for scheme in ("https", "http"):
                    resp = await ctx.http.fetch(
                        f"{scheme}://{hostname}", max_bytes=HOST_MAX_BYTES
                    )
                    last = resp
                    if resp.reachable:
                        return hostname, resp
                return hostname, last

        probed = 0
        tasks = [_probe(host) for host in resolved]
        for chunk_start in range(0, len(tasks), 25):
            await ctx.checkpoint()
            chunk = tasks[chunk_start : chunk_start + 25]
            for hostname, resp in await asyncio.gather(*chunk):
                probed += 1
                if resp is None or not resp.reachable:
                    ctx.logger.info("phase01: %s did not answer over http(s)", hostname)
                    continue
                self._register_host(ctx, hostname, resp, source="subdomain-probe")

        await ctx.emit(
            "phase_log",
            phase=self.key,
            message=f"Probed {probed} resolved subdomain host(s) over http(s)",
        )

    def _register_host(self, ctx: ScanContext, hostname: str, resp: Any, source: str) -> HostRecord:
        """Fingerprint a live host response and record it in the graph."""
        technologies = self._fingerprint(resp, ctx, source=source)
        for hit in technologies:
            self._add_technology(ctx, hit, source=source)
        subdomain = ctx.graph.subdomains.get(hostname.lower())
        ip = subdomain.ips[0] if subdomain and subdomain.ips else None
        record = HostRecord(
            hostname=hostname,
            ip=ip,
            port=urlsplit(resp.url).port if resp.url else None,
            scheme=urlsplit(resp.url).scheme if resp.url else "https",
            url=resp.url,
            status_code=resp.status,
            title=extract_title(resp.text) if resp.text else None,
            server=resp.header("server") or None,
            technologies=[hit.label for hit in technologies],
            source=source,
            in_scope=ctx.scope.in_scope_domain(hostname),
            meta={"content_type": resp.content_type, "elapsed_ms": resp.elapsed_ms},
        )
        ctx.graph.add_host(record)
        ctx.graph.add_asset("host", hostname, source=source, url=record.url)
        ctx.remember(resp, source=f"phase01:{source}")
        return record

    async def _httpx_cross_check(self, ctx: ScanContext) -> None:
        """Optional httpx run as an independent status/title/technology check."""
        if tool_path("httpx", ctx.settings) is None:
            self._limit(
                ctx,
                "httpx binary not installed; host probing has no independent cross-check "
                "(titles/technologies come from the built-in HTTP engine only)",
            )
            return
        targets = [h.url for h in ctx.graph.live_hosts() if h.url][:25]
        targets += [f"https://{s.name}" for s in ctx.graph.subdomains.values() if s.resolved][:25]
        targets = list(dict.fromkeys(targets))
        if not targets:
            return
        try:
            results = await httpx_probe(targets, ctx.settings, timeout=HTTPX_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - external binary safety net
            ctx.logger.warning("phase01: httpx cross-check failed: %s", exc)
            self._limit(ctx, f"httpx cross-check failed ({type(exc).__name__}); titles/tech rely on "
                             "the built-in HTTP engine only")
            return
        if not results:
            self._limit(
                ctx,
                "httpx cross-check produced no output; titles/technologies rely on the "
                "built-in HTTP engine only",
                incomplete=False,
            )
            return
        self.extra_evidence["httpx"] = results
        for result in results:
            hostname = (result.get("host") or "").lower()
            if not hostname or not ctx.scope.in_scope_domain(hostname):
                continue
            record = ctx.graph.hosts.get(hostname)
            techs = [t for t in result.get("technologies") or [] if t]
            if record is None:
                if not result.get("status_code"):
                    continue
                ctx.graph.add_host(
                    HostRecord(
                        hostname=hostname,
                        ip=result.get("host") or None,
                        url=result.get("url") or None,
                        status_code=int(result["status_code"]),
                        title=result.get("title") or None,
                        server=result.get("webserver") or None,
                        technologies=techs,
                        source="httpx",
                        in_scope=True,
                        meta={"cross_check": "httpx"},
                    )
                )
                for name in techs:
                    ctx.graph.add_asset("technology", name.split(":")[0],
                                        source="httpx", meta={"version": _split_version(name)})
                continue
            record.meta.setdefault("httpx_status", result.get("status_code"))
            if not record.title and result.get("title"):
                record.title = result["title"]
            for name in techs:
                if name not in record.technologies:
                    record.technologies.append(name)
                ctx.graph.add_asset("technology", name.split(":")[0],
                                    source="httpx", meta={"version": _split_version(name)})
        ctx.logger.info("phase01: httpx cross-check returned %s result(s)", len(results))
        await ctx.emit("phase_log", phase=self.key,
                       message=f"httpx cross-check covered {len(results)} endpoint(s)")

    def _detect_staging_hosts(self, ctx: ScanContext) -> None:
        """Flag non-production hostnames as staging environments."""
        for host in ctx.graph.live_hosts():
            hint = is_staging_host(host.hostname)
            if not hint:
                continue
            ctx.graph.add_asset(
                "staging",
                host.url or host.hostname,
                source="hostname-heuristic",
                meta={"hostname": host.hostname, "hint": hint, "status": host.status_code},
            )
            self.stats.staging_environments += 1

    # ------------------------------------------------------------------ #
    # 5. Surface discovery
    # ------------------------------------------------------------------ #
    async def _discover_surfaces(self, ctx: ScanContext) -> None:
        origins = ctx.graph.live_origins()
        if not origins:
            self._limit(ctx, "No live origin available; well-known path discovery was skipped")
            return

        groups, source = load_admin_paths()
        if source == "builtin-fallback":
            self._limit(
                ctx,
                "intelligence/fingerprints/admin_paths.json is missing or invalid; using the "
                "built-in minimal path catalogue",
            )

        per_origin = max(10, SURFACE_REQUEST_BUDGET // max(1, len(origins)))
        plan = build_probe_plan(groups, per_origin)
        if not plan:
            self._limit(ctx, "No probe paths configured; surface discovery was skipped")
            return

        budget_left = SURFACE_REQUEST_BUDGET
        for origin in origins:
            await ctx.checkpoint()
            if budget_left <= 0:
                self._limit(
                    ctx,
                    f"Well-known path probing budget ({SURFACE_REQUEST_BUDGET} requests) was "
                    f"exhausted before {origin}; that origin was not probed",
                )
                break
            origin_plan = plan[:budget_left]
            responses = await self._probe_paths(ctx, origin, origin_plan)
            budget_left -= len(origin_plan)
            self._classify_responses(ctx, origin, origin_plan, responses)
            await self._graphql_probes(ctx, origin)
            await ctx.checkpoint()

        await ctx.emit(
            "phase_log",
            phase=self.key,
            message=(
                f"Probed {self.stats.surface_probes} well-known path(s) across {len(origins)} origin(s)"
            ),
        )

    async def _probe_paths(
        self, ctx: ScanContext, origin: str, plan: Sequence[tuple[str, str]]
    ) -> dict[str, Any]:
        """Fetch the planned paths for one origin in bounded batches."""
        urls = [(category, f"{origin.rstrip('/')}{path}") for category, path in plan]
        responses: dict[str, Any] = {}
        batch_size = max(1, ctx.settings.concurrency)
        for start in range(0, len(urls), batch_size):
            await ctx.checkpoint()
            batch = urls[start : start + batch_size]
            fetched = await asyncio.gather(
                *(
                    ctx.http.fetch(url, max_bytes=SURFACE_MAX_BYTES, use_cache=True)
                    for _, url in batch
                )
            )
            for (_, url), resp in zip(batch, fetched):
                responses[url] = resp
                self.stats.surface_probes += 1
        return responses

    def _classify_responses(
        self,
        ctx: ScanContext,
        origin: str,
        plan: Sequence[tuple[str, str]],
        responses: dict[str, Any],
    ) -> None:
        """Turn probe responses into assets, API routes and evidence-backed findings."""
        for category, path in plan:
            url = f"{origin.rstrip('/')}{path}"
            resp = responses.get(url)
            if resp is None or resp.error or resp.status is None:
                continue
            hits: list[SurfaceHit] = []
            primary: SurfaceHit | None = None
            if category == "admin":
                primary = classify_admin(resp)
            elif category == "debug":
                primary = classify_debug(path, resp) or classify_monitoring(path, resp)
            elif category == "documentation":
                primary = classify_documentation(path, resp)
            elif category == "monitoring":
                primary = classify_monitoring(path, resp)
                if primary is None:
                    primary = classify_debug(path, resp)
            elif category == "api":
                primary = classify_api(path, resp)
            elif category == "upload":
                primary = classify_upload(path, resp)
            elif category == "staging":
                primary = classify_staging(path, resp)
            elif category == "graphql":
                # GraphQL is confirmed with a POST introspection probe below.
                continue
            if primary is not None:
                hits.append(primary)

            for hit in hits:
                self._record_surface(ctx, hit, resp, category)

            if category == "documentation":
                self._record_api_bases(ctx, origin, resp)

    def _record_surface(
        self, ctx: ScanContext, hit: SurfaceHit, resp: Any, category: str
    ) -> None:
        """Persist one classified surface as an asset plus a :class:`SurfaceResult`."""
        key = (hit.kind, hit.url.rstrip("/"))
        if key in self._seen_surfaces:
            return
        self._seen_surfaces.add(key)
        kind = hit.kind
        ctx.graph.add_asset(
            kind,
            hit.url,
            source=f"phase01:path-probe:{category}",
            url=hit.url,
            meta={
                "status": hit.status,
                "title": hit.title,
                "category": category,
                "confidence": round(hit.confidence, 2),
                **hit.meta,
            },
        )
        self.surfaces.append(SurfaceResult(hit=hit, resp=resp, category=category))
        # Cache the body so later phases (secrets, cloud, headers) can analyse it
        # without refetching; the graph enforces its own document cap.
        if getattr(resp, "status", None) and resp.status < 400:
            ctx.remember(resp, source=f"phase01:surface:{kind}")
        counter = {
            "admin_panel": "admin_panels",
            "debug_interface": "debug_interfaces",
            "monitoring": "monitoring",
            "documentation": "documentation",
            "api": "api_bases",
            "upload_service": "upload_services",
            "staging": "staging_environments",
            "graphql": "graphql_endpoints",
        }.get(kind)
        if counter:
            setattr(self.stats, counter, getattr(self.stats, counter) + 1)
        ctx.logger.info("phase01: surface %s %s (%s)", kind, hit.url, hit.status)

    def _record_api_bases(self, ctx: ScanContext, origin: str, resp: Any) -> None:
        """Record API base URLs declared by an OpenAPI/Swagger document."""
        text = getattr(resp, "text", "") or ""
        for base, evidence in api_bases_from_spec(text, origin):
            ctx.graph.add_asset(
                "api",
                base,
                source="phase01:openapi-spec",
                url=getattr(resp, "url", None),
                meta={"evidence": evidence, "spec_url": getattr(resp, "url", "")},
            )
            self.stats.api_bases += 1
            ctx.logger.info("phase01: API base declared by spec: %s", base)

    async def _graphql_probes(self, ctx: ScanContext, origin: str) -> None:
        """Confirm GraphQL endpoints with a minimal introspection POST."""
        for path in GRAPHQL_PROBE_PATHS:
            await ctx.checkpoint()
            url = f"{origin.rstrip('/')}{path}"
            resp = await ctx.http.fetch(
                url,
                method="POST",
                headers={"content-type": "application/json", "accept": "application/json"},
                data=GRAPHQL_PROBE_PAYLOAD,
                max_bytes=SURFACE_MAX_BYTES,
                use_cache=False,
            )
            if not resp.ok or resp.status is None or resp.status >= 500:
                continue
            payload = resp.json()
            if not isinstance(payload, dict) or not ("data" in payload or "errors" in payload):
                continue
            hit = SurfaceHit(
                category="graphql",
                url=url,
                kind="graphql",
                status=resp.status,
                title="",
                content_type=resp.content_type,
                confidence=0.9 if "data" in payload else 0.75,
                meta={
                    "introspection": "data" in payload,
                    "error_count": len(payload.get("errors") or []),
                    "data_keys": sorted(str(k) for k in (payload.get("data") or {}))[:6]
                    if isinstance(payload.get("data"), dict) else [],
                },
            )
            self._record_surface(ctx, hit, resp, "graphql")
            ctx.graph.add_api_route(
                ApiRouteRecord(
                    url=url,
                    method="POST",
                    kind="graphql",
                    source="phase01:graphql-probe",
                    meta={"introspection_accepted": "data" in payload},
                )
            )
            break

    # ------------------------------------------------------------------ #
    # 6. Cloud / CDN / integration references
    # ------------------------------------------------------------------ #
    def _collect_references(self, ctx: ScanContext) -> None:
        """Collect CDN, object-storage and third-party integration references."""
        seen_kinds: set[tuple[str, str]] = set()
        for doc in ctx.graph.documents.values():
            for provider, kind in cdn_from_headers(doc.headers or {}):
                key = (kind, provider)
                if key in seen_kinds:
                    continue
                seen_kinds.add(key)
                ctx.graph.add_asset(kind, provider, source="header-evidence",
                                    url=doc.url, meta={"evidence": "response header"})
                if kind == "cdn":
                    self.stats.cloud_references += 1
            for ref in extract_cloud_references(doc.text):
                key = (ref.kind, ref.value.lower())
                if key in seen_kinds:
                    continue
                seen_kinds.add(key)
                ctx.graph.add_asset(
                    ref.kind,
                    ref.value,
                    source=f"body-reference:{ref.provider}",
                    url=doc.url,
                    meta={"provider": ref.provider, "referenced_from": doc.url},
                )
                self.stats.cloud_references += 1
            integrations = extract_integrations(extract_asset_urls(doc.text), doc.text)
            for name in integrations:
                ctx.graph.add_asset("integration", name, source="html-reference",
                                    url=doc.url, meta={"referenced_from": doc.url})
                self.stats.integrations += 1

        # Deduplicate counters against the graph rather than loop bookkeeping.
        self.stats.cloud_references = sum(
            1 for a in ctx.graph.assets.values()
            if a.kind in {"cdn", "object_storage", "cloud_reference"}
        )
        self.stats.integrations = sum(1 for a in ctx.graph.assets.values() if a.kind == "integration")
        ctx.logger.info(
            "phase01: %s cloud reference(s), %s third-party integration(s)",
            self.stats.cloud_references,
            self.stats.integrations,
        )

    # ------------------------------------------------------------------ #
    # 7. Optional port scan
    # ------------------------------------------------------------------ #
    async def _port_scan(self, ctx: ScanContext) -> None:
        """Bounded nmap port scan of the root target IP (optional)."""
        nmap = tool_path("nmap", ctx.settings)
        if nmap is None:
            self._limit(ctx, "nmap binary not installed; no port-level service discovery was performed")
            return
        host = ctx.graph.hosts.get(ctx.scope.root_host)
        target = (host.ip if host and host.ip else None) or (
            ctx.scope.root_host if is_ip_literal(ctx.scope.root_host) else None
        )
        if not target:
            self._limit(ctx, "Root target has no resolvable IP; nmap port discovery was skipped")
            return
        cmd = [
            nmap, "-Pn", "-sT", "-p", NMAP_PORTS, "-T3",
            "--host-timeout", "30s", "--max-retries", "1", "-oG", "-", target,
        ]
        try:
            code, out, err = await run_tool(cmd, timeout=NMAP_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - external binary safety net
            ctx.logger.warning("phase01: nmap failed: %s", exc)
            self._limit(ctx, f"nmap port discovery failed ({type(exc).__name__})")
            return
        if code != 0 or not out.strip():
            self._limit(
                ctx,
                f"nmap port discovery produced no usable output (exit {code}"
                f"{', ' + err.strip()[:120] if err.strip() else ''})",
            )
            return
        ports = parse_ports_from_nmap_grepable(out)
        for entry in ports[:30]:
            ctx.graph.add_asset(
                "service",
                f"{target}:{entry['port']}/{entry['protocol']}",
                source="nmap",
                meta={"service": entry["service"], "port": entry["port"], "host": target},
            )
        # A live HTTP service on a non-standard port is itself attack surface worth
        # recording, but it is only reported when nmap observed the port open.
        web_ports = [p for p in ports if p["port"] in {80, 443, 8000, 8080, 8443, 8888, 8899, 9000, 3000, 5000}]
        for entry in web_ports:
            ctx.graph.add_asset(
                "service",
                f"{target}:{entry['port']}/http",
                source="nmap",
                meta={"port": entry["port"], "host": target, "protocol": "http"},
            )
        self.stats.open_ports = len(ports)
        self.extra_evidence["nmap"] = {"target": target, "open_ports": ports}
        ctx.logger.info("phase01: nmap found %s open port(s) on %s", len(ports), target)
        await ctx.emit("phase_log", phase=self.key,
                       message=f"Port discovery: {len(ports)} open port(s) on {target}")
        if ports:
            ctx.note(
                "Phase 1 port discovery: "
                + ", ".join(f"{p['port']}/{p['protocol']}({p['service'] or 'unknown'})"
                            for p in ports[:12])
            )

    # ------------------------------------------------------------------ #
    # 8. Findings
    # ------------------------------------------------------------------ #
    def _raise_findings(self, ctx: ScanContext) -> None:
        """Create evidence-backed findings for exposed admin/debug surfaces."""
        for surface in self.surfaces:
            hit, resp = surface.hit, surface.resp
            if hit.kind == "admin_panel":
                self._finding_admin_panel(ctx, hit, resp)
            elif hit.kind == "debug_interface":
                self._finding_debug_interface(ctx, hit, resp)
            elif hit.kind == "monitoring" and hit.meta.get("format") == "prometheus":
                self._finding_monitoring(ctx, hit, resp)

    def _finding_admin_panel(self, ctx: ScanContext, hit: SurfaceHit, resp: Any) -> None:
        protected = bool(hit.meta.get("auth_required"))
        severity = Severity.INFO if protected else Severity.LOW
        ctx.add_finding(
            title=f"Administrative interface reachable: {hit.url}",
            category="Attack Surface Exposure",
            severity=severity,
            description=(
                f"An administrative interface is served at {hit.url} and returns HTTP {hit.status}"
                + (f" with the title {hit.title!r}" if hit.title else "")
                + (
                    ". The interface requires authentication, so it is an attack surface rather "
                    "than an open control panel."
                    if protected
                    else ". The page is reachable without authentication in this request, which "
                    "exposes a login form and administrative functionality to the internet."
                )
            ),
            affected_url=hit.url,
            affected_asset=hit.url,
            phase=self.number,
            detection_method="well-known admin path probe with body/title classification",
            confidence=hit.confidence,
            evidence=[ctx.http_evidence(resp, {"surface": "admin_panel", **hit.meta})],
            impact=(
                "An internet-exposed administrative interface expands the credential-attack and "
                "vulnerability surface and may reveal product versions, usernames or tenant names."
            ),
            attack_scenario=(
                "An unauthenticated attacker enumerates the panel, fingerprints its product and "
                "version, then attempts default credentials, password spraying or known "
                "vulnerabilities for that product."
            ),
            remediation=(
                "Restrict administrative interfaces to trusted networks or a VPN, enforce strong "
                "authentication with MFA, rate-limit failed logins and keep the panel patched."
            ),
            cwe=["CWE-284", "CWE-668"],
            phase_key=self.key,
            tags=["attack_surface", "admin", "exposure"],
            meta={"status": hit.status, "title": hit.title, "auth_required": protected},
        )

    def _finding_debug_interface(self, ctx: ScanContext, hit: SurfaceHit, resp: Any) -> None:
        path = urlsplit(hit.url).path.lower()
        sensitive = bool(hit.meta.get("sensitive_content"))
        high_value = bool(hit.meta.get("high_value"))

        if "actuator" in path:
            severity = Severity.HIGH if sensitive else Severity.MEDIUM
            title = f"Spring Boot Actuator endpoint exposed: {hit.url}"
            impact = (
                "Actuator endpoints disclose runtime configuration, environment properties and "
                "health details, which frequently include datasource URLs and credentials."
            )
        elif "phpinfo" in path:
            severity = Severity.MEDIUM if sensitive else Severity.LOW
            title = f"phpinfo() disclosure page exposed: {hit.url}"
            impact = (
                "phpinfo() output reveals exact PHP and OS versions, filesystem paths, loaded "
                "extensions and potentially environment variables that accelerate exploitation."
            )
        elif "server-status" in path or "server-info" in path:
            severity = Severity.MEDIUM if sensitive else Severity.LOW
            title = f"Apache {path.rsplit('/', 1)[-1]} page exposed: {hit.url}"
            impact = (
                "Apache status/info output discloses server version, modules, virtual hosts and "
                "live request URLs, including internal hostnames and application paths."
            )
        elif hit.meta.get("markers") and "metrics" in str(hit.meta.get("markers")):
            severity = Severity.LOW
            title = f"Metrics endpoint exposed: {hit.url}"
            impact = "Metrics endpoints disclose internal service names, versions and traffic volumes."
        else:
            severity = Severity.MEDIUM if (sensitive or high_value) else Severity.LOW
            title = f"Debug interface exposed: {hit.url}"
            impact = (
                "Debug endpoints disclose runtime state, configuration or environment values that "
                "help an attacker map the deployment."
            )

        ctx.add_finding(
            title=title,
            category="Debug Interface Exposure",
            severity=severity,
            description=(
                f"{hit.url} returns HTTP {hit.status} and exposes a debug/diagnostic interface"
                + (f" (detected via {', '.join(hit.meta.get('markers') or [])})" if hit.meta.get("markers") else "")
                + (" whose body contains configuration-like values such as passwords, tokens or "
                   "connection strings." if sensitive else ".")
            ),
            affected_url=hit.url,
            affected_asset=hit.url,
            phase=self.number,
            detection_method="well-known debug path probe with content classification",
            confidence=hit.confidence,
            evidence=[ctx.http_evidence(resp, {"surface": "debug_interface", **hit.meta})],
            impact=impact,
            attack_scenario=(
                "An unauthenticated attacker requests the diagnostic endpoint, harvests internal "
                "hostnames, filesystem paths, versions and any leaked credentials, then uses them "
                "for lateral movement or targeted exploitation."
            ),
            remediation=(
                "Disable the diagnostic endpoint in production (or expose it only on the "
                "management network), strip sensitive properties, and require authentication."
            ),
            cwe=["CWE-200", "CWE-215"],
            phase_key=self.key,
            tags=["attack_surface", "debug", "information_disclosure"],
            meta={"status": hit.status, "path": path, "sensitive_content": sensitive},
        )

    def _finding_monitoring(self, ctx: ScanContext, hit: SurfaceHit, resp: Any) -> None:
        ctx.add_finding(
            title=f"Prometheus-compatible metrics endpoint exposed: {hit.url}",
            category="Monitoring Exposure",
            severity=Severity.LOW,
            description=(
                f"{hit.url} returns HTTP {hit.status} with Prometheus exposition format metrics, "
                "exposing internal service names, versions, traffic volumes and dependency labels."
            ),
            affected_url=hit.url,
            affected_asset=hit.url,
            phase=self.number,
            detection_method="well-known monitoring path probe with metrics-format detection",
            confidence=hit.confidence,
            evidence=[ctx.http_evidence(resp, {"surface": "monitoring", **hit.meta})],
            impact=(
                "Metrics reveal the internal architecture, library versions and request patterns "
                "useful for planning targeted attacks."
            ),
            attack_scenario=(
                "An attacker scrapes metrics to enumerate internal services and versions, then "
                "targets components with known vulnerabilities."
            ),
            remediation=(
                "Restrict /metrics to the monitoring network or protect it with authentication "
                "and network policy."
            ),
            cwe=["CWE-200"],
            phase_key=self.key,
            tags=["attack_surface", "monitoring", "information_disclosure"],
            meta={"status": hit.status},
        )


async def _skipped_crtsh(phase: Phase01AttackSurface, ctx: ScanContext) -> list[str]:
    """Record the disabled-crt.sh limitation while subfinder runs concurrently."""
    phase._limit(
        ctx, "crt.sh certificate-transparency source disabled by settings (crtsh_enabled=false)"
    )
    return []


def _split_version(label: str) -> str:
    """``"Nginx:1.18.0"`` -> ``"1.18.0"`` (httpx encodes versions after a colon)."""
    if ":" in label:
        return label.split(":", 1)[1].strip()
    return ""


__all__ = ["Phase01AttackSurface", "PhaseStats", "SurfaceResult"]
