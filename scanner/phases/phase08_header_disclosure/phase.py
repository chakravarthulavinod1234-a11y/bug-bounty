"""Phase 8 - HTTP Header & Metadata Disclosure.

Cheap, evidence-rich analysis of everything a response header says about the
deployment: software banners, debug flags, internal hostnames, CORS policy, CSP
strength, cacheability of user data and proxy-header trust.

Design notes
------------
* One bounded collection pass (home page, OPTIONS preflights, a bogus path and a
  handful of discovered endpoints) plus *real* CORS reflection probes that send
  ``Origin: https://evil.example`` and inspect the echoed value.
* Analysis is aggregated **per origin** so a site with 40 reflective pages yields
  one CORS finding, not forty.
* Every finding carries at least one ``http_exchange`` evidence record.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit

from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.http import HttpResponse
from scanner.engine.records import EvidenceRecord, PhaseResult, Severity
from scanner.phases.phase08_header_disclosure.analyzer import (
    HeaderIssue,
    OriginHeaderAnalysis,
)
from scanner.phases.phase08_header_disclosure.rules import load_header_rules

logger = logging.getLogger(__name__)

#: Hard cap on graph endpoints sampled per scan (home + OPTIONS + probes are extra).
MAX_ENDPOINTS_PER_ORIGIN = 15
#: Endpoints probed with a forged Origin header to detect CORS reflection.
MAX_CORS_PROBES_PER_ORIGIN = 3
#: Path that should not exist; used to read error-path headers.
BOGUS_PATH = "/nexus-header-probe-does-not-exist-9f3a"

#: Paths that are worth sampling first because they usually carry JSON payloads.
API_PREFERENCE = ("/api/", "/v1/", "/v2/", "/graphql", "/rest/")


class Phase08HeaderDisclosure(BasePhase):
    number = 8
    key = "header_disclosure"
    name = "HTTP Header & Metadata Disclosure"
    description = (
        "Server/technology banners, debug headers, internal hostnames, CORS reflection, "
        "CSP strength, user-data cacheability and missing hardening headers"
    )

    async def run(self, ctx: ScanContext) -> PhaseResult:
        rules = load_header_rules()
        origins = self._origins(ctx)
        if not origins:
            return PhaseResult.skipped("No live origin available for header analysis")

        logger.info("phase08 analysing headers for %d origin(s)", len(origins))
        await self._say(ctx, f"Analysing response headers for {len(origins)} origin(s)")

        all_issues: list[HeaderIssue] = []
        stats: dict[str, Any] = {
            "origins": len(origins),
            "responses_analysed": 0,
            "issues_by_type": {},
            "cors_reflection": False,
            "requests_made": 0,
        }
        limitations: list[str] = []
        analysed_origins: dict[str, OriginHeaderAnalysis] = {}

        for origin in origins:
            ctx.check_cancelled()
            analysis = OriginHeaderAnalysis(origin=origin, rules=rules)
            try:
                collected = await self._collect_for_origin(ctx, origin, analysis)
            except Exception as exc:  # pragma: no cover - defensive per-origin isolation
                logger.warning("phase08 collection failed for %s: %s", origin, exc)
                limitations.append(f"Header collection failed for {origin}: {exc}")
                continue
            stats["requests_made"] += collected["requests"]
            limitations.extend(collected["limitations"])

            for resp in collected["responses"]:
                analysis.add(resp)
            analysed_origins[origin] = analysis
            stats["responses_analysed"] += len(analysis.responses)

            issues = analysis.build_issues()
            all_issues.extend(issues)
            logger.info("%s: %d header issue(s) from %d response(s)",
                        origin, len(issues), len(analysis.responses))
            await ctx.checkpoint()

        # ---------------------------- findings -------------------------- #
        emitted = 0
        for issue in all_issues:
            ctx.check_cancelled()
            if self._emit(ctx, issue):
                emitted += 1
            stats["issues_by_type"][issue.kind] = stats["issues_by_type"].get(issue.kind, 0) + 1

        for origin, analysis in analysed_origins.items():
            if analysis.stats().get("cors_reflection"):
                stats["cors_reflection"] = True

        # Save the aggregated header picture as evidence for reporting.
        https_origins = [
            o for o, a in analysed_origins.items()
            if any(str(r.url).startswith("https://") for r in a.responses)
        ]
        if analysed_origins and not https_origins:
            limitations.append(
                "HSTS could not be assessed: no origin answered over HTTPS, so "
                "Strict-Transport-Security is not applicable to the collected responses"
            )

        if analysed_origins:
            snapshot = {
                origin: {
                    "responses": len(a.responses),
                    "banners": {h: sorted(v) for h, v in a.banners.items()},
                    "internal_hosts": sorted({e["value"] for e in a.internal_hosts.values()}),
                    "debug_headers": {h: e["value"] for h, e in a.debug_headers.items()},
                    "correlation_headers": sorted(a.correlation_headers),
                    "cors": [
                        {
                            "url": o.url,
                            "acao": o.acao,
                            "credentials": o.allows_credentials,
                            "requested_origin": o.requested_origin,
                            "reflected": o.reflected,
                        }
                        for o in a.cors_observations[:10]
                    ],
                    "csp": [policy[:600] for policy, _ in a.csp_observations[:3]],
                    "csp_report_only": len(a.csp_report_only),
                    "cache_candidates": [
                        {"url": r.url, "cache_control": cc, "markers": m}
                        for r, m, cc in a.cache_candidates[:10]
                    ],
                    "hardening_missing": a.hardening_missing,
                    "hardening_present": a.hardening_present,
                    "stats": a.stats(),
                }
                for origin, a in analysed_origins.items()
            }
            ctx.save_evidence("header_analysis.json", _json(snapshot), subdir="phase08")

        stats["findings"] = emitted
        stats["issues_before_dedup"] = len(all_issues)
        stats["unique_findings"] = len(
            [f for f in ctx.graph.findings.values() if f.detection_phase_key == self.key]
        )
        stats["header_rules"] = len(rules.headers)

        if not analysed_origins:
            return PhaseResult.failed(
                "Header analysis could not collect any response",
                error="no responses collected",
            )

        message = (
            f"Analysed {stats['responses_analysed']} response(s) across "
            f"{len(analysed_origins)} origin(s); produced {stats['findings']} header finding(s)"
        )
        if limitations:
            return PhaseResult.partial(message, limitations=limitations, **stats)
        return PhaseResult.completed(message, **stats)

    # ------------------------------------------------------------------ #
    # Collection
    # ------------------------------------------------------------------ #
    async def _collect_for_origin(
        self, ctx: ScanContext, origin: str, analysis: OriginHeaderAnalysis
    ) -> dict[str, Any]:
        """Fetch the bounded header corpus for one origin."""
        rules = analysis.rules
        responses: list[HttpResponse] = []
        limitations: list[str] = []
        requests = 0

        home = ctx.target_url if self._same_origin(ctx.target_url, origin) else origin + "/"
        if ctx.scope.normalize_url(home) is None:
            home = origin + "/"

        # 1. Home page (also the body source for HTML/CSP checks).
        resp = await ctx.fetch_and_remember(home, source=self.key)
        requests += 1
        if resp.error:
            limitations.append(f"Home page fetch failed for {origin}: {resp.error}")
        else:
            responses.append(resp)

        # 2. OPTIONS on the home page (reads CORS preflight metadata).
        opt = await self._fetch(ctx, home, method="OPTIONS")
        requests += 1
        if opt.error is None and opt.status is not None:
            responses.append(opt)

        # 3. Discovered endpoints, API paths first, bounded.
        endpoints = self._candidate_endpoints(ctx, origin)
        skipped = max(0, len(endpoints) - MAX_ENDPOINTS_PER_ORIGIN)
        endpoints = endpoints[:MAX_ENDPOINTS_PER_ORIGIN]
        if skipped:
            limitations.append(
                f"{skipped} discovered endpoint(s) on {origin} were not sampled "
                f"(cap {MAX_ENDPOINTS_PER_ORIGIN} per origin)"
            )
        for url in endpoints:
            ctx.check_cancelled()
            endpoint_resp = await ctx.fetch_and_remember(url, source=self.key)
            requests += 1
            if endpoint_resp.error is None and endpoint_resp.status is not None:
                responses.append(endpoint_resp)

        # 4. OPTIONS on one API endpoint.
        api_endpoint = next(
            (u for u in endpoints if self._is_api(u)),
            None,
        )
        if api_endpoint:
            api_opt = await self._fetch(ctx, api_endpoint, method="OPTIONS")
            requests += 1
            if api_opt.error is None and api_opt.status is not None:
                responses.append(api_opt)

        # 5. Bogus path - error responses often reveal the stack and proxy config.
        bogus = await self._fetch(ctx, origin + BOGUS_PATH)
        requests += 1
        if bogus.error is None and bogus.status is not None:
            responses.append(bogus)

        # 6. CORS reflection probes with a forged Origin header.
        probe_origin = str(rules.cors.get("probe_origin") or "https://evil.example")
        probe_targets = [home]
        probe_targets.extend([u for u in endpoints if self._is_api(u)][: MAX_CORS_PROBES_PER_ORIGIN - 1])
        for target in probe_targets[:MAX_CORS_PROBES_PER_ORIGIN]:
            ctx.check_cancelled()
            probe = await self._fetch(ctx, target, headers={"Origin": probe_origin})
            requests += 1
            if probe.error is None and probe.status is not None:
                analysis.register_probe_origin(probe, probe_origin)
                response_hits = [
                    v
                    for k, v in probe.headers.items()
                    if k.lower() in {"access-control-allow-origin", "access-control-allow-credentials"}
                ]
                logger.debug("CORS probe %s (Origin: %s) -> %s", target, probe_origin, response_hits)
                responses.append(probe)

        # 7. Forwarded-host echo probe (host-header handling hints, informational).
        echo = await self._fetch(
            ctx, home, headers={"X-Forwarded-Host": "nexus-probe.example.com"}
        )
        requests += 1
        if echo.error is None and echo.status is not None:
            for key, value in echo.headers.items():
                if "nexus-probe.example.com" in str(value).lower():
                    analysis.register_forwarded_echo(key, "nexus-probe.example.com", str(value))
            for location_key in ("location", "content-location", "link"):
                value = echo.header(location_key)
                if "nexus-probe.example.com" in value.lower():
                    analysis.register_forwarded_echo(location_key, "nexus-probe.example.com", value)
            responses.append(echo)

        if not responses:
            limitations.append(f"No response could be collected for {origin}")
        return {"responses": responses, "limitations": limitations, "requests": requests,
                "skipped_endpoints": skipped}

    async def _fetch(
        self, ctx: ScanContext, url: str, *, method: str = "GET",
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        """Fetch without the response cache so header probes are not answered from cache."""
        return await ctx.http.fetch(url, method=method, headers=headers, use_cache=False)

    def _candidate_endpoints(self, ctx: ScanContext, origin: str) -> list[str]:
        """In-scope endpoints for one origin, API-like paths first, deduplicated."""
        api: list[str] = []
        other: list[str] = []
        seen: set[str] = set()
        for url in ctx.graph.endpoint_urls():
            if not self._same_origin(url, origin):
                continue
            if ctx.scope.normalize_url(url) is None:
                continue
            key = url.rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            (api if self._is_api(url) else other).append(url)
        return api + other

    @staticmethod
    def _is_api(url: str) -> bool:
        path = urlsplit(url).path.lower()
        return any(hint in path for hint in API_PREFERENCE)

    @staticmethod
    def _same_origin(url: str, origin: str) -> bool:
        try:
            return f"{urlsplit(url).scheme}://{urlsplit(url).netloc}" == origin.rstrip("/")
        except ValueError:
            return False

    def _origins(self, ctx: ScanContext) -> list[str]:
        origins: list[str] = []
        for origin in ctx.graph.live_origins():
            if origin:
                normalized = origin.rstrip("/")
                if normalized not in origins:
                    origins.append(normalized)
        fallback = ctx.scope.origin.rstrip("/")
        if fallback not in origins:
            origins.insert(0, fallback)
        return origins[: ctx.settings.max_hosts]

    # ------------------------------------------------------------------ #
    # Findings
    # ------------------------------------------------------------------ #
    def _emit(self, ctx: ScanContext, issue: HeaderIssue) -> bool:
        """Persist one header issue; returns True when it was newly added."""
        evidence = self._evidence(ctx, issue)
        affected = issue.representative.url if issue.representative else ctx.scope.origin
        added = ctx.add_finding(
            title=f"{issue.title} [{affected}]",
            category=issue.kind,
            severity=Severity(issue.severity),
            description=issue.description,
            affected_url=affected,
            affected_asset=ctx.scope.root_host,
            phase=self.number,
            detection_method="response_header_analysis",
            confidence=issue.confidence,
            evidence=evidence,
            impact=issue.impact,
            attack_scenario=self._scenario(issue.kind),
            remediation=issue.remediation,
            validation_status="confirmed",
            cwe=list(issue.cwe),
            phase_key=self.key,
            tags=issue.tags,
            meta=issue.meta,
        )
        if added is None:
            logger.debug("duplicate header finding suppressed: %s", issue.title)
        return added is not None

    def _evidence(self, ctx: ScanContext, issue: HeaderIssue) -> list[EvidenceRecord]:
        evidence: list[EvidenceRecord] = []
        if issue.representative is not None:
            evidence.append(ctx.http_evidence(issue.representative, extra=issue.evidence_extra))
        # Aggregated detail as a code_reference record so the raw header set survives
        # even when the representative response does not contain every occurrence.
        evidence.append(
            EvidenceRecord(
                type="code_reference",
                request=f"GET {issue.representative.url if issue.representative else ctx.scope.origin}",
                response=_json({
                    "kind": issue.kind,
                    "severity": issue.severity,
                    "meta": issue.meta,
                }),
                meta={"header": issue.evidence_extra.get("header"),
                      "value": issue.evidence_extra.get("value")},
            )
        )
        return evidence

    @staticmethod
    def _scenario(kind: str) -> str:
        return {
            "technology_banner": (
                "The attacker fingerprints the exact server/framework build, looks up public "
                "exploits or default-path quirks for that release, and attempts them before any "
                "generic enumeration."
            ),
            "debug_header": (
                "The attacker requests the profiler or debug route advertised by the debug header "
                "(for example /_profiler/<token>) and reads request, session and environment data."
            ),
            "internal_hostname": (
                "The attacker collects internal hostnames and private IPs, then uses them in SSRF, "
                "DNS-rebinding or lateral-movement attempts against the internal network."
            ),
            "cors": (
                "The victim visits an attacker page that issues a credentialed fetch to this origin; "
                "the browser sends the session cookie and the attacker reads the JSON response."
            ),
            "csp_weakness": (
                "The attacker finds any HTML injection point; inline script executes despite CSP, so "
                "the policy does not mitigate the XSS."
            ),
            "cache_no_store_missing": (
                "A shared cache or the browser keeps the user's profile response and replays it to "
                "the next visitor or after logout."
            ),
            "cache_public_user_data": (
                "The attacker requests the user-data endpoint through a shared CDN cache and receives "
                "another user's cached profile or billing record."
            ),
            "missing_hardening": (
                "The attacker frames the site for clickjacking, relies on MIME sniffing to execute an "
                "uploaded file as script, or downgrades the first request to plain HTTP."
            ),
            "proxy_header": (
                "The attacker sends X-Forwarded-Host: evil.example and causes password-reset links or "
                "cache keys to point at their own domain."
            ),
            "correlation_id": (
                "The attacker correlates a request id with an anonymously reachable log or trace view "
                "to enumerate other requests."
            ),
            "session_header": (
                "An XSS payload on the page reads the session identifier from the response header and "
                "replays it against the API."
            ),
        }.get(kind, "The exposed metadata narrows the attacker's next step.")


def _json(value: Any) -> str:
    import json

    return json.dumps(value, indent=2, default=str, ensure_ascii=False)[:20000]
