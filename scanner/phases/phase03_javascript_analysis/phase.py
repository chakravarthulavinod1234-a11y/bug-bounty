"""Phase 3 - Deep JavaScript Analysis.

Real static analysis of the client bundles discovered by Phase 2 (or self-discovered
when Phase 3 runs standalone):

* SHA-256 / size enrichment of every :class:`JsFileRecord`
* source-map discovery and parsing (``.map`` companion, ``sourceMappingURL``, and the
  ``//# sourceMappingURL=data:application/json;base64,...`` inline form)
* endpoint / route extraction from string literals, ``fetch``/axios/XHR/jQuery calls,
  template literals, concatenations, dynamic imports, workers and service workers
* parameter, storage-key, cookie and header extraction
* configuration/secret intelligence (cloud keys, JWTs, OAuth, Firebase, debug flags,
  internal hosts, private IPs, build ids)
* findings backed by exact code references

Newly discovered same-origin endpoints are registered in the graph and a bounded
subset is fetched once to record status/content-type - never re-crawled.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.records import (
    ApiRouteRecord,
    EndpointRecord,
    EvidenceRecord,
    JsFileRecord,
    ParameterRecord,
    PhaseResult,
    PhaseStatus,
    Severity,
    ValidationStatus,
    fingerprint,
)
from scanner.phases.phase03_javascript_analysis import parser
from scanner.phases.phase03_javascript_analysis.parser import (
    EndpointHint,
    JsAnalysis,
    mask_secret,
)

logger = logging.getLogger(__name__)

try:  # pragma: no cover - shared helper owned by another module
    from scanner.integrations import which as _which  # type: ignore

    HAS_INTEGRATIONS = True
except Exception:  # noqa: BLE001
    _which = None
    HAS_INTEGRATIONS = False

MAX_JS_BYTES = 4 * 1024 * 1024
MAX_SOURCE_MAP_BYTES = 8 * 1024 * 1024
MAX_NEW_ENDPOINT_FETCHES = 25
MAX_FINDINGS_PER_KIND = 6

#: ranking used to keep the strongest detector when one value matches several patterns
SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

#: Secret kinds and the severity/impact they carry when found in client code.
SECRET_SEVERITY: dict[str, tuple[Severity, str, str]] = {
    "google_api_key": (
        Severity.MEDIUM,
        "A Google/Firebase API key is shipped to every browser. If it is not restricted by "
        "HTTP referrer or API surface, third parties can consume the quota and call enabled APIs.",
        "CWE-798",
    ),
    "firebase_api_key": (
        Severity.MEDIUM,
        "A Firebase Web API key is embedded in client code and can be used to enumerate or "
        "query exposed Firebase services when security rules are loose.",
        "CWE-798",
    ),
    "stripe_live_publishable": (
        Severity.LOW,
        "A Stripe live publishable key is embedded in the bundle; publishable keys are public "
        "by design but confirm the environment and restrict allowed domains.",
        "CWE-200",
    ),
    "stripe_test_publishable": (
        Severity.INFO,
        "A Stripe test publishable key is shipped in the bundle (informational).",
        "CWE-200",
    ),
    "stripe_secret_key": (
        Severity.HIGH,
        "A Stripe secret key was placed in client-side code; anyone can read it and perform "
        "privileged billing API calls.",
        "CWE-798",
    ),
    "aws_access_key": (
        Severity.HIGH,
        "An AWS access key id is embedded in public JavaScript; combined with weak IAM policy "
        "this allows unauthorised AWS API calls.",
        "CWE-798",
    ),
    "google_oauth_client_secret": (
        Severity.HIGH,
        "An OAuth client secret is present in public JavaScript, allowing token exchange on "
        "behalf of the client application.",
        "CWE-798",
    ),
    "slack_token": (
        Severity.MEDIUM,
        "A Slack token is embedded in client-side code and may grant access to the workspace API.",
        "CWE-798",
    ),
    "github_token": (
        Severity.HIGH,
        "A GitHub token is embedded in client-side code and may grant repository access.",
        "CWE-798",
    ),
    "private_key_block": (
        Severity.HIGH,
        "A private key block is embedded in client-side code; the matching public key's "
        "trust boundary is compromised.",
        "CWE-321",
    ),
    "jwt": (
        Severity.MEDIUM,
        "A JSON Web Token is embedded in public JavaScript; depending on its lifetime and "
        "claims it may grant authenticated or privileged access.",
        "CWE-798",
    ),
    "oauth_client_secret": (
        Severity.HIGH,
        "An OAuth client secret is exposed in public JavaScript.",
        "CWE-798",
    ),
}

GRAPHQL_KIND_HINTS = ("graphql", "graphiql", "gql")


@dataclass
class _Counters:
    JS: int = 0
    analyzed: int = 0
    skipped_large: list[str] = field(default_factory=list)
    source_maps: int = 0
    source_maps_ok: list[str] = field(default_factory=list)
    endpoints: int = 0
    api_routes: int = 0
    params: int = 0
    findings: int = 0
    fetched_new: int = 0
    limitations: list[str] = field(default_factory=list)


class Phase03JavascriptAnalysis(BasePhase):
    """Parse every discovered bundle and turn it into routes, params and findings."""

    number = 3
    key = "javascript_analysis"
    name = "Deep JavaScript Analysis"
    description = (
        "JS discovery, route/param/endpoint extraction, config & secret hints"
    )

    # how far (in characters) a payload key may sit from an endpoint literal and
    # still be attributed to that request; storage/cookie keys are never moved
    PARAM_ENDPOINT_WINDOW = 800
    BUNDLE_SCOPED_LOCATIONS = frozenset({"storage", "cookie"})

    def __init__(self) -> None:
        self.c = _Counters()
        self._finding_budget: dict[str, int] = {}
        self._seen_secret_values: set[str] = set()

    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        started = time.time()
        requests_before = ctx.http.request_count
        self.c = _Counters()
        self._finding_budget = {}
        limitations: list[str] = []

        if not getattr(ctx.settings, "enable_js_analysis", True):
            return PhaseResult.skipped("JavaScript analysis disabled in settings")

        js_urls = await self._collect_js_urls(ctx, limitations)
        if not js_urls:
            return PhaseResult.partial(
                "no JavaScript files were discovered to analyse",
                limitations=limitations
                or ["no JavaScript bundles were found on the reachable origins"],
                js_files_analyzed=0,
            )

        cap = max(1, int(ctx.settings.max_js_files))
        if len(js_urls) > cap:
            limitations.append(
                f"max_js_files={cap} reached: {len(js_urls) - cap} bundle(s) not analysed"
            )
            js_urls = js_urls[:cap]

        await self._say(ctx, f"analysing {len(js_urls)} JavaScript file(s)")
        analyses: list[tuple[str, JsAnalysis, str]] = []
        for url in js_urls:
            await ctx.checkpoint()
            record = ctx.graph.js_files.get(url)
            outcome = await self._fetch_bundle(ctx, url)
            if outcome is None:
                continue
            text, resp, digest, size = outcome
            self.c.analyzed += 1
            if record is not None:
                if digest:
                    record.sha256 = digest
                if size is not None:
                    record.size = size
                record.meta.setdefault("content_type", resp.content_type)
                record.meta.setdefault("status", resp.status)
                record.meta.setdefault("analyzed_at", time.strftime("%Y-%m-%dT%H:%M:%SZ"))
            ctx.remember(resp, source="phase3")
            analysis = parser.analyse(text)
            analyses.append((url, analysis, text))
            await self._process_source_map(ctx, url, analysis, text, limitations)

        await self._register_findings_from_analyses(ctx, analyses, limitations)
        await self._probe_new_endpoints(ctx, analyses, limitations)

        elapsed = round(time.time() - started, 2)
        limitations.extend(self.c.limitations)
        if self.c.skipped_large:
            limitations.append(
                f"{len(self.c.skipped_large)} bundle(s) exceeded the {MAX_JS_BYTES // 1024} KiB "
                "analysis cap and were skipped"
            )
        if not HAS_INTEGRATIONS:
            limitations.append("scanner.integrations helper unavailable - JS discovery used built-ins")

        stats = {
            "js_files_discovered": len(js_urls),
            "js_files_analyzed": self.c.analyzed,
            "source_maps": self.c.source_maps,
            "endpoints_from_js": self.c.endpoints,
            "api_routes": self.c.api_routes,
            "parameters": self.c.params,
            "findings": self.c.findings,
            "new_endpoints_fetched": self.c.fetched_new,
            "requests": ctx.http.request_count - requests_before,
            "elapsed_seconds": elapsed,
        }
        status = (
            PhaseStatus.PARTIALLY_COMPLETED if limitations else PhaseStatus.COMPLETED
        )
        message = (
            f"analysed {self.c.analyzed} bundle(s): {self.c.endpoints} endpoint(s), "
            f"{self.c.api_routes} api route(s), {self.c.params} parameter(s), "
            f"{self.c.findings} finding(s), {self.c.source_maps} source map(s)"
        )
        await self._say(ctx, message)
        for limitation in limitations:
            ctx.graph.add_limitation(self.key, limitation)
        return PhaseResult(
            status=status,
            message=message,
            stats=stats,
            limitations=limitations,
            requests_made=ctx.http.request_count - requests_before,
        )

    # ------------------------------------------------------------------ #
    # JS discovery
    # ------------------------------------------------------------------ #
    async def _collect_js_urls(self, ctx: ScanContext, limitations: list[str]) -> list[str]:
        urls: list[str] = []
        for url in ctx.graph.js_urls():
            normalized = ctx.scope.normalize_url(url) or url
            if normalized not in urls:
                urls.append(normalized)

        if not urls:
            # standalone run: discover bundles from the live origins' entry pages.
            seeds: list[str] = []
            for origin in ctx.graph.live_origins():
                seeds.append(origin.rstrip("/") + "/")
            if ctx.target_url:
                seeds.insert(0, ctx.target_url)
            if not seeds:
                seeds = [ctx.scope.origin + "/"]
            found: list[str] = []
            reachable = False
            for seed in seeds[:5]:
                await ctx.checkpoint()
                resp = await ctx.http.fetch(seed)
                if not resp.ok or not resp.text:
                    continue
                reachable = True
                ctx.remember(resp, source="phase3:discovery")
                for match in re.finditer(
                    r"<script[^>]+src=[\"']([^\"']+)[\"']", resp.text, re.IGNORECASE
                ):
                    absolute = ctx.scope.normalize_url(urljoin(resp.url, match.group(1)))
                    if absolute and absolute not in found:
                        found.append(absolute)
            for url in found:
                ctx.graph.add_js(JsFileRecord(url=url, source="phase3:discovery"))
            urls = found
            if not reachable:
                limitations.append(
                    "no origin answered - Phase 3 could not discover any JavaScript bundles"
                )
            elif found:
                limitations.append(
                    "Phase 2 registered no JavaScript files - bundles were re-discovered "
                    "from the entry pages"
                )
            else:
                limitations.append(
                    "Phase 2 registered no JavaScript files and the entry pages reference none"
                )
        return urls

    async def _fetch_bundle(
        self, ctx: ScanContext, url: str
    ) -> tuple[str, Any, str | None, int | None] | None:
        """Fetch a bundle, honouring the size cap before downloading the whole body."""
        head = await ctx.http.head(url, max_bytes=1024)
        if head.ok and head.status and head.status < 400:
            length = head.header("content-length")
            if length.isdigit() and int(length) > MAX_JS_BYTES:
                self.c.skipped_large.append(url)
                return None
        resp = await ctx.http.fetch(url, max_bytes=MAX_JS_BYTES)
        if resp.error or resp.status is None or resp.status >= 400:
            return None
        text = resp.text or ""
        if not text:
            return None
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        size = len(text.encode("utf-8", "replace"))
        if resp.truncated:
            self.c.skipped_large.append(url)
            self.c.limitations.append(
                f"{url} was truncated at {MAX_JS_BYTES // 1024} KiB; analysis covers the prefix"
            )
        return text, resp, digest, size

    # ------------------------------------------------------------------ #
    # Source maps
    # ------------------------------------------------------------------ #
    async def _process_source_map(
        self,
        ctx: ScanContext,
        js_url: str,
        analysis: JsAnalysis,
        source: str,
        limitations: list[str],
    ) -> None:
        candidates: list[str] = []
        declared = analysis.source_map_url
        if declared:
            if declared.startswith("data:"):
                self._ingest_inline_source_map(ctx, js_url, analysis, declared)
                return
            absolute = ctx.scope.normalize_url(urljoin(js_url, declared))
            if absolute:
                candidates.append(absolute)
        companion = ctx.scope.normalize_url(js_url.split("?", 1)[0] + ".map")
        if companion and companion not in candidates:
            candidates.append(companion)

        for candidate in candidates:
            await ctx.checkpoint()
            resp = await ctx.http.fetch(candidate, max_bytes=MAX_SOURCE_MAP_BYTES)
            if resp.error or resp.status != 200 or not resp.text:
                continue
            payload = self._parse_source_map(resp.text)
            if payload is None:
                continue
            self.c.source_maps += 1
            self.c.source_maps_ok.append(candidate)
            sources = payload.get("sources") or []
            contents = payload.get("sourcesContent") or []
            meta = {
                "source_map": candidate,
                "source_count": len(sources),
                "sources": [str(s) for s in sources[:40]],
                "has_sources_content": bool(contents),
                "file": payload.get("file"),
                "version": payload.get("version"),
            }
            record = ctx.graph.js_files.get(js_url)
            if record is not None:
                record.meta["source_map"] = candidate
                record.meta["source_map_sources"] = meta["sources"]
            analysis.build_ids = list(analysis.build_ids)
            ctx.remember(resp, source="phase3:sourcemap")

            snippet = self._source_map_snippet(payload)
            evidence = EvidenceRecord(
                type="code_reference",
                request=f"GET {candidate}",
                response=json.dumps(meta, ensure_ascii=False)[:1500],
                path=candidate,
                meta={"snippet": snippet, "js_file": js_url, "source_count": len(sources)},
            )
            self._emit(
                ctx,
                key="source_map_exposed",
                title=f"Publicly served JavaScript source map ({candidate.rsplit('/', 1)[-1]})",
                category="Source Map Exposure",
                severity=Severity.LOW,
                description=(
                    f"The source map {candidate} is publicly readable and returns "
                    f"{len(sources)} original source file(s)"
                    + (" including embedded sourcesContent" if contents else "")
                    + f". It belongs to {js_url}, so internal source structure is disclosed."
                ),
                affected_url=candidate,
                detection_method="source-map retrieval + JSON parse",
                confidence=0.9,
                evidence=[evidence],
                impact=(
                    "Original (often unbundled and unminified) application source, internal "
                    "module layout and comments become readable, easing further attacks."
                ),
                attack_scenario=(
                    "An unauthenticated attacker downloads the .map file and reconstructs the "
                    "original TypeScript/JavaScript sources to hunt for hidden routes and logic."
                ),
                remediation=(
                    "Do not publish source maps in production, or restrict them to "
                    "authenticated/internal users and remove sourcesContent."
                ),
                cwe=["CWE-540"],
                tags=["javascript", "source-map", "information-disclosure"],
                meta={"sources": meta["sources"], "js_file": js_url},
            )
            return

    def _parse_source_map(self, text: str) -> dict[str, Any] | None:
        try:
            payload = json.loads(text)
        except (ValueError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None
        if "mappings" not in payload and "sources" not in payload:
            return None
        return payload

    def _ingest_inline_source_map(
        self, ctx: ScanContext, js_url: str, analysis: JsAnalysis, declared: str
    ) -> None:
        try:
            payload_b64 = declared.split(",", 1)[1]
            decoded = base64.b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
            payload = json.loads(decoded.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001 - malformed inline map is not fatal
            return
        if not isinstance(payload, dict):
            return
        sources = [str(s) for s in (payload.get("sources") or [])[:40]]
        record = ctx.graph.js_files.get(js_url)
        if record is not None:
            record.meta["inline_source_map"] = True
            record.meta["source_map_sources"] = sources
        self.c.source_maps += 1
        self.c.source_maps_ok.append(js_url + "#inline-map")
        analysis.build_ids = list(analysis.build_ids)

    def _source_map_snippet(self, payload: dict[str, Any]) -> str:
        contents = payload.get("sourcesContent") or []
        if isinstance(contents, list) and contents:
            for entry in contents:
                if isinstance(entry, str) and entry.strip():
                    return " ".join(entry.split())[:200]
        sources = payload.get("sources") or []
        return "sources: " + ", ".join(str(s) for s in sources[:5])

    # ------------------------------------------------------------------ #
    # Graph registration + findings
    # ------------------------------------------------------------------ #
    async def _register_findings_from_analyses(
        self,
        ctx: ScanContext,
        analyses: list[tuple[str, JsAnalysis, str]],
        limitations: list[str],
    ) -> None:
        graphql_documents = 0
        for js_url, analysis, source in analyses:
            await ctx.checkpoint()
            self._register_endpoints(ctx, js_url, analysis)
            self._register_parameters(ctx, js_url, analysis)
            if analysis.graphql:
                graphql_documents += len(analysis.graphql)
                self._register_graphql(ctx, js_url, analysis)
            self._report_secrets(ctx, js_url, analysis, source)
            self._report_debug_flags(ctx, js_url, analysis, source)
            self._report_internal_refs(ctx, js_url, analysis, source)
            self._report_jwt_intel(ctx, js_url, analysis, source)
        self.c.findings = len([f for f in ctx.graph.findings.values() if f.phase == self.number])
        if not graphql_documents:
            limitations.append("no GraphQL documents were found in the analysed bundles")

    def _register_endpoints(self, ctx: ScanContext, js_url: str, analysis: JsAnalysis) -> None:
        origin = self._origin_of(js_url)
        for hint in analysis.endpoints:
            absolute = self._absolutise(ctx, hint, origin)
            if not absolute:
                continue
            kind = hint.kind
            lookup = absolute.split("#", 1)[0]
            params = [
                key
                for key, _value in parse_qsl(urlsplit(lookup).query, keep_blank_values=True)
                if key
            ]
            meta: dict[str, Any] = {"js_file": js_url, "via": hint.via}
            if hint.snippet:
                meta["snippet"] = hint.snippet
            if kind == "websocket" and hint.value.startswith(("ws://", "wss://")):
                meta["protocol"] = "websocket"
            record = EndpointRecord(
                url=lookup,
                method=hint.method or "GET",
                params=params,
                source="phase3:js",
                meta=meta,
            )
            if ctx.graph.add_endpoint(record):
                self.c.endpoints += 1
            for param in params:
                ctx.graph.add_parameter(
                    ParameterRecord(
                        name=param, location="query", endpoint_url=lookup, source="phase3:js"
                    )
                )

            if kind == "websocket":
                self._register_websocket_route(ctx, lookup, hint, js_url)
                continue
            if kind in {"rest", "graphql"} and ctx.scope.normalize_url(lookup):
                route_kind = "graphql" if kind == "graphql" else "rest"
                self._add_route(
                    ctx,
                    lookup,
                    hint.method or "GET",
                    route_kind,
                    "phase3:js",
                    meta={"js_file": js_url, "via": hint.via},
                )

    def _add_route(
        self,
        ctx: ScanContext,
        url: str,
        method: str,
        kind: str,
        source: str,
        meta: dict[str, Any] | None = None,
    ) -> bool:
        """Add an API route, merging provenance with routes another phase found."""
        record = ApiRouteRecord(
            url=url, method=(method or "GET").upper(), kind=kind, source=source, meta=meta or {}
        )
        key = fingerprint(record.method, record.url, record.kind)
        existing = ctx.graph.api_routes.get(key)
        if existing is not None:
            sources = [s for s in existing.source.split(",") if s]
            if source not in sources:
                existing.source = ",".join(sources + [source])
            for name, value in (meta or {}).items():
                existing.meta.setdefault(name, value)
            return False
        if ctx.graph.add_api_route(record):
            self.c.api_routes += 1
            return True
        return False

    def _register_websocket_route(
        self, ctx: ScanContext, lookup: str, hint: EndpointHint, js_url: str
    ) -> None:
        """WebSocket references are recorded as routes even when out of request scope."""
        http_equivalent = lookup.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
        route_url = lookup if hint.value.startswith(("ws://", "wss://")) else http_equivalent
        self._add_route(
            ctx,
            route_url,
            "GET",
            "websocket",
            "phase3:js",
            meta={
                "js_file": js_url,
                "via": hint.via,
                "path": urlsplit(http_equivalent).path or "/",
            },
        )

    def _register_parameters(self, ctx: ScanContext, js_url: str, analysis: JsAnalysis) -> None:
        """Attach extracted payload keys to the endpoint they are used against.

        A key found near an endpoint literal belongs to that endpoint; keys with no
        nearby endpoint (storage keys, global config) stay attached to the bundle.
        """
        origin = self._origin_of(js_url)
        located: dict[str, list[int]] = {}
        for hint in analysis.endpoints:
            absolute = self._absolutise(ctx, hint, origin)
            if absolute and hint.position:
                located.setdefault(absolute.split("#", 1)[0], []).append(hint.position)

        for hint in analysis.params:
            endpoint_url = js_url
            if located and hint.position and hint.location not in self.BUNDLE_SCOPED_LOCATIONS:
                nearest_url = ""
                nearest_gap = self.PARAM_ENDPOINT_WINDOW
                for url, positions in located.items():
                    gap = min(abs(hint.position - pos) for pos in positions)
                    if gap <= nearest_gap:
                        nearest_gap = gap
                        nearest_url = url
                if nearest_url:
                    endpoint_url = nearest_url
            ctx.graph.add_parameter(
                ParameterRecord(
                    name=hint.name,
                    location=hint.location,
                    endpoint_url=endpoint_url,
                    source="phase3:js",
                )
            )
            self.c.params += 1

    def _register_graphql(self, ctx: ScanContext, js_url: str, analysis: JsAnalysis) -> int:
        origin = self._origin_of(js_url)
        graphql_endpoint = None
        for hint in analysis.endpoints:
            if hint.kind == "graphql":
                graphql_endpoint = self._absolutise(ctx, hint, origin)
                break
        graphql_endpoint = graphql_endpoint or (ctx.scope.normalize_url(origin + "/graphql"))
        added = 0
        for doc in analysis.graphql:
            name = doc.name or "anonymous"
            if self._add_route(
                ctx,
                graphql_endpoint or origin,
                "POST",
                "graphql",
                "phase3:graphql-document",
                meta={
                    "operation": name,
                    "document": doc.document[:1500],
                    "js_file": js_url,
                },
            ):
                added += 1
            for gql_field in self._graphql_fields(doc.document):
                ctx.graph.add_parameter(
                    ParameterRecord(
                        name=gql_field,
                        location="body",
                        endpoint_url=graphql_endpoint,
                        source="phase3:graphql-document",
                    )
                )
        if analysis.graphql:
            self._emit(
                ctx,
                key="graphql_operations_exposed",
                title="GraphQL operations disclosed in client JavaScript",
                category="API Surface Disclosure",
                severity=Severity.LOW,
                description=(
                    f"{len(analysis.graphql)} GraphQL operation(s) are embedded in {js_url} "
                    f"({', '.join(sorted({d.name for d in analysis.graphql})[:8])}). "
                    "The client-visible schema surface helps attackers target the "
                    f"{graphql_endpoint or 'GraphQL'} endpoint."
                ),
                affected_url=graphql_endpoint or js_url,
                detection_method="graphql document extraction",
                confidence=0.8,
                evidence=[
                    EvidenceRecord(
                        type="code_reference",
                        request=f"GET {js_url}",
                        response="\n\n".join(d.document[:400] for d in analysis.graphql[:4]),
                        path=js_url,
                        meta={"snippet": analysis.graphql[0].snippet},
                    )
                ],
                impact="Attackers learn operation names, argument names and returned fields.",
                attack_scenario=(
                    "Replay the extracted operations against the GraphQL endpoint and add "
                    "fields/aliases to attempt excessive data exposure."
                ),
                remediation="Move query documents server-side or restrict the schema surface.",
                cwe=["CWE-200"],
                tags=["javascript", "graphql"],
                meta={"operations": [d.name for d in analysis.graphql][:10]},
            )
        return added

    def _graphql_fields(self, document: str) -> list[str]:
        fields: list[str] = []
        for match in re.finditer(r"[$]([A-Za-z_]\w*)", document):
            name = match.group(1)
            if name not in fields:
                fields.append(name)
        return fields[:20]

    # -- findings ------------------------------------------------------ #
    def _report_secrets(
        self, ctx: ScanContext, js_url: str, analysis: JsAnalysis, source: str
    ) -> None:
        ordered = sorted(
            analysis.secrets,
            key=lambda h: SEVERITY_RANK.get(
                SECRET_SEVERITY.get(h.kind, (Severity.MEDIUM, "", ""))[0], 0
            ),
            reverse=True,
        )
        for hit in ordered:
            # one value may match several detectors (e.g. a generic "apiKey" string
            # and the Google key shape); report it once, at its highest severity
            if hit.value not in self._seen_secret_values:
                self._seen_secret_values.add(hit.value)
            else:
                continue
            severity, impact, cwe = SECRET_SEVERITY.get(
                hit.kind, (Severity.MEDIUM, "A credential-shaped value is public.", "CWE-798")
            )
            masked = mask_secret(hit.value)
            category = "Hardcoded API Key / Secret in JavaScript"
            if hit.kind == "jwt":
                category = "JWT Token in Client JavaScript"
            elif hit.kind == "private_key_block":
                category = "Private Key in Client JavaScript"
            claims = hit.meta.get("claims") or {}
            claim_note = ""
            if claims:
                interesting = {
                    k: claims[k]
                    for k in ("role", "roles", "scope", "scopes", "tenant", "sub", "iss", "aud", "exp")
                    if k in claims
                }
                if interesting:
                    claim_note = " JWT claims: " + ", ".join(
                        f"{k}={v}" for k, v in list(interesting.items())[:6]
                    ) + "."
            name_part = f" ({hit.key_name})" if hit.key_name else ""
            self._emit(
                ctx,
                key=f"secret:{hit.kind}",
                title=f"{hit.name} in client JavaScript{name_part}",
                category=category,
                severity=severity,
                description=(
                    f"{hit.name} with value {masked} is embedded in {js_url}"
                    f"{' as ' + hit.key_name if hit.key_name else ''}.{claim_note} "
                    "Client-side values are readable by every visitor."
                ),
                affected_url=js_url,
                detection_method="static JavaScript secret pattern matching",
                confidence=0.85 if hit.kind != "stripe_test_publishable" else 0.7,
                evidence=[
                    EvidenceRecord(
                        type="code_reference",
                        request=f"GET {js_url}",
                        response=hit.snippet,
                        path=js_url,
                        meta={
                            "snippet": hit.snippet,
                            "line": parser.line_number(source, hit.position),
                            "key_name": hit.key_name,
                            "masked_value": masked,
                        },
                    )
                ],
                impact=impact,
                attack_scenario=(
                    f"An unauthenticated attacker reads {js_url} and reuses the {hit.name} "
                    "against the corresponding service."
                ),
                remediation=(
                    "Move the credential server-side, rotate it, and keep only intentionally "
                    "public identifiers (e.g. publishable keys) in the bundle."
                ),
                cwe=[cwe],
                tags=["javascript", "secret", hit.kind],
                meta={
                    "secret_preview": masked,
                    "secret_kind": hit.kind,
                    "key_name": hit.key_name,
                    "length": len(hit.value),
                    **({"claims": claims} if claims else {}),
                },
            )

    def _report_debug_flags(
        self, ctx: ScanContext, js_url: str, analysis: JsAnalysis, source: str
    ) -> None:
        if not analysis.debug_flags:
            return
        flags = analysis.debug_flags[:5]
        snippet = flags[0][1]
        self._emit(
            ctx,
            key="debug_flag_enabled",
            title="Debug/verbose flags enabled in production JavaScript",
            category="Debug Mode Enabled",
            severity=Severity.LOW,
            description=(
                f"{js_url} enables verbose/debug flags in the shipped bundle: "
                + ", ".join(flag for flag, _snippet in flags)
                + ". Debug code paths often log sensitive data to the browser console."
            ),
            affected_url=js_url,
            detection_method="static debug-flag detection",
            confidence=0.6,
            evidence=[
                EvidenceRecord(
                    type="code_reference",
                    request=f"GET {js_url}",
                    response=snippet,
                    path=js_url,
                    meta={"snippet": snippet},
                )
            ],
            impact="Verbose logging and debug-only code paths remain reachable in production.",
            attack_scenario=(
                "Read the browser console/dev tools output for internal identifiers, tokens "
                "or verbose API payloads produced by debug code."
            ),
            remediation="Build production bundles with debug/verbose flags disabled.",
            cwe=["CWE-489"],
            tags=["javascript", "debug"],
            meta={"flags": [flag for flag, _ in flags]},
        )

    def _report_internal_refs(
        self, ctx: ScanContext, js_url: str, analysis: JsAnalysis, source: str
    ) -> None:
        refs = analysis.internal_hosts[:6] + analysis.private_ips[:6]
        if not refs:
            return
        snippet = ""
        for host in refs:
            index = source.find(host)
            if index >= 0:
                snippet = parser.snippet_at(source, index)
                break
        self._emit(
            ctx,
            key="internal_hostnames",
            title="Internal hostnames / private IPs exposed in client JavaScript",
            category="Internal Infrastructure Disclosure",
            severity=Severity.LOW,
            description=(
                f"{js_url} references internal infrastructure: " + ", ".join(refs)
                + ". These names are not resolvable from the public internet but leak "
                "internal naming and topology."
            ),
            affected_url=js_url,
            detection_method="static internal-hostname detection",
            confidence=0.7,
            evidence=[
                EvidenceRecord(
                    type="code_reference",
                    request=f"GET {js_url}",
                    response=snippet or ", ".join(refs),
                    path=js_url,
                    meta={"snippet": snippet, "refs": refs},
                )
            ],
            impact="Internal hostnames/IP ranges are disclosed, aiding lateral movement planning.",
            attack_scenario=(
                "Use the leaked internal names during an assumed-breach phase or to target "
                "SSRF payloads at internal services."
            ),
            remediation="Inject internal hostnames server-side or via environment-specific config.",
            cwe=["CWE-200"],
            tags=["javascript", "internal-infrastructure"],
            meta={"hosts": analysis.internal_hosts[:10], "ips": analysis.private_ips[:10]},
        )

    def _report_jwt_intel(
        self, ctx: ScanContext, js_url: str, analysis: JsAnalysis, source: str
    ) -> None:
        if not analysis.jwts and not analysis.jwt_libraries:
            return
        claim_summary = "; ".join(
            f"{mask_secret(token, 6)} -> "
            + ", ".join(f"{k}={v}" for k, v in list(claims.items())[:6])
            for token, claims in analysis.jwts[:3]
        )
        detail = claim_summary or "client-side JWT library usage: " + ", ".join(
            analysis.jwt_libraries[:5]
        )
        snippet = ""
        for token, _claims in analysis.jwts[:3]:
            index = source.find(token)
            if index >= 0:
                snippet = parser.snippet_at(source, index)
                break
        if not snippet and analysis.jwt_libraries:
            index = source.find(analysis.jwt_libraries[0])
            if index >= 0:
                snippet = parser.snippet_at(source, index)
        evidence = EvidenceRecord(
            type="code_reference",
            request=f"GET {js_url}",
            response=detail[:800],
            path=js_url,
            meta={
                "snippet": snippet,
                "claims": [claims for _token, claims in analysis.jwts[:3]],
                "libraries": analysis.jwt_libraries,
                "algorithms": analysis.jwt_algorithms,
            },
        )
        self._emit(
            ctx,
            key="jwt_role_claims",
            title="JWT role/tenant claims observable in client JavaScript",
            category="JWT Claims Disclosure",
            severity=Severity.INFO,
            description=(
                f"JWT material in {js_url} reveals client-visible claims ({detail}). "
                "Role/tenant claims indicate the authorisation model exposed to the browser."
            ),
            affected_url=js_url,
            detection_method="JWT payload decoding (no signature verification)",
            confidence=0.55,
            evidence=[evidence],
            impact="The claim structure (roles, tenants, scopes) informs privilege-escalation testing.",
            attack_scenario=(
                "Craft tokens or requests that manipulate the observed role/tenant claims and "
                "check whether the API validates them server-side."
            ),
            remediation="Keep long-lived JWTs out of static assets and validate all claims server-side.",
            cwe=["CWE-200"],
            tags=["javascript", "jwt"],
            meta={
                "claims": [claims for _token, claims in analysis.jwts[:3]],
                "algorithms": analysis.jwt_algorithms,
                "libraries": analysis.jwt_libraries[:5],
            },
        )

    # -- bounded follow-up fetch --------------------------------------- #
    async def _probe_new_endpoints(
        self,
        ctx: ScanContext,
        analyses: list[tuple[str, JsAnalysis, str]],
        limitations: list[str],
    ) -> None:
        candidates: list[str] = []
        for js_url, analysis, _source in analyses:
            origin = self._origin_of(js_url)
            for hint in analysis.endpoints:
                if hint.kind not in {"rest", "graphql"}:
                    continue
                absolute = self._absolutise(ctx, hint, origin)
                if not absolute or absolute in candidates:
                    continue
                record = ctx.graph.endpoints.get(absolute.split("#", 1)[0])
                if record is not None and record.status_code:
                    continue
                candidates.append(absolute)
        if not candidates:
            return
        batch = candidates[:MAX_NEW_ENDPOINT_FETCHES]
        if len(candidates) > len(batch):
            limitations.append(
                f"only {len(batch)} of {len(candidates)} JavaScript-derived endpoints were probed"
            )
        responses = await ctx.http.fetch_many(batch, concurrency=min(6, ctx.settings.concurrency))
        for resp in responses:
            await ctx.checkpoint()
            if resp.error or resp.status is None:
                continue
            self.c.fetched_new += 1
            key = resp.url.split("#", 1)[0]
            record = ctx.graph.endpoints.get(key)
            if record is None and key != resp.url:
                record = ctx.graph.endpoints.get(resp.url.split("#", 1)[0])
            if record is not None:
                record.status_code = resp.status
                record.content_type = resp.content_type
            if resp.status < 400 and resp.text:
                ctx.remember(resp, source="phase3:probe")

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _origin_of(self, url: str) -> str:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}"

    def _absolutise(self, ctx: ScanContext, hint: EndpointHint, origin: str) -> str | None:
        value = (hint.value or "").strip()
        if not value:
            return None
        if value.startswith(("ws://", "wss://")):
            return value
        if value.startswith(("http://", "https://")):
            return ctx.scope.normalize_url(value)
        if not value.startswith("/"):
            value = "/" + value.lstrip("./")
        if hint.kind == "static" and re.search(r"\.m?js", value):
            return ctx.scope.normalize_url(urljoin(origin + "/", value.lstrip("/")))
        normalized = ctx.scope.normalize_url(origin + value)
        if normalized is not None:
            return normalized
        return origin + value
    def _emit(
        self,
        ctx: ScanContext,
        *,
        key: str,
        title: str,
        category: str,
        severity: Severity,
        description: str,
        affected_url: str,
        detection_method: str,
        confidence: float,
        evidence: list[EvidenceRecord],
        impact: str = "",
        attack_scenario: str = "",
        remediation: str = "",
        cwe: list[str] | None = None,
        tags: list[str] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        """Add a finding, honouring the per-kind budget for very noisy bundles."""
        used = self._finding_budget.get(key, 0)
        if used >= MAX_FINDINGS_PER_KIND:
            return
        added = ctx.add_finding(
            title=title,
            category=category,
            severity=severity,
            description=description,
            affected_url=affected_url,
            phase=self.number,
            detection_method=detection_method,
            confidence=confidence,
            evidence=evidence,
            impact=impact,
            attack_scenario=attack_scenario,
            remediation=remediation,
            cwe=cwe or [],
            phase_key=self.key,
            tags=tags or [],
            meta=meta or {},
            validation_status=ValidationStatus.SUSPECTED,
        )
        if added:
            self._finding_budget[key] = used + 1


__all__ = ["Phase03JavascriptAnalysis"]
