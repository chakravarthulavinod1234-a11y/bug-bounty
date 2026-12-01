"""Phase 2 - Endpoint Discovery.

Bounded, scope-safe discovery of the reachable endpoint surface:

* ``robots.txt`` / ``sitemap.xml`` / ``sitemap_index.xml`` / ``.well-known/security.txt``
* recursive BFS crawl of same-origin HTML (links, assets, forms, iframes, srcset,
  meta-refresh, JSON-LD)
* parameter extraction (query keys, form fields, numeric/UUID path segments)
* bounded API-surface probing from ``intelligence/wordlists/endpoint_paths.txt``
* OpenAPI / Swagger document parsing (real route registration)
* GraphQL and WebSocket endpoint classification
* optional passive helpers (katana, gau, waybackurls, gospider, hakrawler)

Every request goes through :class:`~scanner.engine.http.HttpEngine`, so scope,
rate limiting, caching and size caps are enforced centrally.  Every fetched body
is registered via ``ctx.remember`` so later phases (sensitive information,
auth disclosure, ...) can analyse it without refetching.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urljoin, urlsplit

from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.config import INTELLIGENCE_DIR
from scanner.engine.records import (
    ApiRouteRecord,
    EndpointRecord,
    HostRecord,
    JsFileRecord,
    ParameterRecord,
    PhaseResult,
    PhaseStatus,
    fingerprint,
)
from scanner.phases.phase02_endpoint_discovery.extract import (
    RobotsInfo,
    extension_of,
    extract_html,
    find_websocket_refs,
    is_js_url,
    looks_like_html_text,
    parse_robots,
    parse_sitemap,
    path_template,
    robots_allows,
)

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Optional shared integrations (owned by another module; degrade gracefully)
# --------------------------------------------------------------------------- #
try:  # pragma: no cover - depends on concurrent work in scanner/integrations
    from scanner.integrations import which as _which, run_tool as _run_tool  # type: ignore

    HAS_INTEGRATIONS = True
except Exception:  # noqa: BLE001 - any import problem must not break the phase
    HAS_INTEGRATIONS = False
    _which = None
    _run_tool = None


def which(name: str) -> str | None:
    """Locate an executable, preferring the shared integration helper."""
    if _which is not None:
        try:
            found = _which(name)
            if found:
                return str(found)
        except Exception:  # noqa: BLE001
            pass
    return shutil.which(name)


async def run_external(cmd: list[str], timeout: float = 45.0) -> tuple[str, str, int] | None:
    """Run an external tool, returning ``(stdout, stderr, returncode)``."""
    if _run_tool is not None:
        try:
            raw: Any = await _run_tool(cmd, timeout=timeout)
            return _normalise_tool_result(raw)
        except TypeError:
            try:
                raw = await _run_tool(cmd, timeout, None)
                return _normalise_tool_result(raw)
            except Exception as exc:  # noqa: BLE001
                logger.debug("external tool failed (%s): %s", cmd[0], exc)
                return None
        except Exception as exc:  # noqa: BLE001
            logger.debug("external tool failed (%s): %s", cmd[0], exc)
            return None
    return await _local_run(cmd, timeout)


async def run_external_with_stdin(
    cmd: list[str], stdin_data: str, timeout: float = 45.0
) -> tuple[str, str, int] | None:
    """Run an external tool that reads its targets from stdin."""
    if _run_tool is not None:
        try:
            return _normalise_tool_result(await _run_tool(cmd, timeout, stdin_data))
        except Exception as exc:  # noqa: BLE001
            logger.debug("external tool failed (%s): %s", cmd[0], exc)
            return None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        logger.debug("cannot start %s: %s", cmd[0], exc)
        return None
    try:
        out, err = await asyncio.wait_for(
            proc.communicate(stdin_data.encode("utf-8", "replace")), timeout=timeout
        )
    except asyncio.TimeoutError:
        proc.kill()
        try:
            await proc.wait()
        except Exception:  # noqa: BLE001
            pass
        return None
    return (
        (out or b"").decode("utf-8", "replace"),
        (err or b"").decode("utf-8", "replace"),
        proc.returncode or 0,
    )


def _accepts_stdin() -> bool:
    """True when the shared ``run_tool`` helper accepts ``stdin_data``."""
    if _run_tool is None:
        return False
    import inspect

    try:
        return "stdin_data" in inspect.signature(_run_tool).parameters
    except (TypeError, ValueError):  # pragma: no cover
        return False


async def _local_run(cmd: list[str], timeout: float) -> tuple[str, str, int] | None:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        logger.debug("cannot start %s: %s", cmd[0], exc)
        return None
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        with_suppress = getattr(proc, "kill", None)
        if with_suppress:
            proc.kill()
        try:
            await proc.wait()
        except Exception:  # noqa: BLE001
            pass
        logger.debug("external tool timed out: %s", cmd[0])
        return None
    return (
        (out or b"").decode("utf-8", "replace"),
        (err or b"").decode("utf-8", "replace"),
        proc.returncode or 0,
    )


def _normalise_tool_result(raw: Any) -> tuple[str, str, int] | None:
    """Accept whatever shape the shared ``run_tool`` helper returns.

    ``scanner.integrations.run_tool`` returns ``(exit_code, stdout, stderr)`` while
    other helpers may return ``(stdout, stderr, returncode)``; the integer position
    is used to tell them apart.
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        return raw, "", 0
    if isinstance(raw, (tuple, list)):
        parts = list(raw)
        if len(parts) >= 3 and isinstance(parts[0], int) and not isinstance(parts[0], bool):
            return _as_text(parts[1]), _as_text(parts[2]), int(parts[0])
        out = parts[0] if len(parts) > 0 else ""
        err = parts[1] if len(parts) > 1 else ""
        code = parts[2] if len(parts) > 2 else 0
        return _as_text(out), _as_text(err), int(code or 0)
    out = getattr(raw, "stdout", None)
    err = getattr(raw, "stderr", "")
    code = getattr(raw, "returncode", getattr(raw, "code", 0))
    if out is None and isinstance(raw, dict):
        out = raw.get("stdout", "")
        err = raw.get("stderr", "")
        code = raw.get("returncode", raw.get("code", 0))
    return _as_text(out), _as_text(err), int(code or 0)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


# --------------------------------------------------------------------------- #
# Static tables
# --------------------------------------------------------------------------- #

#: Paths whose body is fetched with GET even when HEAD returns 200 JSON-ish.
DOC_PATH_HINTS = (
    "openapi", "swagger", "api-docs", "apidocs", "redoc", "graphql", "graphiql",
    "actuator", "openapi.yaml", "openapi.yml",
)

CATEGORY_HINTS: dict[str, str] = {
    "health": "health",
    "healthz": "health",
    "readyz": "health",
    "livez": "health",
    "status": "status",
    "version": "version",
    "metrics": "metrics",
    "debug": "debug",
    "env": "debug",
    "config": "config",
    "export": "export",
    "import": "import",
    "search": "search",
    "upload": "upload",
    "admin": "admin",
    "internal": "internal",
}

WEBSOCKET_PATH_HINTS = (
    "/ws", "/websocket", "/socket.io", "/notifications", "/sockjs", "/graphql-ws",
)

FALLBACK_WORDLIST = [
    "/api", "/api/v1", "/api/v2", "/api/internal", "/api/users", "/api/search",
    "/api/products", "/api/health", "/api/debug", "/graphql", "/graphiql",
    "/openapi.json", "/swagger.json", "/api-docs", "/docs", "/actuator",
    "/actuator/health", "/actuator/env", "/health", "/healthz", "/status",
    "/version", "/metrics", "/debug", "/debug/vars", "/robots.txt",
    "/sitemap.xml", "/.well-known/security.txt", "/.well-known/openid-configuration",
    "/admin/api", "/api/docs", "/api/export", "/api/import", "/api/upload",
    "/ws", "/ws/notifications", "/websocket", "/socket.io", "/server-status",
]


@dataclass
class _FrontierItem:
    url: str
    depth: int
    source: str


@dataclass
class _PhaseCounters:
    endpoints_new: int = 0
    pages_crawled: int = 0
    parameters: int = 0
    api_routes: int = 0
    js_files: int = 0
    probes_sent: int = 0
    external_urls: int = 0
    sitemap_entries: int = 0
    robots_entries: int = 0
    robots_skipped_probes: int = 0
    websockets: int = 0
    documents: int = 0
    caps_hit: list[str] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    tools_missing: list[str] = field(default_factory=list)


class Phase02EndpointDiscovery(BasePhase):
    """Recursive, budgeted crawl plus API surface probing."""

    number = 2
    key = "endpoint_discovery"
    name = "Endpoint Discovery"
    description = (
        "Recursive crawl, robots/sitemap, API/GraphQL/OpenAPI routes, parameters"
    )

    MAX_WORDLIST_PROBES = 120
    MAX_SITEMAP_DOCUMENTS = 5
    MAX_EXTERNAL_URLS = 300
    MAX_JSON_GETS = 60

    def __init__(self) -> None:
        self.counters = _PhaseCounters()

    # ------------------------------------------------------------------ #
    # Entry point
    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        started = time.time()
        requests_before = ctx.http.request_count
        self.counters = _PhaseCounters()
        limitations: list[str] = []

        origins = await self._resolve_origins(ctx)
        if not origins:
            return PhaseResult.failed(
                "No reachable origin to crawl",
                error=f"target {ctx.target_url} did not answer and the graph has no live hosts",
            )
        await self._say(ctx, f"discovering endpoints on {len(origins)} origin(s)")

        for origin in origins:
            await ctx.checkpoint()
            await self._discovery_documents(ctx, origin, limitations)

        await self._crawl(ctx, origins, limitations)
        await self._probe_api_surface(ctx, origins, limitations)
        self._register_websockets(ctx)
        await self._run_external_tools(ctx, origins, limitations)

        elapsed = round(time.time() - started, 2)
        limitations.extend(self._cap_limitations())
        stats = {
            "origins": len(origins),
            "pages_crawled": self.counters.pages_crawled,
            "endpoints": len(ctx.graph.endpoints),
            "endpoints_new": self.counters.endpoints_new,
            "parameters": len(ctx.graph.parameters),
            "api_routes": len(ctx.graph.api_routes),
            "js_files": len(ctx.graph.js_files),
            "websockets": self.counters.websockets,
            "sitemap_entries": self.counters.sitemap_entries,
            "robots_entries": self.counters.robots_entries,
            "robots_skipped_probes": self.counters.robots_skipped_probes,
            "probes": self.counters.probes_sent,
            "external_urls": self.counters.external_urls,
            "documents": len(ctx.graph.documents),
            "requests": ctx.http.request_count - requests_before,
            "tools_used": list(self.counters.tools_used),
            "tools_missing": list(self.counters.tools_missing),
            "elapsed_seconds": elapsed,
        }

        status = (
            PhaseStatus.PARTIALLY_COMPLETED if self.counters.caps_hit else PhaseStatus.COMPLETED
        )
        message = (
            f"crawled {self.counters.pages_crawled} page(s) across {len(origins)} origin(s); "
            f"{len(ctx.graph.endpoints)} endpoint(s), {len(ctx.graph.api_routes)} api route(s), "
            f"{len(ctx.graph.parameters)} parameter(s)"
        )
        if self.counters.caps_hit:
            message += " (budget reached: " + ", ".join(self.counters.caps_hit) + ")"
        await self._say(ctx, message)
        result = PhaseResult(
            status=status,
            message=message,
            stats=stats,
            limitations=limitations,
            requests_made=ctx.http.request_count - requests_before,
        )
        for limitation in limitations:
            ctx.graph.add_limitation(self.key, limitation)
        return result

    # ------------------------------------------------------------------ #
    # Origins
    # ------------------------------------------------------------------ #
    async def _resolve_origins(self, ctx: ScanContext) -> list[str]:
        """Seeds: Phase 1 live origins, or a self-probe when run standalone."""
        origins: list[str] = []
        for origin in ctx.graph.live_origins():
            if origin not in origins:
                origins.append(origin)

        target_origin = ctx.scope.origin
        if not origins:
            resp = await ctx.http.fetch(ctx.target_url or target_origin)
            if not resp.reachable:
                self.counters.caps_hit.append("target unreachable")
                return []
            hostname = (urlsplit(resp.url).hostname or ctx.scope.root_host or "").lower()
            parts = urlsplit(resp.url)
            ctx.graph.add_host(
                HostRecord(
                    hostname=hostname,
                    scheme=parts.scheme or ctx.scope.scheme,
                    url=f"{parts.scheme}://{parts.netloc}/",
                    status_code=resp.status,
                    source="phase2:self-probe",
                )
            )
            origins = ctx.graph.live_origins() or [target_origin]

        if target_origin not in origins:
            origins.insert(0, target_origin)
        return origins[: max(1, ctx.settings.max_hosts)]

    # ------------------------------------------------------------------ #
    # robots.txt / sitemaps / security.txt
    # ------------------------------------------------------------------ #
    async def _discovery_documents(
        self, ctx: ScanContext, origin: str, limitations: list[str]
    ) -> None:
        origin = origin.rstrip("/")
        robots_info = RobotsInfo()

        robots_url = f"{origin}/robots.txt"
        resp = await ctx.http.fetch(robots_url, max_bytes=200_000)
        if resp.status == 200 and resp.text:
            robots_info = parse_robots(resp.text)
            ctx.remember(resp, source="phase2")
            self._record_endpoint(
                ctx, resp.url, source="robots.txt", status=resp.status,
                content_type=resp.content_type,
            )
            for path in robots_info.disallow:
                self._add_candidate_path(ctx, origin, path, source="robots.txt")
                self.counters.robots_entries += 1
            for path in robots_info.allow:
                if path not in {"/", ""}:
                    self._add_candidate_path(ctx, origin, path, source="robots.txt")
                    self.counters.robots_entries += 1

        sitemap_urls: list[str] = [f"{origin}/sitemap.xml", f"{origin}/sitemap_index.xml"]
        for declared in robots_info.sitemaps:
            absolute = urljoin(origin + "/", declared)
            if absolute not in sitemap_urls:
                sitemap_urls.append(absolute)

        await self._ingest_sitemaps(ctx, origin, sitemap_urls, limitations)

        security_url = f"{origin}/.well-known/security.txt"
        resp = await ctx.http.fetch(security_url, max_bytes=100_000)
        if resp.status == 200 and resp.text and "contact:" in resp.text.lower():
            ctx.remember(resp, source="phase2")
            self._record_endpoint(
                ctx, resp.url, source=".well-known", status=resp.status,
                content_type=resp.content_type,
            )

    async def _ingest_sitemaps(
        self, ctx: ScanContext, origin: str, sitemap_urls: list[str], limitations: list[str]
    ) -> None:
        queue = deque(sitemap_urls)
        processed: set[str] = set()
        docs = 0
        while queue:
            if docs >= self.MAX_SITEMAP_DOCUMENTS:
                limitations.append(
                    f"only the first {self.MAX_SITEMAP_DOCUMENTS} sitemap document(s) were parsed"
                )
                break
            await ctx.checkpoint()
            candidate = queue.popleft()
            normalized = ctx.scope.normalize_url(candidate)
            if not normalized or normalized in processed:
                continue
            processed.add(normalized)
            resp = await ctx.http.fetch(normalized, max_bytes=1_000_000)
            docs += 1
            if resp.status != 200 or not resp.text or "<" not in resp.text:
                continue
            ctx.remember(resp, source="phase2:sitemap")
            self._record_endpoint(
                ctx, resp.url, source="sitemap", status=resp.status,
                content_type=resp.content_type,
            )
            urls, is_index = parse_sitemap(resp.text)
            for loc in urls:
                absolute = urljoin(normalized, loc)
                if is_index:
                    if absolute not in processed:
                        queue.append(absolute)
                    continue
                if ctx.scope.normalize_url(absolute) is None:
                    continue
                self.counters.sitemap_entries += 1
                self._record_endpoint(ctx, absolute, source="sitemap")

    def _add_candidate_path(
        self, ctx: ScanContext, origin: str, path: str, *, source: str
    ) -> None:
        if not path or path == "/":
            return
        wildcard_free = path.split("*", 1)[0].rstrip("$")
        if not wildcard_free:
            return
        absolute = urljoin(origin + "/", wildcard_free.lstrip("/"))
        normalized = ctx.scope.normalize_url(absolute)
        if normalized is None:
            return
        self._record_endpoint(ctx, normalized, source=source)

    # ------------------------------------------------------------------ #
    # BFS crawl
    # ------------------------------------------------------------------ #
    async def _crawl(
        self, ctx: ScanContext, origins: list[str], limitations: list[str]
    ) -> None:
        settings = ctx.settings
        max_depth = max(0, int(settings.crawl_depth))
        per_host_cap = max(1, int(settings.max_urls_per_host))
        total_cap = max(1, int(settings.max_total_endpoints))

        seen: set[str] = set()
        per_host: dict[str, int] = {}
        queue: deque[_FrontierItem] = deque()
        for origin in origins:
            host = (urlsplit(origin).hostname or origin).lower()
            seed = f"{origin.rstrip('/')}/"
            queue.append(_FrontierItem(seed, 0, "seed"))
            target = ctx.scope.normalize_url(ctx.target_url)
            if target and urlsplit(target).netloc == urlsplit(seed).netloc:
                queue.append(_FrontierItem(target, 0, "seed"))
            per_host.setdefault(host, 0)

        robots_cache: dict[str, RobotsInfo] = {}
        while queue:
            if len(ctx.graph.endpoints) >= total_cap:
                self.counters.caps_hit.append(f"max_total_endpoints={total_cap}")
                break
            await ctx.checkpoint()
            item = queue.popleft()
            normalized = ctx.scope.normalize_url(item.url)
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)

            parts = urlsplit(normalized)
            origin = f"{parts.scheme}://{parts.netloc}"
            host = (parts.hostname or "").lower()
            if per_host.get(host, 0) >= per_host_cap:
                if f"max_urls_per_host={per_host_cap}" not in self.counters.caps_hit:
                    self.counters.caps_hit.append(f"max_urls_per_host={per_host_cap}")
                continue

            if origin not in robots_cache:
                robots_cache[origin] = await self._robots_for(ctx, origin)
            if settings.respect_robots and not robots_allows(normalized, robots_cache[origin]):
                self._record_endpoint(ctx, normalized, source="robots.txt:disallowed")
                continue

            asset_ext = extension_of(normalized)
            fetchable = asset_ext not in {".pdf", ".zip", ".png", ".jpg", ".jpeg", ".gif",
                                          ".woff", ".woff2", ".ttf", ".svg", ".ico", ".mp4"}
            if not fetchable:
                self._record_endpoint(ctx, normalized, source=item.source)
                continue

            resp = await ctx.http.fetch(normalized, max_bytes=min(
                ctx.settings.max_response_bytes, 3_000_000
            ))
            per_host[host] = per_host.get(host, 0) + 1
            if resp.error or resp.status is None:
                continue
            if resp.status == 404 or resp.status >= 500:
                self._record_endpoint(
                    ctx, resp.url, source=item.source, status=resp.status,
                    content_type=resp.content_type,
                )
                continue

            self._record_endpoint(
                ctx, resp.url, source=item.source, status=resp.status,
                content_type=resp.content_type,
            )
            self._record_path_parameters(ctx, resp.url, item.source)

            if is_js_url(resp.url) or "javascript" in (resp.content_type or "").lower():
                self._register_js(ctx, resp.url, item.source)
                ctx.remember(resp, source="phase2")
                continue

            is_html = "html" in (resp.content_type or "").lower() or looks_like_html_text(resp.text)
            if not resp.text:
                continue
            ctx.remember(resp, source="phase2")
            self.counters.documents = len(ctx.graph.documents)
            if not is_html:
                continue

            self.counters.pages_crawled += 1
            extraction = extract_html(resp.url, resp.text)
            for absolute, kind in extraction.urls:
                in_scope = ctx.scope.normalize_url(absolute)
                if not in_scope:
                    continue
                if is_js_url(in_scope) or kind in {"script", "modulepreload"}:
                    self._record_endpoint(ctx, in_scope, source=f"phase2:{kind}")
                    self._register_js(ctx, in_scope, f"phase2:{kind}")
                    if item.depth + 1 <= max_depth:
                        queue.append(_FrontierItem(in_scope, item.depth + 1, f"phase2:{kind}"))
                    continue
                if kind in {"asset", "style"}:
                    self._record_endpoint(ctx, in_scope, source=f"phase2:{kind}")
                    continue
                self._record_endpoint(ctx, in_scope, source=f"phase2:{kind}")
                if item.depth + 1 <= max_depth:
                    queue.append(_FrontierItem(in_scope, item.depth + 1, f"phase2:{kind}"))

            self._record_form_parameters(ctx, resp.url, extraction.forms)

        self.counters.documents = len(ctx.graph.documents)
        limitations.extend(self._cap_limitations())

    async def _robots_for(self, ctx: ScanContext, origin: str) -> RobotsInfo:
        resp = await ctx.http.fetch(f"{origin}/robots.txt", max_bytes=200_000)
        if resp.status == 200 and resp.text:
            return parse_robots(resp.text)
        return RobotsInfo()

    def _record_form_parameters(self, ctx: ScanContext, page_url: str, forms: Iterable[Any]) -> None:
        for form in forms:
            action = form.action or page_url
            normalized = ctx.scope.normalize_url(action)
            if not normalized:
                continue
            names: list[str] = []
            for field_info in form.fields:
                if not field_info.name:
                    continue
                location = "multipart" if field_info.kind == "file" else "form"
                if form.method == "POST" and location != "multipart":
                    location = "body"
                names.append(field_info.name)
                ctx.graph.add_parameter(
                    ParameterRecord(
                        name=field_info.name,
                        location=location,
                        endpoint_url=normalized,
                        source="phase2:form",
                    )
                )
                self.counters.parameters += 1
            if normalized in ctx.graph.endpoints:
                existing = ctx.graph.endpoints[normalized]
                existing.method = form.method or existing.method
                for name in names:
                    if name not in existing.params:
                        existing.params.append(name)
            else:
                record = EndpointRecord(
                    url=normalized,
                    method=form.method or "GET",
                    params=names,
                    source="phase2:form",
                    meta={"enctype": form.enctype, "discovered_on": page_url},
                )
                if ctx.graph.add_endpoint(record):
                    self.counters.endpoints_new += 1

    # ------------------------------------------------------------------ #
    # API surface probing
    # ------------------------------------------------------------------ #
    def _load_wordlist(self, ctx: ScanContext) -> list[str]:
        custom = ctx.options.get("endpoint_wordlist") if isinstance(ctx.options, dict) else None
        candidates: list[str] = []
        if isinstance(custom, str) and custom.strip():
            paths = [line.strip() for line in custom.splitlines()]
        else:
            file_path = INTELLIGENCE_DIR / "wordlists" / "endpoint_paths.txt"
            paths = []
            try:
                with file_path.open("r", encoding="utf-8") as handle:
                    paths = handle.read().splitlines()
            except OSError as exc:
                logger.debug("endpoint wordlist unavailable (%s): %s", file_path, exc)
        for line in paths:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if not line.startswith("/"):
                line = "/" + line
            if line not in candidates:
                candidates.append(line)
        if not candidates:
            candidates = list(FALLBACK_WORDLIST)
        return candidates

    async def _probe_api_surface(
        self, ctx: ScanContext, origins: list[str], limitations: list[str]
    ) -> None:
        wordlist = self._load_wordlist(ctx)
        if not wordlist:
            limitations.append("endpoint wordlist empty - API surface probing skipped")
            return

        per_origin = max(10, self.MAX_WORDLIST_PROBES // max(1, len(origins)))
        planned: list[str] = []
        for origin in origins:
            base = origin.rstrip("/") + "/"
            taken = 0
            for path in wordlist:
                if taken >= per_origin:
                    break
                absolute = urljoin(base, path.lstrip("/"))
                normalized = ctx.scope.normalize_url(absolute)
                if not normalized:
                    continue
                planned.append(normalized)
                taken += 1

        unique: list[str] = []
        for url in planned:
            if url not in unique:
                unique.append(url)
        unique = unique[: self.MAX_WORDLIST_PROBES]
        if not unique:
            return

        if ctx.settings.respect_robots:
            robots_cache: dict[str, RobotsInfo] = {}
            allowed: list[str] = []
            for url in unique:
                parts = urlsplit(url)
                origin = f"{parts.scheme}://{parts.netloc}"
                if origin not in robots_cache:
                    robots_cache[origin] = await self._robots_for(ctx, origin)
                if robots_allows(url, robots_cache[origin]):
                    allowed.append(url)
                else:
                    self._record_endpoint(ctx, url, source="robots.txt:disallowed")
            self.counters.robots_skipped_probes = len(unique) - len(allowed)
            unique = allowed
            if not unique:
                return

        await self._say(ctx, f"probing {len(unique)} candidate API path(s)")
        head_responses = await ctx.http.fetch_many(
            unique, method="HEAD", concurrency=min(8, ctx.settings.concurrency)
        )
        self.counters.probes_sent += len(head_responses)

        get_targets: list[str] = []
        for url, resp in zip(unique, head_responses):
            await ctx.checkpoint()
            if resp.error:
                get_targets.append(url)
                continue
            ctype = (resp.content_type or "").lower()
            path = urlsplit(url).path.lower()
            if resp.status in (405, 501):
                get_targets.append(url)
                continue
            if resp.status is None or resp.status >= 400:
                if resp.status in (401, 403):
                    self._record_endpoint(
                        ctx, url, source="phase2:probe", status=resp.status,
                        content_type=resp.content_type,
                        extra_meta={"category": self._categorise(path) or "restricted"},
                    )
                continue
            if any(hint in path for hint in DOC_PATH_HINTS):
                get_targets.append(url)
                continue
            if "json" in ctype or "xml" in ctype or "graphql" in ctype:
                get_targets.append(url)
                continue
            if not ctype:
                get_targets.append(url)

        get_targets = get_targets[: self.MAX_JSON_GETS]
        if get_targets:
            responses = await ctx.http.fetch_many(
                get_targets, concurrency=min(8, ctx.settings.concurrency)
            )
            self.counters.probes_sent += len(responses)
            for resp in responses:
                await ctx.checkpoint()
                self._classify_probe_response(ctx, resp)
        else:
            limitations.append("no candidate path returned a JSON-like HEAD response")

    def _classify_probe_response(self, ctx: ScanContext, resp: Any) -> None:
        if resp.error or resp.status is None:
            return
        url = resp.url
        path = urlsplit(url).path.lower()
        if resp.status >= 400:
            if resp.status in (401, 403):
                self._record_endpoint(
                    ctx, url, source="phase2:probe", status=resp.status,
                    content_type=resp.content_type,
                    extra_meta={"category": self._categorise(path) or "restricted"},
                )
            return

        payload = resp.json() if resp.text else None
        ctype = (resp.content_type or "").lower()
        is_json = isinstance(payload, (dict, list))

        self._record_endpoint(
            ctx, url, source="phase2:probe", status=resp.status, content_type=resp.content_type,
            extra_meta={"category": self._categorise(path)} if self._categorise(path) else None,
        )
        ctx.remember(resp, source="phase2:probe")

        if isinstance(payload, dict) and ("openapi" in payload or "swagger" in payload
                                          or "paths" in payload):
            self._ingest_openapi(ctx, url, payload)
            return

        graphql = (
            "graphql" in path
            or path.endswith("/graphiql")
            or bool(resp.header("x-graphql-endpoint"))
            or (isinstance(payload, dict) and ("errors" in payload or "data" in payload)
                and "graphql" in path)
        )
        if graphql:
            ctx.graph.add_asset("graphql", url, source="phase2:probe", url=url,
                                meta={"path": urlsplit(url).path})
            self._add_route(
                ctx, url, "GET", "graphql", "phase2:probe",
                meta={"path": urlsplit(url).path},
            )
            return

        if is_json or "json" in ctype or "xml" in ctype:
            category = self._categorise(path)
            self._add_route(
                ctx, url, "GET", "rest", "phase2:probe",
                meta={"path": urlsplit(url).path},
            )
            ctx.graph.add_asset("api", url, source="phase2:probe", url=url,
                                meta={"content_type": resp.content_type})
            if category:
                ctx.graph.add_asset(
                    "other", url, source="phase2:probe", url=url,
                    meta={"category": category, "status": resp.status},
                )

    def _categorise(self, path: str) -> str | None:
        lowered = (path or "").lower()
        for hint, category in CATEGORY_HINTS.items():
            if hint in lowered:
                return category
        return None

    def _add_route(
        self,
        ctx: ScanContext,
        url: str,
        method: str,
        kind: str,
        source: str,
        meta: dict[str, Any] | None = None,
    ) -> bool:
        """Add an API route, merging provenance when another phase already saw it."""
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
            self.counters.api_routes += 1
            return True
        return False

    # ------------------------------------------------------------------ #
    # OpenAPI / Swagger
    # ------------------------------------------------------------------ #
    def _ingest_openapi(self, ctx: ScanContext, doc_url: str, doc: dict[str, Any]) -> None:
        parts = urlsplit(doc_url)
        origin = f"{parts.scheme}://{parts.netloc}"
        base_path = ""
        version = "openapi"
        if "swagger" in doc:
            version = "swagger"
            base_path = str(doc.get("basePath") or "")
        title = ""
        info = doc.get("info")
        if isinstance(info, dict):
            title = str(info.get("title") or "")
        servers = doc.get("servers")
        server_url = ""
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            server_url = str(servers[0].get("url") or "")
        server_origin = ""
        if server_url:
            srv = urlsplit(server_url)
            if srv.scheme and srv.netloc:
                server_origin = f"{srv.scheme}://{srv.netloc}"
            elif server_url.startswith("/"):
                base_path = base_path or server_url

        usable_server_origin = ""
        if server_origin:
            probe = ctx.scope.normalize_url(server_origin + "/")
            if probe is not None:
                usable_server_origin = server_origin

        routes_added = 0
        paths = doc.get("paths")
        if not isinstance(paths, dict):
            paths = {}
        for raw_path, operations in paths.items():
            if not isinstance(raw_path, str) or not raw_path.startswith("/"):
                continue
            methods = ["get"]
            if isinstance(operations, dict):
                declared = [
                    str(m).lower() for m in operations
                    if str(m).lower() in {"get", "post", "put", "patch", "delete", "head", "options"}
                ]
                methods = declared or ["get"]
            for method in methods:
                target = self._openapi_url(origin, usable_server_origin, base_path, raw_path)
                if target is None:
                    continue
                normalized = ctx.scope.normalize_url(target) or target
                lowered = raw_path.lower()
                route_kind = "graphql" if "graphql" in lowered else "rest"
                is_new_route = self._add_route(
                    ctx,
                    normalized,
                    method,
                    route_kind,
                    "openapi",
                    meta={
                        "document": doc_url,
                        "api_title": title,
                        "spec": version,
                        "path": raw_path,
                        "declared_server": server_url,
                    },
                )
                self._record_endpoint(
                    ctx, normalized, source="openapi", method=method.upper(),
                    extra_meta={"document": doc_url},
                )
                self._openapi_parameters(ctx, normalized, method, operations)
                if is_new_route:
                    routes_added += 1

        ctx.graph.add_asset(
            "documentation", doc_url, source="openapi", url=doc_url,
            meta={
                "spec": version,
                "title": title,
                "routes": routes_added,
                "declared_server": server_url,
            },
        )
        logger.debug("openapi %s -> %s route(s)", doc_url, routes_added)

    def _openapi_url(
        self, origin: str, server_origin: str, base_path: str, raw_path: str
    ) -> str | None:
        if raw_path.startswith("http://") or raw_path.startswith("https://"):
            return raw_path
        prefix_origin = server_origin or origin
        prefix_path = base_path.rstrip("/") if base_path else ""
        return f"{prefix_origin}{prefix_path}{raw_path}"

    def _openapi_parameters(
        self, ctx: ScanContext, url: str, method: str, operations: Any
    ) -> None:
        if not isinstance(operations, dict):
            return
        operation = operations.get(method)
        if not isinstance(operation, dict):
            operation = operations.get(str(method).lower())
        if not isinstance(operation, dict):
            return
        params = operation.get("parameters")
        if not isinstance(params, list):
            params = []
        for param in params:
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            location = str(param.get("in") or "query")
            if not isinstance(name, str) or not name:
                continue
            if location not in {"query", "path", "header", "cookie", "body", "form", "json"}:
                location = "query"
            ctx.graph.add_parameter(
                ParameterRecord(
                    name=name, location=location, endpoint_url=url, source="openapi"
                )
            )
            self.counters.parameters += 1
        body = operation.get("requestBody")
        if isinstance(body, dict):
            for content_type, spec in (body.get("content") or {}).items():
                if not isinstance(spec, dict):
                    continue
                schema = spec.get("schema")
                if not isinstance(schema, dict):
                    continue
                for name in (schema.get("properties") or {}):
                    if not isinstance(name, str) or not name:
                        continue
                    ctx.graph.add_parameter(
                        ParameterRecord(
                            name=name,
                            location="json",
                            endpoint_url=url,
                            source="openapi",
                        )
                    )

    # ------------------------------------------------------------------ #
    # WebSockets
    # ------------------------------------------------------------------ #
    def _register_websockets(self, ctx: ScanContext) -> None:
        found: list[str] = []
        for document in list(ctx.graph.documents.values()):
            for ref in find_websocket_refs(document.text or ""):
                if ref not in found:
                    found.append(ref)
        for js_url in list(ctx.graph.js_files.keys()):
            if js_url not in found and any(h in js_url.lower() for h in WEBSOCKET_PATH_HINTS):
                found.append(js_url)

        for ref in found[:40]:
            if ref.startswith(("ws://", "wss://")):
                if ctx.scope.normalize_url(ref.replace("ws://", "http://", 1)
                                           .replace("wss://", "https://", 1)) is None:
                    continue
                route_url = ref
            else:
                normalized = ctx.scope.normalize_url(ref)
                if not normalized:
                    continue
                route_url = normalized
            if ctx.graph.add_api_route(
                ApiRouteRecord(
                    url=route_url, method="GET", kind="websocket",
                    source="phase2:websocket",
                    meta={"path": urlsplit(route_url.replace("ws://", "http://", 1)
                                            .replace("wss://", "https://", 1)).path},
                )
            ):
                self.counters.api_routes += 1
                self.counters.websockets += 1
            ctx.graph.add_asset(
                "other", route_url, source="phase2:websocket", url=route_url,
                meta={"category": "websocket"},
            )
            http_equivalent = route_url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
            if ctx.scope.normalize_url(http_equivalent):
                self._record_endpoint(ctx, http_equivalent, source="phase2:websocket")

    # ------------------------------------------------------------------ #
    # Optional external integrations
    # ------------------------------------------------------------------ #
    async def _run_external_tools(
        self, ctx: ScanContext, origins: list[str], limitations: list[str]
    ) -> None:
        if isinstance(ctx.options, dict) and ctx.options.get("skip_external_tools"):
            limitations.append("external discovery tools disabled by scan options")
            return
        if not HAS_INTEGRATIONS:
            ctx.graph.add_limitation(self.key, "scanner.integrations helper unavailable")

        settings = ctx.settings
        discovered: list[str] = []

        katana = self._tool_path(settings.katana_path or "katana", ctx)
        if katana:
            for origin in origins[:3]:
                await ctx.checkpoint()
                out = await run_external(
                    [katana, "-u", origin, "-d", "2", "-silent", "-no-color",
                     "-timeout", "5", "-rl", "30", "-c", "5"],
                    timeout=min(60.0, max(20.0, ctx.settings.request_timeout * 4)),
                )
                if out:
                    self.counters.tools_used.append("katana")
                    discovered.extend(self._urls_from_tool(out[0], origin))
        else:
            self.counters.tools_missing.append("katana")
            limitations.append("katana not installed - external crawl depth reduced to the built-in crawler")

        host = ctx.scope.root_host
        gau = self._tool_path(settings.gau_path or "gau", ctx)
        if gau:
            await ctx.checkpoint()
            out = await run_external([gau, host, "--threads", "2"], timeout=30.0)
            if out:
                self.counters.tools_used.append("gau")
                discovered.extend(self._urls_from_tool(out[0], None))
        else:
            self.counters.tools_missing.append("gau")

        wayback = self._tool_path(settings.waybackurls_path or "waybackurls", ctx)
        if wayback:
            await ctx.checkpoint()
            out = await run_external([wayback, host], timeout=30.0)
            if out:
                self.counters.tools_used.append("waybackurls")
                discovered.extend(self._urls_from_tool(out[0], None))
        else:
            self.counters.tools_missing.append("waybackurls")

        gospider = self._tool_path(settings.gospider_path or "gospider", ctx)
        if gospider and origins:
            await ctx.checkpoint()
            out = await run_external(
                [gospider, "-s", origins[0], "-d", "1", "-t", "3", "-q", "--no-redirect"],
                timeout=45.0,
            )
            if out:
                self.counters.tools_used.append("gospider")
                discovered.extend(self._urls_from_tool(out[0], origins[0]))
        elif not gospider:
            self.counters.tools_missing.append("gospider")

        hakrawler = self._tool_path(settings.hakrawler_path or "hakrawler", ctx)
        if hakrawler and origins:
            await ctx.checkpoint()
            if _accepts_stdin():
                raw = await run_external_with_stdin(
                    [hakrawler, "-d", "2", "-u"], origins[0], timeout=45.0
                )
            else:
                raw = await run_external([hakrawler, "-d", "2"], timeout=45.0)
            out = raw
            if out:
                self.counters.tools_used.append("hakrawler")
                discovered.extend(self._urls_from_tool(out[0], origins[0]))
        elif not hakrawler:
            self.counters.tools_missing.append("hakrawler")

        if discovered:
            unique: list[str] = []
            for raw in discovered:
                normalized = ctx.scope.normalize_url(raw)
                if not normalized or normalized in unique:
                    continue
                unique.append(normalized)
                if len(unique) >= self.MAX_EXTERNAL_URLS:
                    break
            for url in unique:
                await ctx.checkpoint()
                self._record_endpoint(ctx, url, source="external")
                if is_js_url(url):
                    self._register_js(ctx, url, "external")
            self.counters.external_urls = len(unique)

        missing = [tool for tool in ("gau", "waybackurls", "gospider", "hakrawler")
                   if tool in self.counters.tools_missing]
        if missing:
            limitations.append(
                "passive URL sources unavailable: " + ", ".join(sorted(set(missing)))
            )

    def _tool_path(self, configured: str, ctx: ScanContext) -> str | None:
        if not configured:
            return None
        if "/" in configured:
            return configured if Path(configured).exists() else None
        return which(configured)

    def _urls_from_tool(self, output: str, base: str | None) -> list[str]:
        urls: list[str] = []
        for line in (output or "").splitlines():
            line = line.strip().strip("\"'")
            if not line or line.startswith("[") or line.startswith("#"):
                continue
            if line.startswith(("http://", "https://")):
                urls.append(line)
            elif base and line.startswith("/"):
                urls.append(urljoin(base.rstrip("/") + "/", line.lstrip("/")))
        return urls

    # ------------------------------------------------------------------ #
    # Recording helpers
    # ------------------------------------------------------------------ #
    def _record_endpoint(
        self,
        ctx: ScanContext,
        url: str,
        *,
        source: str,
        method: str = "GET",
        status: int | None = None,
        content_type: str | None = None,
        extra_meta: dict[str, Any] | None = None,
    ) -> bool:
        if not url:
            return False
        if urlsplit(url).path == "" and "://" in url:
            url = url.rstrip("/") + "/"
        key_url = url.split("#", 1)[0]
        params: list[str] = []
        for key, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if key and key not in params:
                params.append(key)
        meta: dict[str, Any] = {}
        path = urlsplit(url).path or "/"
        template, path_params = path_template(path)
        if path_params:
            meta["path_template"] = template
        if extra_meta:
            meta.update({k: v for k, v in extra_meta.items() if v is not None})
        record = EndpointRecord(
            url=key_url,
            method=method,
            status_code=status,
            content_type=content_type,
            params=params,
            source=source,
            meta=meta,
        )
        is_new = ctx.graph.add_endpoint(record)
        if is_new:
            self.counters.endpoints_new += 1
        else:
            existing = ctx.graph.endpoints.get(key_url)
            if existing is not None:
                if status and not existing.status_code:
                    existing.status_code = status
                if content_type and not existing.content_type:
                    existing.content_type = content_type
        for param in params:
            ctx.graph.add_parameter(
                ParameterRecord(name=param, location="query", endpoint_url=key_url, source=source)
            )
        return is_new

    def _record_path_parameters(self, ctx: ScanContext, url: str, source: str) -> None:
        path = urlsplit(url).path or "/"
        _template, path_params = path_template(path)
        for name, sample in path_params:
            ctx.graph.add_parameter(
                ParameterRecord(
                    name=name, location="path", endpoint_url=url, sample=sample, source=source
                )
            )
            self.counters.parameters += 1

    def _register_js(self, ctx: ScanContext, url: str, source: str) -> None:
        if ctx.graph.add_js(JsFileRecord(url=url, source=source)):
            self.counters.js_files += 1

    # ------------------------------------------------------------------ #
    def _cap_limitations(self) -> list[str]:
        messages: list[str] = []
        for cap in dict.fromkeys(self.counters.caps_hit):
            messages.append(f"crawl budget reached: {cap}")
        return messages


__all__ = ["Phase02EndpointDiscovery"]
