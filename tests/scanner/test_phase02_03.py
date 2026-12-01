"""Tests for Phase 2 (endpoint discovery) and Phase 3 (deep JavaScript analysis).

Both phases are exercised for real against the local fixture app: Phase 2 crawls it
and probes the API surface, Phase 3 parses the bundles Phase 2 registered.  Unit
tests cover the parser/HTML extractors without any network traffic.
"""

from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterator

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner.engine.base import ScanContext  # noqa: E402
from scanner.engine.config import Settings  # noqa: E402
from scanner.engine.graph import DiscoveryGraph  # noqa: E402
from scanner.engine.http import HttpEngine  # noqa: E402
from scanner.engine.records import (  # noqa: E402
    HostRecord,
    PhaseStatus,
)
from scanner.engine.scope import ScopeManager  # noqa: E402
from scanner.phases.phase02_endpoint_discovery import Phase02EndpointDiscovery  # noqa: E402
from scanner.phases.phase02_endpoint_discovery import extract as p2extract  # noqa: E402
from scanner.phases.phase03_javascript_analysis import Phase03JavascriptAnalysis  # noqa: E402
from scanner.phases.phase03_javascript_analysis import parser as js_parser  # noqa: E402

FIXTURE_PORT = 8899
FIXTURE_URL = f"http://127.0.0.1:{FIXTURE_PORT}"


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #
def _port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex((host, port)) == 0


def _wait_for(host: str, port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _port_open(host, port):
            return True
        time.sleep(0.25)
    return False


@pytest.fixture(scope="module")
def target() -> Iterator[str]:
    """The fixture app, started here when nothing already listens on the port."""
    if _port_open("127.0.0.1", FIXTURE_PORT):
        yield FIXTURE_URL
        return
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn", "tests.fixtures.testapp.app:app",
            "--host", "127.0.0.1", "--port", str(FIXTURE_PORT), "--log-level", "warning",
        ],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_for("127.0.0.1", FIXTURE_PORT):
            pytest.fail("fixture app did not start on port %s" % FIXTURE_PORT)
        yield FIXTURE_URL
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


def _settings() -> Settings:
    return Settings(
        request_timeout=6,
        concurrency=6,
        rate_limit=20,
        crawl_depth=2,
        max_urls_per_host=40,
        respect_robots=True,
        enable_js_analysis=True,
    )


def _seed_host(graph: DiscoveryGraph, target_url: str) -> None:
    graph.add_host(
        HostRecord(
            hostname="127.0.0.1",
            port=FIXTURE_PORT,
            scheme="http",
            url=target_url,
            status_code=200,
            title="Nexus Fixture App - Public Portal",
            source="test-seed",
        )
    )


def _make_context(tmp_path: Path, target_url: str) -> ScanContext:
    settings = _settings()
    scope = ScopeManager(target_url, settings)
    graph = DiscoveryGraph()
    _seed_host(graph, target_url)
    evidence = tmp_path / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    return ScanContext(
        scan_id="test-scan",
        target_url=target_url,
        settings=settings,
        scope=scope,
        http=HttpEngine(settings, scope),
        graph=graph,
        evidence_dir=evidence,
        logger=__import__("logging").getLogger("test_phase02_03"),
    )


async def _run_phase2(ctx: ScanContext):
    await ctx.http.start()
    try:
        return await Phase02EndpointDiscovery().run(ctx)
    finally:
        await ctx.http.close()


async def _run_phase3(ctx: ScanContext):
    await ctx.http.start()
    try:
        return await Phase03JavascriptAnalysis().run(ctx)
    finally:
        await ctx.http.close()


# --------------------------------------------------------------------------- #
# Module contract
# --------------------------------------------------------------------------- #
def test_phase_classes_declare_registry_identity() -> None:
    assert Phase02EndpointDiscovery.number == 2
    assert Phase02EndpointDiscovery.key == "endpoint_discovery"
    assert Phase02EndpointDiscovery.name == "Endpoint Discovery"
    assert Phase03JavascriptAnalysis.number == 3
    assert Phase03JavascriptAnalysis.key == "javascript_analysis"
    assert Phase03JavascriptAnalysis.name == "Deep JavaScript Analysis"


def test_wordlist_is_substantial_and_clean() -> None:
    path = ROOT / "intelligence" / "wordlists" / "endpoint_paths.txt"
    assert path.is_file(), f"missing wordlist {path}"
    entries = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(entries) >= 150, f"only {len(entries)} endpoint candidates"
    assert all(entry.startswith("/") for entry in entries)
    assert len(set(entries)) == len(entries), "wordlist contains duplicates"
    for expected in ("/graphql", "/openapi.json", "/swagger.json", "/api/v1", "/actuator/health"):
        assert expected in entries, f"{expected} missing from the wordlist"


# --------------------------------------------------------------------------- #
# Pure unit tests (no network)
# --------------------------------------------------------------------------- #
def test_robots_parser_respects_longest_match() -> None:
    info = p2extract.parse_robots(
        "User-agent: *\nDisallow: /admin/\nAllow: /admin/public\nSitemap: https://x/sitemap.xml\n"
    )
    assert "/admin/" in info.disallow
    assert "/admin/public" in info.allow
    assert info.sitemaps == ["https://x/sitemap.xml"]
    assert p2extract.robots_allows("https://x/admin/users", info) is False
    assert p2extract.robots_allows("https://x/admin/public/list", info) is True
    assert p2extract.robots_allows("https://x/about", info) is True


def test_sitemap_parser_detects_index() -> None:
    urls, is_index = p2extract.parse_sitemap(
        '<?xml version="1.0"?><sitemapindex><sitemap><loc>https://x/s1.xml</loc></sitemap></sitemapindex>'
    )
    assert is_index is True
    assert urls == ["https://x/s1.xml"]
    urls, is_index = p2extract.parse_sitemap(
        '<urlset><url><loc>https://x/a</loc></url><url><loc>https://x/b</loc></url></urlset>'
    )
    assert is_index is False
    assert urls == ["https://x/a", "https://x/b"]


def test_html_extraction_covers_links_forms_and_jsonld() -> None:
    html = """
    <html><head><base href="http://127.0.0.1:8899/sub/">
      <script src="/static/app.js"></script>
      <link rel="stylesheet" href="/static/app.css">
      <meta http-equiv="refresh" content="5; url=/refresh-target">
    </head><body>
      <a href="relative/page">x</a>
      <img src="/static/logo.png" srcset="/static/logo.png 1x, /static/logo@2x.png 2x">
      <iframe src="/embed"></iframe>
      <form action="/api/search" method="get"><input name="q"><select name="category"></select></form>
      <form action="/api/feedback" method="post"><input name="subject">
        <textarea name="message"></textarea><input type="file" name="attachment"></form>
      <script type="application/ld+json">{"url": "/ld/target", "name": "x"}</script>
    </body></html>
    """
    result = p2extract.extract_html("http://127.0.0.1:8899/", html)
    urls = {url for url, _kind in result.urls}
    assert "http://127.0.0.1:8899/static/app.js" in urls
    assert "http://127.0.0.1:8899/static/app.css" in urls
    assert "http://127.0.0.1:8899/refresh-target" in urls
    assert "http://127.0.0.1:8899/sub/relative/page" in urls  # resolved against <base>
    assert "http://127.0.0.1:8899/static/logo@2x.png" in urls  # srcset
    assert "http://127.0.0.1:8899/embed" in urls
    assert "http://127.0.0.1:8899/ld/target" in urls
    search = next(f for f in result.forms if f.action.endswith("/api/search"))
    assert search.method == "GET"
    assert {field.name for field in search.fields} == {"q", "category"}
    feedback = next(f for f in result.forms if f.action.endswith("/api/feedback"))
    assert feedback.method == "POST"
    assert feedback.enctype == "multipart"


def test_path_template_replaces_numeric_and_uuid_segments() -> None:
    template, params = p2extract.path_template("/users/42/orders")
    assert template == "/users/{id}/orders"
    assert params == [("id", "42")]
    template, params = p2extract.path_template(
        "/tenants/3f2504e0-4f89-11d3-9a0c-0305e82c3301/users"
    )
    assert template == "/tenants/{uuid}/users"
    assert params and params[0][1].startswith("3f2504e0")
    assert p2extract.path_template("/static/app.js") == ("/static/app.js", [])


def test_javascript_parser_handles_concatenation_and_templates() -> None:
    source = """
    const API = "/api";
    const other = fetch(API + "/v1/users/" + id);
    const xhr = new XMLHttpRequest();
    xhr.open("DELETE", "/api/v1/users/" + id + "/sessions");
    axios.post("/api/v2/import", { dryRun: true });
    const url = `/api/v1/tenants/${tenantId}/settings`;
    $.ajax({ url: "/api/v1/jquery", method: "PATCH" });
    new WebSocket("wss://example.internal/ws/live");
    """
    analysis = js_parser.analyse(source)
    values = {hint.value: hint for hint in analysis.endpoints}
    assert "/api/v1/users/{id}" in values
    assert values["/api/v1/users/{id}"].via in {"fetch", "string-literal"}
    assert "/api/v1/users/{id}/sessions" in values
    assert values["/api/v1/users/{id}/sessions"].method == "DELETE"
    assert "/api/v2/import" in values and values["/api/v2/import"].method == "POST"
    assert "/api/v1/tenants/{tenantId}/settings" in values
    assert "/api/v1/jquery" in values and values["/api/v1/jquery"].method == "PATCH"
    assert values["wss://example.internal/ws/live"].kind == "websocket"
    params = {(p.name, p.location) for p in analysis.params}
    assert ("dryRun", "json") in params


def test_javascript_parser_extracts_secrets_graphql_and_config() -> None:
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjMiLCJyb2xlIjoiYWRtaW4ifQ."
        "c2lnbmF0dXJlLXBsYWNlaG9sZGVy"
    )
    source = f"""
    const config = {{
      apiKey: "AIzaSyD-EXAMPLEFAKEKEY1234567890abcdefg",
      stripePublishable: "pk_test_fixture0000000000000000",
      firebase: {{ apiKey: "AIzaSyD-EXAMPLEFAKEKEY1234567890abcdefg", projectId: "fixture-project" }},
      oauth: {{ authorizeUrl: "https://auth.example.local/oauth2/authorize", clientId: "web" }},
      featureFlagDebug: true,
      token: "{jwt}"
    }};
    const gql = `query UserBilling($id: ID!) {{ user(id: $id) {{ id email role }} }}`;
    const local = "http://app-01.example.local:8080";
    const ip = "10.20.30.40";
    const buildId = "fixture-build-2024-11";
    """
    analysis = js_parser.analyse(source)
    kinds = {hit.kind for hit in analysis.secrets}
    assert "google_api_key" in kinds
    assert "stripe_test_publishable" in kinds
    assert "jwt" in kinds
    jwt_hits = [hit for hit in analysis.secrets if hit.kind == "jwt"]
    assert jwt_hits[0].meta["claims"]["role"] == "admin"
    assert analysis.oauth.get("clientid") == "web" or analysis.oauth.get("clientId") == "web"
    assert analysis.firebase.get("projectId") == "fixture-project"
    assert any(flag.lower().startswith("featureflagdebug") for flag, _ in analysis.debug_flags)
    assert analysis.graphql and analysis.graphql[0].name == "UserBilling"
    assert "app-01.example.local" in analysis.internal_hosts
    assert "10.20.30.40" in analysis.private_ips
    assert "fixture-build-2024-11" in analysis.build_ids


def test_source_map_comment_and_comment_stripping() -> None:
    assert (
        js_parser.extract_source_map_url("var a=1;\n//# sourceMappingURL=app.js.map\n")
        == "app.js.map"
    )
    assert js_parser.extract_source_map_url("var a=1;") is None
    stripped = js_parser.remove_comments(
        'var url = "//not-a-comment"; // trailing\n/* block */ var b = 2;'
    )
    assert "//not-a-comment" in stripped
    assert "trailing" not in stripped
    assert "block" not in stripped


# --------------------------------------------------------------------------- #
# Phase 2 integration against the fixture
# --------------------------------------------------------------------------- #
@pytest.mark.slow
def test_phase02_discovers_fixture_surface(tmp_path, target) -> None:
    ctx = _make_context(tmp_path, target + "/")
    result = asyncio.run(_run_phase2(ctx))

    assert result.status in {PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED}, result.message
    assert result.status == PhaseStatus.COMPLETED, result.limitations

    endpoints = ctx.graph.endpoint_urls()
    assert any(url.rstrip("/") == target for url in endpoints), "home page not discovered"
    for expected in ("/about", "/docs", "/api/products", "/graphql", "/openapi.json", "/swagger.json"):
        assert f"{target}{expected}" in endpoints or any(
            url.split("?")[0] == f"{target}{expected}" for url in endpoints
        ), f"{expected} missing from endpoints"

    # robots.txt / sitemap contributions
    assert any("robots.txt" in ctx.graph.endpoints[u].source for u in ctx.graph.endpoints)
    sitemap_endpoints = [
        u for u, rec in ctx.graph.endpoints.items() if "sitemap" in rec.source
    ]
    assert sitemap_endpoints, "sitemap entries were not registered"

    # OpenAPI + Swagger documents were parsed into routes
    openapi_routes = {
        route.url
        for route in ctx.graph.api_routes.values()
        if "openapi" in route.source.split(",")
    }
    assert f"{target}/api/v1/users/{{user_id}}" in openapi_routes
    assert f"{target}/api/v1/admin/audit-log" in openapi_routes
    assert f"{target}/api/v1/legacy" in openapi_routes  # swagger 2.0 basePath handling
    assert any(
        r.method == "POST" and "openapi" in r.source.split(",")
        for r in ctx.graph.api_routes.values()
    )

    # GraphQL classification
    kinds = {r.kind for r in ctx.graph.api_routes.values()}
    assert "graphql" in kinds

    # JavaScript files registered for Phase 3
    js_files = set(ctx.graph.js_urls())
    assert f"{target}/static/app.js" in js_files
    assert f"{target}/static/main.chunk.js" in js_files

    # form parameters
    form_params = {
        p.name for p in ctx.graph.parameters.values() if p.location in {"form", "body", "multipart"}
    }
    assert "q" in form_params or "category" in form_params
    assert "attachment" in form_params

    # bodies cached for later phases
    assert ctx.graph.documents, "no documents cached for later phases"
    assert any(f"{target}/static/app.js" == url for url in ctx.graph.documents)

    # stats contract
    for key in (
        "origins", "pages_crawled", "endpoints", "parameters",
        "api_routes", "js_files", "requests",
    ):
        assert key in result.stats, f"missing stat {key}"
    assert result.stats["pages_crawled"] >= 2
    assert result.stats["requests"] > 0


@pytest.mark.slow
def test_phase02_respects_robots_and_works_standalone(tmp_path, target) -> None:
    """Without Phase 1 the phase must probe the target itself."""
    settings = _settings()
    settings.crawl_depth = 1
    settings.max_urls_per_host = 6
    scope = ScopeManager(target + "/", settings)
    graph = DiscoveryGraph()
    evidence = tmp_path / "evidence-standalone"
    evidence.mkdir(parents=True, exist_ok=True)
    ctx = ScanContext(
        scan_id="standalone",
        target_url=target + "/",
        settings=settings,
        scope=scope,
        http=HttpEngine(settings, scope),
        graph=graph,
        evidence_dir=evidence,
        logger=__import__("logging").getLogger("test_phase02_standalone"),
    )
    result = asyncio.run(_run_phase2(ctx))
    assert result.status in {PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED}
    assert ctx.graph.live_origins() == [target]
    assert ctx.graph.endpoints, "standalone run discovered no endpoints"
    # budget caps must be reported, never silently ignored
    assert any("max_urls_per_host" in lim for lim in result.limitations)


@pytest.mark.slow
def test_phase02_skips_robots_disallowed_probes(tmp_path, target) -> None:
    """robots-disallowed wordlist paths are recorded, not fetched."""
    settings = _settings()
    scope = ScopeManager(target + "/", settings)
    graph = DiscoveryGraph()
    _seed_host(graph, target)
    evidence = tmp_path / "evidence-robots"
    evidence.mkdir(parents=True, exist_ok=True)
    ctx = ScanContext(
        scan_id="robots",
        target_url=target + "/",
        settings=settings,
        scope=scope,
        http=HttpEngine(settings, scope),
        graph=graph,
        evidence_dir=evidence,
        logger=__import__("logging").getLogger("test_phase02_robots"),
    )
    result = asyncio.run(_run_phase2(ctx))
    assert result.status == PhaseStatus.COMPLETED, result.limitations

    skipped = result.stats["robots_skipped_probes"]
    assert skipped >= 1, "fixture disallows /admin/ so some probes must be skipped"

    disallowed = {
        url: rec for url, rec in ctx.graph.endpoints.items()
        if "robots.txt:disallowed" in rec.source
    }
    assert any("/admin" in url for url in disallowed), disallowed.keys()
    # a skipped candidate must carry no response status (it was never fetched)
    unprobed = [
        rec for rec in disallowed.values()
        if rec.status_code is None and "phase2:probe" not in rec.source
    ]
    assert unprobed, [rec.source for rec in disallowed.values()]


# --------------------------------------------------------------------------- #
# Phase 3 integration against the fixture
# --------------------------------------------------------------------------- #
@pytest.mark.slow
def test_phase03_analyses_fixture_bundles(tmp_path, target) -> None:
    ctx = _make_context(tmp_path, target + "/")
    asyncio.run(_run_phase2(ctx))
    result = asyncio.run(_run_phase3(ctx))

    assert result.status in {PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED}, result.message
    assert result.stats["js_files_analyzed"] >= 2

    # every analysed bundle is enriched
    app_js = ctx.graph.js_files[f"{target}/static/app.js"]
    assert app_js.sha256 and len(app_js.sha256) == 64
    assert app_js.size and app_js.size > 100

    # endpoints discovered from JS
    js_endpoints = {
        url for url, rec in ctx.graph.endpoints.items() if "phase3" in rec.source
    }
    assert any("{id}" in url for url in js_endpoints), f"no templated route: {sorted(js_endpoints)}"
    assert f"{target}/api/v1/admin/audit-log" in js_endpoints or any(
        "admin/audit-log" in url for url in js_endpoints
    )
    assert any("internal/debug/state" in url for url in js_endpoints)

    # GraphQL/WebSocket routes
    route_kinds = {r.kind for r in ctx.graph.api_routes.values()}
    assert "graphql" in route_kinds or "websocket" in route_kinds
    websocket_routes = [r for r in ctx.graph.api_routes.values() if r.kind == "websocket"]
    assert websocket_routes, "no websocket route registered"
    assert any("/ws/notifications" in r.url for r in websocket_routes)
    graphql_routes = [r for r in ctx.graph.api_routes.values() if r.kind == "graphql"]
    assert graphql_routes, "no graphql route registered"

    # at least one secret finding with code_reference evidence
    secret_findings = [
        f
        for f in ctx.graph.findings.values()
        if any(word in f.category.lower() for word in ("secret", "api key", "hardcoded", "key"))
    ]
    assert secret_findings, [f.category for f in ctx.graph.findings.values()]
    finding = secret_findings[0]
    assert finding.evidence
    assert finding.evidence[0].type == "code_reference"
    assert finding.evidence[0].path and finding.evidence[0].path.endswith(".js")
    assert finding.meta.get("secret_preview")
    # masked in description, not the raw value
    assert finding.meta["secret_preview"] != ""

    # the fixture's source map must be detected
    assert result.stats["source_maps"] >= 1
    assert ctx.graph.js_files[f"{target}/static/main.chunk.js"].meta.get("source_map") == (
        f"{target}/static/main.chunk.js.map"
    ), ctx.graph.js_files[f"{target}/static/main.chunk.js"].meta
    source_map_findings = [
        f for f in ctx.graph.findings.values() if "source map" in f.title.lower()
    ]
    assert source_map_findings, "public source map not reported"

    # every JS finding carries concrete code evidence
    for js_finding in ctx.graph.findings.values():
        assert js_finding.evidence, js_finding.title
        assert js_finding.evidence[0].type == "code_reference", js_finding.title
        assert js_finding.phase == 3

    # parameters extracted from bundles
    js_params = {
        p.name for p in ctx.graph.parameters.values() if p.source == "phase3:js"
    }
    assert {"fixture.token", "fixture_theme"} & js_params
    assert "userId" in js_params or "role" in js_params

    # payload keys are attributed to the endpoint they are sent to, while
    # bundle-scoped storage keys stay attached to the JavaScript file itself
    by_name = {p.name: p for p in ctx.graph.parameters.values() if p.source == "phase3:js"}
    assert by_name["fixture.token"].endpoint_url.endswith(".js"), by_name["fixture.token"]
    assert by_name["dryRun"].endpoint_url.endswith("/api/v2/import/customers"), by_name["dryRun"]

    for key in ("js_files_analyzed", "source_maps", "endpoints_from_js", "findings"):
        assert key in result.stats


@pytest.mark.slow
def test_phase03_discovers_bundles_standalone(tmp_path, target) -> None:
    """Phase 3 must find its own bundles when Phase 2 did not run."""
    ctx = _make_context(tmp_path, target + "/")
    result = asyncio.run(_run_phase3(ctx))
    assert result.stats["js_files_analyzed"] >= 1
    assert ctx.graph.js_files, "standalone JS discovery found nothing"
    assert any(
        "Phase 2 registered no JavaScript files" in lim for lim in result.limitations
    )
