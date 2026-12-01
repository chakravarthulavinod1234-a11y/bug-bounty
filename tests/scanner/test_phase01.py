"""Tests for Phase 1 (attack surface enumeration).

Everything runs offline against the local fixture application from
``tests/conftest.py``; no third-party host is contacted.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.engine.config import APP_VERSION, INTELLIGENCE_DIR, Settings
from scanner.engine.graph import DiscoveryGraph
from scanner.engine.http import HttpEngine
from scanner.engine.records import PhaseStatus
from scanner.engine.scope import ScopeManager
from scanner.integrations import (
    TOOL_SPECS,
    detect_tools,
    parse_httpx_jsonl,
    run_tool,
    which,
)
from scanner.integrations.external import _clean_domain_lines
from scanner.phases.phase01_attack_surface import Phase01AttackSurface
from scanner.phases.phase01_attack_surface.fingerprints import (
    FingerprintLibrary,
    extract_cookie_names,
    extract_title,
    generic_signals,
)
from scanner.phases.phase01_attack_surface.surface import (
    build_probe_plan,
    classify_admin,
    classify_debug,
    extract_cloud_references,
    extract_integrations,
    load_admin_paths,
    parse_crtsh_names,
    parse_ports_from_nmap_grepable,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def make_settings(**overrides) -> Settings:
    """Offline-friendly settings: no subdomain enumeration, small host cap."""
    settings = Settings()
    settings.request_timeout = 6.0
    settings.connect_timeout = 4.0
    settings.concurrency = 6
    settings.rate_limit = 15
    settings.max_hosts = 5
    settings.max_response_bytes = 1_500_000
    settings.enable_subdomain_enum = False
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def make_context(tmp_path, fixture_server: str, settings: Settings | None = None):
    from scanner.engine.base import ScanContext
    import logging

    settings = settings or make_settings()
    scope = ScopeManager(fixture_server + "/", settings, authorized=True)
    graph = DiscoveryGraph()
    http = HttpEngine(settings, scope)
    ctx = ScanContext(
        scan_id="test-phase01",
        target_url=fixture_server + "/",
        settings=settings,
        scope=scope,
        http=http,
        graph=graph,
        evidence_dir=tmp_path,
        logger=logging.getLogger("test.phase01"),
    )
    return ctx


# --------------------------------------------------------------------------- #
# Data files
# --------------------------------------------------------------------------- #


def test_technology_database_is_valid_and_large_enough():
    path = INTELLIGENCE_DIR / "fingerprints" / "technologies.json"
    assert path.exists(), "technology fingerprint database is missing"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) >= 40, f"expected >=40 fingerprints, found {len(data)}"
    names = set()
    for entry in data:
        assert isinstance(entry, dict)
        assert entry.get("name")
        names.add(entry["name"].lower())
        assert any(entry.get(key) for key in ("headers", "cookies", "body", "paths")), entry
    categories = {str(entry.get("category", "")).lower() for entry in data}
    for required in ("cms", "javascript", "web server", "cdn", "language", "analytics",
                     "api gateway", "ecommerce", "hosting panel", "waf"):
        assert required in categories, f"missing category: {required}"
    assert "wordpress" in names and "nginx" in names


def test_admin_paths_database_is_valid_and_large_enough():
    path = INTELLIGENCE_DIR / "fingerprints" / "admin_paths.json"
    assert path.exists(), "admin path catalogue is missing"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, (dict, list))
    total = 0
    if isinstance(data, dict):
        for category, entries in data.items():
            if str(category).startswith("_"):
                continue
            assert isinstance(entries, list)
            for entry in entries:
                assert isinstance(entry, str) and entry.startswith("/")
            total += len(entries)
    else:
        total = len(data)
    assert total >= 60, f"expected >=60 paths, found {total}"
    groups, source = load_admin_paths()
    assert source == "fingerprints/admin_paths.json"
    assert {"admin", "debug", "documentation", "graphql"} <= set(groups)


# --------------------------------------------------------------------------- #
# Integrations package
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_which_finds_shell_and_misses_nonsense():
    assert which("sh") is not None
    assert which("definitely-not-a-real-tool-xyz") is None
    assert which("") is None
    assert which(None) is None


@pytest.mark.asyncio
async def test_run_tool_captures_output_and_timeout():
    code, out, err = await run_tool(["sh", "-c", "echo hello; echo oops 1>&2"], timeout=10)
    assert code == 0
    assert "hello" in out
    assert "oops" in err

    code, out, err = await run_tool(["sh", "-c", "sleep 5"], timeout=0.6)
    assert code == 124
    assert "timeout" in err

    code, out, err = await run_tool(["/nonexistent/binary-xyz"], timeout=2)
    assert code == 127
    assert err


@pytest.mark.asyncio
async def test_run_tool_supports_stdin():
    code, out, _ = await run_tool(["cat"], timeout=5, stdin_data="a\nb\n")
    assert code == 0
    assert out.split() == ["a", "b"]


def test_detect_tools_shape_and_never_raises():
    inventory = detect_tools(make_settings())
    assert isinstance(inventory, list) and inventory
    names = {entry["name"] for entry in inventory}
    assert names == {spec.name for spec in TOOL_SPECS}
    for entry in inventory:
        assert {"name", "category", "available", "path", "version", "notes"} <= set(entry)
        assert isinstance(entry["available"], bool)
        if entry["available"]:
            assert Path(entry["path"]).exists()
        else:
            assert entry["notes"]


def test_parse_httpx_jsonl_and_domain_filtering():
    raw = "\n".join(
        [
            json.dumps(
                {
                    "url": "http://127.0.0.1:8899/",
                    "host": "127.0.0.1",
                    "status_code": 200,
                    "title": "Fixture",
                    "webserver": "nginx",
                    "tech": ["Nginx:1.18.0", "PHP:7.4.3"],
                }
            ),
            "not json at all",
            json.dumps({"url": "https://a.example.com/", "status_code": 301}),
        ]
    )
    parsed = parse_httpx_jsonl(raw)
    assert len(parsed) == 2
    assert parsed[0]["status_code"] == 200
    assert parsed[0]["technologies"] == ["Nginx:1.18.0", "PHP:7.4.3"]
    assert parsed[1]["status_code"] == 301

    lines = "a.example.com\n*.b.example.com\nevil.com\n\nA.EXAMPLE.COM\n"
    assert _clean_domain_lines(lines, "example.com") == ["a.example.com", "b.example.com"]


# --------------------------------------------------------------------------- #
# Fingerprinting units
# --------------------------------------------------------------------------- #


def test_fingerprint_library_uses_json_database():
    library = FingerprintLibrary.load()
    assert library.is_fallback is False
    assert len(library.fingerprints) >= 40

    hits = library.match(
        headers={"server": "nginx/1.18.0 (Ubuntu)", "x-powered-by": "PHP/7.4.3",
                 "x-generator": "FixtureCMS 2.4.1", "cf-ray": "abc123"},
        cookies=["PHPSESSID", "laravel_session"],
        body="<html data-reactroot><script src='/static/jquery.min.js'></script>"
             "<div class='bootstrap.min.css'></div></html>",
    )
    names = {hit.name for hit in hits}
    assert {"Nginx", "PHP", "Cloudflare", "jQuery", "React"} <= names
    nginx = next(hit for hit in hits if hit.name == "Nginx")
    assert nginx.version == "1.18.0"
    assert nginx.label == "Nginx 1.18.0"
    php = next(hit for hit in hits if hit.name == "PHP")
    assert php.version == "7.4.3"
    assert all(hit.evidence for hit in hits), "every hit must carry evidence"


def test_fingerprint_does_not_invent_versions_or_techs():
    library = FingerprintLibrary.load()
    assert library.match(headers={}, cookies=[], body="<html>plain page</html>") == []
    hits = library.match(headers={"server": "nginx"}, body="")
    nginx = [hit for hit in hits if hit.name == "Nginx"]
    assert len(nginx) == 1
    assert nginx[0].version is None  # no version observed -> none reported


def test_generic_signals_extract_generator_and_powered_by():
    hits = generic_signals(
        {"x-generator": "FixtureCMS 2.4.1", "x-powered-by": "PHP/7.4.3",
         "x-aspnet-version": "4.0.30319"},
        '<html><head><meta name="generator" content="IgnoredCMS 1.0"></head></html>',
    )
    by_name = {hit.name: hit for hit in hits}
    assert by_name["FixtureCMS"].version == "2.4.1"
    assert by_name["PHP"].version == "7.4.3"
    assert by_name["ASP.NET"].version == "4.0.30319"


def test_extract_helpers():
    assert extract_title("<html><head><TITLE> Hello \n World </TITLE></head>") == "Hello World"
    assert extract_title("<html>no title</html>") is None
    assert extract_cookie_names(["a=1; Path=/", "b=2, c=3; HttpOnly"]) == ["a", "b", "c"]


# --------------------------------------------------------------------------- #
# Surface classification units
# --------------------------------------------------------------------------- #


class _FakeResponse:
    def __init__(self, url: str, status: int, text: str, content_type: str = "text/html") -> None:
        self.url = url
        self.status = status
        self.text = text
        self.content_type = content_type
        self.headers = {"content-type": content_type}
        self.error = None
        self.elapsed_ms = 1.0
        self.method = "GET"
        self.from_cache = False
        self.redirected_to = None


def test_probe_plan_is_bounded_and_prioritised():
    groups, _ = load_admin_paths()
    plan = build_probe_plan(groups, 40)
    assert len(plan) == 40
    assert len({path for _, path in plan}) == 40
    categories = [category for category, _ in plan]
    assert "debug" in categories and "admin" in categories
    # debug/admin paths appear in the first interleaved rounds, before staging-only coverage
    assert categories.index("debug") < 10
    assert build_probe_plan(groups, 1) == [("debug", groups["debug"][0])]


def test_classify_admin_panel_and_login_wall():
    ok = classify_admin(
        _FakeResponse("http://t/admin/", 200,
                      "<html><head><title>Admin Console</title></head><body>"
                      "<form><input type='password'></form></body></html>")
    )
    assert ok is not None and ok.kind == "admin_panel" and ok.meta["login_form"] is True

    wall = classify_admin(_FakeResponse("http://t/admin/", 403, "Forbidden", "text/html"))
    assert wall is not None and wall.meta["auth_required"] is True

    missing = classify_admin(_FakeResponse("http://t/admin/", 404, "nope"))
    assert missing is None

    not_admin = classify_admin(_FakeResponse("http://t/admin/", 200, "<html><body>Welcome</body></html>"))
    assert not_admin is None


def test_classify_debug_phpinfo_and_actuator():
    phpinfo = classify_debug(
        "/phpinfo.php",
        _FakeResponse("http://t/phpinfo.php", 200,
                      "<html><body><h1>PHP Version 7.4.3</h1>DOCUMENT_ROOT</body></html>"),
    )
    assert phpinfo is not None and phpinfo.kind == "debug_interface"
    assert "phpinfo output" in phpinfo.meta["markers"]

    actuator = classify_debug(
        "/actuator/env",
        _FakeResponse("http://t/actuator/env", 200,
                      json.dumps({"activeProfiles": ["prod"],
                                  "propertySources": [{"properties": {"DB_PASSWORD": {"value": "x"}}}]}),
                      "application/json"),
    )
    assert actuator is not None and actuator.meta["sensitive_content"] is True
    assert actuator.meta["high_value"] is True

    assert classify_debug("/phpinfo.php", _FakeResponse("http://t/x", 404, "nope")) is None


def test_cloud_and_integration_extraction():
    body = (
        "<script src='https://www.googletagmanager.com/gtag/js'></script>"
        "<script src='https://js.stripe.com/v3/'></script>"
        "<p>https://fixture-assets.s3.amazonaws.com/x.png "
        "https://storage.googleapis.com/fixture-public/index.html "
        "https://fixture-project.firebaseapp.com</p>"
    )
    refs = extract_cloud_references(body)
    providers = {ref.provider for ref in refs}
    assert {"aws_s3", "gcs", "firebase_hosting"} <= providers
    assert all(ref.kind in {"object_storage", "cdn", "cloud_reference"} for ref in refs)

    integrations = extract_integrations([], body)
    assert "google-analytics" in integrations or "google-tag-manager" in integrations
    assert "stripe" in integrations


def test_parse_nmap_grepable_ports():
    line = (
        "Host: 127.0.0.1 (localhost)\tPorts: 22/open/tcp//ssh///, "
        "80/open/tcp//http///, 443/closed/tcp//https///\n"
    )
    ports = parse_ports_from_nmap_grepable(line)
    assert [p["port"] for p in ports] == [22, 80]
    assert ports[0]["service"] == "ssh"


def test_parse_crtsh_names_dedupes_and_strips_wildcards():
    payload = [
        {"common_name": "www.example.com", "name_value": "www.example.com\n*.api.example.com"},
        {"common_name": "API.example.com", "name_value": "api.example.com"},
        {"common_name": "example.com", "name_value": "example.com"},
        {"common_name": "evil.test", "name_value": "evil.test\nmail.example.com.evil.test"},
        {"common_name": "DB.example.com", "name_value": "db.example.com\n*.db.example.com"},
        {"name_value": "example.com"},
        "garbage",
    ]
    names = parse_crtsh_names(payload, "example.com")
    assert names == ["www.example.com", "api.example.com", "db.example.com"]
    # out-of-domain hosts (incl. suffix-confusion names) must not leak in
    assert not any("evil.test" in name for name in names)
    assert parse_crtsh_names(None, "example.com") == []
    assert parse_crtsh_names(payload, "") == []


# --------------------------------------------------------------------------- #
# End-to-end phase run against the fixture app
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_phase01_end_to_end_against_fixture(tmp_path, fixture_server):
    ctx = make_context(tmp_path, fixture_server)
    settings = ctx.settings
    scope = ScopeManager(fixture_server + "/", settings, authorized=True)
    assert scope.root_domain == "127.0.0.1"

    async with HttpEngine(settings, scope) as http:
        ctx.http = http
        result = await Phase01AttackSurface().run(ctx)
        stats = http.stats()

    assert stats["requests"] > 5, "phase must actually use the HTTP engine"

    assert result.status in (PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED), result.message
    assert result.error is None

    # ---- root host is registered and live -------------------------------- #
    host = ctx.graph.hosts.get("127.0.0.1")
    assert host is not None, "root target must be registered as a host"
    assert host.in_scope is True
    assert host.status_code == 200
    assert host.server and "nginx" in host.server.lower()
    assert host.title and "Fixture App" in host.title
    assert host.url and host.url.startswith(fixture_server)
    assert ctx.graph.live_hosts(), "at least one live host required for downstream phases"
    assert fixture_server in [o.rstrip("/") for o in ctx.graph.live_origins()]

    # ---- technologies ---------------------------------------------------- #
    labels = [t.lower() for t in host.technologies]
    assert len([t for t in labels if t]) >= 2, labels
    tech_assets = {a.value.lower() for a in ctx.graph.assets.values() if a.kind == "technology"}
    assert "nginx" in tech_assets
    assert "php" in tech_assets
    assert any("fixturecms" in tech for tech in tech_assets), tech_assets
    # versions only when observed
    assert any("1.18.0" in tech for tech in labels), labels
    versionless = [a for a in ctx.graph.assets.values()
                   if a.kind == "technology" and a.value.lower() == "nginx"]
    assert versionless and versionless[0].meta["version"] == "1.18.0"

    # ---- documents cached for later phases ------------------------------- #
    assert ctx.graph.documents, "P4 relies on documents cached by earlier phases"

    # ---- admin panel ----------------------------------------------------- #
    admin_assets = [a for a in ctx.graph.assets.values() if a.kind == "admin_panel"]
    assert any(a.value.rstrip("/").endswith("/admin") for a in admin_assets), \
        [a.value for a in admin_assets]

    # ---- debug interface ------------------------------------------------- #
    debug_assets = [a for a in ctx.graph.assets.values() if a.kind == "debug_interface"]
    debug_urls = " ".join(a.value for a in debug_assets)
    assert "/phpinfo.php" in debug_urls or "/server-status" in debug_urls, debug_urls

    # ---- documentation / graphql / api / monitoring / uploads ----------- #
    kinds = {a.kind for a in ctx.graph.assets.values()}
    assert "documentation" in kinds
    assert "graphql" in kinds
    assert "monitoring" in kinds
    assert "upload_service" in kinds
    assert "api" in kinds
    graphql_routes = [r for r in ctx.graph.api_routes.values() if r.kind == "graphql"]
    assert graphql_routes and graphql_routes[0].method == "POST"

    # ---- findings with evidence ----------------------------------------- #
    findings = ctx.graph.findings_by_phase(1)
    assert findings, "exposed admin/debug surfaces must produce findings"
    assert all(f.evidence for f in findings)
    assert all(f.severity for f in findings)
    debug_findings = [f for f in findings if "phpinfo" in f.title.lower()
                      or "debug" in f.title.lower() or "actuator" in f.title.lower()]
    assert debug_findings, [f.title for f in findings]

    # ---- limitations are honest ----------------------------------------- #
    assert isinstance(result.limitations, list)
    for limitation in result.limitations:
        assert isinstance(limitation, str) and limitation
    # enumeration was disabled deliberately, so it is reported but not "incomplete"
    assert any("subdomain" in lim.lower() for lim in result.limitations), result.limitations
    assert ctx.graph.limitations.get("attack_surface") == result.limitations
    assert result.status is PhaseStatus.COMPLETED, result.message

    # ---- evidence artifact written -------------------------------------- #
    artifact = tmp_path / "phase01" / "attack_surface.json"
    assert artifact.exists()
    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["target"].endswith("8899/")
    assert payload["stats"]["admin_panels"] >= 1
    assert payload["hosts"]
    assert result.artifacts == [str(artifact)]


@pytest.mark.asyncio
async def test_phase01_dns_records_for_ip_root(tmp_path, fixture_server):
    """An IP root must not attempt crt.sh/DNS enumeration but must still finish."""
    settings = make_settings(enable_subdomain_enum=True)
    ctx = make_context(tmp_path, fixture_server, settings)
    scope = ScopeManager(fixture_server + "/", settings, authorized=True)
    async with HttpEngine(settings, scope) as http:
        ctx.http = http
        result = await Phase01AttackSurface().run(ctx)

    assert result.status in (PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED)
    # IP literal root: an A record entry exists for identity purposes
    assert ctx.graph.dns_records
    assert not ctx.graph.subdomains, "no subdomains can exist for an IP literal root"
    assert any("IP literal" in lim for lim in result.limitations), result.limitations

@pytest.mark.asyncio
async def test_phase01_reports_partial_when_a_source_fails(tmp_path, fixture_server):
    """A failed mandatory source must downgrade the phase to partially_completed."""
    settings = make_settings()
    ctx = make_context(tmp_path, fixture_server, settings)
    scope = ScopeManager(fixture_server + "/", settings, authorized=True)

    phase = Phase01AttackSurface()
    original = phase._discover_surfaces

    async def degrading(_ctx):
        # simulate a real capability loss discovered mid-run (e.g. a tool failure)
        phase._limit(_ctx, "synthetic mandatory-source failure")
        await original(_ctx)

    phase._discover_surfaces = degrading  # type: ignore[method-assign]
    async with HttpEngine(settings, scope) as http:
        ctx.http = http
        result = await phase.run(ctx)

    assert result.status is PhaseStatus.PARTIALLY_COMPLETED, result.message
    assert any("synthetic mandatory-source failure" in lim for lim in result.limitations)
    assert ctx.graph.limitations["attack_surface"] == result.limitations


def test_build_result_status_mapping():
    """`_build_result` is the single authority for the phase's honest status."""
    phase = Phase01AttackSurface()

    # 1. nothing degraded -> completed, even with a planned opt-out recorded
    phase._reset()
    phase.stats.subdomains = 3
    phase.limitations = ["enumeration disabled by settings"]
    ok = phase._build_result("done", requests_made=7, artifacts=["a.json"])
    assert ok.status is PhaseStatus.COMPLETED
    assert ok.limitations == ["enumeration disabled by settings"]
    assert ok.requests_made == 7 and ok.artifacts == ["a.json"]
    assert ok.stats["subdomains"] == 3

    # 2. capability loss -> partially_completed with the same limitation list
    phase._reset()
    phase.limitations = ["subfinder missing"]
    phase.incomplete = True
    partial = phase._build_result("degraded", requests_made=1, artifacts=[])
    assert partial.status is PhaseStatus.PARTIALLY_COMPLETED
    assert partial.limitations == ["subfinder missing"]

    # 3. artifacts are copied, not aliased to mutable phase state
    phase._reset()
    phase._artifacts.append("x.json")
    copied = phase._build_result("done", requests_made=0, artifacts=phase._artifacts)
    phase._artifacts.append("y.json")
    assert copied.artifacts == ["x.json"]


def test_limit_incomplete_flag_controls_status(tmp_path, fixture_server):
    """Opt-outs are reported but do not downgrade the phase; real gaps do."""
    settings = make_settings()
    ctx = make_context(tmp_path, fixture_server, settings)
    phase = Phase01AttackSurface()
    phase._reset()

    phase._limit(ctx, "planned reduction", incomplete=False)
    assert phase.limitations == ["planned reduction"]
    assert phase.incomplete is False

    phase._limit(ctx, "real gap")
    assert phase.limitations == ["planned reduction", "real gap"]
    assert phase.incomplete is True

    phase._limit(ctx, "real gap")  # deduplicated
    assert phase.limitations == ["planned reduction", "real gap"]
    assert ctx.graph.limitations["attack_surface"] == ["planned reduction", "real gap"]


def test_phase_class_metadata():
    phase = Phase01AttackSurface()
    assert phase.number == 1
    assert phase.key == "attack_surface"
    assert phase.name
    assert phase.description
    assert APP_VERSION  # imported to assert the package is intact
