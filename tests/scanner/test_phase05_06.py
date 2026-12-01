"""Tests for phase 5 (common disclosure locations) and phase 6 (error disclosure).

Both phases are exercised against the real fixture application on
``http://127.0.0.1:8899`` plus a small SPA-fallback app defined in this module,
because the fixture's FastAPI router correctly returns ``404`` for unknown paths
and therefore cannot prove that a *catch-all* server is handled.

Nothing here mocks HTTP: every assertion is against a live response.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterator

import pytest

from scanner.engine.base import ScanContext
from scanner.engine.config import INTELLIGENCE_DIR, PROJECT_ROOT, Settings
from scanner.engine.graph import DiscoveryGraph
from scanner.engine.http import HttpEngine
from scanner.engine.records import (
    EndpointRecord,
    HostRecord,
    PhaseStatus,
    Severity,
)
from scanner.engine.scope import ScopeManager
from scanner.phases.phase05_disclosure_locations.phase import Phase05DisclosureLocations
from scanner.phases.phase06_error_disclosure.phase import Phase06ErrorDisclosure

FIXTURE_PORT = 8899
FIXTURE_URL = f"http://127.0.0.1:{FIXTURE_PORT}"
SPA_PORT = int(os.getenv("NEXUS_SPA_FIXTURE_PORT", "8898"))
SPA_URL = f"http://127.0.0.1:{SPA_PORT}"

#: Realistic single-page app shell - the classic soft-404 body.
SPA_TITLE = "Acme Single Page Application"

# Written to a temporary directory and served by its own uvicorn process: it must
# answer *every* unknown path with the home page and status 200, which is exactly
# the behaviour that makes a naive disclosure scanner report every probe as a hit.
SPA_APP_SOURCE = """
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

INDEX = '''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>__SPA_TITLE__</title></head>
<body><div id="root"></div><script src="/static/app.js"></script></body></html>'''

app = FastAPI(title="spa-fixture")


@app.get("/healthz")
async def healthz():
    return JSONResponse({"status": "ok"})


@app.get("/static/app.js")
async def app_js():
    return PlainTextResponse("console.log('spa');", media_type="application/javascript")


@app.api_route("/{full_path:path}", methods=["GET"])
async def catch_all(full_path: str):
    return HTMLResponse(INDEX)
""".replace("__SPA_TITLE__", SPA_TITLE)


# --------------------------------------------------------------------------- #
# SPA fallback server (own process, so the port and event loop are respected)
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
        time.sleep(0.2)
    return False


@pytest.fixture(scope="module")
def spa_server(tmp_path_factory) -> Iterator[str]:
    """Run the SPA fallback fixture in its own process."""
    if _port_open("127.0.0.1", SPA_PORT):
        yield SPA_URL
        return
    app_file = tmp_path_factory.mktemp("spa-fixture") / "spa_app.py"
    app_file.write_text(SPA_APP_SOURCE, encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "spa_app:app", "--host", "127.0.0.1",
         "--port", str(SPA_PORT), "--log-level", "warning"],
        cwd=str(app_file.parent),
        env={**os.environ, "PYTHONPATH": str(PROJECT_ROOT)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_for("127.0.0.1", SPA_PORT):
            proc.terminate()
            pytest.fail(f"SPA fixture did not start on port {SPA_PORT}")
        yield SPA_URL
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


# --------------------------------------------------------------------------- #
# Shared plumbing
# --------------------------------------------------------------------------- #


def settings() -> Settings:
    return Settings(concurrency=8, rate_limit=25, request_timeout=6)


def make_context(
    base_url: str,
    graph: DiscoveryGraph,
    evidence_dir: Path,
    *,
    endpoints: list[tuple[str, str]] | None = None,
    title: str | None = None,
) -> ScanContext:
    """Build a real ScanContext against ``base_url`` with one live host."""
    cfg = settings()
    scope = ScopeManager(target_url=base_url, settings=cfg)
    parts = base_url.split("://", 1)[1]
    host, _, port = parts.partition(":")
    graph.add_host(
        HostRecord(
            hostname=host,
            port=int(port) if port else None,
            scheme=base_url.split("://", 1)[0],
            url=base_url.rstrip("/") + "/",
            status_code=200,
            title=title,
        )
    )
    for url, method in endpoints or []:
        graph.add_endpoint(EndpointRecord(url=url, method=method, source="test"))
    http = HttpEngine(cfg, scope)
    return ScanContext(
        scan_id="test-scan",
        target_url=base_url,
        settings=cfg,
        scope=scope,
        http=http,
        graph=graph,
        evidence_dir=evidence_dir,
        logger=__import__("logging").getLogger("test-phase05-06"),
    )


def titles(findings) -> list[str]:
    return [f.title for f in findings]


def by_url(findings, needle: str) -> list:
    return [f for f in findings if needle in f.affected_url]


@pytest.fixture()
def fixture_dir(tmp_path) -> Path:
    return tmp_path


# --------------------------------------------------------------------------- #
# Intelligence data files
# --------------------------------------------------------------------------- #


class TestIntelligenceFiles:
    def test_disclosure_wordlist_schema_and_coverage(self) -> None:
        path = INTELLIGENCE_DIR / "wordlists" / "disclosure_paths.json"
        assert path.exists(), "intelligence/wordlists/disclosure_paths.json is missing"
        entries = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(entries, list)
        assert len(entries) >= 180, f"expected >=180 entries, found {len(entries)}"

        allowed_expect = {
            "env", "json", "text", "html", "yaml", "xml", "sql", "archive",
            "binary", "config", "git", "lockfile", "dockerfile",
        }
        allowed_severity = {"critical", "high", "medium", "low", "informational"}
        seen: set[str] = set()
        for entry in entries:
            assert set(entry) == {
                "path", "category", "severity", "expect", "max_bytes", "method"
            }, entry
            assert entry["path"].startswith("/")
            assert entry["path"] not in seen, f"duplicate path {entry['path']}"
            seen.add(entry["path"])
            assert entry["expect"] in allowed_expect
            assert entry["severity"] in allowed_severity
            assert isinstance(entry["max_bytes"], int) and entry["max_bytes"] >= 0
            if entry["expect"] == "archive":
                assert entry["max_bytes"] == 0, "archives must never be downloaded"
                assert entry["method"] == "HEAD"
            if entry["expect"] == "sql":
                assert entry["max_bytes"] >= 100_000
            if entry["expect"] == "html":
                assert entry["max_bytes"] >= 100_000

        required_severity = {
            "/.env": "high",
            "/config.json": "high",
            "/.git/config": "high",
            "/actuator/env": "medium",
            "/phpinfo.php": "medium",
            "/server-status": "medium",
            "/Dockerfile": "low",
            "/docker-compose.yml": "low",
            "/composer.lock": "low",
            "/package-lock.json": "low",
        }
        severities = {e["path"]: e["severity"] for e in entries}
        for path_name, severity in required_severity.items():
            assert severities.get(path_name) == severity, path_name

        # Every category the specification requires must be represented.
        categories = {e["category"] for e in entries}
        for required in (
            "environment", "debug", "api_docs", "version_control",
            "infrastructure", "backups", "dependencies", "metadata",
        ):
            assert required in categories, required

    def test_error_signature_schema(self) -> None:
        path = INTELLIGENCE_DIR / "patterns" / "error_signatures.json"
        assert path.exists(), "intelligence/patterns/error_signatures.json is missing"
        signatures = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(signatures, list)
        assert len(signatures) >= 45, f"expected >=45 signatures, found {len(signatures)}"

        import re

        ids: set[str] = set()
        for sig in signatures:
            assert set(sig) == {
                "id", "name", "category", "pattern", "severity", "confidence",
                "cwe", "remediation", "impact", "tags",
            }, sig.get("id")
            assert sig["id"] not in ids, f"duplicate signature id {sig['id']}"
            ids.add(sig["id"])
            assert sig["severity"] in {"critical", "high", "medium", "low", "informational"}
            assert 0.0 <= float(sig["confidence"]) <= 1.0
            assert isinstance(sig["cwe"], list) and sig["cwe"]
            assert isinstance(sig["tags"], list)
            re.compile(sig["pattern"])  # must be a valid regex

        required = {
            "php_fatal_error", "php_pdo_sqlstate", "mysql_error_code", "postgres_error",
            "mssql_unclosed_quotation", "mssql_sqlexception", "oracle_ora_error",
            "sqlite_error", "django_debug_page", "django_settings_leak",
            "flask_werkzeug_debugger", "rails_error_page", "java_exception_stack",
            "spring_boot_error", "dotnet_ysod", "dotnet_exception", "node_stack_frame",
            "node_modules_path", "python_traceback", "go_panic", "ruby_backtrace",
            "hibernate_error", "twig_error", "blade_error", "velocity_error",
            "freemarker_error", "jinja2_error", "handlebars_error", "unix_app_path",
            "windows_app_path", "connection_string", "source_php_tag",
            "source_python_def", "source_java_package", "source_c_include",
            "debug_flag_enabled", "xdebug_enabled", "internal_hostname",
            "sql_query_fragment", "request_trace_id",
        }
        missing = required - ids
        assert not missing, f"missing required signatures: {sorted(missing)}"

    def test_disclosure_rules_validate(self) -> None:
        path = INTELLIGENCE_DIR / "rules" / "disclosure_rules.json"
        assert path.exists(), "intelligence/rules/disclosure_rules.json is missing"
        rules = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(rules, dict)
        for key in ("defaults", "content_types", "groups", "path_overrides", "categories"):
            assert key in rules, key
        # Every path in the wordlist should have a category defined in the rules.
        entries = json.loads(
            (INTELLIGENCE_DIR / "wordlists" / "disclosure_paths.json").read_text("utf-8")
        )
        for category in {e["category"] for e in entries}:
            assert category in rules["categories"], f"no severity/category rule for {category}"


# --------------------------------------------------------------------------- #
# Phase 5
# --------------------------------------------------------------------------- #


class TestPhase05DisclosureLocations:
    @pytest.mark.asyncio
    async def test_metadata_contract(self) -> None:
        phase = Phase05DisclosureLocations()
        assert phase.number == 5
        assert phase.key == "disclosure_locations"
        assert phase.name == "Common Disclosure Locations"

    @pytest.mark.asyncio
    async def test_fixture_disclosures_found(self, fixture_server, tmp_path) -> None:
        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            result = await Phase05DisclosureLocations().run(ctx)
        finally:
            await ctx.http.close()

        assert result.status in {PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED}
        assert result.stats["found"] > 0
        findings = list(graph.findings.values())
        lowered = [f.title.lower() + " " + f.affected_url for f in findings]

        def has(path: str) -> bool:
            return any(path.lower() in text for text in lowered)

        for required in (
            "/.env",
            "/config.json",
            "/.git/config",
            "/actuator/env",
            "/phpinfo.php",
            "/server-status",
            "/dockerfile",
            "/docker-compose.yml",
            "/composer.lock",
            "/package-lock.json",
        ):
            assert has(required), f"no finding for {required}: {titles(findings)}"

        assert has("/openapi.json") or has("/swagger.json"), "no API spec finding"

        # Severity expectations.
        env = by_url(findings, "/.env")
        assert env, "no /.env finding"
        assert env[0].severity is Severity.HIGH

        docker = [f for f in findings if "/Dockerfile" in f.affected_url]
        assert docker and docker[0].severity is Severity.LOW, titles(findings)

        assert all(f.evidence for f in findings), "every finding must carry HTTP evidence"

    @pytest.mark.asyncio
    async def test_secret_values_never_leak(self, fixture_server, tmp_path) -> None:
        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            await Phase05DisclosureLocations().run(ctx)
        finally:
            await ctx.http.close()

        secret = "Sup3rS3cretTestPw"
        for finding in graph.findings.values():
            assert secret not in (finding.description or ""), finding.title
            assert secret not in (finding.title or "")
            for ev in finding.evidence:
                assert secret not in (ev.request or "")
        # Key names *are* useful and must be reported.
        env = by_url(list(graph.findings.values()), "/.env")[0]
        assert "DATABASE_URL" in env.meta.get("keys", []), env.meta

    @pytest.mark.asyncio
    async def test_env_body_reaches_shared_corpus(self, fixture_server, tmp_path) -> None:
        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            await Phase05DisclosureLocations().run(ctx)
        finally:
            await ctx.http.close()

        env_url = f"{fixture_server}/.env"
        assert env_url in graph.documents, list(graph.documents)[:5]
        document = graph.documents[env_url]
        assert "APP_ENV=" in document.text
        assert document.source == "phase5:disclosure"

        # And the discovered URL is registered for downstream phases.
        assert env_url in graph.endpoints
        assert graph.endpoints[env_url].source == "phase5:disclosure"

    @pytest.mark.asyncio
    async def test_soft_404_and_spa_fallback_rejected(self, fixture_server, spa_server, tmp_path) -> None:
        """A catch-all SPA that answers 200 for /.env must not yield a finding."""
        graph = DiscoveryGraph()
        ctx = make_context(spa_server, graph, tmp_path, title=SPA_TITLE)
        await ctx.http.start()
        try:
            result = await Phase05DisclosureLocations().run(ctx)
        finally:
            await ctx.http.close()

        findings = list(graph.findings.values())
        urls = [f.affected_url for f in findings]
        # The SPA serves the shell for every path: no config/env/VCS/backup hit.
        for bogus in ("/.env", "/config.json", "/.git/config", "/backup.sql", "/Dockerfile"):
            assert not has_url(urls, bogus), f"{bogus} falsely reported on SPA: {titles(findings)}"
        # /healthz is a real JSON endpoint and must still be found.
        assert has_url(urls, "/healthz"), titles(findings)
        assert result.stats["soft404_rejected"] > 0, result.stats

    @pytest.mark.asyncio
    async def test_404_paths_yield_no_finding(self, fixture_server, tmp_path) -> None:
        """The real fixture 404s unknown paths; nothing may be invented."""
        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            await Phase05DisclosureLocations().run(ctx)
        finally:
            await ctx.http.close()
        urls = [f.affected_url for f in graph.findings.values()]
        for random_path in (
            "/definitely-not-here-xyz",
            "/nonexistent-page-that-returns-html",
            "/backup.zip",
            "/www.zip",
            "/database.sql",
        ):
            assert not has_url(urls, random_path), f"invented finding for {random_path}"

    @pytest.mark.asyncio
    async def test_head_first_archives_never_downloaded(self, fixture_server, tmp_path) -> None:
        from scanner.detection import intel
        from scanner.phases.phase05_disclosure_locations import probes as probe_helpers
        from scanner.phases.phase05_disclosure_locations.validators import DisclosureValidator

        rules = intel.load("rules/disclosure_rules.json")
        validator = DisclosureValidator(rules)
        spec = probe_helpers.plan(
            {"path": "/backup.zip", "category": "backups", "severity": "medium",
             "expect": "archive", "max_bytes": 0, "method": "HEAD"},
            fixture_server,
            validator,
        )
        assert spec.verb == "HEAD"
        assert spec.max_bytes == 0
        assert spec.head_only is True

        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            before = ctx.http.bytes_read
            await Phase05DisclosureLocations().run(ctx)
            consumed = ctx.http.bytes_read - before
        finally:
            await ctx.http.close()
        # 271 probes, most of them bodies: a sane run must stay far below a blob.
        assert consumed < 2_000_000, consumed

    @pytest.mark.asyncio
    async def test_cancellation_respected(self, fixture_server, tmp_path) -> None:
        from scanner.engine.base import ScanCancelled

        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            ctx.cancel_event.set()
            with pytest.raises(ScanCancelled):
                await Phase05DisclosureLocations().run(ctx)
        finally:
            await ctx.http.close()

    @pytest.mark.asyncio
    async def test_budget_exhaustion_reports_partial(self, fixture_server, tmp_path, monkeypatch) -> None:
        from scanner.phases.phase05_disclosure_locations import probes as probe_helpers

        monkeypatch.setattr(probe_helpers, "GLOBAL_REQUEST_CAP", 10)
        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            result = await Phase05DisclosureLocations().run(ctx)
        finally:
            await ctx.http.close()
        assert result.status is PhaseStatus.PARTIALLY_COMPLETED
        assert result.stats["paths_skipped_budget"] > 0
        assert any("budget" in text.lower() for text in result.limitations), result.limitations


class TestPhase05Validators:
    """Unit-level checks of the validation rules (a 200 is not a finding)."""

    def test_credential_promotion_is_placeholder_aware(self) -> None:
        """Critical only for live-looking credentials, never for fixture values."""
        import json as _json

        from scanner.detection import intel
        from scanner.phases.phase05_disclosure_locations.findings import (
            CredentialPromoter,
            severity_for,
        )

        rules = intel.load("rules/disclosure_rules.json")
        promoter = CredentialPromoter(rules)

        # Synthetic fixture values are all placeholder-like -> stays High.
        fixture_env = "\n".join([
            "APP_ENV=production",
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "STRIPE_SECRET_KEY=FAKE_STRIPE_SECRET_FOR_TESTS",
            "SMTP_PASSWORD=smtp-test-password",
        ])
        assert promoter.detect(fixture_env) == ""
        assert severity_for("environment", "high", "", True) is Severity.HIGH

        # A provider-shaped key with no placeholder marker -> Critical.
        live = "AWS_ACCESS_KEY_ID=AKIAZ7Q2XWPLMN4RT6UV\nAWS_SECRET_ACCESS_KEY=Qk3v9mZpR2sT7yXbN4cLd8WgJ5hF6aE1uVoI\n"
        assert promoter.detect(live)
        assert severity_for("environment", "high", promoter.detect(live), True) is Severity.CRITICAL

        # Structured JSON credential field -> Critical.
        structured = _json.dumps({"database": {"user": "app", "password": "P9qL2mXv7Rt4"}})
        assert promoter.detect(structured)

        # Promotion is only for categories that opt in.
        assert severity_for("dependencies", "low", "PASSWORD=abc123456", False) is Severity.LOW

    def _validator(self):
        from scanner.detection import intel
        from scanner.phases.phase05_disclosure_locations.validators import (
            DisclosureValidator,
            OriginBaseline,
        )

        rules = intel.load("rules/disclosure_rules.json")
        return DisclosureValidator(rules), OriginBaseline

    def test_html_for_env_rejected(self) -> None:
        validator, _ = self._validator()
        outcome = validator.validate(
            path="/.env", expect="env", body="<html><body>hello world</body></html>",
            content_type="text/html", status=200,
        )
        assert not outcome.ok

    def test_single_key_env_rejected(self) -> None:
        validator, _ = self._validator()
        outcome = validator.validate(
            path="/.env", expect="env", body="ONLY_KEY=value\n",
            content_type="text/plain", status=200,
        )
        assert not outcome.ok

    def test_real_env_accepted(self) -> None:
        validator, _ = self._validator()
        outcome = validator.validate(
            path="/.env", expect="env",
            body="APP_ENV=production\nDB_HOST=localhost\nSECRET=x\n",
            content_type="text/plain", status=200,
        )
        assert outcome.ok
        assert set(outcome.keys) == {"APP_ENV", "DB_HOST", "SECRET"}

    def test_git_config_requires_core_section(self) -> None:
        validator, _ = self._validator()
        assert validator.validate(
            path="/.git/config", expect="git", body="[core]\n\trepositoryformatversion = 0\n",
            content_type="text/plain", status=200,
        ).ok
        assert not validator.validate(
            path="/.git/config", expect="git", body="just some text\n",
            content_type="text/plain", status=200,
        ).ok

    def test_invalid_json_rejected(self) -> None:
        validator, _ = self._validator()
        assert not validator.validate(
            path="/config.json", expect="json", body="{not json",
            content_type="application/json", status=200,
        ).ok

    def test_spa_fallback_detected_by_title(self) -> None:
        validator, OriginBaseline = self._validator()
        baseline = OriginBaseline(
            origin="http://x", home_url="http://x/", status=200, length=120,
            title="My SPA", digest="deadbeef", is_html=True,
        )
        outcome = validator.validate(
            path="/.env", expect="env",
            body="<html><head><title>My SPA</title></head><body>app</body></html>",
            content_type="text/html", status=200, baseline=baseline,
        )
        assert not outcome.ok
        assert outcome.detail.get("soft_404") is True

    def test_phpinfo_requires_markers(self) -> None:
        validator, _ = self._validator()
        assert validator.validate(
            path="/phpinfo.php", expect="html", body="<html><h1>PHP Version 8.2</h1></html>",
            content_type="text/html", status=200,
        ).ok
        assert not validator.validate(
            path="/phpinfo.php", expect="html", body="<html><h1>Welcome</h1></html>",
            content_type="text/html", status=200,
        ).ok


# --------------------------------------------------------------------------- #
# Phase 6
# --------------------------------------------------------------------------- #


class TestPhase06ErrorDisclosure:
    def test_metadata_contract(self) -> None:
        phase = Phase06ErrorDisclosure()
        assert phase.number == 6
        assert phase.key == "error_disclosure"

    @pytest.mark.asyncio
    async def test_signature_disclosure_found(self, fixture_server, tmp_path) -> None:
        graph = DiscoveryGraph()
        endpoints = [
            (f"{fixture_server}/api/error/sql", "GET"),
            (f"{fixture_server}/api/error/trace", "GET"),
            (f"{fixture_server}/api/echo?marker=1", "POST"),
            (f"{fixture_server}/api/products?limit=10&sort=asc", "GET"),
            (f"{fixture_server}/api/search?q=x", "GET"),
            (f"{fixture_server}/api/v1/users/1", "GET"),
        ]
        ctx = make_context(fixture_server, graph, tmp_path, endpoints=endpoints)
        await ctx.http.start()
        try:
            result = await Phase06ErrorDisclosure().run(ctx)
        finally:
            await ctx.http.close()

        assert result.status in {PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED}
        findings = list(graph.findings.values())
        assert findings, "no error disclosure findings"
        assert all(f.evidence for f in findings), "every finding needs evidence"

        signatures = {f.meta.get("signature") for f in findings}
        sql_urls = [f.meta.get("signature") for f in findings if "/api/error/sql" in f.affected_url]
        assert {"php_pdo_sqlstate", "mysql_error_code"} & set(sql_urls), sql_urls

        trace_urls = [f.meta.get("signature") for f in findings if "/api/error/trace" in f.affected_url]
        assert "node_typeerror_undefined" in trace_urls, trace_urls

        json_sigs = [f.meta.get("signature") for f in findings if "/api/echo" in f.affected_url]
        assert "node_json_syntax_error" in json_sigs, json_sigs

        # Severity: stack traces with paths/internals are at least Medium.
        for finding in findings:
            if finding.meta.get("signature") in {"php_pdo_sqlstate", "node_typeerror_undefined"}:
                assert finding.severity.rank <= Severity.MEDIUM.rank, finding.severity
        assert len(signatures) >= 3

    @pytest.mark.asyncio
    async def test_coverage_stats_reported(self, fixture_server, tmp_path) -> None:
        graph = DiscoveryGraph()
        endpoints = [(f"{fixture_server}/api/echo?marker=1", "POST"),
                     (f"{fixture_server}/api/products?limit=5", "GET")]
        ctx = make_context(fixture_server, graph, tmp_path, endpoints=endpoints)
        await ctx.http.start()
        try:
            result = await Phase06ErrorDisclosure().run(ctx)
        finally:
            await ctx.http.close()

        for key in ("probes_run", "errors_triggered", "signatures_matched", "targets", "findings"):
            assert key in result.stats, key
        assert result.stats["probes_run"] > 0
        assert result.stats["baseline_requests"] > 0
        assert result.stats["oversized_enabled"] is False
        assert any("oversized" in text.lower() for text in result.limitations)

    @pytest.mark.asyncio
    async def test_no_disclosure_on_clean_target(self, spa_server, tmp_path) -> None:
        """A SPA with no error output must produce no stack-trace finding.

        The SPA answers every path with its shell, so weak body markers
        (``<anonymous>`` in a bundle-injected script tag, for instance) must not be
        trusted: only signatures on a genuinely errored response may be reported.
        """
        graph = DiscoveryGraph()
        ctx = make_context(spa_server, graph, tmp_path, endpoints=[(f"{spa_server}/healthz", "GET")])
        await ctx.http.start()
        try:
            result = await Phase06ErrorDisclosure().run(ctx)
        finally:
            await ctx.http.close()
        assert result.status in {PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED}
        assert not graph.findings, titles(list(graph.findings.values()))

    @pytest.mark.asyncio
    async def test_cancellation_respected(self, fixture_server, tmp_path) -> None:
        from scanner.engine.base import ScanCancelled

        graph = DiscoveryGraph()
        ctx = make_context(fixture_server, graph, tmp_path)
        await ctx.http.start()
        try:
            ctx.cancel_event.set()
            with pytest.raises(ScanCancelled):
                await Phase06ErrorDisclosure().run(ctx)
        finally:
            await ctx.http.close()

    @pytest.mark.asyncio
    async def test_post_probes_bounded(self, fixture_server, tmp_path) -> None:
        from scanner.phases.phase06_error_disclosure import probes as probe_helpers

        targets = [
            probe_helpers.Target(
                url=f"{fixture_server}/api/echo?marker=1", method="POST", params=["marker"]
            )
        ]
        probes = probe_helpers.plan_probes(targets, enable_post=True)
        posts = [p for p in probes if p.method == "POST"]
        assert len(posts) <= probe_helpers.MAX_POST_PROBES
        for probe in posts:
            assert probe.body is not None
            assert len(probe.body) <= probe_helpers.MAX_POST_BODY_BYTES
        # Mutating paths are never posted to.
        mutating = [probe_helpers.Target(url=f"{fixture_server}/api/v2/import/customers")]
        assert not [
            p for p in probe_helpers.plan_probes(mutating) if p.method == "POST"
        ]


class TestPhase06Signatures:
    def _library(self):
        from scanner.phases.phase06_error_disclosure.signatures import SignatureLibrary

        return SignatureLibrary(json.loads(
            (INTELLIGENCE_DIR / "patterns" / "error_signatures.json").read_text("utf-8")
        ))

    def test_php_sql_body_matched(self) -> None:
        body = (
            "PDOException: SQLSTATE[42S02]: Base table or view not found: 1146 "
            "Table 'shop.orders_v2' doesn't exist SELECT * FROM orders "
            "in /var/www/shop/app/Models/Order.php on line 88"
        )
        matches = self._library().analyse(body)
        ids = {m.id for m in matches}
        assert "php_pdo_sqlstate" in ids
        assert "sql_query_fragment" in ids
        assert all(m.severity in {"medium", "high"} for m in matches)

    def test_werkzeug_debugger_is_high(self) -> None:
        body = "<html><title>Werkzeug Debugger</title><script src=\"/__debugger__?cmd=resource\"></script></html>"
        matches = self._library().analyse(body)
        assert any(m.id == "flask_werkzeug_debugger" and m.severity == "high" for m in matches)

    def test_clean_html_matches_nothing_concrete(self) -> None:
        matches = self._library().analyse("<html><body><h1>Welcome</h1></body></html>")
        assert not matches

    def test_django_debug_page_detected(self) -> None:
        body = (
            "You're seeing this error because you have <code>DEBUG = True</code> in your "
            "Django settings file. Django Version: 4.2.1"
        )
        matches = self._library().analyse(body)
        assert any(m.id == "django_debug_page" and m.severity == "high" for m in matches)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def has_url(urls, needle: str) -> bool:
    needle = needle.lower()
    return any(needle in (url or "").lower() for url in urls)
