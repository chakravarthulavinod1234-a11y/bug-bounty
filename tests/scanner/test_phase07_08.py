"""Tests for Phase 7 (auth disclosure) and Phase 8 (header disclosure).

Everything runs against the local fixture app (``tests/fixtures/testapp/app.py``) which
is started by the ``fixture_server`` session fixture.  The tests assert the *behaviour*
the scanner promises: aggregated, evidence-backed findings with defensible severities.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.engine.base import ScanContext
from scanner.engine.config import Settings
from scanner.engine.graph import DiscoveryGraph
from scanner.engine.http import HttpEngine
from scanner.engine.records import (
    EndpointRecord,
    HostRecord,
    Severity,
    ValidationStatus,
)
from scanner.engine.scope import ScopeManager
from scanner.phases.phase07_auth_disclosure.phase import Phase07AuthDisclosure
from scanner.phases.phase08_header_disclosure.phase import Phase08HeaderDisclosure

REPO_ROOT = Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _port(url: str) -> int:
    from urllib.parse import urlsplit

    return urlsplit(url).port or 80


async def _build_context(fixture_url: str, options: dict | None = None):
    """Settings/scope/graph/http/context seeded like the real orchestrator."""
    settings = Settings(concurrency=8, rate_limit=25, request_timeout=6)
    scope = ScopeManager(fixture_url.rstrip("/") + "/", settings)
    graph = DiscoveryGraph()
    from urllib.parse import urlsplit

    parts = urlsplit(fixture_url)
    graph.add_host(
        HostRecord(
            hostname=parts.hostname or "127.0.0.1",
            port=parts.port,
            scheme=parts.scheme,
            url=fixture_url.rstrip("/") + "/",
            status_code=200,
            title="Nexus Fixture App",
            server="nginx/1.18.0",
            technologies=["PHP"],
            source="test-seed",
        )
    )
    for path in ("/api/v1/me", "/api/products"):
        graph.add_endpoint(
            EndpointRecord(url=fixture_url.rstrip("/") + path, status_code=200, source="test-seed")
        )
    http = HttpEngine(settings, scope)
    await http.start()
    ctx = ScanContext(
        scan_id="test-phase07-08",
        target_url=fixture_url.rstrip("/") + "/",
        settings=settings,
        scope=scope,
        http=http,
        graph=graph,
        evidence_dir=REPO_ROOT / "storage" / "evidence" / "tests",
        logger=__import__("logging").getLogger("test.phase07_08"),
        options=options or {},
    )
    return ctx, http


def _findings_of(ctx: ScanContext, phase: int) -> list:
    return [f for f in ctx.graph.findings.values() if f.phase == phase]


def _all_text(finding) -> str:
    """Every textual fragment of a finding, for value assertions."""
    chunks = [finding.title, finding.description, json.dumps(finding.meta, default=str)]
    for record in finding.evidence:
        chunks.extend([record.request or "", record.response or "", json.dumps(record.meta, default=str)])
    return "\n".join(chunks)


def _by_category(findings: list, *categories: str) -> list:
    wanted = set(categories)
    return [f for f in findings if f.category in wanted]


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def anyio_backend() -> str:  # pragma: no cover - pytest-asyncio compatibility
    return "asyncio"


# --------------------------------------------------------------------------- #
# Phase 8 tests
# --------------------------------------------------------------------------- #


async def test_phase08_metadata(fixture_server: str) -> None:
    assert Phase08HeaderDisclosure.number == 8
    assert Phase08HeaderDisclosure.key == "header_disclosure"


async def test_phase08_findings_against_fixture(fixture_server: str) -> None:
    ctx, http = await _build_context(fixture_server)
    try:
        result = await Phase08HeaderDisclosure().run(ctx)
    finally:
        await http.close()

    assert result.status.value in {"completed", "partially_completed"}, result.message
    findings = _findings_of(ctx, 8)
    assert findings, "phase 8 produced no findings against the fixture"
    assert result.stats["responses_analysed"] >= 5
    assert result.stats["findings"] >= 5

    # ---- technology banner (Server / X-Powered-By / X-AspNet-Version) -------- #
    banner = _by_category(findings, "technology_banner")
    assert len(banner) == 1, "banner disclosure must be aggregated into ONE finding"
    banner_text = _all_text(banner[0])
    assert "nginx/1.18.0" in banner_text
    assert "PHP/7.4.3" in banner_text
    assert "4.0.30319" in banner_text, "X-AspNet-Version must be reported"
    assert banner[0].severity in {Severity.LOW, Severity.INFO}
    assert "CWE-200" in banner[0].cwe

    # ---- CORS --------------------------------------------------------------- #
    cors = _by_category(findings, "cors", "cors_broad")
    assert cors, "no CORS finding produced"
    top_cors = cors[0]
    assert top_cors.severity.rank <= Severity.MEDIUM.rank, (
        f"wildcard ACAO + credentials must be >= medium, got {top_cors.severity}"
    )
    cors_meta = json.dumps(top_cors.meta, default=str)
    assert "true" in cors_meta  # allow-credentials observed
    assert "*" in cors_meta

    # the phase must have actually probed with a foreign Origin header
    assert "https://evil.example" in _all_text(top_cors), "no CORS reflection probe recorded"

    # ---- internal hostname + debug header ---------------------------------- #
    internal = _by_category(findings, "internal_hostname")
    assert internal, "no internal hostname finding"
    assert "internal-db.fixture.local" in _all_text(internal[0])
    assert internal[0].severity == Severity.LOW

    debug = _by_category(findings, "debug_header")
    assert debug, "no debug header finding"
    assert "x-debug" in _all_text(debug[0]).lower()
    assert debug[0].severity.rank <= Severity.MEDIUM.rank

    # ---- aggregated hardening finding (Informational, ONE per origin) ------ #
    hardening = _by_category(findings, "missing_hardening")
    assert len(hardening) == 1, "hardening gaps must be aggregated into ONE finding"
    hardened_text = _all_text(hardening[0]).lower()
    assert hardening[0].severity == Severity.INFO
    assert any(h in hardened_text for h in ("strict-transport-security", "x-frame-options",
                                            "x-content-type-options"))
    # never one finding per missing header
    assert len({f.title for f in hardening}) == 1

    # ---- mandatory evidence on every finding ------------------------------ #
    for finding in findings:
        assert finding.evidence, f"finding without evidence: {finding.title}"
        assert any((e.request or e.response) for e in finding.evidence), (
            f"finding evidence has no request/response: {finding.title}"
        )
        assert finding.remediation, f"finding without remediation: {finding.title}"
        assert finding.phase == 8
        assert finding.detection_phase_key == "header_disclosure"


async def test_phase08_cors_reflection_is_actually_tested(fixture_server: str) -> None:
    """The analyzer must distinguish a literal wildcard from an echoed Origin."""
    from scanner.phases.phase08_header_disclosure.analyzer import (
        CorsObservation,
        OriginHeaderAnalysis,
    )
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    rules = load_header_rules()
    analysis = OriginHeaderAnalysis(origin="https://reflect.example", rules=rules)
    reflected = CorsObservation(
        url="https://reflect.example/api/users",
        acao="https://evil.example",
        allows_credentials=True,
        requested_origin="https://evil.example",
        is_probe=True,
        response=None,
    )
    assert reflected.reflected is True
    analysis.cors_observations.append(reflected)
    issues = analysis.build_issues()
    cors_issues = [i for i in issues if i.kind == "cors"]
    assert cors_issues, "reflected origin with credentials produced no issue"
    assert cors_issues[0].severity == "high", "reflection + credentials must be High"
    assert any("reflection" in kind for kind in cors_issues[0].meta["kinds"]), cors_issues[0].meta["kinds"]
    assert cors_issues[0].meta["reflected"] is True


async def test_phase08_detects_real_cors_reflection_end_to_end() -> None:
    """End-to-end: a server that echoes Origin must be reported as a reflection (High).

    The fixture app returns a literal ``*``, which is a different CORS defect, so a
    throwaway second origin is started in-process to prove the phase really sends a
    custom ``Origin`` header and interprets the echoed value.
    """
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class ReflectingHandler(BaseHTTPRequestHandler):
        def _respond(self) -> None:  # noqa: D401 - small handler
            origin = self.headers.get("Origin", "")
            body = b'{"email": "user@example.com", "tenant_id": "t-1"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", origin or "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, POST")
            self.send_header("X-Powered-By", "Reflect/1.2.3")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _respond
        do_OPTIONS = _respond

        def log_message(self, *args, **kwargs) -> None:  # silence test output
            return

    server = HTTPServer(("127.0.0.1", 0), ReflectingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{port}"
    ctx, http = await _build_context(origin)
    try:
        result = await Phase08HeaderDisclosure().run(ctx)
    finally:
        await http.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    findings = _findings_of(ctx, 8)
    cors = _by_category(findings, "cors")
    assert cors, "reflected CORS was not detected"
    assert cors[0].severity == Severity.HIGH, (
        f"reflected Origin + credentials must be High, got {cors[0].severity}"
    )
    assert result.stats["cors_reflection"] is True
    meta = cors[0].meta
    assert meta["reflected"] is True
    assert meta["cors_probe"]["origin"] in (
        meta["cors_probe"]["probed_origins"] or [meta["cors_probe"]["origin"]]
    )
    assert "https://evil.example" in json.dumps(cors[0].meta, default=str)


async def test_phase08_phase_metadata_and_cancellation(fixture_server: str) -> None:
    import asyncio

    ctx, http = await _build_context(fixture_server)
    try:
        ctx.cancel_event.set()
        from scanner.engine.base import ScanCancelled

        with pytest.raises(ScanCancelled):
            await Phase08HeaderDisclosure().run(ctx)
    finally:
        await http.close()
        ctx.cancel_event.clear()


# --------------------------------------------------------------------------- #
# Phase 7 tests
# --------------------------------------------------------------------------- #


async def test_phase07_metadata() -> None:
    assert Phase07AuthDisclosure.number == 7
    assert Phase07AuthDisclosure.key == "auth_disclosure"


async def test_phase07_findings_against_fixture(fixture_server: str) -> None:
    ctx, http = await _build_context(fixture_server)
    try:
        result = await Phase07AuthDisclosure().run(ctx)
    finally:
        await http.close()

    assert result.status.value in {"completed", "partially_completed"}, result.message
    findings = _findings_of(ctx, 7)
    assert findings, "phase 7 produced no findings against the fixture"
    assert result.stats["endpoints_checked"] >= 2
    assert result.stats["anonymous_data_endpoints"] >= 1
    assert result.stats["jwt_tokens_found"] >= 1

    # ---- exposed identifiers / metadata (tenant_id, account_id, roles,
    #      internal_notes, permissions) -------------------------------------- #
    identifier_findings = _by_category(
        findings, "anonymous_internal_identifier", "anonymous_pii_exposure"
    )
    assert identifier_findings, "no identifier/PII finding produced"
    identifier_text = "\n".join(_all_text(f) for f in identifier_findings)
    for expected in ("tenant_id", "account_id", "internal_notes"):
        assert expected in identifier_text, f"{expected} not reported as exposed"
    for finding in identifier_findings:
        assert finding.severity.rank <= Severity.LOW.rank
        assert finding.validation_status in {
            ValidationStatus.CONFIRMED,
            ValidationStatus.NEEDS_MANUAL,
            ValidationStatus.SUSPECTED,
        }
        assert finding.severity != Severity.INFO

    # /api/v1/users/1 returns name/email/role/permissions - PII must be reported
    pii = _by_category(findings, "anonymous_pii_exposure")
    assert pii, "anonymous PII exposure not reported"
    pii_text = _all_text(pii[0])
    assert "alice@example.com" in pii_text or "email" in pii_text
    assert pii[0].severity.rank <= Severity.MEDIUM.rank

    # ---- JWT in a public asset -------------------------------------------- #
    jwt_findings = _by_category(findings, "jwt_exposure")
    assert jwt_findings, "JWT exposure not detected"
    jwt = jwt_findings[0]
    jwt_text = _all_text(jwt)
    assert "role" in jwt_text.lower()
    decoded = None
    for record in jwt.evidence:
        claims = (record.meta or {}).get("decoded_claims")
        if claims:
            decoded = claims
            break
    assert decoded is not None, "JWT claims must be recorded as evidence"
    assert decoded.get("role") == "admin" or decoded.get("tenant") == "acme-prod"

    # ---- cookie / session metadata ---------------------------------------- #
    session_findings = _by_category(
        findings, "session_metadata", "cookie_attributes", "cacheable_user_response"
    )
    assert session_findings, "no session/cookie metadata finding produced"
    session_text = "\n".join(_all_text(f) for f in session_findings).lower()
    assert "session_id" in session_text or "sess-fixture-0001" in session_text

    # ---- mandatory evidence + no bypass claims ---------------------------- #
    for finding in findings:
        assert finding.evidence, f"finding without evidence: {finding.title}"
        assert any((e.request or e.response) for e in finding.evidence)
        assert finding.remediation
        assert finding.phase == 7
        assert finding.detection_phase_key == "auth_disclosure"
        blob = _all_text(finding).lower()
        for forbidden in ("authentication bypass", "bypasses authentication", "auth bypass confirmed"):
            assert forbidden not in blob, f"phase 7 must not claim a bypass: {forbidden}"

    # role comparison must be declared as a limitation when no accounts are given
    assert any("role comparison" in lim.lower() for lim in result.limitations)


async def test_phase07_idor_candidate_is_manual(fixture_server: str) -> None:
    ctx, http = await _build_context(fixture_server)
    try:
        await Phase07AuthDisclosure().run(ctx)
    finally:
        await http.close()

    candidates = _by_category(_findings_of(ctx, 7), "object_reference_candidate")
    assert candidates, "sequential object reference candidate not reported"
    candidate = candidates[0]
    assert candidate.validation_status == ValidationStatus.NEEDS_MANUAL
    assert candidate.severity == Severity.INFO
    assert "manual" in _all_text(candidate).lower()


async def test_phase07_skipped_when_disabled(fixture_server: str) -> None:
    ctx, http = await _build_context(fixture_server)
    try:
        ctx.settings.enable_auth_checks = False
        result = await Phase07AuthDisclosure().run(ctx)
    finally:
        await http.close()
    assert result.status.value == "skipped"


async def test_phase07_never_claims_authentication_bypass(fixture_server: str) -> None:
    """Phase 7 reports *disclosure*; it must never assert an auth/authz bypass."""
    ctx, http = await _build_context(fixture_server)
    try:
        result = await Phase07AuthDisclosure().run(ctx)
    finally:
        await http.close()

    findings = _findings_of(ctx, 7)
    assert findings
    allowed = {ValidationStatus.CONFIRMED, ValidationStatus.NEEDS_MANUAL}
    for finding in findings:
        text = _all_text(finding).lower()
        assert "bypass" not in text, f"{finding.category} claims a bypass: {finding.title}"
        assert finding.validation_status in allowed, finding.validation_status
        assert finding.evidence, f"{finding.category} has no evidence"
        assert finding.remediation, f"{finding.category} has no remediation"
    # the IDOR-style candidate must stay explicitly manual
    idor = _by_category(findings, "object_reference_candidate")
    assert idor and idor[0].validation_status is ValidationStatus.NEEDS_MANUAL
    assert result.stats["endpoints_checked"] >= 2


async def test_phase07_does_not_invent_findings_when_only_404s() -> None:
    """An origin whose auth endpoints all 404 yields a limitation, not findings."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class NotFoundHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: D401 - tiny handler
            body = b'{"detail": "Not Found"}'
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args, **kwargs) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), NotFoundHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    ctx, http = await _build_context(f"http://127.0.0.1:{port}")
    try:
        result = await Phase07AuthDisclosure().run(ctx)
    finally:
        await http.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert _findings_of(ctx, 7) == [], "404-only origin produced fabricated findings"
    assert result.status.value == "partially_completed"
    assert any(
        "404" in limitation or "undiscovered" in limitation for limitation in result.limitations
    ), result.limitations


# --------------------------------------------------------------------------- #
# Rule file validation
# --------------------------------------------------------------------------- #


def test_rules_files_valid_and_complete() -> None:
    headers_path = REPO_ROOT / "intelligence" / "rules" / "headers_rules.json"
    auth_path = REPO_ROOT / "intelligence" / "rules" / "auth_rules.json"

    headers = json.loads(headers_path.read_text(encoding="utf-8"))
    auth = json.loads(auth_path.read_text(encoding="utf-8"))

    # ---- schema ---------------------------------------------------------- #
    for key in ("headers", "cors", "missing_hardening", "csp_weaknesses"):
        assert key in headers, f"headers_rules.json missing '{key}'"
    assert len(headers["headers"]) >= 40, "headers_rules.json needs >= 40 header entries"

    for name, rule in headers["headers"].items():
        assert name == name.lower(), f"header key must be lowercase: {name}"
        assert rule.get("category"), f"{name}: category required"
        assert rule.get("severity") in {"low", "medium", "informational"}, f"{name}: bad severity"
        assert rule.get("description"), f"{name}: description required"
        assert isinstance(rule.get("cwe"), list) and rule["cwe"], f"{name}: cwe list required"
        assert rule.get("remediation"), f"{name}: remediation required"
        if rule.get("version_regex"):
            import re

            re.compile(rule["version_regex"])  # must be a valid regex

    assert headers["cors"]["probe_origin"].startswith("http")
    assert headers["cors"]["severity"]["reflection_with_credentials"] == "high"
    assert headers["cors"]["severity"]["wildcard_with_credentials"] == "medium"
    assert {"unsafe-inline", "unsafe-eval"} <= set(headers["csp_weaknesses"])
    assert len(headers["missing_hardening"]) >= 4
    for item in headers["missing_hardening"]:
        assert item["header"] == item["header"].lower()

    # ---- auth schema ----------------------------------------------------- #
    for key in ("endpoints", "pii_fields", "identifier_fields", "cookie_rules",
                "jwt_claims_of_interest"):
        assert key in auth, f"auth_rules.json missing '{key}'"
    assert len(auth["endpoints"]) >= 10
    assert any(e["path"] == "/api/v1/me" for e in auth["endpoints"])
    assert len(auth["pii_fields"]) >= 5
    assert any(f["field"] == "email" for f in auth["pii_fields"])
    assert any(f["field"] == "tenant_id" for f in auth["identifier_fields"])
    assert auth["cookie_rules"]["missing_httponly_severity"] == "low"
    assert "role" in auth["jwt_claims_of_interest"]


def test_rules_loader_falls_back_gracefully() -> None:
    from scanner.phases.phase07_auth_disclosure.rules import load_auth_rules
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    header_rules = load_header_rules()
    auth_rules = load_auth_rules()
    assert len(header_rules.headers) >= 40
    assert header_rules.cors_severity("reflection_with_credentials") == "high"
    assert auth_rules.endpoint_specs, "fallback auth endpoints missing"
    assert auth_rules.pii_fields


# --------------------------------------------------------------------------- #
# Analyzer unit tests (synthetic responses - real code paths, no network)
# --------------------------------------------------------------------------- #


def _resp(url: str, headers: dict[str, str], body: str = "", ctype: str = "application/json"):
    from scanner.engine.http import HttpResponse

    return HttpResponse(
        url=url,
        status=200,
        headers={k.lower(): v for k, v in headers.items()},
        text=body,
        content_type=ctype,
    )


def test_header_cors_severity_matrix() -> None:
    """Each CORS configuration must map to the documented severity."""
    from scanner.phases.phase08_header_disclosure.analyzer import (
        CorsObservation,
        OriginHeaderAnalysis,
    )
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    rules = load_header_rules()
    cases = [
        # (acao, credentials, requested_origin, is_probe, expected_kind, expected_severity)
        ("*", True, "", False, "wildcard_with_credentials", "medium"),
        ("*", False, "", False, "wildcard_without_credentials", "low"),
        ("https://evil.example", True, "https://evil.example", True,
         "reflection_with_credentials", "high"),
        ("https://evil.example", False, "https://evil.example", True,
         "reflection_without_credentials", "low"),
        ("null", True, "", False, "null_origin", "medium"),
    ]
    for acao, creds, requested, probe, kind, severity in cases:
        analysis = OriginHeaderAnalysis(origin="https://t.example", rules=rules)
        analysis.cors_observations.append(
            CorsObservation(
                url="https://t.example/api/x",
                acao=acao,
                allows_credentials=creds,
                requested_origin=requested,
                is_probe=probe,
            )
        )
        issues = [i for i in analysis.build_issues() if i.kind == "cors"]
        assert issues, f"{kind}: no CORS issue produced"
        assert issues[0].severity == severity, (
            f"{kind}: expected {severity}, got {issues[0].severity}"
        )
        assert kind in issues[0].meta["kinds"]


def test_header_cors_broad_methods_only_is_informational() -> None:
    from scanner.phases.phase08_header_disclosure.analyzer import OriginHeaderAnalysis
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    analysis = OriginHeaderAnalysis(origin="https://t.example", rules=load_header_rules())
    analysis.add(
        _resp(
            "https://t.example/api/x",
            {
                "Access-Control-Allow-Origin": "https://app.t.example",
                "Access-Control-Allow-Methods": "GET, PUT, DELETE, TRACE",
                "Access-Control-Allow-Headers": "Authorization, X-API-Key",
            },
        )
    )
    issues = [i for i in analysis.build_issues() if i.kind in {"cors", "cors_broad"}]
    assert issues, "broad CORS allow-list not reported"
    assert issues[0].kind == "cors_broad"
    assert issues[0].severity == "informational"
    assert "PUT" in issues[0].meta["broad_methods"]


def test_header_aggregates_one_finding_per_bucket() -> None:
    """Many responses with the same headers must not multiply findings."""
    from scanner.phases.phase08_header_disclosure.analyzer import OriginHeaderAnalysis
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    analysis = OriginHeaderAnalysis(origin="https://t.example", rules=load_header_rules())
    for index in range(6):
        analysis.add(
            _resp(
                f"https://t.example/page{index}",
                {
                    "Server": "nginx/1.18.0",
                    "X-Powered-By": "PHP/7.4.3",
                    "X-Internal-Host": "db01.corp",
                    "X-Debug": "true",
                    "X-Environment": "production",
                    "X-Request-Id": f"r{index}",
                },
                ctype="text/html",
                body="<html><body>x</body></html>",
            )
        )
    issues = analysis.build_issues()
    kinds = [i.kind for i in issues]
    assert kinds.count("technology_banner") == 1
    assert kinds.count("internal_hostname") == 1
    assert kinds.count("debug_header") == 1
    assert kinds.count("correlation_id") == 1
    assert kinds.count("missing_hardening") == 1
    banner = next(i for i in issues if i.kind == "technology_banner")
    assert banner.meta["headers"]["x-powered-by"] == "PHP/7.4.3"
    assert banner.meta["occurrences"] == 6, "occurrence count must be per-header, not summed"


def test_header_environment_alone_is_not_debug_evidence() -> None:
    from scanner.phases.phase08_header_disclosure.analyzer import OriginHeaderAnalysis
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    analysis = OriginHeaderAnalysis(origin="https://t.example", rules=load_header_rules())
    analysis.add(_resp("https://t.example/", {"X-Environment": "production"}, ctype="text/html"))
    assert not [i for i in analysis.build_issues() if i.kind == "debug_header"]


def test_header_csp_weakness_and_report_only() -> None:
    from scanner.phases.phase08_header_disclosure.analyzer import (
        OriginHeaderAnalysis,
        csp_weakness_keys,
    )
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    rules = load_header_rules()
    assert "unsafe-inline" in csp_weakness_keys("default-src 'self'; script-src 'unsafe-inline'")
    assert csp_weakness_keys("default-src 'self'; script-src 'nonce-abc'") == []

    weak = OriginHeaderAnalysis(origin="https://w.example", rules=rules)
    weak.add(
        _resp(
            "https://w.example/",
            {"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'"},
            ctype="text/html",
            body="<html></html>",
        )
    )
    csp_issues = [i for i in weak.build_issues() if i.kind == "csp_weakness"]
    assert csp_issues, "unsafe-inline/unsafe-eval not reported"
    assert csp_issues[0].severity == "low"
    assert set(csp_issues[0].meta["directives"]) >= {"unsafe-inline", "unsafe-eval"}

    report_only = OriginHeaderAnalysis(origin="https://r.example", rules=rules)
    report_only.add(
        _resp(
            "https://r.example/",
            {"Content-Security-Policy-Report-Only": "default-src 'self'"},
            ctype="text/html",
            body="<html></html>",
        )
    )
    kinds = [i.kind for i in report_only.build_issues()]
    assert "csp_report_only" in kinds


def test_header_csp_strong_policy_with_no_weaknesses_does_not_crash() -> None:
    from scanner.phases.phase08_header_disclosure.analyzer import OriginHeaderAnalysis
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    analysis = OriginHeaderAnalysis(
        origin="https://strong.example",
        rules=load_header_rules(),
    )
    analysis.add(
        _resp(
            "https://strong.example/",
            {
                "Content-Security-Policy":
                    "default-src 'self'; script-src 'nonce-abc'"
            },
            ctype="text/html",
            body="<html></html>",
        )
    )

    issues = analysis.build_issues()

    assert not [
        issue for issue in issues
        if issue.kind == "csp_weakness"
    ], "A strong nonce-based CSP must not produce a weakness finding"


def test_header_cache_public_user_data_is_medium() -> None:
    from scanner.phases.phase08_header_disclosure.analyzer import OriginHeaderAnalysis
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    analysis = OriginHeaderAnalysis(origin="https://c.example", rules=load_header_rules())
    analysis.add(
        _resp(
            "https://c.example/api/me",
            {"Cache-Control": "public, max-age=600"},
            body='{"email": "a@b.c", "tenant_id": "t-1", "balance": 5}',
        )
    )
    issues = [i for i in analysis.build_issues() if i.kind == "cache_public_user_data"]
    assert issues, "public cacheable user data not reported"
    assert issues[0].severity == "medium"

    # non-user data must not be reported at all
    plain = OriginHeaderAnalysis(origin="https://c.example", rules=load_header_rules())
    plain.add(_resp("https://c.example/api/products", {}, body='{"items": [1, 2], "total": 2}'))
    assert not [i for i in plain.build_issues() if i.kind.startswith("cache_")]


def test_header_hardening_never_reports_hsts_on_plain_http() -> None:
    from scanner.phases.phase08_header_disclosure.analyzer import OriginHeaderAnalysis
    from scanner.phases.phase08_header_disclosure.rules import load_header_rules

    analysis = OriginHeaderAnalysis(origin="http://h.example", rules=load_header_rules())
    analysis.add(_resp("http://h.example/", {}, ctype="text/html", body="<html></html>"))
    issue = next(i for i in analysis.build_issues() if i.kind == "missing_hardening")
    assert "strict-transport-security" not in issue.meta["missing"]
    assert issue.meta["hsts_applicable"] is False


def test_auth_cookie_and_jwt_analysis() -> None:
    from scanner.phases.phase07_auth_disclosure.analyzer import (
        OriginAuthAnalysis,
        decode_jwt,
        parse_set_cookie,
    )
    from scanner.phases.phase07_auth_disclosure.rules import load_auth_rules

    # parse_set_cookie survives the comma inside Expires
    raw = "session=abc123; Path=/; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT, theme=dark; Path=/"
    cookies = parse_set_cookie(raw)
    assert [c["name"] for c in cookies] == ["session", "theme"]
    assert cookies[0]["attributes"]["httponly"] == ""

    token = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJyb2xlIjoiYWRtaW4iLCJ0ZW5hbnQiOiJhY21lIn0."
        "c2ln"
    )
    decoded = decode_jwt(token)
    assert decoded is not None
    header, claims = decoded
    assert header["alg"] == "HS256"
    assert claims["role"] == "admin"
    assert decode_jwt("not-a-jwt") is None

    from scanner.phases.phase07_auth_disclosure.analyzer import AnonymousProbe

    response = _resp(
        "https://a.example/api/me",
        {"Set-Cookie": "sid=abc; Path=/"},
        body='{"email": "u@example.com", "tenant_id": "t-1", "role": "admin"}',
    )
    analysis = OriginAuthAnalysis(origin="https://a.example", rules=load_auth_rules())
    analysis.add_probe(
        AnonymousProbe(
            url=response.url,
            label="me",
            status=200,
            content_type="application/json",
            payload=response.json(),
            response=response,
        )
    )
    kinds = {i["kind"] for i in analysis.build_issues()}
    assert "anonymous_pii_exposure" in kinds
    assert "anonymous_internal_identifier" in kinds
    assert "cookie_attributes" in kinds
    cookie_issue = next(i for i in analysis.build_issues() if i["kind"] == "cookie_attributes")
    assert cookie_issue["severity"] == "low"
    problems = cookie_issue["meta"]["cookies"][0]["problems"]
    assert any("Secure" in p for p in problems)
    assert any("HttpOnly" in p for p in problems)


def test_auth_jwt_in_asset_is_low_with_decoded_claims() -> None:
    from scanner.phases.phase07_auth_disclosure.analyzer import OriginAuthAnalysis
    from scanner.phases.phase07_auth_disclosure.rules import load_auth_rules

    token = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJyb2xlIjoiYWRtaW4iLCJ0ZW5hbnQiOiJhY21lLXByb2QifQ."
        "c2ln"
    )
    analysis = OriginAuthAnalysis(origin="https://a.example", rules=load_auth_rules())
    analysis.add_asset_jwts([("https://a.example/static/app.js", f'localStorage.setItem("t", "{token}")')])
    issues = [i for i in analysis.build_issues() if i["kind"] == "jwt_exposure"]
    assert issues, "JWT in public asset not reported"
    issue = issues[0]
    assert issue["severity"] == "low", "privileged claim in a public asset must be Low"
    assert issue["meta"]["privileged_claims"] == ["role=admin"]
    assert issue["evidence_extra"]["claims"]["tenant"] == "acme-prod"
    assert issue["evidence_urls"] == ["https://a.example/static/app.js"]


def test_auth_sequential_collection_and_idor_candidate() -> None:
    from scanner.phases.phase07_auth_disclosure.analyzer import (
        AnonymousProbe,
        OriginAuthAnalysis,
    )
    from scanner.phases.phase07_auth_disclosure.rules import load_auth_rules

    analysis = OriginAuthAnalysis(origin="https://a.example", rules=load_auth_rules())
    for path, body in (("/api/users/1", '{"id": 1, "email": "a@b.c"}'),
                       ("/api/users/2", '{"id": 2, "email": "d@e.f"}')):
        response = _resp("https://a.example" + path, {}, body=body)
        analysis.add_probe(
            AnonymousProbe(
                url=response.url,
                label="user",
                status=200,
                content_type="application/json",
                payload=response.json(),
                response=response,
            )
        )
    issues = [i for i in analysis.build_issues() if i["kind"] == "object_reference_candidate"]
    assert issues, "sequential id endpoints not reported"
    assert issues[0]["severity"] == "informational"
    assert issues[0]["validation_status"] == "needs_manual_verification"
    # never claims a bypass
    assert "bypass" not in issues[0]["description"].lower()


def test_auth_401_is_not_a_finding() -> None:
    from scanner.phases.phase07_auth_disclosure.analyzer import (
        AnonymousProbe,
        OriginAuthAnalysis,
    )
    from scanner.phases.phase07_auth_disclosure.rules import load_auth_rules

    analysis = OriginAuthAnalysis(origin="https://a.example", rules=load_auth_rules())
    response = _resp("https://a.example/api/me", {})
    response.status = 401
    analysis.add_probe(
        AnonymousProbe(
            url=response.url,
            label="me",
            status=401,
            content_type="application/json",
            payload=None,
            response=response,
        )
    )
    assert analysis.build_issues() == []
    assert analysis.stats()["auth_required_endpoints"] == 1
    assert analysis.stats()["anonymous_data_endpoints"] == 0
