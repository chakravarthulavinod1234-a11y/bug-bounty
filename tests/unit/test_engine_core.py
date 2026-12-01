"""Unit tests for the core engine contracts (root-owned)."""

from __future__ import annotations

import asyncio

import pytest

from scanner.engine.config import Settings
from scanner.engine.graph import DiscoveryGraph, DocumentRecord
from scanner.engine.http import HttpEngine, HttpResponse, redact, mask_secret
from scanner.engine.records import (
    EndpointRecord,
    FindingRecord,
    HostRecord,
    PhaseResult,
    PhaseStatus,
    Severity,
    SubdomainRecord,
    ValidationStatus,
    fingerprint,
)
from scanner.engine.scope import ScopeManager, base_domain


# --------------------------------------------------------------------------- #
# scope
# --------------------------------------------------------------------------- #
class TestScopeManager:
    def test_requires_authorization(self):
        with pytest.raises(PermissionError):
            ScopeManager("https://example.com", Settings(), authorized=False)

    def test_rejects_invalid_url(self):
        with pytest.raises(ValueError):
            ScopeManager("not-a-url", Settings(), authorized=True)

    def test_root_host_in_scope(self):
        scope = ScopeManager("https://example.com/app?x=1", Settings(), authorized=True)
        assert scope.root_host == "example.com"
        assert scope.root_domain == "example.com"
        assert scope.can_request("https://example.com/anything")
        assert scope.normalize_url("/path") == "https://example.com/path"

    @pytest.mark.parametrize(
        "host,expected",
        [
            ("api.example.com", True),
            ("deep.api.example.com", True),
            ("example.com", True),
            ("example.com.evil.net", False),
            ("evil.com", False),
            ("notexample.com", False),
        ],
    )
    def test_subdomain_containment(self, host, expected):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        assert scope.in_scope_domain(host) is expected

    def test_third_party_not_scanned(self):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        decision = scope.review_host("cdn.jsdelivr.net")
        assert decision.allowed is False
        assert decision.requires_approval is False  # known CDN
        assert scope.can_request("https://cdn.jsdelivr.net/x.js") is False

    def test_explicit_approval_allows_host(self):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        scope.review_host("partner.net")
        assert scope.can_request("https://partner.net/") is False
        scope.allow_host("partner.net")
        assert scope.can_request("https://partner.net/") is True

    def test_non_http_scheme_rejected(self):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        for url in ("ftp://example.com/f", "mailto:a@example.com", "javascript:alert(1)"):
            assert scope.normalize_url(url) is None

    def test_db_port_rejected(self):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        assert scope.normalize_url("https://example.com:5432/") is None

    def test_fragment_stripped(self):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        assert scope.normalize_url("/x?a=1#frag") == "https://example.com/x?a=1"

    def test_summary_contains_safety(self):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        summary = scope.summary()
        assert summary["root_domain"] == "example.com"
        assert any("Non-destructive" in item for item in summary["safety"])

    @pytest.mark.parametrize(
        "host,expected",
        [
            ("example.com", "example.com"),
            ("a.example.com", "example.com"),
            ("a.b.example.co.uk", "example.co.uk"),
            ("sub.example.co.uk", "example.co.uk"),
            ("127.0.0.1", "127.0.0.1"),
        ],
    )
    def test_base_domain(self, host, expected):
        assert base_domain(host) == expected


# --------------------------------------------------------------------------- #
# records
# --------------------------------------------------------------------------- #
class TestRecords:
    def test_phase_result_helpers(self):
        assert PhaseResult.completed("ok", hosts=3).status is PhaseStatus.COMPLETED
        partial = PhaseResult.partial("bits", ["tool missing"], hosts=1)
        assert partial.status is PhaseStatus.PARTIALLY_COMPLETED
        assert partial.limitations == ["tool missing"]
        assert PhaseResult.skipped("n/a").status is PhaseStatus.SKIPPED
        assert PhaseResult.unsupported("x").status is PhaseStatus.UNSUPPORTED
        assert PhaseResult.failed("boom").error == "boom"
        assert partial.to_dict()["stats"] == {"hosts": 1}

    def test_finding_fingerprint_stable(self):
        a = FindingRecord(title="T", category="c", severity=Severity.HIGH, description="d",
                          affected_url="https://e.com/x", phase=1, detection_method="m")
        b = FindingRecord(title="t", category="C", severity=Severity.LOW, description="d2",
                          affected_url="https://E.COM/x", phase=9, detection_method="m2")
        assert a.fingerprint == b.fingerprint

    def test_finding_severity_coercion_and_confidence_clamp(self):
        f = FindingRecord(title="T", category="c", severity="high", description="d",
                          confidence=3.0, validation_status="suspected")
        assert f.severity is Severity.HIGH
        assert f.confidence == 1.0
        assert f.confidence_pct == 100
        assert f.validation_status is ValidationStatus.SUSPECTED

    def test_severity_rank_ordering(self):
        ranks = [Severity.CRITICAL.rank, Severity.HIGH.rank, Severity.MEDIUM.rank,
                 Severity.LOW.rank, Severity.INFO.rank]
        assert ranks == sorted(ranks)

    def test_endpoint_path_derived(self):
        endpoint = EndpointRecord(url="https://example.com/api/users?page=1", method="post")
        assert endpoint.method == "POST"
        assert endpoint.path == "/api/users"

    def test_fingerprint_differs(self):
        assert fingerprint("a", "b") != fingerprint("a", "c")


# --------------------------------------------------------------------------- #
# graph
# --------------------------------------------------------------------------- #
class TestDiscoveryGraph:
    def test_host_merge(self):
        graph = DiscoveryGraph()
        graph.add_host(HostRecord(hostname="a.com", status_code=200, technologies=["Nginx"]))
        graph.add_host(HostRecord(hostname="a.com", ip="1.2.3.4", technologies=["PHP"]))
        assert len(graph.hosts) == 1
        host = graph.hosts["a.com"]
        assert host.ip == "1.2.3.4"
        assert host.technologies == ["Nginx", "PHP"]

    def test_endpoint_dedup_and_new_flag(self):
        graph = DiscoveryGraph()
        assert graph.add_endpoint(EndpointRecord(url="https://a.com/x", params=["q"])) is True
        assert graph.add_endpoint(EndpointRecord(url="https://a.com/x", params=["r"])) is False
        assert graph.endpoints["https://a.com/x"].params == ["q", "r"]
        assert len(graph.parameters) == 2

    def test_subdomain_merge(self):
        graph = DiscoveryGraph()
        graph.add_subdomain(SubdomainRecord(name="api.a.com", source="crt.sh", ips=["1.1.1.1"]))
        graph.add_subdomain(SubdomainRecord(name="api.a.com", source="subfinder", ips=["2.2.2.2"]))
        sub = graph.subdomains["api.a.com"]
        assert sub.ips == ["1.1.1.1", "2.2.2.2"]
        assert "crt.sh" in sub.source and "subfinder" in sub.source

    def test_finding_dedup(self):
        graph = DiscoveryGraph()
        f1 = FindingRecord(title="X", category="c", severity=Severity.LOW, description="d",
                           affected_url="https://a.com", phase=1, detection_method="m", confidence=0.4)
        f2 = FindingRecord(title="X", category="c", severity=Severity.HIGH, description="d",
                           affected_url="https://a.com", phase=1, detection_method="m", confidence=0.9)
        assert graph.add_finding(f1) is True
        assert graph.add_finding(f2) is False
        assert graph.findings[f1.fingerprint].confidence == 0.9

    def test_document_cap_and_dedup(self):
        graph = DiscoveryGraph()
        assert graph.add_document(DocumentRecord(url="https://a.com/1", text="x")) is True
        assert graph.add_document(DocumentRecord(url="https://a.com/1", text="y")) is False
        assert graph.add_document(DocumentRecord(url="https://a.com/2", text="")) is False

    def test_summary_counts(self):
        graph = DiscoveryGraph()
        graph.add_host(HostRecord(hostname="a.com", status_code=200, url="https://a.com"))
        graph.add_endpoint(EndpointRecord(url="https://a.com/x"))
        graph.add_finding(FindingRecord(title="X", category="c", severity=Severity.HIGH,
                                        description="d", phase=2, detection_method="m"))
        summary = graph.summary()
        assert summary["live_hosts"] == 1
        assert summary["endpoints"] == 1
        assert summary["findings_high"] == 1
        assert graph.live_origins() == ["https://a.com"]

    def test_limitations_unique(self):
        graph = DiscoveryGraph()
        graph.add_limitation("phase1", "subfinder missing")
        graph.add_limitation("phase1", "subfinder missing")
        graph.add_limitation("phase1", "amass missing")
        assert graph.limitations["phase1"] == ["subfinder missing", "amass missing"]


# --------------------------------------------------------------------------- #
# http helpers
# --------------------------------------------------------------------------- #
class TestHttpHelpers:
    def test_redaction_patterns(self):
        text = "api_key=abcdef123456 token=abcdefghijklmn password=hunter2 AKIAIOSFODNN7EXAMPLE"
        out = redact(text)
        assert "abcdef123456" not in out
        assert "hunter2" not in out
        assert "AKIAIOSFODNN7EXAMPLE" not in out
        assert "REDACTED" in out

    def test_redaction_truncates(self):
        out = redact("x" * 5000, limit=100)
        assert len(out) < 200
        assert "truncated" in out

    def test_redaction_keeps_emails_by_default(self):
        assert "a@b.com" in redact("contact a@b.com")
        assert "a@b.com" not in redact("contact a@b.com", keep_emails=False)

    def test_mask_secret(self):
        masked = mask_secret("AKIAIOSFODNN7EXAMPLE")
        assert masked.startswith("AKIA")
        assert masked.endswith("MPLE")
        assert "*" in masked
        assert mask_secret("abc") == "***"

    def test_response_helpers(self):
        resp = HttpResponse(url="https://a.com", status=200,
                            headers={"server": "nginx"}, text="hello")
        assert resp.ok and resp.reachable
        assert resp.header("Server") == "nginx"
        assert resp.header("missing") == ""

    def test_response_error_not_ok(self):
        resp = HttpResponse(url="https://a.com", error="timeout")
        assert resp.ok is False and resp.reachable is False

    async def test_fetch_blocks_out_of_scope(self):
        scope = ScopeManager("https://example.com", Settings(), authorized=True)
        async with HttpEngine(Settings(), scope) as http:
            resp = await http.fetch("https://not-in-scope.invalid/x")
        assert resp.error and "out-of-scope" in resp.error


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #
class TestSettings:
    def test_apply_coerces_types(self):
        s = Settings()
        s.apply({"concurrency": "12", "respect_robots": "false", "crawl_depth": 2.0,
                 "unknown_field": 1})
        assert s.concurrency == 12 and isinstance(s.concurrency, int)
        assert s.respect_robots is False
        assert s.crawl_depth == 2 and isinstance(s.crawl_depth, int)
        assert not hasattr(s, "unknown_field")

    def test_to_dict_redacts_token(self):
        s = Settings(github_token="secret-value")
        assert s.to_dict()["github_token"] == "***set***"

    def test_to_dict_redacts_db_password(self):
        s = Settings(database_url="postgresql://user:pw@host/db")
        assert "pw" not in s.to_dict()["database_url"]
