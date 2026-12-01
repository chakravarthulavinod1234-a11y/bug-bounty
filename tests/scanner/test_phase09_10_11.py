"""Tests for Phase 9 (cloud/storage), Phase 10 (OSINT) and Phase 11 (validation).

Every assertion runs against the local fixture application; no third-party site is used.
Phase 10 talks to real public APIs when the sandbox has outbound network access and is
additionally exercised in a fully offline mode (monkeypatched transport).
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest

from scanner.engine.base import ScanContext
from scanner.engine.config import Settings
from scanner.engine.graph import DiscoveryGraph
from scanner.engine.http import HttpEngine, HttpResponse
from scanner.engine.records import (
    EvidenceRecord,
    FindingRecord,
    HostRecord,
    PhaseStatus,
    Severity,
    ValidationStatus,
)
from scanner.engine.scope import ScopeManager
from scanner.phases.phase09_cloud_storage.phase import Phase09CloudStorage
from scanner.phases.phase10_osint.phase import Phase10Osint
from scanner.phases.phase11_validation.phase import Phase11Validation

FIXTURE_PORT = 8899
FIXTURE_URL = f"http://127.0.0.1:{FIXTURE_PORT}/"

ALLOWED_STATUSES = (PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED)


# --------------------------------------------------------------------------- #
# Harness
# --------------------------------------------------------------------------- #
@pytest.fixture()
def settings() -> Settings:
    # Realistic but fast: high rate limit so the fixture responds quickly, tiny timeouts so
    # unreachable external hosts fail fast.
    return Settings().apply(
        {
            "rate_limit": 50,
            "concurrency": 8,
            "request_timeout": 6.0,
            "connect_timeout": 4.0,
            "max_response_bytes": 500_000,
        }
    )


@pytest.fixture()
def scope(settings: Settings) -> ScopeManager:
    return ScopeManager(FIXTURE_URL, settings)


@pytest.fixture()
def http(settings: Settings, scope: ScopeManager) -> Iterator[HttpEngine]:
    engine = HttpEngine(settings, scope)
    yield engine


def build_ctx(
    tmp_path: Path,
    settings: Settings,
    scope: ScopeManager,
    http: HttpEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> ScanContext:
    """ScanContext with the fixture already represented as a live, in-scope host."""
    graph = DiscoveryGraph()
    graph.add_host(
        HostRecord(
            hostname="127.0.0.1",
            port=FIXTURE_PORT,
            url=FIXTURE_URL.rstrip("/"),
            status_code=200,
            server="nginx/1.18.0 (Ubuntu)",
            title="Nexus Fixture App - Public Portal",
            in_scope=True,
        )
    )
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    ctx = ScanContext(
        scan_id="test-phase09-11",
        target_url=FIXTURE_URL,
        settings=settings,
        scope=scope,
        http=http,
        graph=graph,
        evidence_dir=evidence_dir,
        logger=_quiet_logger(),
    )
    return ctx


def _quiet_logger():
    import logging

    logger = logging.getLogger("nexus.tests.phase09_11")
    logger.setLevel(logging.WARNING)
    return logger


async def prime_documents(ctx: ScanContext) -> None:
    """Fetch and cache the fixture pages that carry the cloud references."""
    await ctx.http.start()
    try:
        for path in ("", "docs"):
            resp = await ctx.http.fetch(FIXTURE_URL + path, max_bytes=200_000, retries=0)
            assert resp.ok and resp.status == 200, f"fixture {path} unreachable: {resp.error}"
            ctx.remember(resp, source="test-prime")
        assert ctx.graph.documents, "fixture documents were not cached"
    finally:
        await ctx.http.close()


async def run_phase(phase, ctx: ScanContext):
    await ctx.http.start()
    try:
        return await phase.run(ctx)
    finally:
        await ctx.http.close()


# --------------------------------------------------------------------------- #
# A controlled fake object store: proves the accessible/exposure distinction is
# real behaviour, not marker guessing, without touching a third-party service.
# --------------------------------------------------------------------------- #
_LISTING_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>demo-bucket</Name><Prefix></Prefix><KeyCount>2</KeyCount>
<Contents><Key>backup.sql</Key><Size>1024</Size></Contents>
<Contents><Key>customers.csv</Key><Size>2048</Size></Contents>
</ListBucketResult>"""

_EMPTY_LISTING_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>empty-bucket</Name><Prefix></Prefix><KeyCount>0</KeyCount>
</ListBucketResult>"""


class _FakeStoreHandler(BaseHTTPRequestHandler):
    """Mimics an S3 listing, an empty listing, a private bucket and a Grafana UI."""

    def do_GET(self) -> None:  # noqa: D102
        path = self.path.lower()
        if "open-bucket" in path:
            self._send(200, "application/xml", _LISTING_XML)
        elif "empty-bucket" in path:
            self._send(200, "application/xml", _EMPTY_LISTING_XML)
        elif "closed-bucket" in path:
            self._send(403, "application/xml", b"<Error><Code>AccessDenied</Code></Error>")
        elif "grafana" in path:
            self._send(
                200,
                "text/html",
                b"<html><head><title>Grafana</title></head><body>Grafana</body></html>",
            )
        else:
            self._send(404, "text/plain", b"not found")

    def do_HEAD(self) -> None:  # noqa: D102
        self.do_GET()

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, *args: Any) -> None:  # keep pytest output clean
        return


@pytest.fixture()
def fake_store() -> Iterator[str]:
    """A local S3-like/management-like server on an ephemeral port."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeStoreHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _findings_by_state(ctx: ScanContext, state: str) -> list[FindingRecord]:
    return [f for f in ctx.graph.findings.values() if f.meta.get("state") == state]


# --------------------------------------------------------------------------- #
# Phase 9 - cloud & storage disclosure
# --------------------------------------------------------------------------- #
class TestPhase09CloudStorage:
    def test_metadata(self) -> None:
        phase = Phase09CloudStorage()
        assert phase.number == 9
        assert phase.key == "cloud_storage"
        assert phase.name

    @pytest.mark.asyncio
    async def test_discovers_storage_assets_with_three_state_evidence(
        self, fixture_server, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
        await prime_documents(ctx)
        result = await run_phase(Phase09CloudStorage(), ctx)

        assert result.status in ALLOWED_STATUSES, result.to_dict()

        # (a) assets registered for the S3, GCS and Firebase references.
        values = {a.value for a in ctx.graph.assets.values()}
        kinds = {a.kind for a in ctx.graph.assets.values()}
        assert "cloud_reference" in kinds
        assert "storage_bucket" in kinds
        assert any("s3.amazonaws.com" in v for v in values), values
        assert any("storage.googleapis.com" in v for v in values), values
        assert any("firebaseapp.com" in v for v in values), values

        # (b) at least three reference-state findings, all informational.
        reference_findings = _findings_by_state(ctx, "reference")
        assert len(reference_findings) >= 3, [f.title for f in ctx.graph.findings.values()]
        for finding in reference_findings:
            assert finding.severity is Severity.INFO
            assert finding.phase == 9
            assert finding.evidence, "reference findings must carry evidence"
            for evidence in finding.evidence:
                assert evidence.type == "code_reference"
                assert evidence.request == ""
                assert evidence.path, "reference evidence must name the source document"
                assert evidence.meta.get("state") == "reference"

        # (c) never claim a confirmed exposure we did not observe.
        for finding in ctx.graph.findings.values():
            if finding.meta.get("state") == "exposure":
                assert finding.meta.get("http_status") == 200
                assert finding.meta.get("object_markers"), finding.meta
            if finding.category == "Cloud Storage Disclosure" and finding.meta.get(
                "state"
            ) == "accessible":
                assert finding.meta.get("check_url", "").startswith("http")
        assert "confirmed exposure" not in json.dumps(
            [f.description for f in reference_findings]
        )

        # (d) bounded request budget, records are honest.
        assert result.stats["requests_made"] <= 40
        assert result.stats["access_checks"] <= 25
        assert result.stats["references"] == result.stats["storage_references"] + result.stats[
            "management_references"
        ]
        assert result.stats["states"]["reference"] >= 3

    @pytest.mark.asyncio
    async def test_unreachable_access_checks_are_reference_and_limitation(
        self, fixture_server, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        """Force every out-of-scope access check to fail: state must stay 'reference'."""
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
        await prime_documents(ctx)

        real_fetch = ctx.http.fetch

        async def failing_fetch(url: str, **kwargs: Any) -> HttpResponse:
            if kwargs.get("allow_out_of_scope"):
                return HttpResponse(url=url, error="ConnectError: outbound blocked", method="GET")
            return await real_fetch(url, **kwargs)

        monkeypatch.setattr(ctx.http, "fetch", failing_fetch)

        async def no_start() -> None:  # keep the primed client, skip re-start bookkeeping
            return None

        result = await Phase09CloudStorage().run(ctx)

        assert result.status == PhaseStatus.PARTIALLY_COMPLETED
        assert "external access checks unavailable" in result.limitations
        states = {f.meta.get("state") for f in ctx.graph.findings.values()}
        assert states == {"reference"}, states
        assert result.stats["exposures"] == 0
        assert result.stats["accessible"] == 0

    @pytest.mark.asyncio
    async def test_no_documents_degrades_honestly(
        self, fixture_server, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
        result = await run_phase(Phase09CloudStorage(), ctx)
        assert result.status is PhaseStatus.PARTIALLY_COMPLETED
        assert result.limitations
        assert "documents/assets from earlier phases" in result.limitations[0]

    @pytest.mark.asyncio
    async def test_accessible_and_exposure_states_from_real_http(
        self, fixture_server, fake_store, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        """A reachable object store must be classified by what it actually returned.

        The fake store serves a full S3 listing (exposure), an empty listing (accessible),
        a private bucket (reference) and a Grafana UI (management reachable), so the three
        states are proven by observed HTTP responses rather than by text grepping alone.
        """
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)

        async def pointed_fetch(url: str, **kwargs: Any) -> HttpResponse:
            # Redirect the provider hostnames the patterns render to the local fake store.
            if url.startswith("https://"):
                suffix = url.split("://", 1)[1]
                host, _, rest = suffix.partition("/")
                bucket = host.split(".")[0]
                return await real_fetch(
                    f"{fake_store}/{bucket}/{'/'.join([rest]) if rest else ''}", **kwargs
                )
            return await real_fetch(url, **kwargs)

        real_fetch = ctx.http.fetch
        await ctx.http.start()
        try:
            doc = await ctx.http.fetch(FIXTURE_URL + "docs", max_bytes=200_000, retries=0)
        finally:
            await ctx.http.close()
        assert doc.ok
        # Replace the documented buckets with hostnames that resolve to the fake store.
        body = (
            "<p>open: https://open-bucket.s3.amazonaws.com</p>"
            "<p>empty: https://empty-bucket.s3.amazonaws.com</p>"
            "<p>closed: https://closed-bucket.s3.amazonaws.com</p>"
            "<p>ui: https://grafana.fixture.local</p>"
        )
        from scanner.engine.graph import DocumentRecord

        ctx.graph.add_document(
            DocumentRecord(
                url=FIXTURE_URL + "docs", status=200, content_type="text/html",
                text=body, source="test-prime",
            )
        )

        monkeypatch.setattr(ctx.http, "fetch", pointed_fetch)
        result = await Phase09CloudStorage().run(ctx)

        states = {f.meta.get("reference"): f.meta.get("state") for f in ctx.graph.findings.values()}
        by_state = {f.meta.get("state") for f in ctx.graph.findings.values()}
        assert "exposure" in by_state, (by_state, states, result.stats)
        assert "accessible" in by_state, (by_state, states, result.stats)
        assert result.stats["exposures"] >= 1
        assert result.stats["accessible"] >= 1

        exposure = next(
            f for f in ctx.graph.findings.values() if f.meta.get("state") == "exposure"
        )
        assert exposure.severity in (Severity.HIGH, Severity.MEDIUM)
        assert exposure.meta.get("http_status") == 200
        assert exposure.meta.get("object_markers"), exposure.meta
        assert any(ev.type == "http_exchange" for ev in exposure.evidence)

        # The empty listing must never be reported as an anonymous exposure.
        for finding in ctx.graph.findings.values():
            if "empty-bucket" in json.dumps(finding.meta):
                assert finding.meta.get("state") != "exposure"
        # The private bucket must never be reported as accessible.
        for finding in ctx.graph.findings.values():
            if "closed-bucket" in json.dumps(finding.meta):
                assert finding.meta.get("state") == "reference"


# --------------------------------------------------------------------------- #
# Phase 10 - GitHub & OSINT
# --------------------------------------------------------------------------- #
class TestPhase10Osint:
    def test_metadata(self) -> None:
        phase = Phase10Osint()
        assert phase.number == 10
        assert phase.key == "osint"

    @pytest.mark.asyncio
    async def test_runs_and_reports_sources(
        self, fixture_server, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
        await prime_documents(ctx)
        result = await run_phase(Phase10Osint(), ctx)

        assert result.status in ALLOWED_STATUSES, result.to_dict()
        assert isinstance(result.stats["sources"], list) and result.stats["sources"]
        for source in result.stats["sources"]:
            assert source["status"] in {
                "ok", "empty", "unavailable", "rate_limited", "budget", "not_applicable",
            }
        # Without a token the code-search limitation must always be stated.
        assert "GitHub code search requires a token" in result.limitations
        assert result.stats["requests_made"] <= 20
        # Every reported repository must be backed by an API record with a URL.
        repo_findings = [
            f for f in ctx.graph.findings.values() if "repository" in f.tags and f.phase == 10
        ]
        for finding in repo_findings:
            assert finding.evidence
            assert finding.affected_url.startswith("http")

    @pytest.mark.asyncio
    async def test_graceful_when_github_is_rate_limited(
        self, fixture_server, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        """Every out-of-scope call fails: phase must not raise and must stay partial."""
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
        await prime_documents(ctx)

        real_fetch = ctx.http.fetch

        async def limited_fetch(url: str, **kwargs: Any) -> HttpResponse:
            if kwargs.get("allow_out_of_scope"):
                return HttpResponse(
                    url=url,
                    status=403,
                    headers={"x-ratelimit-remaining": "0"},
                    text='{"message": "API rate limit exceeded"}',
                    content_type="application/json",
                    method=kwargs.get("method", "GET"),
                )
            return await real_fetch(url, **kwargs)

        monkeypatch.setattr(ctx.http, "fetch", limited_fetch)

        result = await Phase10Osint().run(ctx)

        assert result.status is PhaseStatus.PARTIALLY_COMPLETED
        assert result.limitations
        joined = " | ".join(result.limitations)
        assert "rate limited" in joined.lower() or "unavailable" in joined.lower()
        assert any("no public repositories found for" in msg for msg in result.limitations)
        assert result.stats["public_repositories"] == 0

    @pytest.mark.asyncio
    async def test_fully_offline_is_partial_not_completed(
        self, fixture_server, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
        await prime_documents(ctx)

        real_fetch = ctx.http.fetch

        async def dead_fetch(url: str, **kwargs: Any) -> HttpResponse:
            if kwargs.get("allow_out_of_scope"):
                return HttpResponse(url=url, error="ConnectError: offline", method="GET")
            return await real_fetch(url, **kwargs)

        monkeypatch.setattr(ctx.http, "fetch", dead_fetch)
        result = await Phase10Osint().run(ctx)

        assert result.status is PhaseStatus.PARTIALLY_COMPLETED
        assert "external OSINT sources unavailable (outbound HTTP blocked or timed out)" in (
            result.limitations
        )

    @pytest.mark.asyncio
    async def test_derives_signals_from_content(
        self, fixture_server, tmp_path, settings, scope, http, monkeypatch
    ) -> None:
        ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
        await prime_documents(ctx)

        real_fetch = ctx.http.fetch

        async def dead_fetch(url: str, **kwargs: Any) -> HttpResponse:
            if kwargs.get("allow_out_of_scope"):
                return HttpResponse(url=url, error="ConnectError: offline", method="GET")
            return await real_fetch(url, **kwargs)

        monkeypatch.setattr(ctx.http, "fetch", dead_fetch)
        result = await Phase10Osint().run(ctx)

        # The fixture's docs/index pages yield e-mail domains and a candidate org label.
        assert result.stats["domain"] == "127.0.0.1"
        assert result.stats["email_domains"]
        assert "fixture.local" in result.stats["email_domains"]
        assert result.stats["org_candidates"], result.stats
        assert all(
            any(ch.isalpha() for ch in candidate)
            for candidate in result.stats["org_candidates"]
        )


# --------------------------------------------------------------------------- #
# Phase 11 - validation & reporting
# --------------------------------------------------------------------------- #
def _seed_finding(
    ctx: ScanContext,
    *,
    title: str,
    severity: Severity,
    affected_url: str,
    evidence: list[EvidenceRecord],
    confidence: float = 0.8,
    category: str = "Exposed Configuration Disclosure",
    phase: int = 5,
) -> FindingRecord:
    record = FindingRecord(
        title=title,
        category=category,
        severity=severity,
        description=f"Synthetic finding for validation tests: {title}",
        affected_url=affected_url,
        affected_asset=affected_url,
        phase=phase,
        detection_method="test seed",
        confidence=confidence,
        evidence=evidence,
        detection_phase_key="test",
        tags=["test"],
        meta={},
    )
    ctx.graph.add_finding(record)
    return ctx.graph.findings[record.fingerprint]


@pytest.mark.asyncio
async def test_phase11_validates_seeded_findings(
    fixture_server, tmp_path, settings, scope, http, monkeypatch
) -> None:
    ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
    env_url = FIXTURE_URL + ".env"

    await ctx.http.start()
    try:
        resp = await ctx.http.fetch(env_url, max_bytes=100_000, retries=0)
    finally:
        await ctx.http.close()
    assert resp.status == 200 and "AWS_ACCESS_KEY_ID" in resp.text

    confirmed = _seed_finding(
        ctx,
        title="Exposed .env configuration file",
        severity=Severity.MEDIUM,
        affected_url=env_url,
        evidence=[ctx.http_evidence(resp)],
        confidence=0.7,
    )
    no_evidence = _seed_finding(
        ctx,
        title="Suspected verbose error page",
        severity=Severity.HIGH,
        affected_url=FIXTURE_URL + "api/error/sql",
        evidence=[],
        confidence=0.6,
        category="Error Disclosure",
    )
    low_confidence = _seed_finding(
        ctx,
        title="Possible directory listing",
        severity=Severity.HIGH,
        affected_url=FIXTURE_URL + "uploads/",
        evidence=[
            EvidenceRecord(
                type="code_reference",
                request="",
                response="<title>Index of /uploads</title>",
                path=FIXTURE_URL + "uploads/",
                meta={},
            )
        ],
        confidence=0.3,
        category="Directory Listing",
    )

    result = await run_phase(Phase11Validation(), ctx)

    assert result.status in ALLOWED_STATUSES, result.to_dict()

    # 1. the in-scope, evidence-backed finding is confirmed by re-observation.
    assert confirmed.validation_status is ValidationStatus.CONFIRMED, confirmed.meta
    assert confirmed.meta.get("last_verified")
    assert confirmed.confidence > 0.7
    assert confirmed.meta["validation_detail"]["status"] == 200

    # 2. evidence-free finding: capped at low and needs manual verification.
    assert no_evidence.severity is Severity.LOW, no_evidence.severity
    assert no_evidence.validation_status is ValidationStatus.NEEDS_MANUAL
    assert any("no evidence" in note for note in no_evidence.meta.get("calibration_notes", []))

    # 3. low-confidence high finding is downgraded one step.
    assert low_confidence.severity is Severity.MEDIUM, low_confidence.severity
    assert "downgraded: low confidence" in low_confidence.meta.get("calibration_notes", [])

    # 4. report card keys exist and are consistent.
    card = result.stats["report_card"]
    for key in (
        "total", "confirmed", "suspected", "needs_manual", "resolved",
        "false_positive", "downgraded", "merged",
    ):
        assert key in card, key
    assert card["confirmed"] >= 1
    assert card["downgraded"] >= 2
    assert card["total"] == len(ctx.graph.findings)

    # 5. the JSON artifact exists and parses.
    assert result.artifacts, "phase 11 must return the summary artifact path"
    artifact = Path(result.artifacts[0])
    assert artifact.exists() and artifact.name == "phase11_validation_summary.json"
    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["report_card"]["confirmed"] == card["confirmed"]
    assert payload["target"] == FIXTURE_URL
    assert any(item["title"] == "Exposed .env configuration file" for item in payload["findings"])


@pytest.mark.asyncio
async def test_phase11_marks_resolved_when_condition_disappears(
    fixture_server, tmp_path, settings, scope, http, monkeypatch
) -> None:
    """Evidence points at a 404 path that the original evidence claimed was 200."""
    ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
    url = FIXTURE_URL + "definitely-not-here"
    stale = HttpResponse(
        url=url,
        status=200,
        headers={"content-type": "text/plain"},
        text="legacy-marker-string-that-no-longer-exists",
        content_type="text/plain",
    )
    finding = _seed_finding(
        ctx,
        title="Exposed backup archive",
        severity=Severity.MEDIUM,
        affected_url=url,
        evidence=[ctx.http_evidence(stale)],
        confidence=0.6,
        category="Backup Disclosure",
    )
    result = await run_phase(Phase11Validation(), ctx)
    assert result.status in ALLOWED_STATUSES
    assert finding.validation_status is ValidationStatus.RESOLVED, finding.meta
    assert finding.meta.get("resolved_observed_at")
    assert result.stats["report_card"]["resolved"] >= 1


@pytest.mark.asyncio
async def test_phase11_merges_duplicate_findings(
    fixture_server, tmp_path, settings, scope, http, monkeypatch
) -> None:
    ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
    url = FIXTURE_URL + ".env"
    await ctx.http.start()
    try:
        resp = await ctx.http.fetch(url, max_bytes=100_000, retries=0)
    finally:
        await ctx.http.close()

    primary = _seed_finding(
        ctx,
        title="Public .env file exposed",
        severity=Severity.LOW,
        affected_url=url,
        evidence=[ctx.http_evidence(resp)],
        confidence=0.8,
    )
    duplicate = _seed_finding(
        ctx,
        title="Exposed public .env file detected",
        severity=Severity.HIGH,
        affected_url=url + "/",
        evidence=[
            ctx.http_evidence(resp, {"extra": "second source"}),
        ],
        confidence=0.65,
        phase=6,
    )
    before = len(ctx.graph.findings)
    result = await run_phase(Phase11Validation(), ctx)

    assert len(ctx.graph.findings) == before - 1
    assert result.stats["report_card"]["merged"] >= 1
    survivor = next(f for f in ctx.graph.findings.values() if f.category == primary.category)
    assert survivor.severity is Severity.HIGH, "the highest severity must win"
    assert survivor.title in {"Public .env file exposed", "Exposed public .env file detected"}
    assert survivor.meta.get("merged_from"), survivor.meta
    # The surviving record is the higher-severity duplicate; the other phase must be recorded.
    assert survivor.phase == 6
    assert any(f["phase"] == 5 for f in survivor.meta["merged_from"])
    assert len(survivor.evidence) >= 2
    assert survivor.meta.get("last_verified")
    _ = duplicate

    # Rebuilt dict must still be keyed by each finding's own fingerprint.
    for key, value in ctx.graph.findings.items():
        assert key == value.fingerprint


@pytest.mark.asyncio
async def test_phase11_with_no_findings_is_partial(
    fixture_server, tmp_path, settings, scope, http, monkeypatch
) -> None:
    ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
    result = await run_phase(Phase11Validation(), ctx)
    assert result.status is PhaseStatus.PARTIALLY_COMPLETED
    assert "no findings" in result.message.lower()
    assert result.artifacts and Path(result.artifacts[0]).exists()


@pytest.mark.asyncio
async def test_phase11_never_confirms_without_observation(
    fixture_server, tmp_path, settings, scope, http, monkeypatch
) -> None:
    """An out-of-scope or unreachable finding must not be CONFIRMED."""
    ctx = build_ctx(tmp_path, settings, scope, http, monkeypatch)
    external = _seed_finding(
        ctx,
        title="Exposed bucket listing",
        severity=Severity.HIGH,
        affected_url="https://not-a-real-bucket-xyz123.s3.amazonaws.com/",
        evidence=[
            EvidenceRecord(
                type="http_exchange",
                request="GET https://not-a-real-bucket-xyz123.s3.amazonaws.com/",
                response="HTTP 200\n\n<ListBucketResult><Key>a</Key>",
                meta={"status": 200, "url": "https://not-a-real-bucket-xyz123.s3.amazonaws.com/"},
            )
        ],
        confidence=0.9,
        category="Cloud Storage Disclosure",
    )
    result = await run_phase(Phase11Validation(), ctx)
    assert result.status in ALLOWED_STATUSES
    assert external.validation_status is not ValidationStatus.CONFIRMED
    assert external.meta.get("validation_note")
