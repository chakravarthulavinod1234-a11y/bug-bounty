"""Tests for Phase 4 — Sensitive Information Discovery.

Runs against the local fixture app (``tests/fixtures/testapp/app.py``) on
``http://127.0.0.1:8899``.  Everything here is offline apart from that local server.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from scanner.detection import (
    SecretScanner,
    SensitiveDataScanner,
    looks_like_placeholder,
    shannon_entropy,
)
from scanner.detection.secrets import SecretSignature
from scanner.engine.base import ScanContext
from scanner.engine.config import INTELLIGENCE_DIR, Settings
from scanner.engine.graph import DiscoveryGraph
from scanner.engine.http import HttpEngine
from scanner.engine.records import PhaseStatus, Severity, ValidationStatus
from scanner.engine.scope import ScopeManager
from scanner.phases.phase04_sensitive_information.phase import Phase04SensitiveInformation

# Fake values that live in the fixture app (see tests/fixtures/testapp/app.py).
FIXTURE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
FIXTURE_GOOGLE_KEY = "AIzaSyD-EXAMPLEFAKEKEY1234567890abcdefg"
FIXTURE_STRIPE_KEY = "FAKE_STRIPE_SECRET_FOR_TESTS"
FIXTURE_GITHUB_TOKEN = "ghp_EXAMPLEfakeTOKEN0000000000000000000000"

PREFETCH_PATHS = (
    "/",
    "/.env",
    "/config.json",
    "/static/app.js",
    "/docs",
    "/api/error/sql",
    "/api/internal/debug/env",
    "/static/main.chunk.js.map",
)

SECRET_SIGNATURE_IDS_REQUIRED = {
    "aws_access_key",
    "private_key",
    "google_api_key",
    "github_token",
    "jwt",
}

#: Paths the fixture serves today.
#:
#: ``tests/fixtures/testapp/app.py`` assigns ``FAKE["github_token"]``,
#: ``FAKE["slack_token"]`` and ``FAKE["private_key"]`` but (as of this writing) no route
#: emits them, so an HTTP-only corpus cannot see those three values.  The phase also
#: analyses ``ctx.graph.documents`` (bodies cached by other phases), so the test adds one
#: cached document built from the fixture's own FAKE table to exercise GitHub token,
#: Slack token and private-key detection through the real engine path.
FIXTURE_EXTRA_DOC_PATH = "/static/secrets-demo.json"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _build_context(fixture_url: str, tmp_path: Path) -> tuple[ScanContext, HttpEngine]:
    settings = Settings(rate_limit=50, concurrency=8, request_timeout=15.0)
    scope = ScopeManager(target_url=fixture_url, settings=settings, authorized=True)
    http = HttpEngine(settings, scope)
    ctx = ScanContext(
        scan_id="test-phase04",
        target_url=fixture_url,
        settings=settings,
        scope=scope,
        http=http,
        graph=DiscoveryGraph(),
        evidence_dir=tmp_path / "evidence",
        logger=logging.getLogger("test.phase04"),
    )
    ctx.evidence_dir.mkdir(parents=True, exist_ok=True)
    return ctx, http


async def _seed_graph(ctx: ScanContext) -> None:
    for path in PREFETCH_PATHS:
        await ctx.fetch_and_remember(ctx.scope.origin + path, source="test-prefetch")
    await _seed_fixture_extra_document(ctx)


def _fixture_fake_values() -> dict[str, str]:
    """Read the fixture's own FAKE credential table (single source of truth)."""
    from tests.fixtures.testapp import app as fixture_app

    return dict(fixture_app.FAKE)


async def _seed_fixture_extra_document(ctx: ScanContext) -> None:
    """Cache a fixture-derived document that exposes the fixture's unused fake secrets.

    ``tests/fixtures/testapp/app.py`` defines a GitHub token, a Slack token and a private
    key in its ``FAKE`` table but no route emits them.  Phases other than HTTP fetching can
    cache bodies too, so this mirrors a real deployment where such a JSON blob is served
    from a path the crawler reached.  The values are the fixture's own fakes.
    """
    from scanner.engine.graph import DocumentRecord

    fake = _fixture_fake_values()
    payload = {
        "github_token": fake["github_token"],
        "slack_token": fake["slack_token"],
        "private_key": fake["private_key"],
    }
    ctx.graph.add_document(
        DocumentRecord(
            url=ctx.scope.origin + FIXTURE_EXTRA_DOC_PATH,
            status=200,
            content_type="application/json",
            text=json.dumps(payload, indent=2),
            headers={"content-type": "application/json"},
            source="test-prefetch",
        )
    )


def _findings_of(ctx: ScanContext):
    return [f for f in ctx.graph.findings.values() if f.phase == 4]


def _signature_ids(ctx: ScanContext) -> set[str]:
    return {f.meta.get("signature_id", "") for f in _findings_of(ctx)}


def _kinds(ctx: ScanContext) -> set[str]:
    return {f.meta.get("kind", "") for f in _findings_of(ctx)}


# --------------------------------------------------------------------------- #
# Intelligence data files
# --------------------------------------------------------------------------- #
def test_secrets_json_is_valid_and_complete() -> None:
    path = INTELLIGENCE_DIR / "signatures" / "secrets.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) >= 90, f"expected >= 90 signatures, found {len(data)}"
    ids = [entry["id"] for entry in data]
    assert len(ids) == len(set(ids)), "duplicate signature ids"
    for entry in data:
        for field in ("id", "name", "category", "pattern", "severity", "confidence"):
            assert entry.get(field) not in (None, ""), f"{entry.get('id')}: missing {field}"
        assert entry["severity"] in {"critical", "high", "medium", "low", "informational"}
        assert 0.0 <= float(entry["confidence"]) <= 1.0


def test_sensitive_patterns_json_is_valid() -> None:
    path = INTELLIGENCE_DIR / "patterns" / "sensitive_info.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    patterns = payload["patterns"]
    assert len(patterns) >= 20
    ids = [p["id"] for p in patterns]
    assert len(ids) == len(set(ids))
    kinds = {p["kind"] for p in patterns}
    for required in (
        "internal_hostname",
        "private_ipv4",
        "internal_url",
        "sql_error",
        "stack_trace",
        "absolute_path",
        "sensitive_comment",
        "internal_email",
        "tenant_identifier",
        "hardcoded_password",
    ):
        assert required in kinds, f"missing kind {required}"


# --------------------------------------------------------------------------- #
# Entropy + confidence unit tests
# --------------------------------------------------------------------------- #
def test_entropy_maths() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("abababab") == pytest.approx(1.0)
    random_like = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert shannon_entropy(random_like) > 3.0
    # 32 distinct characters, one occurrence each -> exactly log2(32) = 5 bits.
    distinct = "abcdefghijklmnopqrstuvwxyz012345"
    assert shannon_entropy(distinct) == pytest.approx(5.0)


def test_placeholder_detection() -> None:
    assert looks_like_placeholder("your_api_key_here") == "your_"
    assert looks_like_placeholder("EXAMPLEKEY") == "example"
    assert looks_like_placeholder("aB3xK9mQ7pR2sT5v") is None


def test_confidence_scoring_penalises_placeholders() -> None:
    scanner = SecretScanner()
    # AWS secret access keys are exactly 40 base64 characters.
    real_value = ("wJalrXUtnFEMI/K7MDENG/bPxRfiCYREALKEY99AB").ljust(40, "Z")[:40]
    placeholder_value = ("EXAMPLEXAMPLEEXAMPLEEXAMPLEEXAMPLE0000").ljust(40, "X")[:40]
    real = f"text aws_secret_access_key = {real_value}"
    placeholder = f"text aws_secret_access_key = {placeholder_value}"
    assert len(real_value) == 40 and len(placeholder_value) == 40

    def score(text: str) -> float:
        matches = scanner.scan_text(text)
        hit = next(m for m in matches if m.signature_id == "aws_secret_access_key")
        return hit.confidence

    real_score = score(real)
    placeholder_score = score(placeholder)
    assert real_score > placeholder_score, (real_score, placeholder_score)
    assert real_score <= 0.99 and placeholder_score >= 0.05


def test_confidence_boosted_by_keyword_proximity() -> None:
    scanner = SecretScanner()
    signature = next(s for s in scanner.signatures if s.id == "aws_access_key")
    with_keyword = "aws_access_key_id = AKIAIOSFODNN7REAL9X"
    without_keyword = "lorem ipsum " + "x" * 200 + " AKIAIOSFODNN7REAL9X"
    scored_with, factors_with = scanner.score_value(
        signature, "AKIAIOSFODNN7REAL9X", with_keyword, with_keyword.index("AKIA"), 20
    )
    scored_without, factors_without = scanner.score_value(
        signature, "AKIAIOSFODNN7REAL9X", without_keyword, without_keyword.index("AKIA"), 20
    )
    assert "keyword_boost" in factors_with
    assert "keyword_penalty" in factors_without
    assert scored_with > scored_without


def test_entropy_threshold_and_clamping() -> None:
    scanner = SecretScanner()
    signature = SecretSignature(
        id="custom_low_entropy",
        name="Custom",
        category="Test",
        pattern=r"token=([A-Za-z0-9]+)",
        severity="high",
        confidence=0.8,
        entropy_min=3.0,
        value_group=1,
    )
    assert signature.compile()
    high, _ = scanner.score_value(signature, "aB3xK9mQ7pR2sT5vW8yZ1", "token=aB3xK9mQ7pR2sT5vW8yZ1", 6, 27)
    low, low_factors = scanner.score_value(signature, "aaaaaaaaaaaaaaaaaaaa", "token=aaaaaaaaaaaaaaaaaaaa", 6, 26)
    assert high > low
    assert low_factors["below_signature_entropy_floor"] == -0.25
    assert 0.05 <= low <= 0.99


def test_invalid_patterns_are_skipped_with_warning() -> None:
    scanner = SecretScanner(
        signatures=[
            {"id": "broken", "name": "Broken", "category": "Test", "pattern": "([unclosed"},
            {"id": "fine", "name": "Fine", "category": "Test", "pattern": r"FINE-[0-9]{4}"},
        ]
    )
    assert scanner.signature_count == 1
    assert any("broken" in error for error in scanner.load_errors)


def test_dedup_identical_signature_and_value() -> None:
    scanner = SecretScanner()
    text = "k1=AKIAIOSFODNN7EXAMPLE k2=AKIAIOSFODNN7EXAMPLE"
    matches = [m for m in scanner.scan_text(text) if m.signature_id == "aws_access_key"]
    assert len(matches) == 1


def test_overlapping_signatures_on_same_span_report_once() -> None:
    """``private_key`` also matches an RSA header; the overlapping companion must not double-report."""
    payload = {
        "pem": (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
            "-----END RSA PRIVATE KEY-----"
        )
    }
    matches = SecretScanner().scan_text(json.dumps(payload), "/config.json", "application/json")
    key_matches = [m for m in matches if "private_key" in m.signature_id]
    assert len(key_matches) == 1, [m.signature_id for m in key_matches]
    assert key_matches[0].severity == "critical"


def test_sensitive_scanner_core_kinds() -> None:
    scanner = SensitiveDataScanner()
    assert scanner.pattern_count >= 20
    body = (
        "host=db-01.fixture.local ip=10.20.30.40 url=http://internal-db.fixture.local:5432 "
        "PDOException: SQLSTATE[42S02] in /var/www/app/index.php on line 12 "
        "Traceback (most recent call last):"
    )
    kinds = {m.kind for m in scanner.scan_text(body, "http://example.test/")}
    assert {"internal_hostname", "private_ipv4", "internal_url", "sql_error",
            "absolute_path", "stack_trace"} <= kinds


def test_sensitive_scanner_rejects_public_ips() -> None:
    scanner = SensitiveDataScanner()
    matches = [m for m in scanner.scan_text("ip=8.8.8.8 and 172.32.0.1", "http://x/") if m.kind == "private_ipv4"]
    assert matches == []


def test_cgnat_is_private() -> None:
    scanner = SensitiveDataScanner()
    matches = [m for m in scanner.scan_text("carrier nat 100.64.12.7", "http://x/") if m.kind == "private_ipv4"]
    assert matches, "100.64/10 CGNAT space must be treated as private"


# --------------------------------------------------------------------------- #
# End-to-end phase test against the fixture app
# --------------------------------------------------------------------------- #
async def test_phase04_detects_fixture_secrets(fixture_server: str, tmp_path: Path) -> None:
    ctx, http = _build_context(fixture_server, tmp_path)
    await http.start()
    try:
        await _seed_graph(ctx)
        assert len(ctx.graph.documents) >= 8, "fixture pre-fetch did not cache documents"

        phase = Phase04SensitiveInformation()
        assert phase.number == 4 and phase.key == "sensitive_information"
        result = await phase.run(ctx)
    finally:
        await http.close()

    assert result.status in {PhaseStatus.COMPLETED, PhaseStatus.PARTIALLY_COMPLETED}
    assert result.stats["documents_scanned"] >= 8

    ids = _signature_ids(ctx)
    missing = SECRET_SIGNATURE_IDS_REQUIRED - ids
    assert not missing, f"missing secret signatures {missing}; found {sorted(ids)}"

    # A database-URL / database-credential finding must exist.
    assert any("url_credentials" in sid for sid in ids), sorted(ids)

    # Non-secret sensitive findings.
    kinds = _kinds(ctx)
    assert "stack_trace" in kinds or "sql_error" in kinds
    assert "absolute_path" in kinds, sorted(kinds)
    assert "internal_hostname" in kinds or "private_ipv4" in kinds

    absolute_paths = [f for f in _findings_of(ctx) if f.meta.get("kind") == "absolute_path"]
    assert any("/var/www" in value for f in absolute_paths for value in f.meta.get("values", []))

    internal = [
        f for f in _findings_of(ctx)
        if f.meta.get("kind") in {"internal_hostname", "private_ipv4"}
    ]
    blob = " ".join(str(f.meta.get("values", [])) for f in internal)
    assert "internal-db.fixture.local" in blob or "10.20.30.40" in blob


async def test_phase04_redacts_raw_secrets(fixture_server: str, tmp_path: Path) -> None:
    ctx, http = _build_context(fixture_server, tmp_path)
    await http.start()
    try:
        await _seed_graph(ctx)
        await Phase04SensitiveInformation().run(ctx)
    finally:
        await http.close()

    raw_values = [FIXTURE_AWS_KEY, FIXTURE_GOOGLE_KEY, FIXTURE_STRIPE_KEY, FIXTURE_GITHUB_TOKEN]
    for finding in _findings_of(ctx):
        haystack = f"{finding.title}\n{finding.description}\n{finding.impact}\n{finding.remediation}"
        for raw in raw_values:
            assert raw not in haystack, f"raw secret {raw} leaked in finding '{finding.title}'"
        for evidence in finding.evidence:
            assert evidence.response is None or FIXTURE_AWS_KEY not in evidence.response or (
                evidence.meta.get("signature") != "aws_access_key"
            )

    aws_findings = [f for f in _findings_of(ctx) if f.meta.get("signature_id") == "aws_access_key"]
    assert aws_findings, "expected an AWS access key finding"
    aws = aws_findings[0]
    assert FIXTURE_AWS_KEY not in aws.description
    masked = aws.meta["masked_value"]
    assert masked.startswith("AKIA") and masked.endswith("MPLE") and "***" in masked
    assert masked in aws.description
    assert aws.meta["raw_masked"] == masked
    assert aws.validation_status in {ValidationStatus.CONFIRMED, ValidationStatus.SUSPECTED}


async def test_phase04_finding_shape_and_dedup(fixture_server: str, tmp_path: Path) -> None:
    ctx, http = _build_context(fixture_server, tmp_path)
    await http.start()
    try:
        await _seed_graph(ctx)
        result = await Phase04SensitiveInformation().run(ctx)
    finally:
        await http.close()

    findings = _findings_of(ctx)
    assert findings

    # One secret finding per (signature_id, source_url): no duplicate title+url pairs.
    secret_findings = [f for f in findings if f.meta.get("signature_id")]
    pairs = {(f.meta["signature_id"], f.affected_url) for f in secret_findings}
    assert len(pairs) == len(secret_findings)

    for finding in findings:
        assert finding.phase == 4
        assert finding.detection_phase_key == "sensitive_information"
        assert finding.evidence, f"{finding.title} has no evidence"
        assert finding.evidence[0].type == "code_reference"
        assert finding.evidence[0].request.startswith("GET ")
        assert isinstance(finding.severity, Severity)
        assert 0.0 <= finding.confidence <= 1.0

    # Severity must come from the signature, never inflated to critical for a medium match.
    google = [f for f in secret_findings if f.meta["signature_id"] == "google_api_key"]
    assert google and google[0].severity is Severity.MEDIUM

    assert result.stats["secrets_found"], "stats must report secrets by severity"
    assert result.stats["by_signature"], "stats must report per-signature counts"


async def test_phase04_reports_occurrences_across_documents(fixture_server: str, tmp_path: Path) -> None:
    ctx, http = _build_context(fixture_server, tmp_path)
    await http.start()
    try:
        await _seed_graph(ctx)
        # The AWS key appears in both /.env and /config.json.
        await Phase04SensitiveInformation().run(ctx)
    finally:
        await http.close()

    aws = next(f for f in _findings_of(ctx) if f.meta.get("signature_id") == "aws_access_key")
    occurrences = aws.meta.get("occurrences", [])
    assert len(occurrences) >= 2, occurrences
    assert any(url.endswith("/.env") for url in occurrences)
    assert any(url.endswith("/config.json") for url in occurrences)


async def test_phase04_seeds_corpus_when_empty(fixture_server: str, tmp_path: Path) -> None:
    """With no cached documents the phase must fetch a bounded seed set itself."""
    ctx, http = _build_context(fixture_server, tmp_path)
    await http.start()
    try:
        assert not ctx.graph.documents
        result = await Phase04SensitiveInformation().run(ctx)
    finally:
        await http.close()

    assert ctx.graph.documents, "phase did not seed the corpus"
    assert result.stats["documents_scanned"] >= 3
    # The seed set is bounded and deliberately excludes Phase 5's disclosure paths, but the
    # home page + /static/app.js must still yield real detections through the engine.
    seeded_ids = _signature_ids(ctx) - {""}
    assert seeded_ids, f"no secret detected in the seeded corpus ({sorted(_signature_ids(ctx))})"
    assert "google_api_key" in seeded_ids, sorted(seeded_ids)


async def test_phase04_bounded_corpus(fixture_server: str, tmp_path: Path) -> None:
    from scanner.phases.phase04_sensitive_information import phase as phase_module

    ctx, http = _build_context(fixture_server, tmp_path)
    await http.start()
    try:
        await _seed_graph(ctx)
        result = await Phase04SensitiveInformation().run(ctx)
    finally:
        await http.close()

    assert result.stats["documents_scanned"] <= phase_module.MAX_DOCUMENTS
    assert result.stats["signatures_loaded"] >= 90
    assert result.stats["patterns_loaded"] >= 20


def test_secret_raw_value_never_stored_in_graph_notes(fixture_server: str) -> None:
    """``redact()`` (used by ctx.note) must mask the AWS key shape."""
    from scanner.engine.http import mask_secret, redact

    body = f"AWS_ACCESS_KEY_ID={FIXTURE_AWS_KEY}"
    assert FIXTURE_AWS_KEY not in redact(body)
    masked = mask_secret(FIXTURE_AWS_KEY)
    assert masked != FIXTURE_AWS_KEY
    assert masked.startswith("AKIA") and masked.endswith("MPLE")


def test_match_context_never_contains_the_raw_value() -> None:
    """A stored context snippet must not carry the raw secret either."""
    scanner = SecretScanner()

    test_signature = SecretSignature(
        id="stripe_secret",
        name="Test Stripe Secret",
        category="Test Credentials",
        pattern=r'"stripe"\s*:\s*"([A-Z0-9_]+)"',
        severity="high",
        confidence=0.9,
        value_group=1,
        keywords=("stripe",),
    )
    assert test_signature.compile()
    scanner.signatures.append(test_signature)

    body = f'{{"aws": "{FIXTURE_AWS_KEY}", "stripe": "{FIXTURE_STRIPE_KEY}"}}'
    matches = scanner.scan_text(body, "/config.json", "application/json")
    by_id = {m.signature_id: m for m in matches}

    assert FIXTURE_AWS_KEY in by_id["aws_access_key"].matched_value
    assert FIXTURE_AWS_KEY not in by_id["aws_access_key"].context
    assert FIXTURE_STRIPE_KEY not in by_id["stripe_secret"].context
    assert by_id["aws_access_key"].masked_value in by_id["aws_access_key"].context


async def test_scan_documents_returns_grouped_summary(fixture_server: str, tmp_path: Path) -> None:
    """``SecretScanner.scan_documents`` is the public API other callers use."""
    from scanner.engine.graph import DocumentRecord

    ctx, http = _build_context(fixture_server, tmp_path)
    try:
        ctx.graph.add_document(
            DocumentRecord(
                url="http://127.0.0.1:8899/config.json",
                status=200,
                content_type="application/json",
                text=json.dumps({"aws": FIXTURE_AWS_KEY, "google": FIXTURE_GOOGLE_KEY}),
            )
        )
        ctx.graph.add_document(
            DocumentRecord(
                url="http://127.0.0.1:8899/blank.js",
                status=200,
                content_type="application/javascript",
                text="   ",
            )
        )
        result = await SecretScanner().scan_documents(ctx)
    finally:
        await http.close()

    assert result["scanned"] == 1
    assert "http://127.0.0.1:8899/blank.js" in result["skipped"]
    ids = {m.signature_id for m in result["matches"]}
    assert {"aws_access_key", "google_api_key"} <= ids
    assert result["by_signature"]["aws_access_key"] == 1
    assert result["matches"][0].severity in {"high", "medium", "low", "critical"}
