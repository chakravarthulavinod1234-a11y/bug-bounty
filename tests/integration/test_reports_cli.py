"""Integration tests for report generation and the CLI.

These run against a **real** scan of the local fixture application:

* ``tests/fixtures/testapp/app.py`` is started by the session ``fixture_server``
  fixture (port 8899);
* a scan row is created through ``ScanManager`` and executed in-process by the
  real orchestrator with the real phase implementations;
* every report format is generated from that scan's database rows;
* the CLI is exercised through ``subprocess`` with ``NEXUS_DATABASE_URL``
  pointing at the same temporary database.

Phases are written by other engineers concurrently, so the phase set is resolved
defensively: full ``load_phase_classes()`` first, then every individually
importable phase from ``PHASE_SPECS``.  The suite only skips if no phase module
can be imported at all.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "cli.py"
SCAN_TIMEOUT = 300.0

#: Values the fixture app publishes that MUST be masked by the reporting layer.
RAW_SECRETS = (
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "Sup3rS3cretTestPw",
    "FAKE_STRIPE_SECRET_FOR_TESTS",
    "ghp_EXAMPLEfakeTOKEN0000000000000000000000",
    "xoxb-EXAMPLE-FAKE-TOKEN-000000000000",
)


# --------------------------------------------------------------------------- #
# Phase resolution + scan execution
# --------------------------------------------------------------------------- #
def _phase_instances():
    """Instances of every phase that can be imported right now."""
    from scanner.engine.registry import PHASE_SPECS

    try:
        from scanner.engine.registry import load_phase_classes

        classes = load_phase_classes()
        if classes:
            return [cls() for cls in classes], [spec.key for spec in PHASE_SPECS]
    except Exception as exc:  # phases still being written by other engineers
        print(f"[report-cli test] load_phase_classes() unavailable: {type(exc).__name__}: {exc}")

    import importlib

    instances, keys = [], []
    for spec in PHASE_SPECS:
        try:
            module = importlib.import_module(spec.module)
            instances.append(getattr(module, spec.class_name)())
            keys.append(spec.key)
        except Exception as exc:
            print(f"[report-cli test] skipping phase {spec.number} {spec.key}: {exc}")
    return instances, keys


async def _execute_scan(scan_id: str, phases, phase_keys: list[str]) -> None:
    """Run the scan, tolerating a partially-written phase set.

    The normal path is ``ScanManager`` (which builds all eleven phases itself).
    While other engineers are still writing phase modules that bootstrap raises
    ``ModuleNotFoundError``; in that case the orchestrator is driven directly
    with the phase instances that do import, using the same persister.
    """
    import datetime as dt

    from backend.core.scan_manager import scan_manager

    try:
        await scan_manager.start(scan_id)
        await asyncio.wait_for(scan_manager.wait(scan_id), timeout=SCAN_TIMEOUT)
        return
    except (ModuleNotFoundError, ImportError) as exc:
        print(f"[report-cli test] ScanManager cannot load all phases ({exc}); "
              "driving the orchestrator directly")

    from backend.core.orchestrator import ScanOrchestrator
    from backend.database.session import get_session_factory
    from backend.models.models import Scan
    from backend.repositories.persistence import ScanPersister
    from scanner.engine.config import Settings
    from scanner.engine.scope import ScopeManager

    factory = get_session_factory()
    db = factory()
    try:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        scan.status = "running"
        scan.started_at = dt.datetime.now(dt.timezone.utc)
        scan.finished_at = None
        scan.error = None
        scan.progress = 0
        db.commit()

        effective = Settings().apply(scan.config or {})
        orchestrator = ScanOrchestrator(
            scan_id=scan.id,
            target_url=scan.target_url,
            settings=effective,
            options=scan.config or {},
            scope=ScopeManager(scan.target_url, effective, authorized=True),
            persister=ScanPersister(db, scan.id),
            phases=phases,
        )
        await asyncio.wait_for(orchestrator.run(), timeout=SCAN_TIMEOUT)
    finally:
        db.close()


@pytest.fixture(scope="module")
def scanned(fixture_server, tmp_path_factory):
    """Run one real scan of the fixture app and hand back (db_url, scan_id, phase_keys)."""
    from scanner.engine.registry import PHASE_SPECS

    url = fixture_server
    phases, loaded_keys = _phase_instances()
    if not phases:
        pytest.skip("no phase implementation is importable yet; cannot run a real scan")

    db_dir = tmp_path_factory.mktemp("scandb")
    db_url = f"sqlite:///{db_dir / 'scan.db'}"
    os.environ["NEXUS_DATABASE_URL"] = db_url

    from backend.database import session as db_session

    db_session.reset_engine()
    db_session.init_db(db_url)

    from backend.core.scan_manager import scan_manager
    from backend.database.session import get_session_factory

    factory = get_session_factory()
    db = factory()
    try:
        scan = scan_manager.create_scan(
            db,
            url,
            label="Fixture App - report/CLI integration",
            authorization_confirmed=True,
            # Keep the scan small and fast: it is a real scan of a local app.
            config={"max_total_endpoints": 120, "max_urls_per_host": 40, "crawl_depth": 2},
            auto_start=False,
        )
        scan_id = scan.id
    finally:
        db.close()

    async def _run() -> None:
        await _execute_scan(scan_id, phases, loaded_keys)

    try:
        asyncio.run(_run())
    finally:
        try:
            asyncio.run(scan_manager.shutdown())
        except Exception:
            pass

    check = factory()
    try:
        from backend.models.models import Finding, Scan, ScanPhase

        scan = check.get(Scan, scan_id)
        assert scan is not None
        rows = check.query(Finding).filter(Finding.scan_id == scan_id).all()
        phase_rows = check.query(ScanPhase).filter(ScanPhase.scan_id == scan_id).all()
        print(
            f"[report-cli test] scan {scan_id}: status={scan.status} "
            f"findings={len(rows)} phases={len(phase_rows)} "
            f"(loaded phases: {len(loaded_keys)}/{len(PHASE_SPECS)})"
        )
        assert phase_rows, "the orchestrator persisted no phase rows"
        assert scan.status in {"completed", "partial", "failed"}, scan.status
    finally:
        check.close()

    return db_url, scan_id, loaded_keys


@pytest.fixture(scope="module")
def generator(scanned):
    """ReportGenerator bound to a fresh session on the scan's database."""
    db_url, scan_id, _ = scanned
    from backend.database import session as db_session

    os.environ["NEXUS_DATABASE_URL"] = db_url
    db_session.reset_engine()
    db_session.init_db(db_url)

    from backend.database.session import get_session_factory
    from reporting.generators import ReportGenerator

    session = get_session_factory()()
    try:
        yield ReportGenerator(session), scan_id
    finally:
        session.close()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _pdf_text(path: Path) -> str:
    """Extract text (preferred) with a byte-level fallback."""
    try:
        from pypdf import PdfReader

        return "\n".join((page.extract_text() or "") for page in PdfReader(str(path)).pages)
    except Exception:
        return path.read_bytes().decode("latin-1", "replace")


def _pdf_pages(path: Path) -> int:
    try:
        from pypdf import PdfReader

        return len(PdfReader(str(path)).pages)
    except Exception:
        return len(re.findall(rb"/Type\s*/Page[^s]", path.read_bytes()))


def _cli(args: list[str], db_url: str, timeout: float = 180.0) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["NEXUS_DATABASE_URL"] = db_url
    env["NEXUS_LOG_LEVEL"] = "WARNING"
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env.pop("COLUMNS", None)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


# --------------------------------------------------------------------------- #
# Format tests
# --------------------------------------------------------------------------- #
def test_context_has_all_required_sections(generator):
    gen, scan_id = generator
    context = gen.build_context(scan_id)

    required = {
        "meta", "target", "configuration", "timing", "status", "executive_summary",
        "phases", "attack_surface", "subdomains", "hosts", "technologies", "endpoints",
        "sensitive_information", "findings", "severity_legend", "confidence",
        "business_impact", "remediation", "limitations", "final_assessment",
        "dns_records", "api_routes", "javascript", "parameters", "cloud_references",
        "osint_artifacts", "assets", "logs", "reports",
    }
    assert required <= set(context), f"missing context keys: {required - set(context)}"

    # Cover / TOC / all 20 section anchors are template-level; assert the data exists.
    assert context["meta"]["scan_id"] == scan_id
    assert context["target"]["url"]
    assert len(context["phases"]) >= 1
    assert isinstance(context["executive_summary"]["counts"], dict)
    assert set(context["executive_summary"]["counts"]) == {
        "critical", "high", "medium", "low", "informational"
    }
    assert context["final_assessment"]["risk_rating"] in {
        "Critical", "High", "Medium", "Low", "Minimal"
    }
    # Every phase result carries limitations (possibly empty) - section 6/19.
    assert all("limitations" in phase for phase in context["phases"])


def test_json_report(generator):
    gen, scan_id = generator
    report = gen.generate(scan_id, "json")

    path = Path(report.path)
    assert path.exists(), report.path
    assert report.size_bytes > 200
    assert report.format == "json"
    assert report.filename.endswith(".json")
    assert path.stat().st_size > 200

    document = json.loads(path.read_text(encoding="utf-8"))
    for key in ("meta", "target", "config", "phases", "summary", "assets", "endpoints",
                "findings", "limitations", "assessment"):
        assert key in document, f"JSON export missing {key}"
    assert document["meta"]["format_version"] == "1.0"
    assert document["meta"]["scan_id"] == scan_id
    assert isinstance(document["phases"], list) and document["phases"]
    assert isinstance(document["findings"], list) and document["findings"], "scan produced no findings"
    first = document["findings"][0]
    for field in ("title", "severity", "confidence", "evidence", "remediation", "impact"):
        assert field in first
    assert document["endpoints"], "scan discovered no endpoints"
    # Redaction on the JSON payload.
    blob = path.read_text(encoding="utf-8")
    for secret in RAW_SECRETS:
        assert secret not in blob, f"raw secret {secret} leaked into the JSON report"


def test_html_report(generator):
    gen, scan_id = generator
    report = gen.generate(scan_id, "html")
    path = Path(report.path)

    assert path.exists()
    assert report.size_bytes > 2048
    assert report.filename.endswith(".html")
    html = path.read_text(encoding="utf-8")

    assert "Executive Summary" in html
    assert "Final Security Assessment" in html
    assert "Contents" in html
    assert "https://" in html or "http://" in html
    # target url present (possibly HTML-escaped slashes are not escaped by Jinja)
    assert gen.build_context(scan_id)["target"]["url"] in html
    # all 20 numbered sections
    anchors = [
        "executive-summary", "target-information", "scan-configuration", "timing",
        "completion-status", "phase-results", "attack-surface", "subdomains", "hosts",
        "technologies", "endpoints", "sensitive-information", "vulnerabilities", "evidence",
        "severity-legend", "confidence", "business-impact", "remediation", "limitations",
        "final-assessment",
    ]
    for number, anchor in enumerate(anchors, start=1):
        assert f'id="{anchor}"' in html, f"section {number} ({anchor}) missing"
    assert len(anchors) == 20
    # appendix
    assert 'id="appendix"' in html
    # self-contained: the report's own <head> must not pull anything external
    head = html.split("</head>", 1)[0]
    assert "<style>" in head
    assert "<link" not in head, "external stylesheet in <head>"
    assert "cdn." not in head and "googleapis" not in head and "http" not in head
    assert "<details" in html  # collapsible evidence

    for secret in RAW_SECRETS:
        assert secret not in html, f"raw secret {secret} leaked into the HTML report"


def test_pdf_report(generator):
    gen, scan_id = generator
    report = gen.generate(scan_id, "pdf")
    path = Path(report.path)

    assert path.exists()
    assert report.size_bytes > 2048
    assert report.filename.endswith(".pdf")
    raw = path.read_bytes()
    assert raw.startswith(b"%PDF-"), raw[:8]
    assert raw.rstrip().endswith(b"%%EOF"), "PDF is truncated"

    pages = _pdf_pages(path)
    assert pages >= 2, f"expected a multi-page PDF, got {pages} page(s)"

    text = _pdf_text(path)
    assert "Executive Summary" in text
    assert "Security Vulnerabilities" in text or "Vulnerabilities" in text
    assert re.search(r"Page \d+ of \d+", text), "footer page numbers missing"
    for secret in RAW_SECRETS:
        assert secret not in text, f"raw secret {secret} leaked into the PDF report"


def test_csv_bundle(generator):
    gen, scan_id = generator
    report = gen.generate(scan_id, "csv")
    path = Path(report.path)

    assert path.exists()
    assert report.size_bytes > 200
    assert report.format == "csv"
    assert report.filename.endswith(".csv.zip")
    assert zipfile.is_zipfile(path)

    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        expected = {
            "README.txt", "summary.csv", "findings.csv", "evidence.csv", "endpoints.csv",
            "hosts.csv", "subdomains.csv", "technologies.csv", "assets.csv", "dns.csv",
            "phases.csv", "limitations.csv",
        }
        assert expected <= names, f"missing CSV members: {expected - names}"

        findings = list(csv.DictReader(io.StringIO(archive.read("findings.csv").decode("utf-8"))))
        assert findings, "findings.csv is empty"
        assert {"severity", "title", "confidence_pct", "remediation"} <= set(findings[0])
        endpoints = list(
            csv.DictReader(io.StringIO(archive.read("endpoints.csv").decode("utf-8")))
        )
        assert endpoints, "endpoints.csv is empty"
        phases = list(csv.DictReader(io.StringIO(archive.read("phases.csv").decode("utf-8"))))
        assert len(phases) >= 1
        summary = list(csv.DictReader(io.StringIO(archive.read("summary.csv").decode("utf-8"))))
        assert {"section", "metric", "value"} == set(summary[0])

        blob = "\n".join(archive.read(name).decode("utf-8", "replace") for name in names)
        assert "Nexus Security Scanner - CSV report bundle" in blob
        for secret in RAW_SECRETS:
            assert secret not in blob, f"raw secret {secret} leaked into the CSV bundle"


def test_reports_are_persisted_once_per_format(generator):
    gen, scan_id = generator
    from sqlalchemy import select

    from backend.models.models import Report

    rows = list(gen.db.scalars(select(Report).where(Report.scan_id == scan_id)).all())
    persisted = {row.format for row in rows}
    assert {"html", "pdf", "json", "csv"} <= persisted
    for row in rows:
        assert Path(row.path).exists(), row.path
        assert row.size_bytes == Path(row.path).stat().st_size
        assert Path(row.path).parent.name == scan_id


def test_unknown_format_and_scan(generator):
    gen, _ = generator
    with pytest.raises(ValueError):
        gen.generate("does-not-matter", "xlsx")
    with pytest.raises(KeyError):
        gen.generate("00000000-0000-0000-0000-000000000000", "json")
    with pytest.raises(KeyError):
        gen.build_context("00000000-0000-0000-0000-000000000000")


# --------------------------------------------------------------------------- #
# CLI tests
# --------------------------------------------------------------------------- #
def test_cli_version(scanned):
    db_url, _, _ = scanned
    result = _cli(["version"], db_url)
    assert result.returncode == 0, result.stderr
    assert "Nexus Security Scanner" in result.stdout
    assert "v1." in result.stdout


def test_cli_version_json(scanned):
    db_url, _, _ = scanned
    result = _cli(["version", "--json"], db_url)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["application"] == "Nexus Security Scanner"
    assert set(payload["report_formats"]) == {"html", "pdf", "json", "csv"}


def test_cli_tools(scanned):
    db_url, _, _ = scanned
    result = _cli(["tools"], db_url)
    assert result.returncode == 0, result.stderr
    assert "Integration inventory" in result.stdout
    assert "available" in result.stdout or "missing" in result.stdout


def test_cli_tools_json(scanned):
    db_url, _, _ = scanned
    result = _cli(["tools", "--json"], db_url)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["tools"] and payload["total"] >= 1
    assert {"name", "available"} <= set(payload["tools"][0])


def test_cli_scans_json(scanned):
    db_url, scan_id, _ = scanned
    result = _cli(["scans", "--json"], db_url)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    ids = [item["id"] for item in payload["items"]]
    assert scan_id in ids
    assert payload["total"] >= 1


def test_cli_scans_table(scanned):
    db_url, scan_id, _ = scanned
    result = _cli(["scans", "--limit", "5"], db_url)
    assert result.returncode == 0, result.stderr
    assert scan_id[:8] in result.stdout


def test_cli_show(scanned):
    db_url, scan_id, loaded = scanned
    result = _cli(["show", "--scan-id", scan_id], db_url)
    assert result.returncode == 0, result.stderr
    assert scan_id in result.stdout
    assert "phases" in result.stdout.lower()
    assert "attack_surface" in result.stdout or "Attack Surface" in result.stdout


def test_cli_show_json(scanned):
    db_url, scan_id, _ = scanned
    result = _cli(["show", "--scan-id", scan_id, "--json"], db_url)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["id"] == scan_id
    assert payload["phases"]
    assert "severity" in payload["counts"]


def test_cli_findings(scanned):
    db_url, scan_id, _ = scanned
    result = _cli(["findings", "--scan-id", scan_id], db_url)
    assert result.returncode == 0, result.stderr
    assert "finding" in result.stdout.lower()


def test_cli_findings_json_and_severity_filter(scanned):
    db_url, scan_id, _ = scanned
    result = _cli(["findings", "--scan-id", scan_id, "--json"], db_url)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["scan_id"] == scan_id
    assert payload["items"], "expected findings from the fixture scan"
    for secret in RAW_SECRETS:
        assert secret not in result.stdout, f"raw secret {secret} printed by the CLI"

    severity = payload["items"][0]["severity"]
    filtered = _cli(["findings", "--scan-id", scan_id, "--severity", severity, "--json"], db_url)
    assert filtered.returncode == 0, filtered.stderr
    filtered_payload = json.loads(filtered.stdout)
    assert filtered_payload["items"]
    assert all(item["severity"] == severity for item in filtered_payload["items"])


def test_cli_findings_unknown_scan(scanned):
    db_url, _, _ = scanned
    result = _cli(["findings", "--scan-id", "00000000-0000-0000-0000-000000000000"], db_url)
    assert result.returncode == 1


def test_cli_report_json(scanned):
    db_url, scan_id, _ = scanned
    result = _cli(["report", "--scan-id", scan_id, "--format", "json"], db_url)
    assert result.returncode == 0, result.stderr
    assert "report written" in result.stdout
    assert ".json" in result.stdout
    # Terminal-width wrapping can break the path across lines, so resolve the
    # authoritative path via --json and verify the human output names the file.
    machine = _cli(["report", "--scan-id", scan_id, "--format", "json", "--json"], db_url)
    assert machine.returncode == 0, machine.stderr
    payload = json.loads(machine.stdout)
    path = Path(payload["path"])
    assert path.exists() and path.stat().st_size > 200
    json.loads(path.read_text(encoding="utf-8"))
    assert payload["scan_id"] == scan_id
    assert payload["format"] == "json"


def test_cli_report_all_formats(scanned):
    db_url, scan_id, _ = scanned
    for fmt, suffix in (("html", ".html"), ("pdf", ".pdf"), ("csv", ".csv.zip")):
        result = _cli(["report", "--scan-id", scan_id, "--format", fmt, "--json"], db_url)
        assert result.returncode == 0, f"{fmt}: {result.stderr}"
        payload = json.loads(result.stdout)
        assert payload["format"] == fmt
        assert payload["filename"].endswith(suffix)
        assert Path(payload["path"]).exists()
        assert payload["size_bytes"] > 200


def test_cli_report_usage_errors(scanned):
    db_url, scan_id, _ = scanned
    bad_format = _cli(["report", "--scan-id", scan_id, "--format", "docx"], db_url)
    assert bad_format.returncode == 2, bad_format.stderr

    unknown_scan = _cli(["report", "--scan-id", "nope", "--format", "json"], db_url)
    assert unknown_scan.returncode == 1


def test_cli_scan_usage_errors(scanned):
    db_url, _, _ = scanned
    result = _cli(["scan", "--url", "not-a-url", "--no-wait"], db_url)
    assert result.returncode == 2

    result = _cli(["scan", "--url", "http://127.0.0.1:8899", "--config", "broken"], db_url)
    assert result.returncode == 2


def test_cli_init_db(scanned):
    db_url, _, _ = scanned
    result = _cli(["init-db", "--json"], db_url)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert "scans" in payload["tables"] and "reports" in payload["tables"]


def test_cli_scan_end_to_end(fixture_server, tmp_path):
    """A full CLI scan: create, run in-process, print a summary, exit 0."""
    db_url = f"sqlite:///{tmp_path / 'cli-scan.db'}"
    result = _cli(
        ["scan", "--url", fixture_server, "--label", "cli e2e", "--timeout", "300", "--json"],
        db_url,
        timeout=360,
    )
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
    payload = json.loads(result.stdout)
    assert payload["scan_id"]
    assert payload["status"] in {"completed", "partial"}
    assert payload["findings"] >= 1
    assert set(payload["severity_counts"]) == {
        "critical", "high", "medium", "low", "informational"
    }

    shown = _cli(["show", "--scan-id", payload["scan_id"]], db_url)
    assert shown.returncode == 0, shown.stderr
    assert payload["scan_id"] in shown.stdout
