"""Quick smoke harness for the report generators.

Builds a synthetic *but realistic* scan in a temp SQLite DB (with the fixture
app's fake secrets in the evidence) and renders all four formats.  This exists so
the reporting layer can be iterated on before the eleven phases are finished; the
integration test uses a real scan.

    python3 -m reporting.scripts.smoke
"""

from __future__ import annotations

import datetime as dt
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def build_demo(scan_id: str = "11111111-2222-3333-4444-555555555555") -> None:
    import os

    tmp = Path(tempfile.mkdtemp(prefix="nexus-smoke-"))
    os.environ["NEXUS_DATABASE_URL"] = f"sqlite:///{tmp / 'smoke.db'}"
    from backend.database import session as db_session

    db_session.reset_engine()
    db_session.init_db()

    from backend.database.session import get_session_factory
    from backend.models.models import (
        ApiRoute, Asset, DnsRecordModel, Endpoint, Evidence, Finding, Host, JsFile,
        Parameter, Scan, ScanPhase, Subdomain, Technology,
    )

    db = get_session_factory()()
    now = dt.datetime.now(dt.timezone.utc)
    scan = Scan(
        id=scan_id,
        target_url="http://127.0.0.1:8899",
        root_domain="127.0.0.1",
        label="Fixture App",
        status="partial",
        authorization_confirmed=True,
        config={"crawl_depth": 2},
        scope={
            "target": "http://127.0.0.1:8899",
            "root_host": "127.0.0.1",
            "root_domain": "127.0.0.1",
            "approved_hosts": ["127.0.0.1"],
            "third_party_hosts": ["o0.ingest.sentry.io"],
            "rejected_hosts": [],
            "scope_rules": {"crawl_depth": 2, "rate_limit_per_second": 8},
            "safety": ["Non-destructive GET/HEAD requests only"],
        },
        summary={"hosts": 2, "endpoints": 34, "findings": 6, "requests": 121},
        progress=100,
        created_at=now - dt.timedelta(minutes=3),
        started_at=now - dt.timedelta(minutes=2, seconds=40),
        finished_at=now - dt.timedelta(seconds=20),
        duration_seconds=140.0,
    )
    db.add(scan)
    db.flush()

    for number, key, name, status in [
        (1, "attack_surface", "Attack Surface Enumeration", "completed"),
        (2, "endpoint_discovery", "Endpoint Discovery", "completed"),
        (3, "javascript_analysis", "Deep JavaScript Analysis", "completed"),
        (4, "sensitive_information", "Sensitive Information Discovery", "completed"),
        (5, "disclosure_locations", "Common Disclosure Locations", "completed"),
        (6, "error_disclosure", "Error-Based Information Disclosure", "completed"),
        (7, "auth_disclosure", "Authentication & Authorization Disclosure", "completed"),
        (8, "header_disclosure", "HTTP Header & Metadata Disclosure", "completed"),
        (9, "cloud_storage", "Cloud & Storage Disclosure", "partially_completed"),
        (10, "osint", "GitHub & OSINT Disclosure", "skipped"),
        (11, "validation", "Validation & Reporting", "completed"),
    ]:
        db.add(
            ScanPhase(
                scan_id=scan_id, number=number, key=key, name=name, status=status,
                message=f"{name} finished ({status})",
                stats={"urls_seen": 12 + number, "new_assets": number},
                limitations=["subfinder not installed"] if number == 1 else (
                    ["GitHub token not configured"] if number == 10 else []
                ),
                requests_made=8 + number, findings_count=1 if number in {4, 8} else 0,
                started_at=scan.started_at, finished_at=scan.finished_at, duration_seconds=9.5,
            )
        )

    hosts = [
        ("127.0.0.1", "127.0.0.1", 8899, 200, "Nexus Fixture App - Public Portal",
         "nginx/1.18.0 (Ubuntu)", ["nginx 1.18.0", "PHP 7.4.3", "FixtureCMS 2.4.1",
                                   "Bootstrap 5.3.0", "jQuery 3.7.1"]),
        ("admin.fixture.local", "10.20.30.40", 443, 302, "Admin Console",
         "Apache/2.4.41 (Ubuntu)", ["Apache 2.4.41"]),
    ]
    for hostname, ip, port, status, title, server, techs in hosts:
        db.add(Host(scan_id=scan_id, hostname=hostname, ip=ip, port=port, scheme="http",
                    url=f"http://{hostname}:{port}" if port != 443 else f"https://{hostname}",
                    status_code=status, title=title, server=server, technologies=techs,
                    source="phase1", in_scope=True))

    for name, resolved, ips in [
        ("www.fixture.local", True, ["10.20.30.10"]),
        ("admin.fixture.local", True, ["10.20.30.40"]),
        ("staging.fixture.local", False, []),
    ]:
        db.add(Subdomain(scan_id=scan_id, name=name, source="crtsh", resolved=resolved,
                         ips=ips, in_scope=True))

    db.add(DnsRecordModel(scan_id=scan_id, name="fixture.local", rtype="A",
                          value="10.20.30.10", ttl=300, source="dnsx"))
    db.add(DnsRecordModel(scan_id=scan_id, name="fixture.local", rtype="MX",
                          value="10 mail.fixture.local", ttl=3600, source="dnsx"))

    for name, category, version, hostname in [
        ("nginx", "web server", "1.18.0", "127.0.0.1"),
        ("PHP", "language", "7.4.3", "127.0.0.1"),
        ("FixtureCMS", "cms", "2.4.1", "127.0.0.1"),
        ("Bootstrap", "css", "5.3.0", "127.0.0.1"),
        ("jQuery", "javascript", "3.7.1", "127.0.0.1"),
        ("Apache", "web server", "2.4.41", "admin.fixture.local"),
    ]:
        db.add(Technology(scan_id=scan_id, name=name, category=category, version=version,
                          hostname=hostname, confidence=0.8, source="fingerprint"))

    for path, method, status, ctype, params in [
        ("/", "GET", 200, "text/html", []),
        ("/api/products", "GET", 200, "application/json", ["limit", "sort"]),
        ("/api/search", "GET", 200, "application/json", ["q", "category"]),
        ("/.env", "GET", 200, "text/plain", []),
        ("/openapi.json", "GET", 200, "application/json", []),
        ("/graphql", "POST", 200, "application/json", ["query"]),
    ]:
        db.add(Endpoint(scan_id=scan_id, url=f"http://127.0.0.1:8899{path}", url_hash=path,
                        method=method, path=path, status_code=status, content_type=ctype,
                        params=params, source="phase2", requires_auth=False))

    db.add(JsFile(scan_id=scan_id, url="http://127.0.0.1:8899/static/app.js", url_hash="js1",
                  size=2048, sha256="a" * 64, source="phase3"))
    db.add(ApiRoute(scan_id=scan_id, url="/api/v1/users/{id}", method="GET", kind="rest",
                    source="phase3"))
    for name, location, url in [
        ("limit", "query", "http://127.0.0.1:8899/api/products"),
        ("q", "query", "http://127.0.0.1:8899/api/search"),
        ("query", "body", "http://127.0.0.1:8899/graphql"),
    ]:
        db.add(Parameter(scan_id=scan_id, name=name, location=location, endpoint_url=url,
                         sample="10", source="phase2"))

    for kind, value, source in [
        ("admin_panel", "http://127.0.0.1:8899/admin/", "phase1"),
        ("cloud_reference", "https://fixture-assets.s3.amazonaws.com", "phase9"),
        ("storage_bucket", "fixture-public", "phase9"),
        ("osint_artifact", "github.com/fixture-org/fixture-app", "phase10"),
        ("documentation", "http://127.0.0.1:8899/docs", "phase1"),
    ]:
        db.add(Asset(scan_id=scan_id, kind=kind, value=value, source=source,
                     url=value if value.startswith("http") else None))

    findings = [
        {
            "title": "AWS access key exposed in .env",
            "category": "sensitive_information",
            "severity": "critical",
            "confidence": 0.93,
            "description": "The public /.env endpoint returns AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE.",
            "affected_url": "http://127.0.0.1:8899/.env",
            "impact": "Anyone can use the key to reach the AWS account behind this application.",
            "remediation": "Remove /.env from the document root and rotate the key.",
            "cwe": ["CWE-538"],
            "meta": {"secret_value": "AKIAIOSFODNN7EXAMPLE", "secret_type": "aws_access_key"},
            "evidence": [(
                "GET /.env", "HTTP/1.1 200 OK\nServer: nginx/1.18.0\n\n"
                "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nDATABASE_URL=postgres://fixture_user:Sup3rS3cretTestPw!@internal-db.fixture.local:5432/fixture")],
        },
        {
            "title": "Database password disclosed in configuration file",
            "category": "sensitive_information",
            "severity": "high",
            "confidence": 0.88,
            "description": "config.json returns the production database password.",
            "affected_url": "http://127.0.0.1:8899/config.json",
            "impact": "Direct database access from the internet-facing network segment.",
            "remediation": "Serve configuration without credentials; rotate the password.",
            "cwe": ["CWE-200"],
            "meta": {"secret_value": "Sup3rS3cretTestPw!", "secret_type": "password"},
            "evidence": [("GET /config.json", '{"database": {"password": "Sup3rS3cretTestPw!"}}')],
        },
        {
            "title": "Verbose SQL error exposes ORM path",
            "category": "information_disclosure",
            "severity": "medium",
            "confidence": 0.74,
            "description": "A 500 response includes a PDOException with table and file paths.",
            "affected_url": "http://127.0.0.1:8899/api/error/sql",
            "impact": "Reveals schema and deployment layout to an attacker.",
            "remediation": "Disable detailed error output in production.",
            "cwe": ["CWE-209"],
            "evidence": [("GET /api/error/sql", "PDOException ... /var/www/fixture/app/Models/Order.php on line 88")],
        },
        {
            "title": "Server version disclosed in response headers",
            "category": "headers",
            "severity": "low",
            "confidence": 0.97,
            "description": "Server and X-Powered-By headers reveal nginx 1.18.0 and PHP 7.4.3.",
            "affected_url": "http://127.0.0.1:8899/",
            "impact": "Version disclosure assists targeted exploitation of known CVEs.",
            "remediation": "Suppress version tokens (server_tokens off; expose_php off).",
            "cwe": ["CWE-200"],
            "evidence": [("GET /", "Server: nginx/1.18.0 (Ubuntu)\nX-Powered-By: PHP/7.4.3")],
        },
        {
            "title": "Permissive CORS policy on API",
            "category": "headers",
            "severity": "medium",
            "confidence": 0.81,
            "description": "Access-Control-Allow-Origin: * combined with credentials.",
            "affected_url": "http://127.0.0.1:8899/api/products",
            "impact": "Cross-origin reads of authenticated API data.",
            "remediation": "Echo an allowlisted origin instead of * when credentials are allowed.",
            "cwe": ["CWE-942"],
            "evidence": [("GET /api/products", "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true")],
        },
        {
            "title": "JWT stored in localStorage",
            "category": "auth",
            "severity": "low",
            "confidence": 0.66,
            "description": "app.js persists a bearer JWT in localStorage.",
            "affected_url": "http://127.0.0.1:8899/static/app.js",
            "impact": "Any XSS becomes full token theft.",
            "remediation": "Move session tokens to HttpOnly cookies.",
            "cwe": ["CWE-922"],
            "evidence": [('localStorage.setItem("fixture.token", "eyJhbGciOiJIUzI1NiJ9...")', "")],
        },
    ]
    for item in findings:
        finding = Finding(
            scan_id=scan_id, fingerprint=item["title"][:24], title=item["title"],
            category=item["category"], severity=item["severity"], confidence=item["confidence"],
            description=item["description"], affected_url=item["affected_url"],
            affected_asset=item["affected_url"], phase=4, phase_key="sensitive_information",
            detection_method="signature:env-assignment", impact=item["impact"],
            attack_scenario="An unauthenticated attacker collects the value from the public file.",
            remediation=item["remediation"], validation_status="suspected",
            cvss_score=9.1 if item["severity"] == "critical" else None,
            cwe=item["cwe"], cve=[], tags=["external"], meta=item.get("meta", {}),
            first_discovered_at=now,
        )
        db.add(finding)
        db.flush()
        for request, response in item["evidence"]:
            db.add(Evidence(finding_id=finding.id, type="http_exchange", request=request,
                            response=response, meta={"status": 200}))

    db.commit()
    db.close()
    print(f"demo db: {tmp / 'smoke.db'}")

    from backend.database.session import reset_engine

    reset_engine()
    import os as _os

    _os.environ["NEXUS_DATABASE_URL"] = f"sqlite:///{tmp / 'smoke.db'}"
    reset_engine()
    db_session.init_db()

    from reporting.generators import ReportGenerator

    session = get_session_factory()()
    try:
        gen = ReportGenerator(session)
        for fmt in ("html", "pdf", "json", "csv"):
            report = gen.generate(scan_id, fmt)
            print(f"{fmt:5s} {report.size_bytes:>9,d} bytes  {report.path}")
    finally:
        session.close()


if __name__ == "__main__":
    build_demo()
