"""Integration tests for the Nexus HTTP API (CONTRACTS section 6).

Strategy
--------
* Every test runs against an isolated SQLite database (``temp_db`` fixture) and the
  real application object built by ``create_app()`` through ``TestClient``, so the
  lifespan, middleware, routers and error handlers are all exercised for real.
* The CRUD / WebSocket / settings / tools / report paths always run: they do not
  depend on the scanner phases.
* The full end-to-end scan test needs all eleven phase modules importable. When a
  phase is missing (concurrent development) that single test is skipped with an
  explicit reason instead of failing the suite.
"""

from __future__ import annotations

import importlib
import time
from typing import Any, Iterator

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app

#: Settings sent with the end-to-end scan so it stays fast and polite.
SCAN_CONFIG: dict[str, Any] = {
    "request_timeout": 6,
    "concurrency": 6,
    "rate_limit": 20,
    "enable_subdomain_enum": False,
    "crawl_depth": 2,
    "max_urls_per_host": 30,
    "max_total_endpoints": 200,
    "enable_osint": False,
}

TERMINAL_STATUSES = {"completed", "partial", "failed", "cancelled"}
SCAN_TIMEOUT_SECONDS = 180
KV_PHASES_TOTAL = 11
#: Upper bound on frames read from a WebSocket in one test (avoids a hung read).
WS_MAX_FRAMES = 200


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #
def _phases_importable() -> bool:
    """True when every phase module the orchestrator loads can be imported."""
    try:
        from scanner.engine.registry import load_phase_classes

        load_phase_classes()
    except Exception:  # noqa: BLE001 - any import problem means "not ready yet"
        return False
    return True


PHASES_READY = _phases_importable()
requires_phases = pytest.mark.skipif(
    not PHASES_READY,
    reason="scanner phases are not all importable yet (concurrent development)",
)


@pytest.fixture()
def app(temp_db, restore_settings):
    """Application bound to the isolated test database."""
    return create_app()


@pytest.fixture()
def client(app) -> Iterator[TestClient]:
    """TestClient with lifespan (DB init + settings load) executed."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def restore_settings() -> Iterator[None]:
    """Restore the process-wide settings singleton after a mutating test."""
    from scanner.engine.config import settings

    snapshot = {name: getattr(settings, name) for name in settings.to_dict(redact=False)}
    try:
        yield
    finally:
        for name, value in snapshot.items():
            setattr(settings, name, value)


def _create_scan(client: TestClient, url: str, **overrides: Any) -> dict[str, Any]:
    body = {
        "target_url": url,
        "label": "integration test",
        "authorization_confirmed": True,
        "auto_start": False,
        **overrides,
    }
    response = client.post("/api/scans", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _wait_for_terminal(client: TestClient, scan_id: str, timeout: float) -> dict[str, Any]:
    """Poll ``/progress`` until the scan settles; return the final payload."""
    deadline = time.time() + timeout
    last: dict[str, Any] = {}
    while time.time() < deadline:
        response = client.get(f"/api/scans/{scan_id}/progress")
        assert response.status_code == 200, response.text
        last = response.json()
        if last["status"] in TERMINAL_STATUSES:
            return last
        time.sleep(0.5)
    pytest.fail(
        f"scan {scan_id} did not settle within {timeout}s "
        f"(status={last.get('status')}, progress={last.get('progress')}, "
        f"phases={[p.get('status') for p in last.get('phases', [])]})"
    )


# --------------------------------------------------------------------------- #
# Health and metadata
# --------------------------------------------------------------------------- #
def test_health_pings_database(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body == {"status": "ok", "version": "1.0.0", "database": "ok"}
    # Request-id + timing middleware must be active.
    assert response.headers.get("x-request-id")
    assert float(response.headers["x-process-time-ms"]) >= 0


def test_request_id_is_echoed(client: TestClient) -> None:
    response = client.get("/api/health", headers={"X-Request-ID": "test-correlation-id"})
    assert response.headers.get("x-request-id") == "test-correlation-id"


def test_openapi_metadata(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert spec["info"]["title"] == "Nexus Security Scanner API"
    assert spec["info"]["version"] == "1.0.0"
    paths = spec["paths"]
    for expected in (
        "/api/health",
        "/api/phases",
        "/api/scans",
        "/api/scans/{scan_id}",
        "/api/scans/{scan_id}/start",
        "/api/scans/{scan_id}/stop",
        "/api/scans/{scan_id}/progress",
        "/api/scans/{scan_id}/assets",
        "/api/scans/{scan_id}/endpoints",
        "/api/scans/{scan_id}/javascript",
        "/api/scans/{scan_id}/findings",
        "/api/scans/{scan_id}/logs",
        "/api/scans/{scan_id}/reports",
        "/api/scans/{scan_id}/reports/{report_id}/download",
        "/api/scans/{scan_id}/export/{format}",
        "/api/scans/{scan_id}/scope",
        "/api/scans/{scan_id}/scope/approve",
        "/api/findings",
        "/api/dashboard/stats",
        "/api/settings",
        "/api/tools",
        "/api/tools/refresh",
    ):
        assert expected in paths, f"missing contract path {expected}"


def test_phase_list(client: TestClient) -> None:
    response = client.get("/api/phases")
    assert response.status_code == 200
    phases = response.json()["phases"]
    assert len(phases) == KV_PHASES_TOTAL
    assert [phase["number"] for phase in phases] == list(range(1, KV_PHASES_TOTAL + 1))
    first = phases[0]
    assert set(first) == {"number", "key", "name", "description"}
    assert first["key"] == "attack_surface"


# --------------------------------------------------------------------------- #
# Scan creation validation
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "bad_url",
    [
        "not-a-url",
        "ftp://example.com/",
        "http://",
        "http://exa mple.com/",
        "javascript:alert(1)",
    ],
)
def test_create_scan_rejects_bad_url(client: TestClient, bad_url: str) -> None:
    response = client.post(
        "/api/scans",
        json={"target_url": bad_url, "authorization_confirmed": True, "auto_start": False},
    )
    assert response.status_code == 422, response.text
    assert "detail" in response.json()


def test_create_scan_requires_authorization(client: TestClient) -> None:
    missing = client.post(
        "/api/scans",
        json={"target_url": "http://127.0.0.1:8899/", "auto_start": False},
    )
    assert missing.status_code == 422, missing.text
    assert "authorization" in missing.json()["detail"].lower()

    false_value = client.post(
        "/api/scans",
        json={
            "target_url": "http://127.0.0.1:8899/",
            "authorization_confirmed": False,
            "auto_start": False,
        },
    )
    assert false_value.status_code == 422, false_value.text


def test_create_scan_rejects_unresolvable_host(client: TestClient) -> None:
    response = client.post(
        "/api/scans",
        json={
            "target_url": "http://nexus-does-not-exist.invalid/",
            "authorization_confirmed": True,
            "auto_start": False,
        },
    )
    assert response.status_code == 422, response.text
    assert "resolve" in response.json()["detail"]


# --------------------------------------------------------------------------- #
# CRUD
# --------------------------------------------------------------------------- #
def test_create_get_list_and_delete_scan(client: TestClient) -> None:
    created = _create_scan(client, "http://127.0.0.1:8899/")
    scan_id = created["id"]

    assert created["status"] == "pending"
    assert created["authorization_confirmed"] is True
    assert len(created["phases"]) == KV_PHASES_TOTAL
    assert all(phase["status"] == "pending" for phase in created["phases"])
    assert created["scope"]["root_host"] == "127.0.0.1"

    detail = client.get(f"/api/scans/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == scan_id
    assert len(detail.json()["phases"]) == KV_PHASES_TOTAL

    listing = client.get("/api/scans")
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1
    assert body["limit"] == 50 and body["offset"] == 0
    assert [item["id"] for item in body["items"]] == [scan_id]

    search = client.get("/api/scans", params={"search": "integration test"})
    assert search.json()["total"] == 1
    other = client.get("/api/scans", params={"search": "no-such-label"})
    assert other.json()["total"] == 0
    filtered = client.get("/api/scans", params={"status": "pending"})
    assert filtered.json()["total"] == 1
    bad_status = client.get("/api/scans", params={"status": "nonsense"})
    assert bad_status.status_code == 400

    # Sub-resources are empty but must answer with the contract shape.
    assets = client.get(f"/api/scans/{scan_id}/assets").json()
    assert set(assets) == {"items", "hosts", "subdomains", "technologies", "dns", "total"}
    assert assets["total"] == 0
    endpoints = client.get(f"/api/scans/{scan_id}/endpoints").json()
    assert endpoints == {"items": [], "total": 0}
    javascript = client.get(f"/api/scans/{scan_id}/javascript").json()
    assert javascript == {"items": [], "api_routes": [], "total": 0}
    findings = client.get(f"/api/scans/{scan_id}/findings").json()
    assert findings["total"] == 0
    assert findings["counts"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }
    logs = client.get(f"/api/scans/{scan_id}/logs").json()
    assert logs["items"] and "scan created" in logs["items"][0]["message"]

    deleted = client.delete(f"/api/scans/{scan_id}")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True}
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_unknown_scan_returns_404(client: TestClient) -> None:
    for path in (
        "/api/scans/does-not-exist",
        "/api/scans/does-not-exist/progress",
        "/api/scans/does-not-exist/assets",
        "/api/scans/does-not-exist/findings",
        "/api/scans/does-not-exist/logs",
        "/api/scans/does-not-exist/scope",
    ):
        response = client.get(path)
        assert response.status_code == 404, f"{path} -> {response.status_code}"
        assert "detail" in response.json()

    assert client.delete("/api/scans/does-not-exist").status_code == 404
    assert client.post("/api/scans/does-not-exist/start").status_code == 404
    assert client.post("/api/scans/does-not-exist/stop").status_code == 404


def test_stop_is_safe_on_a_pending_scan(client: TestClient) -> None:
    """Stop must work whether or not a live process owns the scan."""
    created = _create_scan(client, "http://127.0.0.1:8899/")
    response = client.post(f"/api/scans/{created['id']}/stop")
    assert response.status_code == 200, response.text
    assert response.json()["scan_id"] == created["id"]
    assert response.json()["status"] in {"cancelling", "cancelled", "pending"} | TERMINAL_STATUSES

    # A finished scan reports its settled status instead of pretending to cancel.
    again = client.post(f"/api/scans/{created['id']}/stop")
    assert again.status_code == 200


def test_scope_endpoints(client: TestClient) -> None:
    created = _create_scan(client, "http://127.0.0.1:8899/")
    scan_id = created["id"]

    scope = client.get(f"/api/scans/{scan_id}/scope").json()["scope"]
    assert scope["root_host"] == "127.0.0.1"
    assert scope["approved_hosts"] == ["127.0.0.1"]

    approved = client.post(
        f"/api/scans/{scan_id}/scope/approve", json={"host": "api.example.org"}
    )
    assert approved.status_code == 200, approved.text
    hosts = approved.json()["scope"]["approved_hosts"]
    assert "api.example.org" in hosts and "127.0.0.1" in hosts

    # Idempotent, and the change is persisted on the scan row.
    client.post(f"/api/scans/{scan_id}/scope/approve", json={"host": "api.example.org"})
    assert client.get(f"/api/scans/{scan_id}/scope").json()["scope"]["approved_hosts"].count(
        "api.example.org"
    ) == 1

    invalid = client.post(f"/api/scans/{scan_id}/scope/approve", json={"host": "http://x/y"})
    assert invalid.status_code == 422


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
def test_settings_get(client: TestClient) -> None:
    response = client.get("/api/settings")
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {"settings", "integrations"}
    settings = body["settings"]
    assert settings["request_timeout"] > 0
    assert "rate_limit" in settings and "crawl_depth" in settings
    assert settings["github_token"] in ("", "***set***")  # never leaked
    assert isinstance(body["integrations"], list) and body["integrations"]


def test_settings_put_roundtrip(client: TestClient, restore_settings) -> None:
    update = {
        "request_timeout": 9,
        "rate_limit": 21,
        "concurrency": 4,
        "crawl_depth": 2,
        "max_response_bytes": 100000,
        "enable_osint": False,
    }
    response = client.put("/api/settings", json=update)
    assert response.status_code == 200, response.text
    settings = response.json()["settings"]
    for key, value in update.items():
        assert settings[key] == value, f"{key} not applied"

    # Applied to the process-wide singleton ...
    from scanner.engine.config import settings as global_settings

    assert global_settings.request_timeout == 9
    assert global_settings.rate_limit == 21

    # ... persisted into scan_settings(key='global') ...
    from backend.database.session import get_session_factory
    from backend.api.routes.settings import load_persisted_settings

    db = get_session_factory()()
    try:
        stored = load_persisted_settings(db)
    finally:
        db.close()
    assert stored["request_timeout"] == 9
    assert stored["enable_osint"] is False

    # ... and visible on the next GET.
    reread = client.get("/api/settings").json()["settings"]
    assert reread["request_timeout"] == 9


@pytest.mark.parametrize(
    "payload",
    [
        {"request_timeout": 0},
        {"request_timeout": 121},
        {"rate_limit": 0},
        {"rate_limit": 101},
        {"concurrency": 0},
        {"concurrency": 51},
        {"crawl_depth": 0},
        {"crawl_depth": 11},
        {"max_response_bytes": 9_999},
        {"max_response_bytes": 50_000_001},
    ],
)
def test_settings_put_validation(client: TestClient, restore_settings, payload: dict) -> None:
    response = client.put("/api/settings", json=payload)
    assert response.status_code == 422, f"{payload} -> {response.status_code} {response.text}"
    assert "detail" in response.json()


def test_settings_put_ignores_redacted_token(client: TestClient, restore_settings) -> None:
    """Echoing the redacted placeholder back must not destroy the real token."""
    from scanner.engine.config import settings as global_settings

    global_settings.github_token = "ghp_real_token_value"
    response = client.put("/api/settings", json={"github_token": "***set***", "rate_limit": 12})
    assert response.status_code == 200
    assert global_settings.github_token == "ghp_real_token_value"
    assert global_settings.rate_limit == 12


# --------------------------------------------------------------------------- #
# Tools
# --------------------------------------------------------------------------- #
def test_tools_inventory(client: TestClient) -> None:
    response = client.get("/api/tools")
    assert response.status_code == 200, response.text
    integrations = response.json()["integrations"]
    assert integrations, "tool detection returned nothing"
    names = {entry["name"] for entry in integrations}
    assert {"subfinder", "httpx", "katana", "nmap"} <= names
    for entry in integrations:
        assert set(entry) == {
            "name",
            "category",
            "available",
            "path",
            "version",
            "last_checked",
            "notes",
        }
        assert isinstance(entry["available"], bool)
        if entry["available"]:
            assert entry["path"]

    refresh = client.post("/api/tools/refresh")
    assert refresh.status_code == 200, refresh.text
    assert len(refresh.json()["integrations"]) == len(integrations)


# --------------------------------------------------------------------------- #
# Dashboard + findings aggregate
# --------------------------------------------------------------------------- #
def test_dashboard_and_findings_aggregate_on_empty_db(client: TestClient) -> None:
    stats = client.get("/api/dashboard/stats")
    assert stats.status_code == 200, stats.text
    body = stats.json()
    for key in (
        "total_scans",
        "completed_scans",
        "running_scans",
        "failed_scans",
        "total_assets",
        "total_endpoints",
        "total_findings",
        "severity_counts",
        "recent_scans",
        "severity_by_scan",
        "findings_by_category",
        "findings_by_phase",
        "assets_by_kind",
    ):
        assert key in body, f"missing dashboard key {key}"
    assert body["total_scans"] == 0
    assert body["severity_counts"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }

    findings = client.get("/api/findings")
    assert findings.status_code == 200
    assert findings.json() == {
        "items": [],
        "total": 0,
        "counts": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
        },
        "limit": 100,
        "offset": 0,
    }
    bad = client.get("/api/findings", params={"severity": "apocalyptic"})
    assert bad.status_code == 400


# --------------------------------------------------------------------------- #
# Reports (graceful when the reporting package is missing)
# --------------------------------------------------------------------------- #
def test_report_endpoints_are_graceful(client: TestClient) -> None:
    created = _create_scan(client, "http://127.0.0.1:8899/")
    scan_id = created["id"]

    listing = client.get(f"/api/scans/{scan_id}/reports")
    assert listing.status_code == 200
    assert listing.json() == {"items": []}

    reporting_available = True
    try:
        module = importlib.import_module("reporting.generators")
        generator = getattr(module, "ReportGenerator", None)
        reporting_available = generator is not None
    except Exception:  # noqa: BLE001 - package missing or broken
        reporting_available = False

    response = client.post(f"/api/scans/{scan_id}/reports", json={"format": "json"})
    if reporting_available:
        assert response.status_code == 201, response.text
        report = response.json()
        assert report["format"] == "json"
        assert report["filename"]
        assert report["download_url"] == (
            f"/api/scans/{scan_id}/reports/{report['id']}/download"
        )
        listed = client.get(f"/api/scans/{scan_id}/reports").json()["items"]
        assert [item["id"] for item in listed] == [report["id"]]

        download = client.get(f"/api/scans/{scan_id}/reports/{report['id']}/download")
        assert download.status_code == 200, download.text
        assert download.content, "downloaded report is empty"
        assert "attachment" in download.headers.get("content-disposition", "")

        export = client.get(f"/api/scans/{scan_id}/export/csv")
        assert export.status_code == 200, export.text
        assert export.content
    else:
        assert response.status_code == 503, response.text
        assert response.json()["detail"] == "report generator unavailable"

    assert client.get("/api/scans/does-not-exist/reports").status_code == 404
    assert client.post("/api/scans/does-not-exist/reports", json={"format": "html"}).status_code == 404
    invalid_format = client.post(f"/api/scans/{scan_id}/reports", json={"format": "docx"})
    assert invalid_format.status_code == 422
    assert client.get(f"/api/scans/{scan_id}/export/docx").status_code == 400


# --------------------------------------------------------------------------- #
# WebSocket
# --------------------------------------------------------------------------- #
def test_websocket_streams_events(client: TestClient) -> None:
    """Connect to a completed scan: connected -> replayed events -> snapshot."""
    from backend.api.websocket.events import bus

    created = _create_scan(client, "http://127.0.0.1:8899/")
    scan_id = created["id"]

    # Publish a couple of synthetic events through the same bus the orchestrator
    # uses, then drive the scan to a terminal state so the socket also sends a
    # snapshot.  This keeps the test independent of a live scan.
    import asyncio

    asyncio.run(
        bus.publish(scan_id, {"event": "scan_started", "scan_id": scan_id, "target": "t"})
    )
    asyncio.run(
        bus.publish(scan_id, {"event": "phase_started", "scan_id": scan_id, "phase": "attack_surface"})
    )

    from backend.database.session import get_session_factory
    from backend.models.models import Scan

    db = get_session_factory()()
    try:
        scan = db.get(Scan, scan_id)
        scan.status = "completed"
        scan.progress = 100
        scan.summary = {"hosts": 1, "findings": 2}
        db.commit()
    finally:
        db.close()

    received: list[dict[str, Any]] = []
    with client.websocket_connect(f"/ws/scans/{scan_id}") as websocket:
        first = websocket.receive_json()
        assert first["event"] == "connected"
        assert first["scan_id"] == scan_id
        received.append(first)
        for _ in range(20):
            message = websocket.receive_json()
            received.append(message)
            if message["event"] == "snapshot":
                break

    events = [message["event"] for message in received]
    assert "scan_started" in events, events
    assert "phase_started" in events, events
    snapshot = next(message for message in received if message["event"] == "snapshot")
    assert snapshot["status"] == "completed"
    assert snapshot["progress"] == 100
    assert snapshot["summary"] == {"hosts": 1, "findings": 2}
    assert len(snapshot["phases"]) == KV_PHASES_TOTAL


def test_websocket_unknown_scan_closes(client: TestClient) -> None:
    with client.websocket_connect("/ws/scans/unknown-scan") as websocket:
        assert websocket.receive_json()["event"] == "connected"
        error = websocket.receive_json()
        assert error["event"] == "error"
        assert "unknown-scan" in error["detail"]


def test_websocket_cancel_action(client: TestClient) -> None:
    """A ``{"action":"cancel"}`` frame is accepted and acknowledged (Stop button)."""
    created = _create_scan(client, "http://127.0.0.1:8899/")
    scan_id = created["id"]
    with client.websocket_connect(f"/ws/scans/{scan_id}") as websocket:
        assert websocket.receive_json()["event"] == "connected"
        websocket.send_json({"action": "cancel"})
        ack = websocket.receive_json()
        # Either the cancel acknowledgement or a bus event may arrive first.
        for _ in range(5):
            if ack.get("event") == "cancel_requested":
                break
            ack = websocket.receive_json()
        assert ack["event"] == "cancel_requested"
        assert ack["scan_id"] == scan_id


# --------------------------------------------------------------------------- #
# Full end-to-end scan against the local fixture app
# --------------------------------------------------------------------------- #
@requires_phases
def test_full_scan_against_fixture_app(
    client: TestClient, fixture_server: str, app
) -> None:
    """Run all eleven phases against the fixture app and verify every surface."""
    assert fixture_server.startswith("http://127.0.0.1")

    created = _create_scan(
        client, fixture_server + "/", config=dict(SCAN_CONFIG), label="fixture e2e"
    )
    scan_id = created["id"]

    start = client.post(f"/api/scans/{scan_id}/start")
    assert start.status_code == 200, start.text
    assert start.json() == {"scan_id": scan_id, "status": "running"}

    # Second start while it is live must conflict.
    conflict = client.post(f"/api/scans/{scan_id}/start")
    assert conflict.status_code == 409, conflict.text

    final = _wait_for_terminal(client, scan_id, SCAN_TIMEOUT_SECONDS)
    assert final["status"] in {"completed", "partial"}, final.get("summary")

    phases = final["phases"]
    assert len(phases) == KV_PHASES_TOTAL
    assert [phase["number"] for phase in phases] == list(range(1, KV_PHASES_TOTAL + 1))
    settled = [
        phase
        for phase in phases
        if phase["status"] in {"completed", "partially_completed"}
    ]
    assert len(settled) >= 8, [(p["number"], p["status"], p["message"]) for p in phases]

    # Discovery surfaces must contain real data from the fixture app.
    assets = client.get(f"/api/scans/{scan_id}/assets").json()
    assert assets["hosts"], "no hosts discovered"
    assert assets["total"] > 0
    assert any(host["hostname"] in {"127.0.0.1", "localhost"} for host in assets["hosts"])

    endpoints = client.get(f"/api/scans/{scan_id}/endpoints").json()
    assert endpoints["total"] > 0, "no endpoints discovered"

    findings = client.get(f"/api/scans/{scan_id}/findings").json()
    assert findings["total"] > 0, "no findings produced"
    assert sum(findings["counts"].values()) == findings["total"]
    first_finding = findings["items"][0]
    assert first_finding["severity"] in findings["counts"]
    assert first_finding["title"]
    assert first_finding["scan_id"] == scan_id

    # Severity filter narrows the page but counts stay over the whole scan scope.
    top_severity = max(findings["counts"], key=lambda key: findings["counts"][key])
    filtered = client.get(
        f"/api/scans/{scan_id}/findings", params={"severity": top_severity}
    ).json()
    assert filtered["total"] == findings["counts"][top_severity]
    assert filtered["counts"] == findings["counts"]

    logs = client.get(f"/api/scans/{scan_id}/logs").json()
    assert len(logs["items"]) > 0
    assert any("phase" in entry["message"].lower() for entry in logs["items"])

    javascript = client.get(f"/api/scans/{scan_id}/javascript").json()
    assert set(javascript) == {"items", "api_routes", "total"}

    progress_after = client.get(f"/api/scans/{scan_id}/progress").json()
    assert progress_after["progress"] == 100
    assert progress_after["summary"], "scan summary is empty"

    detail = client.get(f"/api/scans/{scan_id}").json()
    assert detail["status"] == final["status"]
    assert detail["finished_at"] is not None

    # Dashboard reflects the completed scan.
    stats = client.get("/api/dashboard/stats").json()
    assert stats["total_scans"] == 1
    assert stats["completed_scans"] >= 1
    assert stats["total_findings"] == findings["total"]
    assert stats["total_endpoints"] == endpoints["total"]
    assert stats["recent_scans"][0]["id"] == scan_id
    assert any(row["scan_id"] == scan_id for row in stats["severity_by_scan"])
    assert stats["findings_by_phase"], "no per-phase finding breakdown"
    assert sum(stats["severity_counts"].values()) == findings["total"]

    # Cross-scan aggregate sees the same findings.
    aggregate = client.get("/api/findings", params={"scan_id": scan_id}).json()
    assert aggregate["total"] == findings["total"]
    assert aggregate["counts"] == findings["counts"]

    # Reports work against a real, populated scan.
    report = client.post(f"/api/scans/{scan_id}/reports", json={"format": "html"})
    if report.status_code == 201:
        download = client.get(report.json()["download_url"])
        assert download.status_code == 200 and download.content
    else:
        assert report.status_code == 503, report.text

    # Streaming after completion: connected -> replayed events -> snapshot.
    events: list[str] = []
    with client.websocket_connect(f"/ws/scans/{scan_id}") as websocket:
        assert websocket.receive_json()["event"] == "connected"
        for _ in range(WS_MAX_FRAMES):
            message = websocket.receive_json()
            events.append(message["event"])
            if message["event"] == "snapshot":
                break
    assert "scan_finished" in events or "phase_finished" in events, events
    assert events[-1] == "snapshot", events[-5:]


# --------------------------------------------------------------------------- #
# Frontend / SPA fallback
# --------------------------------------------------------------------------- #
def test_root_and_spa_fallback(client: TestClient) -> None:
    """``/`` answers (HTML when built, JSON otherwise) and never shadows /api."""
    root = client.get("/")
    assert root.status_code == 200
    assert root.headers["content-type"].split(";")[0] in {"text/html", "application/json"}

    # A client-side route must reach the app, not 404, when a build exists.
    from scanner.engine.config import FRONTEND_DIST

    if (FRONTEND_DIST / "index.html").is_file():
        deep = client.get("/scans/1234/findings")
        assert deep.status_code == 200
        assert deep.headers["content-type"].startswith("text/html")

    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/does-not-exist").status_code == 404


# --------------------------------------------------------------------------- #
# Task queue (admission control in front of the scan manager)
# --------------------------------------------------------------------------- #
def test_queue_stats_endpoint(client: TestClient) -> None:
    """``GET /api/queue`` reports real queue state for the dashboard."""
    body = client.get("/api/queue").json()
    assert set(body) >= {
        "max_concurrency",
        "running",
        "queued",
        "available_slots",
        "running_scans",
        "queued_scans",
    }
    assert body["max_concurrency"] >= 1
    assert body["running"] == len(body["running_scans"])
    assert body["queued"] == len(body["queued_scans"])
    assert body["available_slots"] == max(0, body["max_concurrency"] - body["running"])


def test_queue_admits_and_tracks_running_scans(client: TestClient) -> None:
    """The scans route really goes through the task queue (admission control)."""
    created = _create_scan(client, "http://127.0.0.1:8899/")
    scan_id = created["id"]

    started = client.post(f"/api/scans/{scan_id}/start")
    assert started.status_code == 200, started.text

    body = client.get("/api/queue").json()
    assert scan_id in body["running_scans"] or scan_id in body["queued_scans"], body
    assert body["running"] + body["queued"] >= 1

    stopped = client.post(f"/api/scans/{scan_id}/stop")
    assert stopped.status_code == 200, stopped.text
    deadline = time.time() + 120
    status = None
    while time.time() < deadline:
        progress = client.get(f"/api/scans/{scan_id}/progress").json()
        status = progress["status"]
        if status in TERMINAL_STATUSES:
            break
        time.sleep(0.25)
    assert status in TERMINAL_STATUSES, status
    assert scan_id not in client.get("/api/queue").json()["running_scans"]

