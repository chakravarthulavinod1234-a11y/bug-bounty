"""Standalone acceptance run: exercises the real HTTP API end-to-end.

Usage (from repo root, server not required):
    python3 tests/acceptance/run_acceptance.py --target http://127.0.0.1:8899/

Creates a scan through the FastAPI app (in-process TestClient), waits for the
orchestrator, prints a summary and generates every report format.  Exits non-zero
on failure so it can be used in CI.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default="http://127.0.0.1:8899/")
    parser.add_argument("--timeout", type=float, default=420.0)
    parser.add_argument("--formats", default="html,pdf,json,csv")
    args = parser.parse_args()

    from fastapi.testclient import TestClient

    from backend.api.app import create_app
    from backend.database.session import init_db
    from scanner.engine.config import settings

    init_db()
    app = create_app()
    failures: list[str] = []

    with TestClient(app) as client:
        health = client.get("/api/health")
        print(f"health: {health.status_code} {health.json()}")
        if health.status_code != 200:
            failures.append("health check failed")

        config = {
            "request_timeout": 8.0,
            "concurrency": 8,
            "rate_limit": 25,
            "crawl_depth": 2,
            "max_urls_per_host": 40,
            "max_total_endpoints": 300,
            "max_js_files": 20,
            "max_hosts": 4,
            "enable_subdomain_enum": False,
            "enable_osint": False,
        }
        created = client.post(
            "/api/scans",
            json={
                "target_url": args.target,
                "label": "acceptance run",
                "authorization_confirmed": True,
                "auto_start": True,
                "config": config,
            },
        )
        print(f"create scan: {created.status_code}")
        if created.status_code not in (200, 201):
            print(created.text[:2000])
            return 1
        scan = created.json()
        scan_id = scan["id"]
        print(f"scan id: {scan_id}")

        deadline = time.time() + args.timeout
        last = None
        while time.time() < deadline:
            progress = client.get(f"/api/scans/{scan_id}/progress").json()
            key = (progress.get("status"), progress.get("progress"))
            if key != last:
                print(f"  status={key[0]} progress={key[1]}% phase={progress.get('current_phase')}")
                last = key
            if progress.get("status") in {"completed", "partial", "failed", "cancelled"}:
                break
            time.sleep(2.0)
        else:
            failures.append("scan did not finish within timeout")

        final = client.get(f"/api/scans/{scan_id}").json()
        print(f"\nscan status: {final['status']} duration={final.get('duration_seconds')}s")
        print(f"summary: {json.dumps(final.get('summary', {}), indent=2)[:1500]}")

        phases = final.get("phases", [])
        print("\nphases:")
        for phase in phases:
            print(f"  {phase['number']:>2}. {phase['name'][:42]:<42} {phase['status']:<20} "
                  f"findings={phase['findings_count']:<3} {phase['message'][:60]}")
        if len(phases) != 11:
            failures.append(f"expected 11 phases, got {len(phases)}")
        if final["status"] == "failed":
            failures.append("scan failed")

        findings = client.get(f"/api/scans/{scan_id}/findings", params={"limit": 300}).json()
        print(f"\nfindings: total={findings.get('total')} counts={findings.get('counts')}")
        for item in findings.get("items", [])[:12]:
            print(f"  [{item['severity']:<13}] {item['title'][:80]}")

        endpoints = client.get(f"/api/scans/{scan_id}/endpoints", params={"limit": 1}).json()
        assets = client.get(f"/api/scans/{scan_id}/assets").json()
        print(f"endpoints={endpoints.get('total')} assets={assets.get('total')} "
              f"hosts={len(assets.get('hosts', []))} tech={len(assets.get('technologies', []))}")
        if (endpoints.get("total") or 0) < 5:
            failures.append("too few endpoints")
        if not assets.get("hosts"):
            failures.append("no hosts discovered")

        for fmt in [f.strip() for f in args.formats.split(",") if f.strip()]:
            resp = client.post(f"/api/scans/{scan_id}/reports", json={"format": fmt})
            if resp.status_code not in (200, 201):
                failures.append(f"report {fmt}: {resp.status_code} {resp.text[:200]}")
                continue
            report = resp.json()
            print(f"report {fmt}: {report['filename']} ({report['size_bytes']} bytes)")
            download = client.get(f"/api/scans/{scan_id}/reports/{report['id']}/download")
            if download.status_code != 200 or not download.content:
                failures.append(f"download {fmt} failed")

        stats = client.get("/api/dashboard/stats").json()
        print(f"\ndashboard: scans={stats['total_scans']} findings={stats['total_findings']} "
              f"severity={stats['severity_counts']}")

    print("\n" + ("FAILURES: " + "; ".join(failures) if failures else "ACCEPTANCE: PASS"))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
