# Nexus Security Scanner - Final Acceptance Report

Generated from a real end-to-end run against the local fixture application
(`tests/fixtures/testapp/app.py`, port 8899), not from design intent.

## 1. Implemented features

| Area | Status | Evidence |
| --- | --- | --- |
| Central orchestrator, 11 phases, per-phase true status | Implemented | `backend/core/orchestrator.py`; every run records `completed/partially_completed/failed/skipped/unsupported` per phase |
| Discovery graph (hosts, subdomains, DNS, assets, endpoints, JS, API routes, parameters, documents, findings) | Implemented | `scanner/engine/graph.py`; 85 endpoints / 84 API routes / 37 parameters persisted per fixture scan |
| Bounded HTTP engine (rate limit, concurrency, timeout, size cap, robots, response cache) | Implemented | `scanner/engine/http.py`; 271 disclosure probes + 166 crawler requests in ~90 s |
| Scope manager (authorisation gate, root domain, third-party approval, non-HTTP scheme rejection) | Implemented | `scanner/engine/scope.py` + 43 unit tests |
| Phase 1 attack surface (DNS, crt.sh, optional subfinder/amass/assetfinder, fingerprints, admin/staging/doc/debug/API/GraphQL/cloud/upload surfaces) | Implemented | `scanner/phases/phase01_attack_surface/`; 76 fingerprints, 154 admin paths |
| Phase 2 endpoint discovery (crawl, robots, sitemap, OpenAPI/Swagger ingestion, API/GraphQL/WS, parameters) | Implemented | `scanner/phases/phase02_endpoint_discovery/`; optional katana/gau/gospider/hakrawler |
| Phase 3 JavaScript analysis (bundles, source maps, routes, params, config, JWT, secret hints) | Implemented | `scanner/phases/phase03_javascript_analysis/` |
| Phase 4 sensitive information (128 signatures + 31 sensitive patterns, entropy, confidence, redaction) | Implemented | `scanner/detection/{secrets,sensitive}.py`, `intelligence/signatures/secrets.json` |
| Phase 5 disclosure locations (271 validated paths, soft-404/SPA rejection, magic-byte validation) | Implemented | `scanner/phases/phase05_disclosure_locations/`, `intelligence/wordlists/disclosure_paths.json` |
| Phase 6 error disclosure (61 signatures, bounded non-destructive probes) | Implemented | `scanner/phases/phase06_error_disclosure/`, `intelligence/patterns/error_signatures.json` |
| Phase 7 auth disclosure (anonymous data, JWT claims, cookies, identifiers, optional role comparison) | Implemented | `scanner/phases/phase07_auth_disclosure/` |
| Phase 8 header disclosure (banners, CORS reflection, CSP, cache, hardening aggregate) | Implemented | `scanner/phases/phase08_header_disclosure/`, `intelligence/rules/headers_rules.json` |
| Phase 9 cloud/storage (reference vs accessible vs confirmed exposure, bounded checks) | Implemented | `scanner/phases/phase09_cloud_storage/`, 38 providers |
| Phase 10 OSINT (GitHub, registries, code hosts, honest attribution) | Implemented | `scanner/phases/phase10_osint/`; optional `NEXUS_GITHUB_TOKEN` |
| Phase 11 validation (re-fetch, confirm/resolve, severity calibration, dedup, report card) | Implemented | `scanner/phases/phase11_validation/`; 67 confirmed / 1 suspected / 27 manual on fixture |
| FastAPI backend (all documented endpoints + WebSocket + settings + tool detection + report download) | Implemented | `backend/api/`; OpenAPI at `/docs` |
| WebSocket live progress (replay, snapshot, keepalive, cancel action) | Implemented | verified over real `ws://127.0.0.1:8000/ws/scans/{id}` |
| SQLAlchemy models (17 tables), Alembic migrations, additive auto-migration | Implemented | `backend/models/models.py`, `alembic/` |
| React + TypeScript + Vite + Tailwind dashboard, 9 pages, dark mode, charts | Implemented | `dashboard/frontend/`; `npm run build` + `tsc --noEmit` clean |
| Reporting HTML / PDF / JSON / CSV(zip) with 20 sections and redaction | Implemented | `reporting/generators/`; 114-page PDF, 868 KB HTML, 775 KB JSON, 45 KB CSV zip |
| CLI (version, tools, scan, scans, show, findings, report, serve, init-db) | Implemented | `cli.py`; used for real scans in this run |
| Windows + Linux install/start scripts, DB setup script | Implemented | `scripts/`; Linux installer executed successfully here |
| Documentation (README + 6 docs, ~4.5k lines) | Implemented | `README.md`, `docs/` |
| Automated tests | Implemented | 301 passing (`pytest tests`, 7.5 min) |

## 2. Partially implemented

| Item | Why |
| --- | --- |
| Subdomain enumeration breadth | Works via crt.sh + `subfinder`; `amass`, `assetfinder`, `findomain` absent in this environment and reported as limitations |
| Passive URL archives (gau/waybackurls/gospider/hakrawler/waymore) | Not installed here; phase reports the exact missing-tool limitation |
| Playwright browser rendering | Code path exists and is opt-in (`enable_browser_rendering`, default off); Chromium not installed in this sandbox |
| GitHub code search / historical secret mining | Requires `NEXUS_GITHUB_TOKEN`; without it the phase says so explicitly |
| HTTPS-only checks (HSTS assessment) | Fixture target answers over HTTP, so HSTS is reported as not assessable |
| Role-based authorisation comparison | Needs owner-supplied `auth_accounts` in scan options; skipped with a stated limitation otherwise |

## 3. Unsupported (by design, documented)

* No exploitation, brute force, password guessing or credential use (detected secrets are never used).
* No authenticated crawling unless the operator supplies headers; anonymous surface only by default.
* No destructive payloads or DoS-style load; oversized-payload probes are opt-in and off by default.
* No CVE/CVSS invention: scores are only set when evidence supports them.

## 4. Test results (this environment)

```
python3 -m pytest tests -q           ->  301 passed in 451s
npm run typecheck (dashboard)        ->  exit 0
npm run build (dashboard)            ->  exit 0 (755 kB js / 40 kB css)
bash scripts/install_linux.sh        ->  completed, venv + DB + core import verification OK
python3 tests/acceptance/run_acceptance.py --target http://127.0.0.1:8899/  ->  ACCEPTANCE: PASS
```

Fixture scan (HTTP API, live server): **11/11 phases executed**, 33 s, 85 endpoints,
84 API routes, 98 assets, 1 live host, 14 technologies, **97 findings**
(1 critical / 9 high / 23 medium / 39 low / 25 informational), 67 confirmed by
re-validation, all four report formats generated and downloadable.

Secrets never appear verbatim: assertions over stored findings **and** evidence for
`AKIA...`, Google/Firebase, Stripe, GitHub, Slack, JWT and database passwords all pass.

## 5. Known limitations

1. Optional external tools change coverage; every absence is recorded per phase as a limitation string.
2. Scan speed depends on target responsiveness; the fixture scans in ~30-90 s, real sites longer.
3. Phase 5 probes 271 paths per origin by default (configurable) - that is the dominant request cost.
4. OSINT without a GitHub token is a fuzzy name match and is labelled as such in the finding text.
5. The CSV export is a ZIP bundle (`*.csv.zip`) containing findings/endpoints/hosts/subdomains/
technologies/assets/dns/phases CSVs plus a README, so no column is lost.
6. Windows scripts were reviewed and structurally validated but not executed (no Windows host available).

## 6. Windows setup

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1
```

## 7. Linux setup (Kali / Ubuntu / Debian)

```bash
bash scripts/install_linux.sh
bash scripts/start_linux.sh          # serves http://127.0.0.1:8000
```

## 8. Exact commands to start the application

```bash
python main.py                       # dashboard + API on http://0.0.0.0:8000
python main.py --port 9000 --reload  # development
python cli.py serve --port 8000      # same server via the CLI
```

Then open `http://127.0.0.1:8000`, enter a URL, tick the authorisation box, click **Start scan**.

CLI equivalents:

```bash
python cli.py scan --url https://target.example --wait
python cli.py scans
python cli.py findings --scan-id <ID> --severity high
python cli.py report --scan-id <ID> --format pdf
python cli.py tools
```

## 9. Remaining work

* Execute the Windows PowerShell scripts on a real Windows host (structure reviewed only).
* Optional: install `playwright install chromium` to enable the opt-in browser-rendering path.
* Optional: provide `NEXUS_GITHUB_TOKEN` to unlock code-search and history mining in Phase 10.
* Optional: install `amass`/`gau`/`gospider`/`hakrawler` for wider passive coverage.
