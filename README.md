# Nexus Security Scanner

**A phased, evidence-backed web information-disclosure scanner with a live dashboard, a REST + WebSocket API, a CLI, and HTML/PDF/JSON/CSV reporting.**

Nexus walks a single authorised target through eleven bounded reconnaissance phases — from
attack-surface enumeration down to evidence re-validation — and records *why* every finding
exists: the exact request sent, the response excerpt, the matching rule, and the confidence.
It is built for consultants and in-house teams who need to explain a disclosure, not just list it.

```
                 ┌──────────────┐        ┌───────────────┐        ┌──────────────────┐
  target URL ───▶│ Orchestrator │───1───▶│ 11 scan phases│───2───▶│ DiscoveryGraph   │
                 └──────────────┘        └───────────────┘        └────────┬─────────┘
                         ▲                                                │ 3
                         │ 6                                   ┌──────────▼──────────┐
                 ┌───────┴───────┐        ┌───────────────┐    │ Persister → SQLite  │
                 │ Dashboard /   │◀───5───│  REST + WS API│◀──4│      /PostgreSQL    │
                 │ CLI / Reports │        └───────────────┘    └─────────────────────┘
```

> **Authorisation first.** Nexus only sends GET/HEAD (plus a handful of bounded, documented
> probes) and refuses to touch third-party hosts without explicit approval. You are responsible
> for having written permission to test the target. See [Safety & authorisation](#safety--authorisation).

---

## Table of contents

- [Features](#features)
- [The eleven phases](#the-eleven-phases)
- [Dashboard](#dashboard)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Manual installation](#manual-installation)
- [Running a scan](#running-a-scan)
- [CLI usage](#cli-usage)
- [Configuration](#configuration)
- [API overview](#api-overview)
- [Project structure](#project-structure)
- [Testing](#testing)
- [Safety & authorisation](#safety--authorisation)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [License](#license)

---

## Features

| Area | What you get |
| --- | --- |
| **Attack surface** | Subdomains (crt.sh + optional `subfinder`/`amass`/`assetfinder`), DNS records, live-host probing, technology fingerprints, admin/staging/API surface classification |
| **Endpoint discovery** | Bounded recursive crawl with robots.txt/sitemap seeding, REST/GraphQL/OpenAPI route detection, full parameter inventory |
| **JavaScript analysis** | JS file discovery, hidden route/parameter extraction, config-object and inline-secret hints, source-map awareness |
| **Sensitive information** | 40+ signature families (cloud keys, tokens, private keys, JWTs, connection strings, PII) with **redaction** so secrets never land verbatim in the UI or reports |
| **Disclosure locations** | Bounded probing of `.env`, VCS metadata, backups, CI/CD descriptors, lockfiles, debug/actuator/phpinfo endpoints, directory listings |
| **Error disclosure** | Safe malformed-input probes for stack traces, SQL/ORM fragments, framework paths and debug flags — no destructive payloads |
| **Auth disclosure** | Anonymous-data exposure, JWT claim decoding, cookie flags, role/tenant identifier leakage, verbose `/me`-style endpoints |
| **Header disclosure** | Banner/metadata headers, `X-Powered-By`/`X-Debug` leaks, CORS policy evaluation, CSP/HSTS/security-header gaps, cache & request-ID surfaces |
| **Cloud & storage** | S3/GCS/Azure Blob/Firebase/Supabase reference discovery with bounded, read-only access checks |
| **OSINT** | Public code/registry/archive lookups for the authorised organisation (GitHub API with optional token) |
| **Validation** | Re-fetches evidence, deduplicates by fingerprint, adjusts confidence and calibrates severity — never invents findings |
| **Live dashboard** | React + TypeScript + Vite + Tailwind UI with nine pages, real-time WebSocket progress, findings triage and one-click report download |
| **Reporting** | HTML, PDF, JSON and CSV exports generated from the persisted scan |
| **Operations** | SQLite out of the box, PostgreSQL for production, cross-platform install/start scripts, systemd + nginx guidance |

**Honest notes on optional dependencies.** Subdomain enumeration, crawling at scale, port
scanning and archive lookups are *better* with the ProjectDiscovery/OWASP toolchain
(`subfinder`, `httpx`, `katana`, `nmap`, `amass`, `gau`, …). None of them is required: when a
tool is missing, the phase reports `partially_completed` and records the limitation instead of
failing the scan. Headless rendering needs Playwright + Chromium.

---

## The eleven phases

Phases run strictly in order and share one discovery graph. Each phase returns a real status —
`completed`, `partially_completed`, `skipped`, `unsupported` or `failed` — plus stats and
explicit limitations, so a scan can never claim coverage it did not achieve.

| # | Phase | Key | What it does |
| --- | --- | --- | --- |
| 1 | Attack Surface Enumeration | `attack_surface` | Subdomains, DNS, live hosts, technologies, admin/staging/API surfaces |
| 2 | Endpoint Discovery | `endpoint_discovery` | Recursive crawl, robots/sitemap, API/GraphQL/OpenAPI routes, parameters |
| 3 | Deep JavaScript Analysis | `javascript_analysis` | JS discovery, route/param/endpoint extraction, config & secret hints |
| 4 | Sensitive Information Discovery | `sensitive_information` | Signature-based secret and sensitive-data detection with redaction |
| 5 | Common Disclosure Locations | `disclosure_locations` | Bounded probing of `.env`, VCS, backups, CI/CD, docs and debug paths |
| 6 | Error-Based Information Disclosure | `error_disclosure` | Safe malformed-input probes for stack traces, SQL/ORM paths, debug output |
| 7 | Authentication & Authorization Disclosure | `auth_disclosure` | Anonymous user data, JWT claims, cookies, role/tenant identifiers |
| 8 | HTTP Header & Metadata Disclosure | `header_disclosure` | Server/tech banners, debug headers, CORS, CSP, cache and ID headers |
| 9 | Cloud & Storage Disclosure | `cloud_storage` | S3/Blob/GCS/Firebase/Supabase references and bounded access checks |
| 10 | GitHub & OSINT Disclosure | `osint` | Public code/registry/archive OSINT for the authorised organisation |
| 11 | Validation & Reporting | `validation` | Evidence-backed re-validation, confidence and severity calibration |

Full per-phase detail — evidence collected, findings produced, settings that affect it, external
integrations, safety notes — is in **[docs/SCANNING_PHASES.md](docs/SCANNING_PHASES.md)**.

---

## Dashboard

A single-page React application served by the API at `http://127.0.0.1:8000` (the API is the
only backend; there is no separate server to run in production).

| Page | Purpose |
| --- | --- |
| Overview | Global counters, severity mix, recent scans, findings by category/phase |
| Scans | Create, start, stop and delete scans; live progress streamed over WebSocket |
| Scan detail | Per-phase timeline, stats, limitations, and the discovery graph at a glance |
| Findings | Filterable by severity/category/phase, with request/response evidence |
| Assets | Hosts, subdomains, DNS records, technologies and classified assets |
| Endpoints | Discovered URLs, methods, parameters and sources |
| JavaScript | JS files and extracted API routes |
| Reports | Generate and download HTML/PDF/JSON/CSV |
| Settings | All runtime settings + detected external tool integrations |

---

## Screenshots

Screenshots are intentionally not committed (they would bloat the repository and go stale).
To add them after a local run:

1. Start the app: `bash scripts/start_linux.sh` and open `http://127.0.0.1:8000`.
2. Run at least one scan so the dashboard has data to show.
3. Capture full-window PNGs at 1600×1000 into `docs/images/`:
   `overview.png`, `scan-detail.png`, `findings.png`, `reports.png`.
4. Reference them from this section, for example:

   ```markdown
   ![Overview dashboard](docs/images/overview.png)
   ![Scan detail with live phase progress](docs/images/scan-detail.png)
   ```

Keep the captures free of real client data if you publish them.

---

## Quick start

### Linux (Ubuntu / Debian / Kali)

```bash
git clone <your-repo-url> nexus-security
cd nexus-security

bash scripts/install_linux.sh          # venv + deps + dirs + database (+ dashboard if npm exists)
bash scripts/start_linux.sh            # http://127.0.0.1:8000
```

Add `--dev` for an editable install with pytest, `--no-frontend` to skip the dashboard build,
`--with-playwright` for headless Chromium.

### Windows (PowerShell 5.1+ or PowerShell 7+)

```powershell
git clone <your-repo-url> nexus-security
cd nexus-security

powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1
```

Add `-Dev`, `-NoFrontend` or `-WithPlaywright` as needed. If PowerShell blocks scripts, see
[Windows execution policy](docs/TROUBLESHOOTING.md#windows-scripts-are-blocked-by-the-execution-policy).

### Manual installation

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env                 # optional: review the defaults
python scripts/setup_database.py     # creates storage/database/nexus.db

# optional dashboard
cd dashboard/frontend && npm install && npm run build && cd ../..

python main.py --host 0.0.0.0 --port 8000
```

**Requirements:** Python **3.11+** (3.12 recommended), Node.js 18+ only if you want to build the
dashboard. PostgreSQL is optional — SQLite is the default and is fully supported for single-node use.

---

## Running a scan

### From the dashboard

1. Open `http://127.0.0.1:8000` → **Scans** → **New scan**.
2. Enter the target URL, tick the authorisation checkbox, choose a label, start.
3. Watch phases stream in; open the scan to inspect per-phase results and findings.

### From the CLI

```bash
.venv/bin/python cli.py scan --url https://staging.example.com --wait
.venv/bin/python cli.py scan --url https://staging.example.com --label "Q4 audit" --wait
.venv/bin/python cli.py scans                      # list recent scans
.venv/bin/python cli.py show --scan-id <scan-id>   # per-phase detail + findings
.venv/bin/python cli.py findings --scan-id <scan-id> --severity high
.venv/bin/python cli.py report --scan-id <scan-id> --format pdf
```

`--wait` is the default and blocks until the scan finishes, printing a severity summary; use
`--no-wait` to create the scan and return immediately, `--timeout` to bound the wait, and
`--config KEY=VALUE` (repeatable) to override settings for that scan only. `--json` gives
machine-readable output. Run `cli.py --help` (or `cli.py <command> --help`) for the authoritative
flag list.

### From the API

```bash
curl -s -X POST http://127.0.0.1:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"target_url":"https://staging.example.com","label":"api smoke","authorization_confirmed":true}'

curl -s http://127.0.0.1:8000/api/scans/<scan-id>/progress
curl -s "http://127.0.0.1:8000/api/scans/<scan-id>/findings?severity=high"
```

Full endpoint reference with request/response examples: **[docs/API.md](docs/API.md)**.

### Try it against the bundled fixture

The repository ships a deliberately vulnerable FastAPI app used by the test suite — a safe,
local target with fake credentials:

```bash
python -m uvicorn tests.fixtures.testapp.app:app --host 127.0.0.1 --port 8899
# in another shell
.venv/bin/python cli.py scan --url http://127.0.0.1:8899 --wait
```

---

## CLI usage

| Command | Description |
| --- | --- |
| `nexus scan --url <url>` | Create and run a scan (`--wait` is the default, `--no-wait` to queue only) |
| `nexus scans` | List recent scans with status (`--status`, `--limit`) |
| `nexus show --scan-id <id>` | Phases, stats, limitations and findings for one scan |
| `nexus findings --scan-id <id>` | Findings for a scan, filterable with `--severity` / `--search` |
| `nexus report --scan-id <id> --format html\|pdf\|json\|csv` | Generate a report (`csv` is a multi-file `.csv.zip` bundle) |
| `nexus tools` | Integration availability table |
| `nexus serve` | Start the HTTP API and dashboard |
| `nexus init-db` | Create tables and apply migrations |
| `nexus version` | Application and environment versions |

Every command accepts `--json` for machine-readable output; `-v` enables debug logging.

When the package is installed (`pip install -e .`), the `nexus` entry point is on your PATH;
otherwise use `python cli.py …` from the repository root.

---

## Configuration

Every setting is read from an environment variable (or a `.env` file) at start-up, can be
overridden at runtime via `PUT /api/settings`, and can be overridden per scan through the
`config` object of `POST /api/scans`. `.env.example` documents each one; the table below is the
reference.

### Storage & database

| Variable | Default | Description |
| --- | --- | --- |
| `NEXUS_STORAGE_DIR` | `storage` | Root for database, evidence and report files |
| `NEXUS_LOG_DIR` | `logs` | Application log directory |
| `NEXUS_DATABASE_URL` | `sqlite:///storage/database/nexus.db` | SQLAlchemy URL; use `postgresql+psycopg2://…` for PostgreSQL |

### HTTP behaviour

| Variable | Default | Description |
| --- | --- | --- |
| `NEXUS_REQUEST_TIMEOUT` | `12` | Whole-response timeout, seconds |
| `NEXUS_CONNECT_TIMEOUT` | `8` | Connect/TLS timeout, seconds |
| `NEXUS_RATE_LIMIT` | `8` | Global requests per second |
| `NEXUS_CONCURRENCY` | `8` | Concurrent in-flight requests |
| `NEXUS_MAX_RESPONSE_BYTES` | `2500000` | Max body downloaded/parsed (2.5 MB) |
| `NEXUS_USER_AGENT` | `NexusSecurityScanner/1.0.0 (+authorized security assessment)` | User-Agent for every request |

### Crawl limits

| Variable | Default | Description |
| --- | --- | --- |
| `NEXUS_CRAWL_DEPTH` | `3` | Maximum link-follow depth |
| `NEXUS_MAX_URLS_PER_HOST` | `120` | URLs crawled per host |
| `NEXUS_MAX_TOTAL_ENDPOINTS` | `800` | Endpoints recorded per scan |
| `NEXUS_MAX_JS_FILES` | `60` | JavaScript files analysed |
| `NEXUS_MAX_HOSTS` | `25` | Hosts probed after enumeration |
| `NEXUS_RESPECT_ROBOTS` | `true` | Honour `robots.txt` Disallow rules |

### Phase toggles

| Variable | Default | Description |
| --- | --- | --- |
| `NEXUS_ENABLE_SUBDOMAIN_ENUM` | `true` | Phase 1 subdomain enumeration |
| `NEXUS_ENABLE_OSINT` | `true` | Phase 10 GitHub/OSINT lookups |
| `NEXUS_ENABLE_CLOUD_CHECKS` | `true` | Phase 9 cloud/storage checks |
| `NEXUS_ENABLE_DISCLOSURE_PROBING` | `true` | Phase 5 path probing |
| `NEXUS_ENABLE_ERROR_PROBING` | `true` | Phase 6 malformed-input probes |
| `NEXUS_ENABLE_JS_ANALYSIS` | `true` | Phase 3 JavaScript analysis |
| `NEXUS_ENABLE_AUTH_CHECKS` | `true` | Phase 7 auth/authorisation checks |
| `NEXUS_ENABLE_OVERSIZED_PAYLOADS` | `false` | Phase 6 oversized-body probes (most intrusive) |
| `NEXUS_ENABLE_BROWSER_RENDERING` | `false` | Playwright Chromium rendering |

### Optional external tools

Each value is a command name (looked up on `PATH`) or an absolute path. Missing tools degrade
the related phase to `partially_completed` with a recorded limitation.

| Variable | Default | Description |
| --- | --- | --- |
| `NEXUS_SUBFINDER_PATH` | `subfinder` | Passive subdomain enumeration |
| `NEXUS_HTTPX_PATH` | `httpx` | Fast HTTP probing |
| `NEXUS_KATANA_PATH` | `katana` | Crawling / URL discovery |
| `NEXUS_NMAP_PATH` | `nmap` | Port and service detection |
| `NEXUS_AMASS_PATH` | `amass` | Asset mapping |
| `NEXUS_ASSETFINDER_PATH` | `assetfinder` | Passive subdomain enumeration |
| `NEXUS_FINDOMAIN_PATH` | `findomain` | Passive subdomain enumeration |
| `NEXUS_HAKRAWLER_PATH` | `hakrawler` | Endpoint/JS discovery |
| `NEXUS_GOSPIDER_PATH` | `gospider` | Endpoint/JS discovery |
| `NEXUS_GAU_PATH` | `gau` | Archive URL discovery |
| `NEXUS_WAYBACKURLS_PATH` | `waybackurls` | Wayback URL discovery |
| `NEXUS_WAYMORE_PATH` | `waymore` | Archive URL discovery |
| `NEXUS_GITHUB_TOKEN` | *(empty)* | GitHub token for Phase 10 (raises anonymous rate limits) |
| `NEXUS_CRTSH_ENABLED` | `true` | Use the public crt.sh API |

### Server

| Variable | Default | Description |
| --- | --- | --- |
| `NEXUS_HOST` | `0.0.0.0` | Bind address (use `127.0.0.1` behind a proxy) |
| `NEXUS_PORT` | `8000` | Listen port |
| `NEXUS_LOG_LEVEL` | `INFO` | `DEBUG`/`INFO`/`WARNING`/`ERROR` |
| `NEXUS_SERVE_FRONTEND` | `true` | Serve `dashboard/frontend/dist` from the API |

---

## API overview

Base path `/api`. All JSON; errors are `{"detail": "…"}` with the appropriate status code.
Interactive docs are served at `/docs` (OpenAPI schema at `/openapi.json`).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Liveness + database check |
| GET | `/api/phases` | Phase registry metadata |
| POST | `/api/scans` | Create a scan (requires `authorization_confirmed: true`) |
| GET | `/api/scans` | List scans (`status`, `search`, paging) |
| GET | `/api/scans/{scan_id}` | One scan with per-phase detail |
| POST | `/api/scans/{scan_id}/start` | Start a pending scan |
| POST | `/api/scans/{scan_id}/stop` | Request cancellation |
| DELETE | `/api/scans/{scan_id}` | Delete a scan and its children |
| GET | `/api/scans/{scan_id}/progress` | Status, progress, per-phase dicts |
| GET | `/api/scans/{scan_id}/assets` | Hosts, subdomains, technologies, DNS, assets |
| GET | `/api/scans/{scan_id}/endpoints` | Discovered endpoints |
| GET | `/api/scans/{scan_id}/javascript` | JS files + extracted API routes |
| GET | `/api/scans/{scan_id}/findings` | Findings with severity counts |
| GET | `/api/scans/{scan_id}/logs` | Scan log lines |
| GET/POST | `/api/scans/{scan_id}/reports` | List / generate reports |
| GET | `/api/scans/{scan_id}/reports/{report_id}/download` | Download a report file |
| GET | `/api/scans/{scan_id}/export/{format}` | Generate and stream a report |
| GET | `/api/findings` | Findings across scans |
| GET | `/api/dashboard/stats` | Aggregated dashboard counters |
| GET/PUT | `/api/settings` | Read / update runtime settings |
| GET | `/api/tools` | Detected external tool integrations |
| POST | `/api/tools/refresh` | Re-detect installed tools |
| GET | `/api/scans/{scan_id}/scope` | Scope summary |
| POST | `/api/scans/{scan_id}/scope/approve` | Approve a third-party host |
| WS | `/ws/scans/{scan_id}` | Live progress events |

**WebSocket events:** `scan_queued`, `scan_started`, `phase_started`, `phase_log`,
`phase_finished`, `assets_update`, `scan_cancelling`, `scan_cancelled`, `scan_finished`,
plus a `connected` greeting and a `snapshot` for finished scans.

See **[docs/API.md](docs/API.md)** for payloads, status codes and `curl` examples.

---

## Project structure

```text
nexus-security/
├── main.py                     # uvicorn entry point (API + static dashboard)
├── cli.py                      # `nexus` command-line interface
├── CONTRACTS.md                # internal module/API contract (authoritative for contributors)
├── requirements.txt
├── pyproject.toml
├── pytest.ini
├── .env.example
│
├── scanner/                    # scanning engine (framework-free, no FastAPI imports)
│   ├── engine/                 # config, records, scope, http, graph, base, registry
│   ├── phases/                 # phase01_attack_surface … phase11_validation
│   ├── detection/              # secret/sensitive matchers + intelligence loader
│   └── integrations/           # wrappers around optional external tools
│
├── backend/                    # FastAPI application
│   ├── api/                    # routes/, websocket/, middleware/
│   ├── core/                   # orchestrator, scan_manager, logging_config
│   ├── database/               # engine/session bootstrap + additive migrations
│   ├── models/                 # SQLAlchemy ORM models (all tables)
│   ├── repositories/           # graph → database persistence
│   └── schemas/                # request/response models
│
├── reporting/                  # report generators + Jinja2 templates
│   ├── generators/
│   ├── templates/
│   └── exports/                # runtime output directory
│
├── dashboard/frontend/         # React + TypeScript + Vite + Tailwind UI
│
├── intelligence/               # data-driven detection content (valid JSON)
│   ├── fingerprints/           # technology fingerprints
│   ├── patterns/               # error/cloud/sensitive patterns
│   ├── rules/                  # header, auth, disclosure, cloud, OSINT rules
│   ├── signatures/             # secret signatures
│   └── wordlists/              # disclosure path wordlists
│
├── scripts/                    # install/start scripts + database setup
├── docs/                       # INSTALLATION, ARCHITECTURE, API, … 
├── tests/                      # unit / scanner / integration tests + fixture app
│   ├── fixtures/testapp/       # local deliberately-vulnerable FastAPI app
│   ├── unit/
│   ├── scanner/
│   └── integration/
│
├── storage/                    # runtime state (git-ignored)
│   ├── database/               # SQLite database
│   ├── evidence/               # per-scan evidence files
│   └── reports/                # generated reports
└── logs/                       # rotating log files
```

---

## Testing

```bash
# everything
.venv/bin/python -m pytest -q

# one area
.venv/bin/python -m pytest tests/unit -q
.venv/bin/python -m pytest tests/scanner -q
.venv/bin/python -m pytest tests/integration -q

# release-artefact sanity (scripts, docs, .env parity, intelligence JSON)
.venv/bin/python -m pytest tests/unit/test_docs_scripts.py -q

# with coverage
.venv/bin/python -m pytest --cov=scanner --cov=backend --cov=reporting
```

Tests never touch a third-party website. `tests/conftest.py` starts the bundled fixture app
(`tests/fixtures/testapp/app.py`, port `8899`, override with `NEXUS_FIXTURE_PORT`) and gives each
test an isolated SQLite database. `pytest.ini` sets `asyncio_mode = auto`, so async tests need no
decorator.

---

## Safety & authorisation

- **Written permission is a prerequisite.** Only scan systems you are authorised to test. The API
  requires `authorization_confirmed: true` before a scan can start.
- **Scope is enforced in code.** The target origin is always in scope; discovered hosts start out
  of scope and are promoted only by policy or explicit approval
  (`POST /api/scans/{id}/scope/approve`). Third-party/CDN domains are never scanned silently.
- **Bounded by default.** Global rate limit, concurrency cap, request timeout, response-size cap
  and per-phase URL/file/host limits. Every loop has a ceiling.
- **Non-destructive.** GET/HEAD plus a small set of documented, read-only probes. No brute force,
  no credential stuffing, no exploitation, no write operations. Oversized-body probes are opt-in
  (`NEXUS_ENABLE_OVERSIZED_PAYLOADS=false`).
- **robots.txt is honoured** unless you turn `NEXUS_RESPECT_ROBOTS` off deliberately.
- **Secrets are redacted** in findings, evidence and reports; the raw value stays in the evidence
  file on disk so you can verify it yourself.
- **Identify yourself.** The default User-Agent says `authorized security assessment`; keep it so
  target operators can see who is knocking.

---

## Limitations

Stated plainly, because a scanner that overstates coverage is worse than one that admits gaps:

- **Information disclosure, not exploitation.** Nexus proves that data *is exposed*; it does not
  weaponise it. Findings carry confidence and validation status, not guaranteed impact.
- **Optional tools gate depth.** Without `subfinder`/`amass`, subdomain coverage is limited to
  crt.sh and passive DNS; without `katana`/`gau`, endpoint discovery relies on the built-in
  crawler; without `nmap`, no port scanning happens. Every gap is recorded as a limitation.
- **crt.sh and GitHub rate limit.** Public APIs return HTTP 429 under load. Nexus degrades
  gracefully and records it; set `NEXUS_GITHUB_TOKEN` for a much higher GitHub quota.
- **JavaScript-heavy applications** are under-analysed unless browser rendering is enabled
  (Playwright + Chromium required).
- **Authenticated areas are out of scope** by design: Nexus scans anonymously. Logged-in-only
  disclosure needs a separate, credential-driven pass.
- **No WAF evasion.** Requests are ordinary and polite; a blocking WAF will simply look like a
  small result set.
- **SQLite is single-node.** Concurrent heavy scans against one SQLite file can contend for the
  write lock; use PostgreSQL for teams or parallel scanning.
- **The dashboard build is optional** and requires Node.js. The API and CLI work without it.

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Linux and Windows install, manual setup, verified steps |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Component diagram, data flow, graph model, database schema, how to add a phase |
| [docs/SCANNING_PHASES.md](docs/SCANNING_PHASES.md) | One section per phase: checks, evidence, findings, settings, limitations |
| [docs/API.md](docs/API.md) | Every endpoint, WebSocket event, payload and `curl` example |
| [docs/LINUX_DEPLOYMENT.md](docs/LINUX_DEPLOYMENT.md) | Kali/Ubuntu/Debian deployment, optional tools, systemd, nginx, PostgreSQL, backups |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Symptom → cause → fix for the issues people actually hit |

---

## Contributing

1. Read `CONTRACTS.md` — it is authoritative for module boundaries, the phase contract and the
   API shape.
2. Keep every HTTP request inside `ctx.http` (scope + rate limiting live there).
3. Never emit a finding without evidence, and never report `completed` for checks that did not run.
4. Add a test next to the code you changed; the fixture app covers every detection class.

---

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 Nexus Security Scanner contributors.
