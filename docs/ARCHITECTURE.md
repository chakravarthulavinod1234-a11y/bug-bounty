# Architecture

This document describes how Nexus Security Scanner is put together: the components, the way a
scan flows through them, the in-memory discovery model, the concurrency/rate-limiting design, the
database schema, and how to add a new phase.

It is written to be read together with `CONTRACTS.md` (the authoritative module contract) and
`scanner/engine/registry.py` (the authoritative phase list).

---

## 1. Design goals

| Goal | How it is met |
| --- | --- |
| **Honest results** | A phase returns a real `PhaseStatus` plus explicit `limitations`; it can never claim `completed` for work it skipped |
| **Evidence first** | Every finding carries request/response evidence, a detection method, confidence and a stable fingerprint |
| **Bounded by construction** | Every loop has a ceiling from `Settings`; global rate limit, concurrency cap, response size cap, timeouts |
| **Scope-safe** | One `ScopeManager` gates every request; third-party hosts require explicit approval |
| **Single writer** | Only the orchestrator persists; phases mutate an in-memory graph |
| **Separable engine** | `scanner/` has no FastAPI/ORM imports, so the engine is testable and usable headless via the CLI |
| **Data-driven detection** | Patterns, signatures, fingerprints and wordlists live in `intelligence/` as JSON, not in code |

---

## 2. Component diagram

```mermaid
graph TD
    subgraph Clients
        UI["React dashboard<br/>dashboard/frontend"]
        CLI["CLI<br/>cli.py"]
        EXT["Scripts / curl"]
    end

    subgraph API["FastAPI application — backend/"]
        ROUTES["REST routes<br/>backend/api/routes"]
        WS["WebSocket endpoint<br/>backend/api/websocket"]
        BUS["EventBus (pub/sub)<br/>backend/api/websocket/events.py"]
        MW["Middleware<br/>backend/api/middleware"]
        SM["ScanManager<br/>backend/core/scan_manager.py"]
        LOG["Logging config<br/>backend/core/logging_config.py"]
    end

    subgraph Engine["Scanning engine — scanner/"]
        ORCH["ScanOrchestrator<br/>backend/core/orchestrator.py"]
        PH["11 phases<br/>scanner/phases/phase01…phase11"]
        REG["Phase registry<br/>scanner/engine/registry.py"]
        CTX["ScanContext<br/>scanner/engine/base.py"]
        HTTP["HttpEngine<br/>scanner/engine/http.py"]
        SCOPE["ScopeManager<br/>scanner/engine/scope.py"]
        GRAPH["DiscoveryGraph<br/>scanner/engine/graph.py"]
        DET["Detection<br/>scanner/detection"]
        INTEG["Tool integrations<br/>scanner/integrations"]
        INTEL["Intelligence JSON<br/>intelligence/"]
    end

    subgraph Persistence
        PERSIST["ScanPersister<br/>backend/repositories/persistence.py"]
        ORM["SQLAlchemy models<br/>backend/models/models.py"]
        DB[("SQLite / PostgreSQL")]
    end

    subgraph Output
        REP["ReportGenerator<br/>reporting/generators"]
        FILES["storage/reports/*"]
        EV["storage/evidence/*"]
    end

    UI -->|"REST + WS"| ROUTES
    UI --> WS
    CLI --> SM
    EXT --> ROUTES
    ROUTES --> SM
    WS --> BUS
    SM --> ORCH
    ORCH --> REG
    ORCH --> CTX
    CTX --> HTTP
    CTX --> GRAPH
    HTTP --> SCOPE
    PH --> CTX
    PH --> DET
    PH --> INTEG
    DET --> INTEL
    INTEG --> INTELL["external tools<br/>subfinder / httpx / katana / nmap"]
    ORCH -->|events| BUS
    ORCH -->|flush| PERSIST
    PH -->|evidence| EV
    PERSIST --> ORM
    ORM --> DB
    ROUTES --> REP
    REP --> FILES
    REP --> DB
```

---

## 3. Module responsibilities

### `scanner/engine/` — the framework-free core

| Module | Responsibility |
| --- | --- |
| `config.py` | `Settings` dataclass (env-var driven, validated/coerced by `apply()`), path constants (`STORAGE_DIR`, `EVIDENCE_DIR`, `REPORT_DIR`, `LOG_DIR`, `INTELLIGENCE_DIR`, `FRONTEND_DIST`), the mutable `settings` singleton, URL redaction helper |
| `records.py` | Plain dataclasses exchanged between orchestrator and phases: `HostRecord`, `SubdomainRecord`, `DnsRecord`, `EndpointRecord`, `JsFileRecord`, `ApiRouteRecord`, `ParameterRecord`, `DocumentRecord`, `FindingRecord`, `EvidenceRecord`, `PhaseResult`; plus `PhaseStatus`, `Severity`, `ValidationStatus` enums and the `fingerprint()` helper |
| `scope.py` | `ScopeManager`: registrable-domain calculation (`base_domain`), approved/rejected/pending/third-party host sets, `can_request()`, `normalise()`, non-HTTP port filtering, `summary()` |
| `http.py` | `HttpEngine`: single shared `httpx` client, `_RateLimiter`, robots.txt fetch/parse, body decoding, size truncation, in-flight request accounting (`request_count`), `redact()` / `response_excerpt()` helpers for evidence |
| `graph.py` | `DiscoveryGraph`: the in-memory scan state (hosts, subdomains, DNS, assets, endpoints, JS files, API routes, parameters, documents, findings, limitations) with dedupe-on-insert and `summary()` |
| `base.py` | `BasePhase` (abstract `run(ctx)`), `ScanContext` (the only API a phase may use), `ScanCancelled`, `checkpoint()` for cooperative cancellation, `add_finding()`, `save_evidence()`, `remember()` / `fetch_and_remember()` document caching |
| `registry.py` | `PHASE_SPECS` (number, key, name, module, class name, description), `load_phase_classes()`, `phase_metadata()` |

### `scanner/phases/phaseNN_<key>/` — the checks

One package per phase; each `phase.py` exports exactly the class named in the registry. Phases are
independent: they communicate **only** through `ctx.graph` and `ctx.http`. Ordering constraints are
documented in `CONTRACTS.md` §4 (e.g. Phase 1 must populate hosts, Phase 4 reads cached documents,
Phase 11 runs last).

### `scanner/detection/`

`intel.py` loads JSON from `intelligence/` with an `lru_cache` and a built-in fallback per family, so
a missing or malformed data file degrades a check instead of crashing a scan. `secrets.py` and
`sensitive.py` implement signature matching and redaction.

### `scanner/integrations/`

Thin, timeout-bounded wrappers around external binaries (`subfinder`, `httpx`, `katana`, `nmap`,
`amass`, `gau`, …). Each wrapper answers "is this tool available, and what version?" so Phase 1 can
report integration status through `ToolIntegration` rows, and every call is bounded and cancellable.

### `backend/` — API and persistence

| Module | Responsibility |
| --- | --- |
| `backend/core/orchestrator.py` | Sequentially runs phases, owns the `HttpEngine` context, emits progress events, periodically flushes the graph, computes the final scan status, handles cancellation |
| `backend/core/scan_manager.py` | Creates scan rows, spawns orchestrator tasks, forwards events to the `EventBus`, supports stop/wait/shutdown |
| `backend/core/logging_config.py` | Console + rotating-file logging from `LOG_DIR`, level from `NEXUS_LOG_LEVEL` |
| `backend/api/routes/` | REST endpoints from `CONTRACTS.md` §6 (scans, findings, assets, reports, settings, tools, dashboard stats) |
| `backend/api/websocket/` | `/ws/scans/{scan_id}` handler + the in-process `EventBus` (per-scan queues, 400-event history, `connected` + `snapshot` on connect) |
| `backend/api/middleware/` | Request logging / error shaping |
| `backend/repositories/persistence.py` | `ScanPersister`: upserts graph records into the ORM, records per-phase results, writes `ScanLog` lines, finalises the scan row |
| `backend/database/session.py` | Engine/session factory, SQLite pragmas (WAL, foreign keys), `init_db()`, additive column migrations for older databases |
| `backend/models/models.py` | All SQLAlchemy models with `to_dict()` (see schema below) |
| `backend/schemas/` | Pydantic request/response models for the API |

### `reporting/`

`ReportGenerator(db)` builds a context from the database (`build_context(scan_id)`) and renders it
with Jinja2 (HTML), ReportLab (PDF), and native serialisers (JSON/CSV). Each generation writes a
file under `storage/reports/` and inserts a `Report` row whose `path` is absolute and whose
`filename` is the download name.

### `dashboard/frontend/`

React + TypeScript + Vite + Tailwind. Built into `dashboard/frontend/dist`, which the API serves
when `NEXUS_SERVE_FRONTEND=true`. It consumes only the REST + WebSocket contract — no server-side
rendering, no separate backend.

---

## 4. Data flow

```mermaid
sequenceDiagram
    participant C as Client (UI/CLI)
    participant A as REST API
    participant M as ScanManager
    participant O as Orchestrator
    participant P as Phase N
    participant G as DiscoveryGraph
    participant S as ScanPersister
    participant D as Database
    participant B as EventBus
    participant W as WebSocket

    C->>A: POST /api/scans {target_url, authorization_confirmed}
    A->>M: create_scan()
    M->>D: INSERT scan (status=pending)
    M->>O: start task
    O->>B: scan_started {scope, phases}
    B-->>W: broadcast
    loop for each phase 1..11
        O->>B: phase_started {number, name}
        O->>P: await phase.run(ctx)
        P->>G: add_host / add_endpoint / add_finding …
        P->>P: save_evidence() → storage/evidence/<scan_id>/
        P-->>O: PhaseResult(status, stats, limitations)
        O->>S: flush_graph(final=True)
        S->>D: upsert hosts, endpoints, findings, …
        O->>B: phase_finished {status, stats, findings, progress}
    end
    O->>G: summary()
    O->>S: finalize_scan(status, summary)
    S->>D: UPDATE scan (status, summary, duration)
    O->>B: scan_finished {status, summary}
    C->>A: GET /api/scans/{id}/findings
    A->>D: SELECT findings
    D-->>A: rows
    A-->>C: JSON
    C->>A: POST /api/scans/{id}/reports {format}
    A->>D: SELECT scan + findings
    A->>A: ReportGenerator.generate() → storage/reports/
    A-->>C: 201 Report {filename, download_url}
```

Key invariants:

1. **The orchestrator is the only writer.** Phases never touch a session; they mutate the graph.
2. **Events are advisory.** A failing WebSocket subscriber never breaks a scan (`_emit` swallows
   sink errors).
3. **Intermediate persistence exists.** A periodic flush (every ~2.5 s) plus a flush after each
   phase means a long scan is visible — and crash-survivable up to the last flush.
4. **Cancellation is cooperative.** `ctx.checkpoint()` raises `ScanCancelled`; the orchestrator marks
   the running phase `skipped` and the scan `cancelled`.

---

## 5. Discovery graph model

`DiscoveryGraph` is the scan's working memory. Records are deduplicated at insert time (by URL,
hostname, or a content fingerprint), so two phases discovering the same endpoint converge on one
node.

```mermaid
graph LR
    HOST["HostRecord<br/>hostname, ip, port,<br/>status, title, server,<br/>technologies[]"]
    SUB["SubdomainRecord<br/>name, source,<br/>resolved, ips[]"]
    DNS["DnsRecord<br/>name, type, value, ttl"]
    ASSET["AssetRecord<br/>kind, value, url, meta"]
    EP["EndpointRecord<br/>url, method, status,<br/>content_type, params[]"]
    PARAM["ParameterRecord<br/>name, location, sample"]
    JS["JsFileRecord<br/>url, size, sha256"]
    API["ApiRouteRecord<br/>url, method, kind"]
    DOC["DocumentRecord<br/>url, body, content_type"]
    FIND["FindingRecord<br/>title, severity, evidence[]"]

    SUB -->|resolves to| HOST
    DNS -->|annotates| SUB
    HOST -->|serves| EP
    EP -->|has| PARAM
    EP -->|links| JS
    JS -->|reveals| API
    EP -->|body cached as| DOC
    EP -->|produces| FIND
    HOST -->|classified as| ASSET
```

Readers used by phases: `.hosts`, `.subdomains`, `.dns_records`, `.assets`, `.endpoints`,
`.js_files`, `.api_routes`, `.parameters`, `.findings`, `.documents`, plus `.live_hosts()`,
`.live_origins()`, `.js_urls()`, `.endpoint_urls()`, `.documents_of(*content_types)`.

Asset `kind` values in use: `domain, subdomain, host, ip, technology, service, api, graphql,
admin_panel, staging, documentation, cdn, object_storage, upload_service, monitoring,
debug_interface, integration, cloud_reference, storage_bucket, osint_artifact, package, repository,
other`.

The graph also holds `limitations` (per phase key). Every limitation a phase records is copied into
`PhaseResult.limitations`, persisted on `scan_phases.limitations`, surfaced in the UI and printed in
reports — that is how the scanner stays honest about partial coverage.

`summary()` produces the counters stored in `scans.summary`:

```json
{
  "hosts": 4, "live_hosts": 3, "subdomains": 11, "dns_records": 9, "assets": 17,
  "endpoints": 84, "js_files": 6, "api_routes": 9, "parameters": 41, "documents": 84,
  "findings": 12, "findings_high": 3, "findings_medium": 5,
  "findings_low": 3, "findings_informational": 1
}
```

---

## 6. Concurrency and rate limiting

```
                ┌─────────────────────────────┐
  phase.run ───▶│ HttpEngine.fetch()          │
                │  1. ScopeManager.can_request│  out of scope → no request
                │  2. _RateLimiter.acquire()  │  global N req/sec token pacing
                │  3. cache lookup (URL)      │  repeated URL → cached response
                │  4. robots.txt check        │  if NEXUS_RESPECT_ROBOTS
                │  5. httpx request (timeout, │  NEXUS_CONNECT_TIMEOUT / REQUEST_TIMEOUT
                │     streamed, size-capped)  │  NEXUS_MAX_RESPONSE_BYTES
                │  6. decode + record stat    │  request_count++, HttpResponse
                └─────────────────────────────┘
```

- **One `HttpEngine` per scan**, created by the orchestrator inside `async with`, shared by all
  phases. Connection pooling and HTTP/2 reuse come from it, and so does a single honest request
  counter.
- **Global pacing.** `_RateLimiter` serialises starts so the whole scan never exceeds
  `NEXUS_RATE_LIMIT` requests per second, regardless of how many phases or fan-out helper tasks
  are active.
- **Concurrency.** `NEXUS_CONCURRENCY` bounds in-flight requests; phases that fan out use
  `ctx.http.fetch_many(urls)` or their own bounded `asyncio.gather` batches.
- **Bounded loops.** Each phase caps its work using `max_urls_per_host`, `max_total_endpoints`,
  `max_js_files`, `max_hosts`, `crawl_depth` — all overridable per scan through
  `POST /api/scans {config:{…}}`.
- **Cancellation.** `await ctx.checkpoint()` inside long loops raises `ScanCancelled` promptly, so
  Stop is responsive rather than waiting for a phase to finish.
- **Persistence concurrency.** `ScanPersister.flush_graph()` runs on the event loop between phases
  and from a periodic flusher task; SQLite uses WAL plus a 30 s busy timeout to tolerate readers.

---

## 7. Persistence schema summary

17 tables, all defined in `backend/models/models.py`. Every model exposes `to_dict()`; child rows
cascade on scan deletion.

| Table | Purpose |
| --- | --- |
| `scans` | One row per scan: target, root domain, label, status (`pending/running/completed/partial/failed/cancelled`), authorisation flag, per-scan `config`, `scope`, `summary`, `current_phase`, `progress`, timings, error |
| `scan_phases` | One row per (scan, phase): status, message, `stats`, `limitations`, error, requests made, findings count, duration — unique on `(scan_id, number)` |
| `assets` | Classified discovered assets (`kind`, `value`, `url`, `meta`), unique on `(scan_id, kind, value)` |
| `subdomains` | Discovered subdomains with source, resolution state, IPs and in-scope flag |
| `hosts` | Live/probed hosts: hostname, IP, port, scheme, URL, status code, title, server, technology list |
| `dns_records` | A/AAAA/CNAME/MX/TXT/NS records with TTL and source |
| `technologies` | Fingerprinted technologies per host with category, version, confidence and source |
| `endpoints` | Discovered URLs: method, path, status, content type, parameters, source, `requires_auth`, hash-unique per scan |
| `parameters` | Parameter inventory: name, location (`query/body/path/header/cookie`), endpoint URL, sample value |
| `js_files` | JavaScript files: URL, size, sha256, discovery source |
| `api_routes` | API routes extracted from JS/docs: URL, method, kind (`rest/graphql/openapi/…`) |
| `findings` | The findings themselves: title, category, severity, confidence, description, affected URL/asset, phase + phase key, detection method, impact, attack scenario, remediation, validation status, CVSS, CWE/CVE lists, tags, meta, fingerprint (unique per scan) |
| `evidence` | Evidence attached to a finding: type, request text, response excerpt, file path, meta |
| `reports` | Generated reports: format, filename, absolute path, size, timestamp |
| `scan_settings` | Persisted key/value setting overrides (JSON) so UI changes survive a restart |
| `tool_integrations` | Detected external tools: name, category, availability, resolved path, version, last checked, notes |
| `scan_logs` | Per-scan log lines (level, phase key, message, timestamp) powering the live log view |

Indexes worth knowing: `scans.status`, `findings.(scan_id, severity)`, `findings.category`,
`endpoints.url_hash`, `assets.(scan_id, kind)`, `scan_logs.(scan_id, created_at)`; plus unique
constraints that make persistence idempotent (`uq_host`, `uq_endpoint`, `uq_finding`, `uq_asset`,
`uq_subdomain`, `uq_tech`, `uq_param`, `uq_jsfile`, `uq_apiroute`, `uq_scan_phase`).

`schema bootstrap` is `init_db()`: `Base.metadata.create_all()` plus `_apply_additive_migrations()`,
which `ALTER TABLE … ADD COLUMN`s any column introduced after 1.0 (listed in `_EXPECTED_COLUMNS`).
That keeps an existing SQLite file usable across upgrades without a migration cycle. Alembic is also
configured (`alembic.ini`, `alembic/`) for teams that prefer versioned migrations.

---

## 8. Extension guide — adding a phase

A phase is a registry entry, a package, a class, and tests. Nothing else changes: the orchestrator
discovers phases from the registry, the UI reads `/api/phases`, and reports group findings by phase
key.

**Step 1 — register it.** Add a `PhaseSpec` to `PHASE_SPECS` in `scanner/engine/registry.py`
(order matters; validation must stay last):

```python
PhaseSpec(12, "my_check", "My New Check",
          "scanner.phases.phase12_my_check.phase", "Phase12MyCheck",
          "One-line description shown in the UI and the API"),
```

**Step 2 — create the package.**

```
scanner/phases/phase12_my_check/__init__.py     # re-export the class
scanner/phases/phase12_my_check/phase.py
```

**Step 3 — implement the class.**

```python
"""Phase 12 — my new check."""

from __future__ import annotations

from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.records import (
    PhaseResult, Severity, ValidationStatus,
)


class Phase12MyCheck(BasePhase):
    number = 12
    key = "my_check"
    name = "My New Check"
    description = "Detects … on the primary origins."

    async def run(self, ctx: ScanContext) -> PhaseResult:
        origins = ctx.graph.live_origins()
        if not origins:
            return PhaseResult.skipped("no live origin discovered by phase 1")

        findings = 0
        checked = 0
        for origin in origins[: ctx.settings.max_hosts]:
            await ctx.checkpoint()          # cancellable
            resp = await ctx.http.fetch(origin)   # scoped + rate limited
            if not resp.ok:
                continue
            checked += 1
            if "X-My-Marker" in resp.headers:
                ctx.add_finding(
                    title="My marker header exposed",
                    category="header_disclosure",
                    severity=Severity.LOW,
                    description="The X-My-Marker header leaks an internal build id.",
                    affected_url=resp.url,
                    affected_asset=resp.url,
                    phase=self.number,
                    phase_key=self.key,
                    detection_method="response header match: x-my-marker",
                    confidence=0.85,
                    evidence=[ctx.http_evidence(resp)],
                    remediation="Remove the header in production.",
                    cwe=["CWE-200"],
                    validation_status=ValidationStatus.SUSPECTED,
                )
                findings += 1

        if checked == 0:
            return PhaseResult.partial(
                "no origin could be fetched",
                limitations=["all origin fetches failed"],
            )
        return PhaseResult.partial(
            f"{findings} finding(s) across {checked} origin(s)",
            limitations=[] if findings else [],
            origins_checked=checked,
            findings=findings,
        )


__all__ = ["Phase12MyCheck"]
```

Rules a phase must follow:

- Talk to the world **only** through `ctx` (never raw `httpx`/`aiohttp`) so scope, rate limiting,
  caching and the request counter stay truthful.
- Bound every loop with `ctx.settings.*`; `await ctx.checkpoint()` inside long loops.
- Any finding needs concrete evidence; a suspicious string is not a finding.
- Report `partial`/`skipped`/`unsupported` with explicit `limitations` rather than `completed` when a
  check did not actually run.
- Put detection *data* (patterns, paths, signatures) in `intelligence/`, not in code, and keep the
  file valid JSON (the release test suite validates it).
- Write any files under `ctx.evidence_dir` only.

**Step 4 — test it.** Add `tests/scanner/test_phase12_my_check.py` using the `fixture_server` and
`db` fixtures from `tests/conftest.py`; run the phase directly with a real `ScanContext` (or through
the orchestrator with `phases=[Phase12MyCheck()]`).

**Step 5 — document it.** Add a section to `docs/SCANNING_PHASES.md` (the release test asserts every
registry key has a section) and a row to the README phase table.

---

## 9. Deployment topology

```mermaid
graph LR
    U["Browser"] -->|"HTTPS 443"| NG["nginx<br/>TLS termination"]
    NG -->|"/ → static"| DIST["dashboard/frontend/dist"]
    NG -->|"/api, /ws"| APP["uvicorn + FastAPI<br/>127.0.0.1:8000"]
    APP --> DB[("PostgreSQL")]
    APP --> ST["storage/<br/>evidence, reports"]
    APP --> LOGS["logs/"]
```

Run the API as an unprivileged system user under systemd, bind it to `127.0.0.1`, and let nginx own
TLS and the WebSocket upgrade. Details and ready-to-edit unit/proxy configs are in
[LINUX_DEPLOYMENT.md](LINUX_DEPLOYMENT.md).
