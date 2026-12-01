# NEXUS CONTRACTS (authoritative for parallel development)

Repo root: `/workspace/tasks/8750b671-31d0-4efd-bf4a-725aba87e2ea/nexus-security`
Run everything with `cd` into that directory. Python 3.12, Node 24 available.
**Do not edit files outside your assigned ownership list.** Other engineers are editing them concurrently.

## 0. Ownership map (do not write outside your list)

| Owner | Paths |
| --- | --- |
| core (already written, read-only for you) | `scanner/engine/{config,records,scope,http,graph,base,registry}.py`, `backend/models/models.py`, `backend/database/session.py`, `backend/repositories/persistence.py`, `backend/core/{orchestrator,scan_manager,logging_config}.py`, `backend/api/websocket/events.py`, `scanner/detection/intel.py` |
| T1 | `scanner/phases/phase01_attack_surface/**`, `scanner/integrations/**`, `intelligence/fingerprints/**` |
| T2 | `scanner/phases/phase02_endpoint_discovery/**`, `scanner/phases/phase03_javascript_analysis/**` |
| T3 | `scanner/phases/phase04_sensitive_information/**`, `scanner/detection/{secrets,sensitive}.py`, `intelligence/signatures/**`, `intelligence/patterns/sensitive_info.json` |
| T4 | `scanner/phases/phase05_disclosure_locations/**`, `scanner/phases/phase06_error_disclosure/**`, `intelligence/wordlists/**`, `intelligence/patterns/error_signatures.json`, `intelligence/rules/disclosure_rules.json` |
| T5 | `scanner/phases/phase07_auth_disclosure/**`, `scanner/phases/phase08_header_disclosure/**`, `intelligence/rules/{headers,headers_rules,auth_rules}.json` |
| T6 | `scanner/phases/phase09_cloud_storage/**`, `scanner/phases/phase10_osint/**`, `scanner/phases/phase11_validation/**`, `intelligence/patterns/cloud_providers.json`, `intelligence/rules/cloud_rules.json`, `intelligence/rules/osint_rules.json` |
| T7 | `backend/api/**` (except `websocket/events.py`), `backend/schemas/**`, `backend/core/task_queue.py`, `main.py` |
| T8 | `dashboard/frontend/**` (entire Vite app) |
| T9 | `reporting/**`, `cli.py` |
| T10 | `tests/fixtures/testapp/**`, `scripts/**`, `docs/**`, `README.md`, `LICENSE`, `.gitignore`, `.env.example` |
| root | everything else, integration fixes |

Data files you create must be valid JSON and **inside your owned directory**.

## 1. Phase contract

Every phase module lives at `scanner/phases/phaseNN_<key>/phase.py` and exports the class named in
`scanner/engine/registry.py`. `scanner/phases/phaseNN_<key>/__init__.py` already re-exports it.

```python
from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.records import PhaseResult, PhaseStatus, Severity, EvidenceRecord, ValidationStatus

class Phase01AttackSurface(BasePhase):
    number = 1
    key = "attack_surface"
    name = "Attack Surface Enumeration"
    description = "..."

    async def run(self, ctx: ScanContext) -> PhaseResult:
        ...
        return PhaseResult.completed("message", hosts=3, subdomains=11)
        # or PhaseResult.partial("msg", limitations=["subfinder not installed"], stats...)
        # or PhaseResult.skipped / .unsupported / .failed
```

`PhaseResult` fields: `status, message, stats: dict, limitations: list[str], error`. Helpers
`PhaseResult.completed(msg, **stats)`, `.partial(msg, limitations=[...], **stats)`,
`.skipped(msg)`, `.unsupported(msg, limitations=[...])`, `.failed(msg, error=...)`.

**A phase must never claim `completed` when it did not run its checks.** Use `partial` with explicit
limitations when e.g. an external tool is missing or the crawl budget was hit.

## 2. ScanContext API (the only way a phase talks to the world)

```python
ctx.scan_id: str
ctx.target_url: str                  # the URL the operator entered
ctx.settings: Settings               # see scanner/engine/config.py
ctx.scope: ScopeManager              # ctx.scope.origin, .root_host, .root_domain, .can_request(url)
ctx.http: HttpEngine                 # await ctx.http.fetch(url, method="GET", headers=None, data=None,
                                     #   use_cache=True, max_bytes=None, allow_out_of_scope=False) -> HttpResponse
                                     # await ctx.http.fetch_many(urls) -> list[HttpResponse]
                                     # await ctx.http.head(url)
ctx.graph: DiscoveryGraph            # shared discovery state
ctx.evidence_dir: Path               # write evidence files here only
ctx.logger: logging.Logger
ctx.options: dict                    # scan config overrides (may be empty)
await ctx.emit("phase_log", phase=self.key, message="...")
await ctx.checkpoint()               # cooperative cancellation point; raises ScanCancelled
ctx.check_cancelled()
ctx.note("...")                      # scan-level note
ctx.save_evidence("name.json", content, subdir="") -> str path
ctx.remember(resp, source="")        # cache a fetched body for later phases (Phase 4 reads these!)
await ctx.fetch_and_remember(url, source="") -> HttpResponse
ctx.add_finding(title=..., category=..., severity=Severity.HIGH, description=...,
                affected_url=..., affected_asset=..., phase=self.number,
                detection_method=..., confidence=0.8, evidence=[ctx.http_evidence(resp)],
                impact=..., attack_scenario=..., remediation=..., cwe=["CWE-200"],
                phase_key=self.key, tags=[...], meta={...},
                validation_status=ValidationStatus.SUSPECTED, cvss_score=None)
ctx.http_evidence(resp, extra=None) -> EvidenceRecord
```

`HttpResponse`: `.url .status .headers(dict, lowercase keys) .text .content_type .elapsed_ms .error
.truncated .redirected_to .method .from_cache`, `.ok`, `.reachable`, `.header(name)`, `.json()`.

## 3. DiscoveryGraph API

Writers: `add_host(HostRecord)`, `add_subdomain(SubdomainRecord)`, `add_dns(DnsRecord)`,
`add_asset(kind, value, source="", url=None, meta={})`, `add_endpoint(EndpointRecord) -> bool(new)`,
`add_js(JsFileRecord)`, `add_api_route(ApiRouteRecord)`, `add_parameter(ParameterRecord)`,
`add_document(DocumentRecord)`, `add_finding(...)` (use `ctx.add_finding`), `add_limitation(key, msg)`.

Readers: `.hosts` (dict hostname->HostRecord), `.subdomains`, `.dns_records`, `.assets`, `.endpoints`,
`.js_files`, `.api_routes`, `.parameters`, `.findings`, `.documents` (dict url->DocumentRecord),
`.live_hosts()`, `.live_origins()`, `.js_urls()`, `.endpoint_urls()`, `.documents_of(*content_prefixes)`,
`.summary()`, `.limitations`.

`asset` kinds in use: `domain, subdomain, host, ip, technology, service, api, graphql, admin_panel,
staging, documentation, cdn, object_storage, upload_service, monitoring, debug_interface, integration,
cloud_reference, storage_bucket, osint_artifact, package, repository, other`.
Record classes are in `scanner/engine/records.py` (read it before coding).

## 4. Phases other phases depend on (do not break these invariants)

* **P1 must** populate `graph.hosts` for every live host (with `.status_code`, `.url`, `.title`,
  `.server`, `.technologies`) and `graph.live_origins()`. Everything downstream iterates those.
  It must also ingest the root target itself as a host even if subdomain enumeration is unavailable.
* **P2 must** populate `graph.endpoints` for every discovered URL with `.params`, `.status_code`,
  `.content_type`, `.source`, and register JS files via `graph.add_js`.
* **P3 must** populate `graph.js_files` (from P2's list plus any new ones) and `graph.api_routes`.
* **P4 reads `ctx.graph.documents`** — the bodies cached by P1/P2/P3/P5 etc. If the corpus is empty it
  must fetch a bounded set of seed URLs itself (`ctx.graph.live_origins()` + home page).
* **P11 runs last** and calls `ctx.graph.findings` (all findings from 1-10). It must only adjust
  confidence/validation on existing findings and add dedup/severity calibration findings; it must not
  invent findings without evidence.

## 5. Database models (already written; use them, do not change them)

`backend/models/models.py`: `Scan, ScanPhase, Asset, Subdomain, Host, DnsRecordModel, Technology,
Endpoint, Parameter, JsFile, ApiRoute, Finding, Evidence, Report, ScanSetting, ToolIntegration, ScanLog`.
Every model has `to_dict()`. Scan statuses: `pending|running|completed|partial|failed|cancelled`.
Phase statuses are `PhaseStatus` values (`completed|partially_completed|failed|skipped|unsupported|pending|running`).

Sessions: `from backend.database.session import get_db, get_session_factory, db_session, init_db`.

## 6. HTTP API contract (T7 implements, T8 consumes, T9 CLI uses)

All JSON. Base path `/api`. Errors: `{"detail": "..."}` with proper status codes.

| Method | Path | Body / query | Response |
| --- | --- | --- | --- |
| GET | `/api/health` | – | `{"status":"ok","version":"1.0.0","database":"ok"}` |
| GET | `/api/phases` | – | `{"phases":[{number,key,name,description}]}` |
| POST | `/api/scans` | `{target_url, label?, authorization_confirmed: true, auto_start?: bool, config?: {}}` | `201 Scan` |
| GET | `/api/scans` | `?status=&limit=50&offset=0&search=` | `{"items":[Scan],"total":N,"limit":..,"offset":..}` |
| GET | `/api/scans/{scan_id}` | – | `Scan` with `"phases":[...]` |
| POST | `/api/scans/{scan_id}/start` | – | `{"scan_id","status":"running"}` or `409` |
| POST | `/api/scans/{scan_id}/stop` | – | `{"scan_id","status":"cancelling"}` |
| DELETE | `/api/scans/{scan_id}` | – | `{"deleted":true}` |
| GET | `/api/scans/{scan_id}/progress` | – | `{"scan_id","status","progress","current_phase","phases":[PhaseDict],"summary":{}}` |
| GET | `/api/scans/{scan_id}/assets` | `?kind=` | `{"items":[Asset],"hosts":[Host],"subdomains":[Subdomain],"technologies":[Technology],"dns":[DnsRecord],"total":N}` |
| GET | `/api/scans/{scan_id}/endpoints` | `?search=&method=&limit=&offset=` | `{"items":[Endpoint],"total":N}` |
| GET | `/api/scans/{scan_id}/javascript` | – | `{"items":[JsFile],"api_routes":[ApiRoute],"total":N}` |
| GET | `/api/scans/{scan_id}/findings` | `?severity=&search=&limit=&offset=` | `{"items":[Finding],"total":N,"counts":{severity:n}}` |
| GET | `/api/scans/{scan_id}/logs` | `?limit=200` | `{"items":[ScanLog]}` |
| GET | `/api/scans/{scan_id}/reports` | – | `{"items":[Report]}` |
| POST | `/api/scans/{scan_id}/reports` | `{"format":"html\|pdf\|json\|csv"}` | `201 Report` |
| GET | `/api/scans/{scan_id}/reports/{report_id}/download` | – | file (FileResponse) |
| GET | `/api/scans/{scan_id}/export/{format}` | format in html/pdf/json/csv | generates + returns file |
| GET | `/api/findings` | `?severity=&scan_id=&search=&limit=&offset=` | `{"items":[Finding],"total":N,"counts":{...}}` |
| GET | `/api/dashboard/stats` | – | `{total_scans, completed_scans, running_scans, failed_scans, total_assets, total_endpoints, total_findings, severity_counts:{critical,high,medium,low,informational}, recent_scans:[Scan], severity_by_scan:[{scan_id,target_url,critical,high,medium,low,informational}], findings_by_category:[{category,count}], findings_by_phase:[{phase,count}], assets_by_kind:[{kind,count}]}` |
| GET | `/api/settings` | – | `{settings:{...all Settings fields, github_token redacted...}, integrations:[ToolIntegration]}` |
| PUT | `/api/settings` | partial Settings dict | `{settings:{...}}` |
| GET | `/api/tools` | – | `{"integrations":[ToolIntegration]}` |
| POST | `/api/tools/refresh` | – | `{"integrations":[...]}` |
| GET | `/api/scans/{scan_id}/scope` | – | `{"scope":{...}}` |
| POST | `/api/scans/{scan_id}/scope/approve` | `{"host":"..."}` | `{"scope":{...}}` |
| WS | `/ws/scans/{scan_id}` | – | JSON events (below) |

`Scan` JSON: exactly `Scan.to_dict(include_phases=True)` from the model (keys: id, target_url,
root_domain, label, status, authorization_confirmed, config, scope, summary, current_phase, progress,
created_at, started_at, finished_at, duration_seconds, error, phases).
`PhaseDict`: `ScanPhase.to_dict()` keys: number, key, name, status, message, stats, limitations,
error, requests_made, findings_count, started_at, finished_at, duration_seconds.
Finding/Endpoint/Asset/etc: their `to_dict()`.

WebSocket events (emitted by the orchestrator through `backend/api/websocket/events.bus`):
`scan_started, scan_queued, phase_started, phase_finished, phase_log, assets_update, scan_finished,
scan_cancelled, scan_cancelling`. Payloads are the dicts the orchestrator publishes (see
`backend/core/orchestrator.py`). On connect the server sends `{"event":"connected","scan_id":...}` and,
if the scan is not running, a final `{"event":"snapshot", ...}` built from the DB.

## 7. Settings

`from scanner.engine.config import settings, Settings`. `settings` is a mutable process-wide singleton;
`Settings().apply(dict)` returns a coerced copy. Field names are the API keys for `/api/settings`
(e.g. `request_timeout`, `rate_limit`, `concurrency`, `crawl_depth`, `max_response_bytes`,
`respect_robots`, `enable_*`, `*_path`, `github_token`, `database_url`).

## 8. Orchestrator

`ScanOrchestrator(scan_id, target_url, settings=..., options=..., scope=..., persister=...,
progress_sink=..., phases=[...], evidence_dir=...)` → `await .run()` → `{"scan_id","status","summary","error"}`.
It is already written. Phases are auto-loaded from `registry.PHASE_SPECS`; to test a single phase,
pass `phases=[MyPhase()]` and a `ScanPersister` from `backend.repositories.persistence`.

## 9. Reporting

`reporting/generators/` must expose:
```python
class ReportGenerator:
    def __init__(self, db: Session)
    def generate(self, scan_id: str, fmt: str) -> Report   # fmt in {"html","pdf","json","csv"}; writes file, inserts Report row
    def build_context(self, scan_id: str) -> dict          # all data for templates
```
`Report` row `.path` is absolute; `.filename` is the download name.

## 10. Style / quality rules

* Type hints everywhere; `from __future__ import annotations`; no `print()` in library code (use logger).
* Never invent findings: every `add_finding` needs concrete evidence (a response, a header, a code snippet).
* Every HTTP request goes through `ctx.http` (scope + rate limit). Never use raw httpx/aiohttp against the target.
* Bound every loop (max URLs, max files, max requests) using `ctx.settings.*`.
* `await ctx.checkpoint()` inside long loops so cancellation works.
* Tests must pass against a local fixture app, never a third-party website.
