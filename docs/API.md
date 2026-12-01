# API Reference

Nexus exposes a JSON REST API under `/api` plus one WebSocket endpoint per scan. The API is the
only backend: the dashboard, the CLI and automated clients all use it.

- Base URL: `http://127.0.0.1:8000` (configurable with `NEXUS_HOST` / `NEXUS_PORT`)
- Interactive docs: `GET /docs` (Swagger UI), `GET /redoc`, schema at `GET /openapi.json`
- Content type: `application/json` for requests and responses, except report downloads
- Errors: `{"detail": "…"}` with a meaningful HTTP status code
- Timestamps: ISO-8601 UTC strings
- Identifiers: UUID v4 strings

The contract is authoritative in `CONTRACTS.md` §6; this document adds examples and edge cases.

---

## Conventions

| Status | When |
| --- | --- |
| `200 OK` | Successful read or state change |
| `201 Created` | Resource created (scan, report) |
| `204 No Content` | Reserved for future true-empty responses |
| `400 Bad Request` | Invalid or missing field (e.g. `authorization_confirmed` not `true`) |
| `404 Not Found` | Unknown scan/report id |
| `409 Conflict` | Illegal state transition (start a running scan, stop a finished one) |
| `422 Unprocessable Entity` | Pydantic validation failure (FastAPI default shape) |
| `500 Internal Server Error` | Unexpected failure; `detail` carries the message |

Paging where supported: `?limit=` (default 50, max 100) and `?offset=` (default 0); responses carry
`total` so a client can page without guessing.

---

## Health & metadata

### GET `/api/health`

Liveness plus a database round-trip.

```bash
curl -s http://127.0.0.1:8000/api/health
```

```json
{ "status": "ok", "version": "1.0.0", "database": "ok" }
```

`database` reports `ok` only when a trivial query succeeds. A failing database returns
`"database": "error"` (still `200` — the process is alive; use this field for readiness).

### GET `/api/phases`

The phase registry, in execution order.

```bash
curl -s http://127.0.0.1:8000/api/phases
```

```json
{
  "phases": [
    {"number": 1, "key": "attack_surface", "name": "Attack Surface Enumeration",
     "description": "Subdomains, DNS, live hosts, technologies, admin/staging/API surfaces"},
    {"number": 2, "key": "endpoint_discovery", "name": "Endpoint Discovery",
     "description": "Recursive crawl, robots/sitemap, API/GraphQL/OpenAPI routes, parameters"}
  ]
}
```

The response always contains all eleven phases (`number` 1–11).

### GET `/api/queue`

In-process scan queue state (how many scans are running, how many wait, and the queue ceiling set by
`NEXUS_QUEUE_CONCURRENCY`, default `2`).

```bash
curl -s http://127.0.0.1:8000/api/queue
```

```json
{
  "max_concurrency": 2,
  "running": 1,
  "queued": 0,
  "available_slots": 1,
  "running_scans": ["6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77"],
  "queued_scans": []
}
```

---

## Scans

### POST `/api/scans`

Create a scan. `authorization_confirmed` must be `true` — Nexus records that you asserted
authorisation.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `target_url` | string | yes | Absolute `http(s)` URL; the origin becomes the in-scope root |
| `label` | string | no | Human label shown in the UI and reports |
| `authorization_confirmed` | bool | yes | Must be `true` |
| `auto_start` | bool | no | Default `true`; `false` leaves the scan `pending` |
| `config` | object | no | Per-scan overrides of `Settings` field names (e.g. `{"crawl_depth": 2}`) |

```bash
curl -s -X POST http://127.0.0.1:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{
        "target_url": "https://staging.example.com",
        "label": "Q4 external audit",
        "authorization_confirmed": true,
        "auto_start": true,
        "config": {"crawl_depth": 2, "rate_limit": 5}
      }'
```

`201 Created`:

```json
{
  "id": "6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77",
  "target_url": "https://staging.example.com",
  "root_domain": "example.com",
  "label": "Q4 external audit",
  "status": "pending",
  "authorization_confirmed": true,
  "config": {"crawl_depth": 2, "rate_limit": 5},
  "scope": {"target": "https://staging.example.com",
            "root_host": "staging.example.com", "root_domain": "example.com"},
  "summary": {},
  "current_phase": null,
  "progress": 0,
  "created_at": "2026-11-30T17:20:01.123456+00:00",
  "started_at": null,
  "finished_at": null,
  "duration_seconds": null,
  "error": null
}
```

`400` when `authorization_confirmed` is missing or false; `422` when `target_url` is not a URL.

### GET `/api/scans`

List scans, newest first.

| Query | Type | Default | Notes |
| --- | --- | --- | --- |
| `status` | string | – | `pending`/`running`/`completed`/`partial`/`failed`/`cancelled` |
| `limit` | int | 50 | Max 100 |
| `offset` | int | 0 | |
| `search` | string | – | Substring match on target URL or label |

```bash
curl -s "http://127.0.0.1:8000/api/scans?status=completed&limit=10&offset=0"
```

```json
{
  "items": [
    {
      "id": "6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77",
      "target_url": "https://staging.example.com",
      "root_domain": "example.com",
      "label": "Q4 external audit",
      "status": "completed",
      "progress": 100,
      "summary": {"hosts": 4, "endpoints": 84, "findings": 12, "findings_high": 3},
      "created_at": "2026-11-30T17:20:01.123456+00:00",
      "started_at": "2026-11-30T17:20:02.000000+00:00",
      "finished_at": "2026-11-30T17:24:38.000000+00:00",
      "duration_seconds": 276.0
    }
  ],
  "total": 1,
  "limit": 10,
  "offset": 0
}
```

### GET `/api/scans/{scan_id}`

One scan including its per-phase rows.

```bash
curl -s http://127.0.0.1:8000/api/scans/6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77
```

```json
{
  "id": "6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77",
  "target_url": "https://staging.example.com",
  "status": "partial",
  "progress": 100,
  "summary": {"hosts": 4, "findings": 12},
  "phases": [
    {
      "number": 1,
      "key": "attack_surface",
      "name": "Attack Surface Enumeration",
      "status": "partially_completed",
      "message": "3 live host(s), 11 subdomain(s)",
      "stats": {"hosts": 3, "subdomains": 11},
      "limitations": ["subfinder not installed; crt.sh returned HTTP 429"],
      "error": null,
      "requests_made": 26,
      "findings_count": 2,
      "started_at": "2026-11-30T17:20:02.000000+00:00",
      "finished_at": "2026-11-30T17:20:19.500000+00:00",
      "duration_seconds": 17.5
    }
  ]
}
```

`404` for an unknown id.

### POST `/api/scans/{scan_id}/start`

Start or resume a pending scan; queues it when a slot is busy.

```bash
curl -s -X POST http://127.0.0.1:8000/api/scans/6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77/start
```

```json
{ "scan_id": "6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77", "status": "running" }
```

`409` when the scan is already running or already finished.

### POST `/api/scans/{scan_id}/stop`

Request cancellation. Cooperative: the running phase stops at its next checkpoint.

```bash
curl -s -X POST http://127.0.0.1:8000/api/scans/6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77/stop
```

```json
{ "scan_id": "6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77", "status": "cancelling" }
```

The scan settles as `cancelled` and `scan_cancelled` is published on the WebSocket.

### DELETE `/api/scans/{scan_id}`

Delete a scan and every child row (phases, assets, endpoints, findings, evidence, reports) by
cascade. Report files on disk are removed as well.

```bash
curl -s -X DELETE http://127.0.0.1:8000/api/scans/6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77
```

```json
{ "deleted": true }
```

### GET `/api/scans/{scan_id}/progress`

Lightweight polling alternative to the WebSocket. Safe to call every few seconds.

```bash
curl -s http://127.0.0.1:8000/api/scans/6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77/progress
```

```json
{
  "scan_id": "6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77",
  "status": "running",
  "progress": 36,
  "current_phase": 4,
  "phases": [
    {"number": 1, "key": "attack_surface", "name": "Attack Surface Enumeration",
     "status": "completed", "message": "4 live host(s)", "stats": {"hosts": 4, "subdomains": 11},
     "limitations": [], "error": null, "requests_made": 26, "findings_count": 2,
     "started_at": "2026-11-30T17:20:02+00:00", "finished_at": "2026-11-30T17:20:19+00:00",
     "duration_seconds": 17.5},
    {"number": 4, "key": "sensitive_information", "name": "Sensitive Information Discovery",
     "status": "running", "message": "", "stats": {}, "limitations": [], "error": null,
     "requests_made": 0, "findings_count": 0, "started_at": "2026-11-30T17:22:41+00:00",
     "finished_at": null, "duration_seconds": null}
  ],
  "summary": {"hosts": 4, "endpoints": 51, "findings": 5}
}
```

`progress` is `0–100` and is derived from completed phases, so it moves in eleven steps.

---

## Scan data

### GET `/api/scans/{scan_id}/assets`

Asset inventory for a scan.

| Query | Type | Notes |
| --- | --- | --- |
| `kind` | string | Filter: `host`, `api`, `admin_panel`, `cdn`, `object_storage`, … |

```bash
curl -s "http://127.0.0.1:8000/api/scans/6f1c2a94-.../assets?kind=admin_panel"
```

```json
{
  "items": [
    {"id": "b0f1…", "kind": "admin_panel", "value": "admin.example.com", "source": "phase1",
     "url": "https://admin.example.com/", "meta": {"status_code": 200}}
  ],
  "hosts": [
    {"id": "c7a2…", "hostname": "www.example.com", "ip": "203.0.113.10", "port": 443,
     "scheme": "https", "url": "https://www.example.com", "status_code": 200,
     "title": "Example", "server": "nginx/1.24.0", "technologies": ["Nginx", "React"],
     "source": "target", "in_scope": true}
  ],
  "subdomains": [
    {"id": "d1e3…", "name": "api.example.com", "source": "crt.sh", "resolved": true,
     "ips": ["203.0.113.11"], "in_scope": true}
  ],
  "technologies": [
    {"id": "e9f4…", "name": "React", "category": "javascript", "version": null,
     "hostname": "www.example.com", "confidence": 0.8, "source": "fingerprint"}
  ],
  "dns": [
    {"name": "api.example.com", "type": "A", "value": "203.0.113.11", "ttl": 300,
     "source": "dns"}
  ],
  "total": 17
}
```

### GET `/api/scans/{scan_id}/endpoints`

| Query | Type | Default | Notes |
| --- | --- | --- | --- |
| `search` | string | – | Substring match on the URL |
| `method` | string | – | `GET`, `POST`, … |
| `limit` | int | 50 | Max 100 |
| `offset` | int | 0 | |

```bash
curl -s "http://127.0.0.1:8000/api/scans/6f1c2a94-.../endpoints?search=admin&limit=20"
```

```json
{
  "items": [
    {"id": "a1b2…", "url": "https://www.example.com/admin/users", "method": "GET",
     "path": "/admin/users", "status_code": 200, "content_type": "text/html; charset=utf-8",
     "params": [], "source": "crawl", "requires_auth": false}
  ],
  "total": 84
}
```

### GET `/api/scans/{scan_id}/javascript`

```bash
curl -s http://127.0.0.1:8000/api/scans/6f1c2a94-.../javascript
```

```json
{
  "items": [
    {"id": "f3c4…", "url": "https://www.example.com/static/app.js", "size": 41233,
     "sha256": "9f2c…", "source": "html-script"}
  ],
  "api_routes": [
    {"id": "0d5e…", "url": "/api/v1/admin/audit-log", "method": "GET", "kind": "rest",
     "source": "app.js"}
  ],
  "total": 6
}
```

### GET `/api/scans/{scan_id}/findings`

| Query | Type | Default | Notes |
| --- | --- | --- | --- |
| `severity` | string | – | `critical`/`high`/`medium`/`low`/`informational` |
| `search` | string | – | Substring on title/description |
| `limit` | int | 50 | Max 100 |
| `offset` | int | 0 | |

```bash
curl -s "http://127.0.0.1:8000/api/scans/6f1c2a94-.../findings?severity=high"
```

```json
{
  "items": [
    {
      "id": "7a8b…",
      "scan_id": "6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77",
      "fingerprint": "3d1f9a0e2d3c9f5b",
      "title": "AWS access key exposed in client bundle",
      "category": "Cloud Credentials",
      "severity": "high",
      "confidence": 0.92,
      "confidence_pct": 92,
      "description": "A format-valid AWS access key ID appears in /static/app.js.",
      "affected_url": "https://www.example.com/static/app.js",
      "affected_asset": "www.example.com",
      "phase": 4,
      "phase_key": "sensitive_information",
      "detection_method": "signature: aws_access_key",
      "impact": "An attacker could use the key if it is active.",
      "attack_scenario": "Read the public bundle, extract the key, call AWS APIs.",
      "remediation": "Rotate the key and remove it from client-side code.",
      "validation_status": "confirmed",
      "cvss_score": null,
      "cwe": ["CWE-798"],
      "cve": [],
      "tags": ["secret", "javascript"],
      "meta": {"redacted_value": "AKIA…LE", "entropy": 3.9},
      "first_discovered_at": "2026-11-30T17:23:02+00:00",
      "last_verified_at": "2026-11-30T17:24:11+00:00",
      "evidence": [
        {"id": "8c9d…", "type": "http_response",
         "request": "GET https://www.example.com/static/app.js",
         "response": "…apiKey: \"AKIA…LE\"…",
         "path": "storage/evidence/6f1c2a94…/app_js.txt",
         "meta": {"status": 200}}
      ]
    }
  ],
  "total": 3,
  "counts": {"critical": 0, "high": 3, "medium": 4, "low": 4, "informational": 1}
}
```

### GET `/api/scans/{scan_id}/logs`

| Query | Type | Default |
| --- | --- | --- |
| `limit` | int | 200 |

```bash
curl -s "http://127.0.0.1:8000/api/scans/6f1c2a94-.../logs?limit=50"
```

```json
{
  "items": [
    {"id": "9e0f…", "level": "info", "phase_key": "attack_surface",
     "message": "phase 1 started: Attack Surface Enumeration",
     "created_at": "2026-11-30T17:20:02+00:00"}
  ]
}
```

---

## Findings across scans

### GET `/api/findings`

| Query | Type | Notes |
| --- | --- | --- |
| `severity` | string | Severity filter |
| `scan_id` | string | Restrict to one scan |
| `search` | string | Substring on title/description |
| `limit` | int | Default 50, max 100 |
| `offset` | int | Default 0 |

```bash
curl -s "http://127.0.0.1:8000/api/findings?severity=critical&limit=10"
```

```json
{ "items": [ { "id": "7a8b…", "title": "…", "severity": "critical" } ],
  "total": 1,
  "counts": {"critical": 1, "high": 3, "medium": 4, "low": 4, "informational": 1} }
```

---

## Dashboard

### GET `/api/dashboard/stats`

Everything the overview page needs in one call.

```bash
curl -s http://127.0.0.1:8000/api/dashboard/stats
```

```json
{
  "total_scans": 12,
  "completed_scans": 9,
  "running_scans": 1,
  "failed_scans": 2,
  "total_assets": 143,
  "total_endpoints": 986,
  "total_findings": 87,
  "severity_counts": {"critical": 1, "high": 14, "medium": 33, "low": 31, "informational": 8},
  "recent_scans": [
    {"id": "6f1c2a94-…", "target_url": "https://staging.example.com", "status": "completed",
     "progress": 100, "created_at": "2026-11-30T17:20:01+00:00"}
  ],
  "severity_by_scan": [
    {"scan_id": "6f1c2a94-…", "target_url": "https://staging.example.com",
     "critical": 0, "high": 3, "medium": 4, "low": 4, "informational": 1}
  ],
  "findings_by_category": [
    {"category": "Cloud Credentials", "count": 5},
    {"category": "Header Disclosure", "count": 12}
  ],
  "findings_by_phase": [
    {"phase": 4, "count": 18},
    {"phase": 8, "count": 12}
  ],
  "assets_by_kind": [
    {"kind": "host", "count": 41},
    {"kind": "api", "count": 12}
  ]
}
```

---

## Reports

### GET `/api/scans/{scan_id}/reports`

```bash
curl -s http://127.0.0.1:8000/api/scans/6f1c2a94-.../reports
```

```json
{
  "items": [
    {"id": "1b2c…", "format": "html", "filename": "nexus_staging_example_com_20261130.html",
     "size_bytes": 184223, "created_at": "2026-11-30T17:25:10+00:00",
     "download_url": "/api/scans/6f1c2a94-…/reports/1b2c…/download"}
  ]
}
```

### POST `/api/scans/{scan_id}/reports`

| Body | Values |
| --- | --- |
| `format` | `html`, `pdf`, `json`, `csv` (CSV is a multi-file `.csv.zip` bundle, see below) |

```bash
curl -s -X POST http://127.0.0.1:8000/api/scans/6f1c2a94-.../reports \
  -H 'Content-Type: application/json' -d '{"format":"pdf"}'
```

`201 Created`:

```json
{
  "id": "2c3d…",
  "format": "pdf",
  "filename": "nexus_staging_example_com_20261130.pdf",
  "size_bytes": 402118,
  "created_at": "2026-11-30T17:26:02+00:00",
  "download_url": "/api/scans/6f1c2a94-…/reports/2c3d…/download"
}
```

`400` for an unsupported format; `404` for an unknown scan.

### GET `/api/scans/{scan_id}/reports/{report_id}/download`

Returns the file itself (`Content-Disposition: attachment`).

```bash
curl -s -OJ http://127.0.0.1:8000/api/scans/6f1c2a94-.../reports/2c3d.../download
```

```bash
# explicit name
curl -s -o report.pdf \
  http://127.0.0.1:8000/api/scans/6f1c2a94-.../reports/2c3d.../download
```

`404` when the row or the file on disk is gone.

### GET `/api/scans/{scan_id}/export/{fmt}`

Generate (if needed) and stream a report in one call — handy for scripts.

> CONTRACTS.md writes this route as `GET /api/scans/{scan_id}/export/{format}`; the path
> parameter is named `fmt` in the implementation (`{format}` is `str.format` syntax, so it was
> renamed). The URL shape and behaviour are identical.

```bash
curl -s -o report.html     http://127.0.0.1:8000/api/scans/6f1c2a94-.../export/html
curl -s -o report.json     http://127.0.0.1:8000/api/scans/6f1c2a94-.../export/json
curl -s -o report.pdf      http://127.0.0.1:8000/api/scans/6f1c2a94-.../export/pdf
curl -s -o report.csv.zip  http://127.0.0.1:8000/api/scans/6f1c2a94-.../export/csv
unzip report.csv.zip       # summary.csv, findings.csv, evidence.csv, endpoints.csv, ...
```

**`csv` is a ZIP bundle, not a single file.** A flat CSV cannot represent findings plus their evidence,
endpoints, assets and per-phase stats, so the generator writes a `.zip` of one CSV per collection plus
a `README.txt` explaining the schema. The response `Content-Disposition` filename ends in `.csv.zip`
(`Report.format` stays `"csv"`), so save it with that extension.

`fmt` must be one of `html|pdf|json|csv` (`400` otherwise). Add `?download=false` to get an
inline `Content-Disposition` instead of an attachment.

---

## Settings & tools

### GET `/api/settings`

All runtime settings (with the GitHub token redacted) plus detected integrations.

```bash
curl -s http://127.0.0.1:8000/api/settings
```

```json
{
  "settings": {
    "database_url": "sqlite:///storage/database/nexus.db",
    "request_timeout": 12.0,
    "connect_timeout": 8.0,
    "rate_limit": 8,
    "concurrency": 8,
    "max_response_bytes": 2500000,
    "user_agent": "NexusSecurityScanner/1.0.0 (+authorized security assessment)",
    "crawl_depth": 3,
    "max_urls_per_host": 120,
    "max_total_endpoints": 800,
    "max_js_files": 60,
    "max_hosts": 25,
    "respect_robots": true,
    "enable_subdomain_enum": true,
    "enable_osint": true,
    "enable_cloud_checks": true,
    "enable_disclosure_probing": true,
    "enable_error_probing": true,
    "enable_js_analysis": true,
    "enable_auth_checks": true,
    "enable_oversized_payload_tests": false,
    "enable_browser_rendering": false,
    "subfinder_path": "subfinder",
    "httpx_path": "httpx",
    "katana_path": "katana",
    "nmap_path": "nmap",
    "amass_path": "amass",
    "assetfinder_path": "assetfinder",
    "findomain_path": "findomain",
    "hakrawler_path": "hakrawler",
    "gospider_path": "gospider",
    "gau_path": "gau",
    "waybackurls_path": "waybackurls",
    "waymore_path": "waymore",
    "github_token": "",
    "crtsh_enabled": true,
    "host": "0.0.0.0",
    "port": 8000,
    "log_level": "INFO",
    "serve_frontend": true
  },
  "integrations": [
    {"name": "nmap", "category": "scanner", "available": true, "path": "/usr/bin/nmap",
     "version": "7.94", "last_checked": "2026-11-30T17:19:55+00:00", "notes": null}
  ]
}
```

`github_token` is `""` when unset and `"***set***"` when configured — the value never leaves the
server.

### PUT `/api/settings`

Partial update; only the field names shown above are accepted. Values are coerced to the field's
type, so `"true"` becomes `true` and `"5"` becomes `5`.

```bash
curl -s -X PUT http://127.0.0.1:8000/api/settings \
  -H 'Content-Type: application/json' \
  -d '{"rate_limit": 4, "crawl_depth": 2, "enable_osint": false}'
```

```json
{ "settings": { "rate_limit": 4, "crawl_depth": 2, "enable_osint": false, "...": "…" } }
```

Unknown keys are ignored. Changes apply to scans started afterwards (and are persisted so they
survive a restart).

### GET `/api/tools`

```bash
curl -s http://127.0.0.1:8000/api/tools
```

```json
{ "integrations": [
    {"name": "subfinder", "category": "scanner", "available": false, "path": null,
     "version": null, "last_checked": "2026-11-30T17:19:55+00:00",
     "notes": "not found on PATH"}
] }
```

### POST `/api/tools/refresh`

Re-detect the binaries (useful after installing a tool without restarting the server).

```bash
curl -s -X POST http://127.0.0.1:8000/api/tools/refresh
```

```json
{ "integrations": [ {"name": "katana", "category": "scanner", "available": true,
                     "path": "/root/go/bin/katana", "version": "1.1.0"} ] }
```

---

## Scope

### GET `/api/scans/{scan_id}/scope`

```bash
curl -s http://127.0.0.1:8000/api/scans/6f1c2a94-.../scope
```

```json
{
  "scope": {
    "target": "https://staging.example.com",
    "root_host": "staging.example.com",
    "root_domain": "example.com",
    "approved_hosts": ["staging.example.com", "www.example.com"],
    "third_party_hosts": ["cdn.jsdelivr.net", "fonts.gstatic.com"],
    "rejected_hosts": [],
    "scope_rules": {"request_timeout": 12.0, "rate_limit_per_second": 8, "concurrency": 8,
                    "max_response_bytes": 2500000, "crawl_depth": 3,
                    "max_urls_per_host": 120, "respect_robots": true},
    "safety": ["Non-destructive GET/HEAD requests only",
               "Rate limited, timeout bounded, response-size capped",
               "Third-party domains never scanned without approval",
               "No brute force, no exploitation, no credential use"]
  }
}
```

### POST `/api/scans/{scan_id}/scope/approve`

Promote a third-party host into scope for this scan.

```bash
curl -s -X POST http://127.0.0.1:8000/api/scans/6f1c2a94-.../scope/approve \
  -H 'Content-Type: application/json' -d '{"host": "api.partner.example"}'
```

```json
{ "scope": { "approved_hosts": ["api.partner.example"], "third_party_hosts": [], "...": "…" } }
```

`400` when the host is not a valid hostname; `404` for an unknown scan.

---

## WebSocket

### WS `/ws/scans/{scan_id}`

Live scan progress. Connect after creating a scan (or before starting it) and read JSON frames until
`scan_finished` / `scan_cancelled`. No authentication is required (the API itself is unauthenticated
— put it behind your proxy).

```javascript
const ws = new WebSocket("ws://127.0.0.1:8000/ws/scans/6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77");
ws.onmessage = (e) => {
  const msg = JSON.parse(e.data);
  switch (msg.event) {
    case "phase_finished": console.log(msg.number, msg.status, msg.progress + "%"); break;
    case "scan_finished":  console.log("done:", msg.status); ws.close(); break;
  }
};
```

```bash
# quick manual check (websocat / wscat)
websocat ws://127.0.0.1:8000/ws/scans/6f1c2a94-37c8-4f31-9a0e-2d3c9f5b1a77
```

Every frame carries `ts` (epoch seconds) and `scan_id`; the event-specific fields are below.

#### `connected`

Sent immediately after the handshake.

```json
{ "event": "connected", "scan_id": "6f1c2a94-…", "ts": 1764523202.11 }
```

#### `snapshot`

Sent when the scan is **not** currently running (completed, partial, failed, cancelled or never
started): a flat view of the persisted state so a late subscriber still renders correctly. It is also
sent on demand when the client sends `{"action": "snapshot"}`.

```json
{
  "event": "snapshot", "scan_id": "6f1c2a94-…", "ts": 1764523202.12,
  "status": "completed", "progress": 100, "current_phase": 11,
  "summary": {"hosts": 4, "endpoints": 84, "findings": 12},
  "target_url": "https://staging.example.com",
  "started_at": "2026-11-30T17:20:02+00:00",
  "finished_at": "2026-11-30T17:24:38+00:00",
  "duration_seconds": 276.0, "error": null,
  "phases": [ {"number": 1, "key": "attack_surface", "status": "completed"} ]
}
```

#### `scan_queued`

Published when the scan is handed to the in-process task queue (before the runner starts).

```json
{ "event": "scan_queued", "scan_id": "6f1c2a94-…", "ts": 1764523203.0,
  "target": "https://staging.example.com" }
```

#### `scan_started`

```json
{
  "event": "scan_started", "scan_id": "6f1c2a94-…", "ts": 1764523203.5,
  "target": "https://staging.example.com",
  "scope": {"target": "https://staging.example.com", "root_domain": "example.com",
            "approved_hosts": ["staging.example.com"]},
  "phases": [ {"number": 1, "key": "attack_surface", "name": "Attack Surface Enumeration"} ]
}
```

#### `phase_started`

```json
{ "event": "phase_started", "scan_id": "6f1c2a94-…", "ts": 1764523204.0,
  "phase": "attack_surface", "number": 1, "name": "Attack Surface Enumeration",
  "index": 0, "total": 11 }
```

#### `phase_log`

Free-form progress line emitted from inside a phase (`ctx.emit("phase_log", …)`, mirrored into
`GET /api/scans/{scan_id}/logs`).

```json
{ "event": "phase_log", "scan_id": "6f1c2a94-…", "ts": 1764523210.3,
  "phase": "endpoint_discovery", "message": "crawling 14 URLs from https://www.example.com" }
```

#### `phase_finished`

```json
{
  "event": "phase_finished", "scan_id": "6f1c2a94-…", "ts": 1764523219.5,
  "phase": "attack_surface", "number": 1, "name": "Attack Surface Enumeration",
  "status": "partially_completed",
  "message": "3 live host(s), 11 subdomain(s)",
  "stats": {"hosts": 3, "subdomains": 11},
  "limitations": ["subfinder not installed"],
  "findings": 2,
  "duration": 17.5,
  "progress": 9,
  "assets": {"hosts": 3, "subdomains": 11, "endpoints": 0, "findings": 2}
}
```

`status` is one of `pending`, `running`, `completed`, `partially_completed`, `failed`, `skipped`,
`unsupported`.

#### `assets_update`

Emitted roughly every 2.5 seconds while a phase is running, so the UI can show discoveries live.

```json
{ "event": "assets_update", "scan_id": "6f1c2a94-…", "ts": 1764523212.6,
  "assets": {"hosts": 3, "subdomains": 11, "endpoints": 42, "findings": 4},
  "progress": 18 }
```

#### `scan_cancelling`

```json
{ "event": "scan_cancelling", "scan_id": "6f1c2a94-…", "ts": 1764523240.0 }
```

#### `cancel_requested`

Acknowledgement for a client `{"action": "cancel"}` frame. `accepted` is `false` when the scan was not
running (already finished) — nothing was stopped.

```json
{ "event": "cancel_requested", "scan_id": "6f1c2a94-…", "ts": 1764523240.2, "accepted": true }
```

#### `scan_cancelled`

```json
{ "event": "scan_cancelled", "scan_id": "6f1c2a94-…", "ts": 1764523242.0,
  "summary": {"hosts": 3, "endpoints": 42, "findings": 4} }
```

#### `scan_finished`

```json
{
  "event": "scan_finished", "scan_id": "6f1c2a94-…", "ts": 1764523442.0,
  "status": "completed",
  "summary": {"hosts": 4, "subdomains": 11, "endpoints": 84, "findings": 12,
              "findings_high": 3, "requests": 512, "duration_seconds": 276.0,
              "limitations": {}, "cancelled": false},
  "error": null,
  "duration": 276.0
}
```

`status` is the final scan status: `completed`, `partial`, `failed` or `cancelled`.

#### `ping`

Keepalive, sent when the socket has been quiet for 25 s (and as the reply to a client
`{"action": "ping"}`). Browsers do not surface ping frames, so this is a normal text frame.

```json
{ "event": "ping", "ts": 1764523265.4 }
```

#### `error`

Sent right before the socket is closed with application code `4404` when the scan id is unknown.

```json
{ "event": "error", "scan_id": "does-not-exist", "ts": 1764523202.2,
  "detail": "scan does-not-exist not found" }
```

### Client → server frames

Optional; the stream is push-only unless you send one of these:

| Frame | Effect |
| --- | --- |
| `{"action": "cancel"}` (alias `"stop"`) | Stop the running scan; reply `cancel_requested` |
| `{"action": "ping"}` | Reply `ping` |
| `{"action": "snapshot"}` | Reply with the persisted `snapshot` frame |

### WebSocket notes

- On connect the server replays the **last 100 events** from the in-memory bus for that scan id, then
  streams live events. The bus itself keeps the last 400 payloads per scan (`maxsize` 500 per
  subscriber queue); anything older is only available from `GET …/progress` and `GET …/logs`.
- The close code for an unknown scan id is `4404` (application code), so clients can distinguish it
  from a transport failure.
- `EventBus` is in-process. With multiple uvicorn workers a client only sees events from the worker
  running that scan; run a single worker (the default) or poll `…/progress` instead.
- Frames are small and unsolicited apart from the three control actions above.

---

## Practical recipes

### Create a scan and follow it to completion

```bash
BASE=http://127.0.0.1:8000

SCAN_ID=$(curl -s -X POST $BASE/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"target_url":"http://127.0.0.1:8899","authorization_confirmed":true,"auto_start":true}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
echo "scan: $SCAN_ID"

while :; do
  STATE=$(curl -s $BASE/api/scans/$SCAN_ID/progress \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["status"], d["progress"])')
  echo "  $STATE"
  case "$STATE" in
    completed*|partial*|failed*|cancelled*) break ;;
  esac
  sleep 3
done

curl -s "$BASE/api/scans/$SCAN_ID/findings?limit=100" | python3 -m json.tool | head -60
curl -s -o report.html "$BASE/api/scans/$SCAN_ID/export/html"
```

### Pull only the high-severity findings across all scans

```bash
curl -s "$BASE/api/findings?severity=high&limit=100" \
  | python3 -c '
import json,sys
for f in json.load(sys.stdin)["items"]:
    print(f["severity"].upper(), f["title"], "->", f["affected_url"])'
```

### Tighten the scan for a fragile production system

```bash
curl -s -X PUT $BASE/api/settings -H 'Content-Type: application/json' \
  -d '{"rate_limit":2,"concurrency":2,"crawl_depth":1,"enable_oversized_payload_tests":false}'
```

### Check which optional tools are actually available

```bash
curl -s $BASE/api/tools \
  | python3 -c '
import json,sys
for t in json.load(sys.stdin)["integrations"]:
    print(("OK  " if t["available"] else "MISS"), t["name"], t.get("version") or "")'
```
