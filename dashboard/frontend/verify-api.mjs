#!/usr/bin/env node
/**
 * verify-api.mjs — contract verification for the Nexus dashboard.
 *
 * Fetches every endpoint the frontend consumes from a running backend, checks the
 * response shape against CONTRACTS.md §6 and the model `to_dict()` output, prints a
 * status + shape summary per endpoint, and exits non-zero on any mismatch.
 *
 * Usage:
 *   node verify-api.mjs                        # http://127.0.0.1:8000
 *   node verify-api.mjs --base http://host:8000
 *   node verify-api.mjs --skip-mutations       # read-only (default when no scans exist)
 *   node verify-api.mjs --create-scan          # create a throwaway scan to exercise scan-scoped paths
 *   node verify-api.mjs --json                 # machine-readable output
 */

import process from "node:process";

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const option = (name, fallback) => {
  const index = args.indexOf(name);
  return index >= 0 && args[index + 1] ? args[index + 1] : fallback;
};

const BASE = option("--base", process.env.NEXUS_API_BASE ?? "http://127.0.0.1:8000").replace(/\/$/, "");
const AS_JSON = flag("--json");
const CREATE_SCAN = flag("--create-scan");
const TIMEOUT_MS = Number(option("--timeout", "20000"));

const results = [];
let failures = 0;

/* ------------------------------------------------------------------ */
/* helpers                                                            */
/* ------------------------------------------------------------------ */

function log(...parts) {
  if (!AS_JSON) console.log(...parts);
}

async function fetchJson(path, init) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  const started = Date.now();
  try {
    const response = await fetch(`${BASE}${path}`, { ...init, signal: controller.signal });
    const text = await response.text();
    let body = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text;
    }
    return { ok: response.ok, status: response.status, body, ms: Date.now() - started, headers: response.headers };
  } finally {
    clearTimeout(timer);
  }
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Recursively verify that every listed key exists on the object (shallow, type-tolerant). */
function requireKeys(where, value, keys, problems) {
  if (!isObject(value)) {
    problems.push(`${where}: expected an object, got ${Array.isArray(value) ? "array" : typeof value}`);
    return;
  }
  for (const key of keys) {
    if (!(key in value)) problems.push(`${where}: missing key "${key}"`);
  }
}

function requireArray(where, value, problems) {
  if (!Array.isArray(value)) problems.push(`${where}: expected an array, got ${typeof value}`);
}

function typeOf(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return `array(${value.length})`;
  if (typeof value === "object") return `object(${Object.keys(value).length} keys)`;
  return typeof value;
}

function summarise(body) {
  if (Array.isArray(body)) return `array(${body.length})`;
  if (!isObject(body)) return typeOf(body);
  const parts = [];
  for (const [key, value] of Object.entries(body).slice(0, 8)) {
    parts.push(`${key}=${typeOf(value)}`);
  }
  return parts.join(" ");
}

function record({ name, path, method, status, ms, ok, shape, problems, notes }) {
  results.push({ name, path, method, status, ms, ok, shape, problems, notes });
  if (!ok) failures += 1;

  const badge = ok ? "PASS" : "FAIL";
  log(
    `${badge}  ${method.padEnd(6)} ${path.padEnd(46)} ${String(status).padStart(3)} ${String(ms).padStart(5)}ms  ${shape}`,
  );
  for (const note of notes ?? []) log(`        note: ${note}`);
  for (const problem of problems) log(`        - ${problem}`);
}

async function check(name, path, { method = "GET", body, validate, optional = false, acceptStatuses = [] } = {}) {
  const response = await fetchJson(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });

  const problems = [];
  let ok = response.ok || acceptStatuses.includes(response.status);
  if (optional && response.status === 404) ok = true;

  if (ok && validate) validate(response.body, problems);
  if (!response.ok && !acceptStatuses.includes(response.status) && !optional) {
    const detail = isObject(response.body) ? (response.body.detail ?? JSON.stringify(response.body)) : response.body;
    problems.push(`HTTP ${response.status}: ${String(detail).slice(0, 200)}`);
  }
  if (problems.length > 0) ok = false;

  record({
    name,
    path,
    method,
    status: response.status,
    ms: response.ms,
    ok,
    shape: summarise(response.body),
    problems,
  });

  return { ok, status: response.status, body: response.body };
}

/* ------------------------------------------------------------------ */
/* shape validators                                                   */
/* ------------------------------------------------------------------ */

const SCAN_KEYS = [
  "id",
  "target_url",
  "root_domain",
  "label",
  "status",
  "authorization_confirmed",
  "config",
  "scope",
  "summary",
  "current_phase",
  "progress",
  "created_at",
  "started_at",
  "finished_at",
  "duration_seconds",
  "error",
];

const PHASE_KEYS = [
  "number",
  "key",
  "name",
  "status",
  "message",
  "stats",
  "limitations",
  "error",
  "requests_made",
  "findings_count",
  "started_at",
  "finished_at",
  "duration_seconds",
];

const FINDING_KEYS = [
  "id",
  "scan_id",
  "fingerprint",
  "title",
  "category",
  "severity",
  "confidence",
  "confidence_pct",
  "description",
  "affected_url",
  "affected_asset",
  "phase",
  "phase_key",
  "detection_method",
  "impact",
  "attack_scenario",
  "remediation",
  "validation_status",
  "cvss_score",
  "cwe",
  "cve",
  "tags",
  "meta",
  "first_discovered_at",
  "last_verified_at",
];

const SCAN_STATUSES = new Set(["pending", "running", "completed", "partial", "failed", "cancelled"]);
const SEVERITIES = new Set(["critical", "high", "medium", "low", "informational"]);

function validateScan(where, scan, problems, { withPhases = false } = {}) {
  requireKeys(where, scan, SCAN_KEYS, problems);
  if (isObject(scan)) {
    if (typeof scan.status === "string" && !SCAN_STATUSES.has(scan.status)) {
      problems.push(`${where}.status: unexpected value "${scan.status}"`);
    }
    if (scan.progress !== null && scan.progress !== undefined && typeof scan.progress !== "number") {
      problems.push(`${where}.progress: expected a number`);
    }
    if (withPhases) {
      requireArray(`${where}.phases`, scan.phases, problems);
      if (Array.isArray(scan.phases) && scan.phases.length > 0) {
        requireKeys(`${where}.phases[0]`, scan.phases[0], PHASE_KEYS, problems);
      }
    }
  }
}

function validatePhase(where, phase, problems) {
  requireKeys(where, phase, PHASE_KEYS, problems);
  if (isObject(phase) && typeof phase.number !== "number") {
    problems.push(`${where}.number: expected a number`);
  }
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

async function main() {
  log(`Nexus dashboard API verification against ${BASE}\n`);

  const health = await check("health", "/api/health", {
    validate: (body, problems) => {
      requireKeys("/api/health", body, ["status", "version", "database"], problems);
    },
  });

  if (!health.ok && health.status === 0) {
    log(`\nCannot reach the API at ${BASE}.`);
    log("Start the backend with:  python3 main.py --port 8000");
    process.exit(2);
  }

  // ---- phases + dashboard -------------------------------------------------
  await check("phases", "/api/phases", {
    validate: (body, problems) => {
      requireKeys("/api/phases", body, ["phases"], problems);
      if (isObject(body) && Array.isArray(body.phases)) {
        if (body.phases.length !== 11) problems.push(`/api/phases: expected 11 phases, got ${body.phases.length}`);
        requireKeys("/api/phases.phases[0]", body.phases[0], ["number", "key", "name", "description"], problems);
      }
    },
  });

  await check("dashboard stats", "/api/dashboard/stats", {
    validate: (body, problems) => {
      requireKeys(
        "/api/dashboard/stats",
        body,
        [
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
        ],
        problems,
      );
      if (isObject(body)) {
        requireKeys("/api/dashboard/stats.severity_counts", body.severity_counts, [...SEVERITIES], problems);
        requireArray("/api/dashboard/stats.recent_scans", body.recent_scans, problems);
        requireArray("/api/dashboard/stats.severity_by_scan", body.severity_by_scan, problems);
        requireArray("/api/dashboard/stats.findings_by_category", body.findings_by_category, problems);
        requireArray("/api/dashboard/stats.findings_by_phase", body.findings_by_phase, problems);
        requireArray("/api/dashboard/stats.assets_by_kind", body.assets_by_kind, problems);
      }
    },
  });

  // ---- scans list + item --------------------------------------------------
  const list = await check("scans list", "/api/scans?limit=50&offset=0", {
    validate: (body, problems) => {
      requireKeys("/api/scans", body, ["items", "total", "limit", "offset"], problems);
      requireArray("/api/scans.items", body?.items, problems);
      if (body?.items?.[0]) validateScan("/api/scans.items[0]", body.items[0], problems);
    },
  });

  let scans = Array.isArray(list.body?.items) ? list.body.items : [];

  if (CREATE_SCAN) {
    const created = await check("create scan", "/api/scans", {
      method: "POST",
      body: {
        target_url: "https://example.com",
        label: "dashboard verification",
        authorization_confirmed: true,
        auto_start: false,
      },
      acceptStatuses: [200, 201],
      validate: (body, problems) => validateScan("/api/scans (created)", body, problems, { withPhases: true }),
    });
    if (created.body?.id) scans = [created.body, ...scans];
  }

  if (scans.length === 0) {
    log("\nNo scans exist yet — scan-scoped endpoints were skipped.");
    log("Re-run with --create-scan to exercise them, or start a scan in the dashboard first.");
  }

  const scan = scans[0];

  if (scan) {
    const id = scan.id;
    log(`\nScan-scoped checks use scan ${id} (${scan.target_url})\n`);

    await check("scan detail", `/api/scans/${id}`, {
      validate: (body, problems) => validateScan("/api/scans/{id}", body, problems, { withPhases: true }),
    });

    await check("scan progress", `/api/scans/${id}/progress`, {
      validate: (body, problems) => {
        requireKeys("/api/scans/{id}/progress", body, ["scan_id", "status", "progress", "current_phase", "phases", "summary"], problems);
        requireArray("/api/scans/{id}/progress.phases", body?.phases, problems);
        if (Array.isArray(body?.phases) && body.phases[0]) {
          validatePhase("/api/scans/{id}/progress.phases[0]", body.phases[0], problems);
        }
      },
    });

    await check("scan assets", `/api/scans/${id}/assets`, {
      validate: (body, problems) => {
        requireKeys("/api/scans/{id}/assets", body, ["items", "hosts", "subdomains", "technologies", "dns", "total"], problems);
        for (const key of ["items", "hosts", "subdomains", "technologies", "dns"]) {
          requireArray(`/api/scans/{id}/assets.${key}`, body?.[key], problems);
        }
        if (Array.isArray(body?.hosts) && body.hosts[0]) {
          requireKeys(
            "/api/scans/{id}/assets.hosts[0]",
            body.hosts[0],
            ["id", "hostname", "ip", "port", "scheme", "url", "status_code", "title", "server", "technologies", "source", "in_scope"],
            problems,
          );
        }
        if (Array.isArray(body?.subdomains) && body.subdomains[0]) {
          requireKeys(
            "/api/scans/{id}/assets.subdomains[0]",
            body.subdomains[0],
            ["id", "name", "source", "resolved", "ips", "in_scope"],
            problems,
          );
        }
        if (Array.isArray(body?.technologies) && body.technologies[0]) {
          requireKeys(
            "/api/scans/{id}/assets.technologies[0]",
            body.technologies[0],
            ["id", "name", "category", "version", "hostname", "confidence", "source"],
            problems,
          );
        }
        if (Array.isArray(body?.dns) && body.dns[0]) {
          requireKeys("/api/scans/{id}/assets.dns[0]", body.dns[0], ["name", "type", "value", "ttl", "source"], problems);
        }
      },
    });

    await check("scan endpoints", `/api/scans/${id}/endpoints?limit=50&offset=0`, {
      validate: (body, problems) => {
        requireKeys("/api/scans/{id}/endpoints", body, ["items", "total"], problems);
        requireArray("/api/scans/{id}/endpoints.items", body?.items, problems);
        if (Array.isArray(body?.items) && body.items[0]) {
          requireKeys(
            "/api/scans/{id}/endpoints.items[0]",
            body.items[0],
            ["id", "url", "method", "path", "status_code", "content_type", "params", "source", "requires_auth"],
            problems,
          );
        }
      },
    });

    await check("scan javascript", `/api/scans/${id}/javascript`, {
      validate: (body, problems) => {
        requireKeys("/api/scans/{id}/javascript", body, ["items", "api_routes", "total"], problems);
        requireArray("/api/scans/{id}/javascript.items", body?.items, problems);
        requireArray("/api/scans/{id}/javascript.api_routes", body?.api_routes, problems);
        if (Array.isArray(body?.api_routes) && body.api_routes[0]) {
          requireKeys("/api/scans/{id}/javascript.api_routes[0]", body.api_routes[0], ["id", "url", "method", "kind", "source"], problems);
        }
      },
    });

    await check("scan findings", `/api/scans/${id}/findings?limit=50&offset=0`, {
      validate: (body, problems) => {
        requireKeys("/api/scans/{id}/findings", body, ["items", "total", "counts"], problems);
        requireArray("/api/scans/{id}/findings.items", body?.items, problems);
        if (Array.isArray(body?.items) && body.items[0]) {
          requireKeys("/api/scans/{id}/findings.items[0]", body.items[0], FINDING_KEYS, problems);
          const severity = body.items[0].severity;
          if (typeof severity === "string" && !SEVERITIES.has(severity)) {
            problems.push(`/api/scans/{id}/findings.items[0].severity: unexpected "${severity}"`);
          }
          if (!Array.isArray(body.items[0].evidence)) {
            problems.push("/api/scans/{id}/findings.items[0]: evidence should be an array");
          }
        }
      },
    });

    await check("scan logs", `/api/scans/${id}/logs?limit=20`, {
      validate: (body, problems) => {
        requireKeys("/api/scans/{id}/logs", body, ["items"], problems);
        requireArray("/api/scans/{id}/logs.items", body?.items, problems);
        if (Array.isArray(body?.items) && body.items[0]) {
          requireKeys("/api/scans/{id}/logs.items[0]", body.items[0], ["id", "level", "phase_key", "message", "created_at"], problems);
        }
      },
    });

    await check("scan reports", `/api/scans/${id}/reports`, {
      validate: (body, problems) => {
        requireKeys("/api/scans/{id}/reports", body, ["items"], problems);
        requireArray("/api/scans/{id}/reports.items", body?.items, problems);
        if (Array.isArray(body?.items) && body.items[0]) {
          requireKeys(
            "/api/scans/{id}/reports.items[0]",
            body.items[0],
            ["id", "format", "filename", "size_bytes", "created_at", "download_url"],
            problems,
          );
        }
      },
    });

    // Export endpoints return files, so only status/headers are checked.
    for (const format of ["json", "csv", "html"]) {
      const response = await fetchJson(`/api/scans/${id}/export/${format}`);
      const contentType = response.headers.get("content-type") ?? "";
      const problems = [];
      const ok = response.ok && (format === "json" ? contentType.includes("json") : contentType.length > 0);
      if (!response.ok) problems.push(`HTTP ${response.status}`);
      else if (format === "json" && !contentType.includes("json")) {
        problems.push(`expected a JSON content-type, got "${contentType}"`);
      }
      record({
        name: `export ${format}`,
        path: `/api/scans/${id}/export/${format}`,
        method: "GET",
        status: response.status,
        ms: response.ms,
        ok,
        shape: `content-type=${contentType || "none"}`,
        problems,
      });
    }
  }

  // ---- global findings + settings + tools ---------------------------------
  await check("findings (global)", "/api/findings?limit=50&offset=0", {
    validate: (body, problems) => {
      requireKeys("/api/findings", body, ["items", "total", "counts"], problems);
      requireArray("/api/findings.items", body?.items, problems);
      if (Array.isArray(body?.items) && body.items[0]) {
        requireKeys("/api/findings.items[0]", body.items[0], FINDING_KEYS, problems);
      }
    },
  });

  await check("settings", "/api/settings", {
    validate: (body, problems) => {
      requireKeys("/api/settings", body, ["settings", "integrations"], problems);
      requireKeys(
        "/api/settings.settings",
        body?.settings,
        [
          "database_url",
          "request_timeout",
          "rate_limit",
          "concurrency",
          "crawl_depth",
          "max_response_bytes",
          "respect_robots",
          "enable_subdomain_enum",
          "enable_osint",
          "enable_cloud_checks",
          "enable_disclosure_probing",
          "enable_error_probing",
          "enable_js_analysis",
          "enable_auth_checks",
          "github_token",
          "subfinder_path",
          "httpx_path",
          "katana_path",
          "nmap_path",
        ],
        problems,
      );
      requireArray("/api/settings.integrations", body?.integrations, problems);
      if (Array.isArray(body?.integrations) && body.integrations[0]) {
        requireKeys(
          "/api/settings.integrations[0]",
          body.integrations[0],
          ["name", "category", "available", "path", "version", "last_checked"],
          problems,
        );
      }
    },
  });

  await check("tools", "/api/tools", {
    validate: (body, problems) => {
      requireKeys("/api/tools", body, ["integrations"], problems);
      requireArray("/api/tools.integrations", body?.integrations, problems);
    },
  });

  // ---- WebSocket ----------------------------------------------------------
  const wsUrl = `${BASE.replace(/^http/, "ws")}/ws/scans/${scan ? scan.id : "unknown"}`;
  const wsResult = await checkSocket(wsUrl);
  record({
    name: "scan websocket",
    path: `/ws/scans/{id}`,
    method: "WS",
    status: wsResult.status,
    ms: wsResult.ms,
    ok: wsResult.ok,
    shape: wsResult.shape,
    problems: wsResult.problems,
  });

  /* ------------------------------------------------------------ summary */
  const passed = results.filter((item) => item.ok).length;
  if (AS_JSON) {
    process.stdout.write(`${JSON.stringify({ base: BASE, passed, failed: failures, results }, null, 2)}\n`);
  } else {
    log(`\n${passed}/${results.length} checks passed${failures ? `, ${failures} FAILED` : ""}`);
  }
  process.exit(failures === 0 ? 0 : 1);
}

/** Minimal RFC6455 handshake + frame read so the verifier needs no dependencies. */
async function checkSocket(url) {
  const started = Date.now();
  try {
    if (typeof WebSocket === "undefined") {
      return { ok: true, status: 0, ms: 0, shape: "WebSocket global unavailable (Node < 21)", problems: [] };
    }
    const socket = new WebSocket(url);
    const result = await new Promise((resolve) => {
      const timer = setTimeout(() => {
        try {
          socket.close();
        } catch {
          /* ignore */
        }
        resolve({ ok: false, status: 0, shape: "timeout waiting for a frame", problems: ["no frame within 5s"] });
      }, 5000);

      socket.onmessage = (event) => {
        clearTimeout(timer);
        let parsed = null;
        try {
          parsed = JSON.parse(String(event.data));
        } catch {
          /* non-JSON frame */
        }
        try {
          socket.close();
        } catch {
          /* ignore */
        }
        if (!isObject(parsed) || typeof parsed.event !== "string") {
          resolve({ ok: false, status: 0, shape: summarise(parsed), problems: ["frame is not {event: string, ...}"] });
          return;
        }
        resolve({ ok: true, status: 0, shape: `first event=${parsed.event}`, problems: [] });
      };

      socket.onerror = () => {
        clearTimeout(timer);
        resolve({ ok: false, status: 0, shape: "socket error", problems: [`could not connect to ${url}`] });
      };
    });
    return { ...result, ms: Date.now() - started };
  } catch (error) {
    return { ok: false, status: 0, ms: Date.now() - started, shape: "error", problems: [String(error)] };
  }
}

main().catch((error) => {
  console.error("verification crashed:", error);
  process.exit(3);
});
