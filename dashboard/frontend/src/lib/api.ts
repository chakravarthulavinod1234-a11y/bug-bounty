/**
 * Typed client for the Nexus REST API.
 *
 * Every shape here mirrors CONTRACTS.md section 6 and the `to_dict()` output of
 * backend/models/models.py. No mock data lives in this module: the dashboard only
 * ever renders what the API returns.
 */

export const API_BASE: string = (import.meta.env.VITE_API_BASE as string | undefined) ?? "";

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export function isApiError(error: unknown): error is ApiError {
  return error instanceof ApiError;
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.detail;
  if (error instanceof Error) return error.message;
  return "Unexpected error";
}

export function apiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  const base = API_BASE.replace(/\/$/, "");
  return `${base}${path.startsWith("/") ? path : `/${path}`}`;
}

function buildQuery(params?: Record<string, string | number | boolean | null | undefined>): string {
  if (!params) return "";
  const pairs: string[] = [];
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    pairs.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
  }
  return pairs.length ? `?${pairs.join("&")}` : "";
}

async function request<T>(
  path: string,
  init?: { method?: string; body?: unknown; signal?: AbortSignal },
): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (init?.body !== undefined) headers["Content-Type"] = "application/json";

  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      method: init?.method ?? "GET",
      headers,
      body: init?.body === undefined ? undefined : JSON.stringify(init.body),
      signal: init?.signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, `Cannot reach the Nexus API at ${API_BASE || "this origin"}. Is the backend running?`);
  }

  const contentType = response.headers.get("content-type") ?? "";
  const isJson = contentType.includes("application/json");

  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`.trim();
    if (isJson) {
      try {
        const payload: unknown = await response.json();
        detail = extractDetail(payload) ?? detail;
      } catch {
        /* keep the status line as the message */
      }
    } else {
      try {
        const text = await response.text();
        if (text.trim()) detail = text.trim().slice(0, 400);
      } catch {
        /* ignore */
      }
    }
    throw new ApiError(response.status, detail);
  }

  if (response.status === 204) return undefined as T;
  if (!isJson) {
    const text = await response.text();
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new ApiError(response.status, "API returned a non-JSON response");
    }
  }
  return (await response.json()) as T;
}

function extractDetail(payload: unknown): string | null {
  if (typeof payload === "string") return payload;
  if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    const detail = record.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      // FastAPI 422 validation errors: [{loc, msg, type}]
      const parts: string[] = [];
      for (const item of detail) {
        if (item && typeof item === "object") {
          const entry = item as Record<string, unknown>;
          const loc = Array.isArray(entry.loc) ? entry.loc.filter((p) => p !== "body").join(".") : "";
          const msg = typeof entry.msg === "string" ? entry.msg : JSON.stringify(entry);
          parts.push(loc ? `${loc}: ${msg}` : msg);
        } else if (typeof item === "string") {
          parts.push(item);
        }
      }
      if (parts.length) return parts.join("; ");
    }
    if (typeof record.message === "string") return record.message;
    if (typeof record.error === "string") return record.error;
  }
  return null;
}

/* ------------------------------------------------------------------ */
/* JSON value + shared primitives                                      */
/* ------------------------------------------------------------------ */

export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

export type ScanStatus = "pending" | "running" | "completed" | "partial" | "failed" | "cancelled";
export type PhaseStatusValue =
  | "pending"
  | "running"
  | "completed"
  | "partially_completed"
  | "failed"
  | "skipped"
  | "unsupported";
export type SeverityValue = "critical" | "high" | "medium" | "low" | "informational";
export type ReportFormat = "html" | "pdf" | "json" | "csv";

export interface ScanPhase {
  number: number;
  key: string;
  name: string;
  status: PhaseStatusValue;
  message: string;
  stats: Record<string, number | string | boolean | null>;
  limitations: string[];
  error: string | null;
  requests_made: number;
  findings_count: number;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
}

export interface GraphSummary {
  hosts?: number;
  live_hosts?: number;
  subdomains?: number;
  dns_records?: number;
  assets?: number;
  endpoints?: number;
  js_files?: number;
  api_routes?: number;
  parameters?: number;
  documents?: number;
  findings?: number;
  requests?: number;
  duration_seconds?: number;
  cancelled?: boolean;
  limitations?: Record<string, string[]>;
  findings_critical?: number;
  findings_high?: number;
  findings_medium?: number;
  findings_low?: number;
  findings_informational?: number;
  [key: string]: number | string | boolean | Record<string, string[]> | undefined;
}

export interface ScanScopeInfo {
  origin?: string;
  root_host?: string;
  root_domain?: string;
  allowed_hosts?: string[];
  [key: string]: unknown;
}

export interface Scan {
  id: string;
  target_url: string;
  root_domain: string | null;
  label: string | null;
  status: ScanStatus;
  authorization_confirmed: boolean;
  config: Record<string, unknown>;
  scope: ScanScopeInfo;
  summary: GraphSummary;
  current_phase: number | null;
  progress: number;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  error: string | null;
  phases?: ScanPhase[];
}

export interface ScanListResponse {
  items: Scan[];
  total: number;
  limit: number;
  offset: number;
}

export interface PhaseMeta {
  number: number;
  key: string;
  name: string;
  description: string;
}

export interface PhaseListResponse {
  phases: PhaseMeta[];
}

export interface HealthResponse {
  status: string;
  version: string;
  database: string;
}

export interface ScanProgressResponse {
  scan_id: string;
  status: ScanStatus;
  progress: number;
  current_phase: number | null;
  phases: ScanPhase[];
  summary: GraphSummary;
}

/* ------------------------------------------------------------------ */
/* Assets                                                              */
/* ------------------------------------------------------------------ */

export interface Asset {
  id: string;
  kind: string;
  value: string;
  source: string;
  url: string | null;
  meta: Record<string, unknown>;
}

export interface Host {
  id: string;
  hostname: string;
  ip: string | null;
  port: number | null;
  scheme: string;
  url: string | null;
  status_code: number | null;
  title: string | null;
  server: string | null;
  technologies: string[];
  source: string;
  in_scope: boolean;
}

export interface Subdomain {
  id: string;
  name: string;
  source: string;
  resolved: boolean;
  ips: string[];
  in_scope: boolean;
}

export interface Technology {
  id: string;
  name: string;
  category: string;
  version: string | null;
  hostname: string;
  confidence: number;
  source: string;
}

export interface DnsRecord {
  name: string;
  type: string;
  value: string;
  ttl: number | null;
  source: string;
}

export interface ScanAssetsResponse {
  items: Asset[];
  hosts: Host[];
  subdomains: Subdomain[];
  technologies: Technology[];
  dns: DnsRecord[];
  total: number;
}

/* ------------------------------------------------------------------ */
/* Endpoints / JS                                                      */
/* ------------------------------------------------------------------ */

export interface Endpoint {
  id: string;
  url: string;
  method: string;
  path: string;
  status_code: number | null;
  content_type: string | null;
  params: (string | { name?: string; location?: string })[];
  source: string;
  requires_auth: boolean;
}

export interface EndpointListResponse {
  items: Endpoint[];
  total: number;
  limit?: number;
  offset?: number;
}

export interface JsFile {
  id: string;
  url: string;
  size: number | null;
  sha256: string | null;
  source: string;
}

export interface ApiRoute {
  id: string;
  url: string;
  method: string;
  kind: string;
  source: string;
}

export interface JavascriptResponse {
  items: JsFile[];
  api_routes: ApiRoute[];
  total: number;
}

/* ------------------------------------------------------------------ */
/* Findings                                                            */
/* ------------------------------------------------------------------ */

export interface FindingEvidence {
  id: string;
  type: string;
  request: string | null;
  response: string | null;
  path: string | null;
  meta: Record<string, unknown>;
}

export interface Finding {
  id: string;
  scan_id: string;
  fingerprint: string;
  title: string;
  category: string;
  severity: SeverityValue;
  confidence: number;
  confidence_pct: number;
  description: string;
  affected_url: string;
  affected_asset: string;
  phase: number;
  phase_key: string;
  detection_method: string;
  impact: string;
  attack_scenario: string;
  remediation: string;
  validation_status: string;
  cvss_score: number | null;
  cwe: string[];
  cve: string[];
  tags: string[];
  meta: Record<string, unknown>;
  first_discovered_at: string | null;
  last_verified_at: string | null;
  evidence?: FindingEvidence[];
}

export type SeverityCounts = Record<SeverityValue, number>;

export interface FindingListResponse {
  items: Finding[];
  total: number;
  counts: Partial<SeverityCounts> & Record<string, number>;
  limit?: number;
  offset?: number;
}

/* ------------------------------------------------------------------ */
/* Reports / logs                                                      */
/* ------------------------------------------------------------------ */

export interface Report {
  id: string;
  format: ReportFormat | string;
  filename: string;
  size_bytes: number;
  created_at: string | null;
  download_url: string;
}

export interface ReportListResponse {
  items: Report[];
}

export interface ScanLog {
  id: string;
  level: string;
  phase_key: string | null;
  message: string;
  created_at: string | null;
}

export interface ScanLogResponse {
  items: ScanLog[];
}

/* ------------------------------------------------------------------ */
/* Dashboard stats                                                     */
/* ------------------------------------------------------------------ */

export interface SeverityByScan {
  scan_id: string;
  target_url: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
}

export interface CategoryCount {
  category: string;
  count: number;
}

export interface PhaseCount {
  phase: number;
  count: number;
}

export interface KindCount {
  kind: string;
  count: number;
}

export interface DashboardStats {
  total_scans: number;
  completed_scans: number;
  running_scans: number;
  failed_scans: number;
  total_assets: number;
  total_endpoints: number;
  total_findings: number;
  severity_counts: SeverityCounts;
  recent_scans: Scan[];
  severity_by_scan: SeverityByScan[];
  findings_by_category: CategoryCount[];
  findings_by_phase: PhaseCount[];
  assets_by_kind: KindCount[];
}

/* ------------------------------------------------------------------ */
/* Settings / tools                                                    */
/* ------------------------------------------------------------------ */

export interface NexusSettings {
  database_url: string;
  request_timeout: number;
  connect_timeout: number;
  rate_limit: number;
  concurrency: number;
  max_response_bytes: number;
  user_agent: string;
  crawl_depth: number;
  max_urls_per_host: number;
  max_total_endpoints: number;
  max_js_files: number;
  max_hosts: number;
  respect_robots: boolean;
  enable_subdomain_enum: boolean;
  enable_osint: boolean;
  enable_cloud_checks: boolean;
  enable_disclosure_probing: boolean;
  enable_error_probing: boolean;
  enable_js_analysis: boolean;
  enable_auth_checks: boolean;
  enable_oversized_payload_tests: boolean;
  enable_browser_rendering: boolean;
  subfinder_path: string;
  httpx_path: string;
  katana_path: string;
  nmap_path: string;
  amass_path: string;
  assetfinder_path: string;
  findomain_path: string;
  hakrawler_path: string;
  gospider_path: string;
  gau_path: string;
  waybackurls_path: string;
  waymore_path: string;
  github_token: string;
  crtsh_enabled: boolean;
  host: string;
  port: number;
  log_level: string;
  serve_frontend: boolean;
  [key: string]: string | number | boolean;
}

export interface ToolIntegration {
  name: string;
  category: string;
  available: boolean;
  path: string | null;
  version: string | null;
  last_checked: string | null;
  notes: string | null;
}

export interface SettingsResponse {
  settings: NexusSettings;
  integrations: ToolIntegration[];
}

export interface ToolsResponse {
  integrations: ToolIntegration[];
}

/* ------------------------------------------------------------------ */
/* Request payloads                                                    */
/* ------------------------------------------------------------------ */

export interface NewScanConfig {
  request_timeout?: number;
  rate_limit?: number;
  concurrency?: number;
  crawl_depth?: number;
  max_response_bytes?: number;
  respect_robots?: boolean;
  enable_subdomain_enum?: boolean;
  enable_osint?: boolean;
  enable_cloud_checks?: boolean;
  enable_disclosure_probing?: boolean;
  enable_error_probing?: boolean;
  enable_js_analysis?: boolean;
  enable_auth_checks?: boolean;
}

export interface CreateScanInput {
  target_url: string;
  label?: string;
  authorization_confirmed: true;
  auto_start?: boolean;
  config?: NewScanConfig;
}

export interface StartScanResponse {
  scan_id: string;
  status: string;
}

/* ------------------------------------------------------------------ */
/* API surface                                                         */
/* ------------------------------------------------------------------ */

export const api = {
  health: (signal?: AbortSignal) => request<HealthResponse>("/api/health", { signal }),

  phases: (signal?: AbortSignal) => request<PhaseListResponse>("/api/phases", { signal }),

  stats: (signal?: AbortSignal) => request<DashboardStats>("/api/dashboard/stats", { signal }),

  listScans: (
    params?: { status?: string; limit?: number; offset?: number; search?: string },
    signal?: AbortSignal,
  ) => request<ScanListResponse>(`/api/scans${buildQuery(params)}`, { signal }),

  getScan: (scanId: string, signal?: AbortSignal) =>
    request<Scan>(`/api/scans/${encodeURIComponent(scanId)}`, { signal }),

  createScan: (input: CreateScanInput) =>
    request<Scan>("/api/scans", { method: "POST", body: input }),

  startScan: (scanId: string) =>
    request<StartScanResponse>(`/api/scans/${encodeURIComponent(scanId)}/start`, { method: "POST" }),

  stopScan: (scanId: string) =>
    request<StartScanResponse>(`/api/scans/${encodeURIComponent(scanId)}/stop`, { method: "POST" }),

  deleteScan: (scanId: string) =>
    request<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" }),

  scanProgress: (scanId: string, signal?: AbortSignal) =>
    request<ScanProgressResponse>(`/api/scans/${encodeURIComponent(scanId)}/progress`, { signal }),

  scanAssets: (scanId: string, kind?: string, signal?: AbortSignal) =>
    request<ScanAssetsResponse>(`/api/scans/${encodeURIComponent(scanId)}/assets${buildQuery({ kind })}`, {
      signal,
    }),

  scanEndpoints: (
    scanId: string,
    params?: { search?: string; method?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) =>
    request<EndpointListResponse>(
      `/api/scans/${encodeURIComponent(scanId)}/endpoints${buildQuery(params)}`,
      { signal },
    ),

  scanJavascript: (scanId: string, signal?: AbortSignal) =>
    request<JavascriptResponse>(`/api/scans/${encodeURIComponent(scanId)}/javascript`, { signal }),

  scanFindings: (
    scanId: string,
    params?: { severity?: string; search?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) =>
    request<FindingListResponse>(
      `/api/scans/${encodeURIComponent(scanId)}/findings${buildQuery(params)}`,
      { signal },
    ),

  allFindings: (
    params?: { severity?: string; scan_id?: string; search?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => request<FindingListResponse>(`/api/findings${buildQuery(params)}`, { signal }),

  scanLogs: (scanId: string, limit = 200, signal?: AbortSignal) =>
    request<ScanLogResponse>(`/api/scans/${encodeURIComponent(scanId)}/logs${buildQuery({ limit })}`, {
      signal,
    }),

  scanReports: (scanId: string, signal?: AbortSignal) =>
    request<ReportListResponse>(`/api/scans/${encodeURIComponent(scanId)}/reports`, { signal }),

  generateReport: (scanId: string, format: ReportFormat) =>
    request<Report>(`/api/scans/${encodeURIComponent(scanId)}/reports`, {
      method: "POST",
      body: { format },
    }),

  reportDownloadUrl: (scanId: string, reportId: string) =>
    apiUrl(`/api/scans/${encodeURIComponent(scanId)}/reports/${encodeURIComponent(reportId)}/download`),

  exportUrl: (scanId: string, format: ReportFormat) =>
    apiUrl(`/api/scans/${encodeURIComponent(scanId)}/export/${format}`),

  getSettings: (signal?: AbortSignal) => request<SettingsResponse>("/api/settings", { signal }),

  updateSettings: (patch: Partial<NexusSettings>) =>
    request<{ settings: NexusSettings }>("/api/settings", { method: "PUT", body: patch }),

  tools: (signal?: AbortSignal) => request<ToolsResponse>("/api/tools", { signal }),

  refreshTools: () => request<ToolsResponse>("/api/tools/refresh", { method: "POST" }),
};

export type Api = typeof api;
