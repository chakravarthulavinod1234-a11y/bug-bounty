import { useCallback, useEffect, useMemo, useState } from "react";
import clsx from "clsx";
import { AlertTriangle, CheckCircle2, Database, KeyRound, RefreshCw, Save, Terminal, Wrench } from "lucide-react";
import {
  api,
  ApiError,
  type NexusSettings,
  type SettingsResponse,
  type ToolIntegration,
} from "../lib/api";
import { useResource } from "../lib/hooks";
import { formatDateTime, formatNumber } from "../lib/format";
import { Chip } from "../components/Badges";
import { EmptyState, ErrorBanner, InlineSpinner } from "../components/Feedback";
import { Field, PageHeader, Panel, Toggle } from "../components/LayoutParts";

type Draft = Partial<NexusSettings>;

const PHASE_TOGGLES: { key: keyof NexusSettings; label: string; description: string }[] = [
  {
    key: "enable_subdomain_enum",
    label: "Subdomain enumeration",
    description: "Phase 1 — passive CT logs plus external subdomain tools.",
  },
  {
    key: "enable_js_analysis",
    label: "JavaScript analysis",
    description: "Phase 3 — parse bundles for routes, parameters and config.",
  },
  {
    key: "enable_disclosure_probing",
    label: "Disclosure probing",
    description: "Phase 5 — bounded .env, VCS, backup and CI/CD path checks.",
  },
  {
    key: "enable_error_probing",
    label: "Error probing",
    description: "Phase 6 — safe malformed-input requests for stack traces.",
  },
  {
    key: "enable_auth_checks",
    label: "Auth checks",
    description: "Phase 7 — anonymous data, cookies and JWT structure.",
  },
  {
    key: "enable_cloud_checks",
    label: "Cloud checks",
    description: "Phase 9 — storage references and bounded bucket access.",
  },
  {
    key: "enable_osint",
    label: "OSINT",
    description: "Phase 10 — GitHub and public registry lookups.",
  },
  {
    key: "enable_oversized_payload_tests",
    label: "Oversized payload tests",
    description: "Opt-in; sends larger bodies to trigger error paths.",
  },
  {
    key: "enable_browser_rendering",
    label: "Browser rendering",
    description: "Opt-in; headless rendering for JS-heavy targets (slower).",
  },
];

const PATH_FIELDS: { key: keyof NexusSettings; label: string; hint: string }[] = [
  { key: "subfinder_path", label: "subfinder", hint: "Subdomain enumeration binary" },
  { key: "httpx_path", label: "httpx", hint: "Probing / fingerprinting binary" },
  { key: "katana_path", label: "katana", hint: "Crawler binary" },
  { key: "nmap_path", label: "nmap", hint: "Port scanning binary" },
  { key: "amass_path", label: "amass", hint: "OSINT subdomain enumeration" },
  { key: "assetfinder_path", label: "assetfinder", hint: "Passive subdomain finder" },
  { key: "findomain_path", label: "findomain", hint: "Cross-platform subdomain finder" },
  { key: "hakrawler_path", label: "hakrawler", hint: "Web crawler" },
  { key: "gospider_path", label: "gospider", hint: "Fast web spider" },
  { key: "gau_path", label: "gau", hint: "URL archive fetcher" },
  { key: "waybackurls_path", label: "waybackurls", hint: "Wayback URL extractor" },
  { key: "waymore_path", label: "waymore", hint: "Extended archive URLs" },
];

export default function SettingsPage() {
  const fetcher = useCallback((signal: AbortSignal) => api.getSettings(signal), []);
  const settingsResource = useResource<SettingsResponse>(fetcher, []);

  const [draft, setDraft] = useState<Draft>({});
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saveOk, setSaveOk] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [tokenDirty, setTokenDirty] = useState(false);

  const [tools, setTools] = useState<ToolIntegration[] | null>(null);
  const [toolsError, setToolsError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const fromApi = settingsResource.data?.integrations ?? [];

  useEffect(() => {
    if (!settingsResource.data) return;
    setTools((current) => current ?? settingsResource.data?.integrations ?? []);
  }, [settingsResource.data]);

  const merged = useMemo<NexusSettings | null>(() => {
    const base = settingsResource.data?.settings;
    if (!base) return null;
    // Spread widening at the API boundary is intentional: the draft is a partial patch.
    return { ...base, ...draft } as NexusSettings;
  }, [settingsResource.data, draft]);

  const dirty = Object.keys(draft).length > 0;

  const set = <K extends keyof NexusSettings>(key: K, value: NexusSettings[K]) => {
    setDraft((current) => ({ ...current, [key]: value }));
    setSaveOk(false);
    setFieldErrors((current) => {
      if (!current[String(key)]) return current;
      const next = { ...current };
      delete next[String(key)];
      return next;
    });
  };

  const save = async () => {
    if (!merged) return;
    setSaving(true);
    setSaveError(null);
    setSaveOk(false);
    setFieldErrors({});
    try {
      const payload: Draft = { ...draft };
      // The API redacts the token; only send it when the operator typed a new one.
      if (!tokenDirty) delete payload.github_token;
      const result = await api.updateSettings(payload);
      setDraft({});
      setTokenDirty(false);
      setSaveOk(true);
      settingsResource.setData(
        settingsResource.data ? { ...settingsResource.data, settings: result.settings } : null,
      );
    } catch (caught: unknown) {
      if (caught instanceof ApiError) {
        setSaveError(caught.detail);
        const parsed = parseValidation(caught.detail);
        if (Object.keys(parsed).length > 0) setFieldErrors(parsed);
      } else {
        setSaveError(caught instanceof Error ? caught.message : "Failed to save settings");
      }
    } finally {
      setSaving(false);
    }
  };

  const refreshTools = async () => {
    setRefreshing(true);
    setToolsError(null);
    try {
      const result = await api.refreshTools();
      setTools(result.integrations ?? []);
    } catch (caught: unknown) {
      setToolsError(caught instanceof Error ? caught.message : "Tool detection failed");
    } finally {
      setRefreshing(false);
    }
  };

  const revert = () => {
    setDraft({});
    setTokenDirty(false);
    setSaveError(null);
    setSaveOk(false);
    setFieldErrors({});
  };

  if (settingsResource.initialLoading) {
    return (
      <>
        <PageHeader title="Settings" description="Loading configuration…" />
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
          <div className="panel space-y-2 p-3.5 xl:col-span-2">
            {Array.from({ length: 10 }).map((_, index) => (
              <div key={index} className="skeleton h-7 w-full" />
            ))}
          </div>
          <div className="panel space-y-2 p-3.5">
            {Array.from({ length: 8 }).map((_, index) => (
              <div key={index} className="skeleton h-7 w-full" />
            ))}
          </div>
        </div>
      </>
    );
  }

  if (settingsResource.error || !merged) {
    return (
      <>
        <PageHeader title="Settings" description="Runtime configuration for the scanner." />
        <ErrorBanner
          title="Could not load settings"
          message={settingsResource.error ?? "GET /api/settings returned no data."}
          onRetry={settingsResource.reload}
        />
      </>
    );
  }

  const tokenIsSet = merged.github_token === "***set***" || merged.github_token.length > 0;

  return (
    <>
      <PageHeader
        title="Settings"
        description="Runtime configuration shared by every scan. Changes are validated and persisted by the backend."
        actions={
          <>
            {dirty && (
              <button type="button" className="btn-ghost" onClick={revert} disabled={saving}>
                Discard
              </button>
            )}
            <button type="button" className="btn-primary" onClick={save} disabled={!dirty || saving}>
              {saving ? <InlineSpinner label="Saving" /> : <Save size={13} aria-hidden="true" />}
              Save settings
            </button>
          </>
        }
        meta={
          <>
            {dirty ? (
              <span className="text-amber-400">unsaved changes ({Object.keys(draft).length})</span>
            ) : (
              <span className="text-ink-faint">all changes saved</span>
            )}
            <button
              type="button"
              className="link"
              onClick={settingsResource.reload}
              disabled={settingsResource.loading}
            >
              reload from server
            </button>
          </>
        }
      />

      {saveError && <ErrorBanner title="Save failed" message={saveError} className="mb-3" />}
      {saveOk && (
        <div className="mb-3 flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-2 text-2xs text-emerald-300">
          <CheckCircle2 size={13} aria-hidden="true" />
          Settings saved. New scans use the updated configuration.
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <Panel title="HTTP behaviour" subtitle="Applies to every request the scanner makes">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
              <NumberField
                label="Request timeout (s)"
                value={merged.request_timeout}
                error={fieldErrors.request_timeout}
                min={1}
                max={120}
                step={1}
                onChange={(value) => set("request_timeout", value)}
              />
              <NumberField
                label="Connect timeout (s)"
                value={merged.connect_timeout}
                error={fieldErrors.connect_timeout}
                min={1}
                max={60}
                step={1}
                onChange={(value) => set("connect_timeout", value)}
              />
              <NumberField
                label="Rate limit (req/s)"
                value={merged.rate_limit}
                error={fieldErrors.rate_limit}
                min={1}
                max={100}
                step={1}
                onChange={(value) => set("rate_limit", value)}
              />
              <NumberField
                label="Concurrency"
                value={merged.concurrency}
                error={fieldErrors.concurrency}
                min={1}
                max={50}
                step={1}
                onChange={(value) => set("concurrency", value)}
              />
              <NumberField
                label="Max response bytes"
                value={merged.max_response_bytes}
                error={fieldErrors.max_response_bytes}
                min={1024}
                step={100_000}
                onChange={(value) => set("max_response_bytes", value)}
              />
              <Field label="Log level" htmlFor="log_level" error={fieldErrors.log_level} hint="DEBUG, INFO, WARNING…">
                <input
                  id="log_level"
                  value={merged.log_level}
                  onChange={(event) => set("log_level", event.target.value)}
                  className="input-sm font-mono uppercase"
                  spellCheck={false}
                />
              </Field>
            </div>
            <Field label="User agent" htmlFor="user_agent" className="mt-2.5" error={fieldErrors.user_agent}>
              <input
                id="user_agent"
                value={merged.user_agent}
                onChange={(event) => set("user_agent", event.target.value)}
                className="input font-mono text-2xs"
                spellCheck={false}
              />
            </Field>
          </Panel>

          <Panel title="Crawl limits" subtitle="Bound how much surface a single scan may touch">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
              <NumberField
                label="Crawl depth"
                value={merged.crawl_depth}
                error={fieldErrors.crawl_depth}
                min={0}
                max={10}
                step={1}
                onChange={(value) => set("crawl_depth", value)}
              />
              <NumberField
                label="Max URLs / host"
                value={merged.max_urls_per_host}
                error={fieldErrors.max_urls_per_host}
                min={1}
                step={10}
                onChange={(value) => set("max_urls_per_host", value)}
              />
              <NumberField
                label="Max total endpoints"
                value={merged.max_total_endpoints}
                error={fieldErrors.max_total_endpoints}
                min={1}
                step={50}
                onChange={(value) => set("max_total_endpoints", value)}
              />
              <NumberField
                label="Max JS files"
                value={merged.max_js_files}
                error={fieldErrors.max_js_files}
                min={1}
                step={5}
                onChange={(value) => set("max_js_files", value)}
              />
              <NumberField
                label="Max hosts"
                value={merged.max_hosts}
                error={fieldErrors.max_hosts}
                min={1}
                step={5}
                onChange={(value) => set("max_hosts", value)}
              />
              <div className="col-span-2 sm:col-span-1">
                <Toggle
                  label="Respect robots.txt"
                  description="Honor Disallow rules while crawling."
                  checked={Boolean(merged.respect_robots)}
                  onChange={(next) => set("respect_robots", next)}
                />
              </div>
            </div>
          </Panel>

          <Panel title="Phase toggles" subtitle="Disable a phase to skip its checks entirely">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {PHASE_TOGGLES.map((toggle) => (
                <Toggle
                  key={String(toggle.key)}
                  label={toggle.label}
                  description={toggle.description}
                  checked={Boolean(merged[toggle.key])}
                  onChange={(next) => set(toggle.key, next as NexusSettings[typeof toggle.key])}
                />
              ))}
              <Toggle
                label="Certificate transparency"
                description="Query crt.sh for subdomains (no API key needed)."
                checked={Boolean(merged.crtsh_enabled)}
                onChange={(next) => set("crtsh_enabled", next)}
              />
            </div>
          </Panel>

          <Panel title="Integration paths" subtitle="Executables or absolute paths the scanner shells out to">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {PATH_FIELDS.map((entry) => (
                <Field
                  key={String(entry.key)}
                  label={entry.label}
                  htmlFor={String(entry.key)}
                  error={fieldErrors[String(entry.key)]}
                >
                  <input
                    id={String(entry.key)}
                    value={String(merged[entry.key] ?? "")}
                    onChange={(event) => set(entry.key, event.target.value as NexusSettings[typeof entry.key])}
                    className="input-sm font-mono"
                    spellCheck={false}
                    title={entry.hint}
                  />
                </Field>
              ))}
            </div>
          </Panel>
        </div>

        <div className="space-y-3">
          <Panel title="Credentials" subtitle="Optional integrations">
            <Field
              label="GitHub token"
              htmlFor="github_token"
              hint={
                tokenIsSet
                  ? "A token is configured. It is never returned by the API — type a new value to replace it."
                  : "No token configured. OSINT phase falls back to unauthenticated rate limits."
              }
              error={fieldErrors.github_token}
            >
              <div className="relative">
                <KeyRound
                  size={12}
                  className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-ink-faint"
                  aria-hidden="true"
                />
                <input
                  id="github_token"
                  type="password"
                  autoComplete="off"
                  placeholder={tokenIsSet ? "•••••••• configured — enter to replace" : "ghp_…"}
                  value={tokenDirty ? String(merged.github_token ?? "") : ""}
                  onChange={(event) => {
                    setTokenDirty(true);
                    set("github_token", event.target.value);
                  }}
                  className="input-sm pl-7 font-mono"
                  spellCheck={false}
                />
              </div>
            </Field>
            {tokenDirty && (
              <p className="mt-1 flex items-center gap-1 text-2xs text-amber-400">
                <AlertTriangle size={10} aria-hidden="true" />
                Token will be replaced on save.
              </p>
            )}

            <div className="mt-2.5 border-t border-line pt-2.5">
              <p className="label flex items-center gap-1">
                <Database size={11} aria-hidden="true" />
                Database URL (read-only)
              </p>
              <p className="break-all rounded border border-line bg-canvas px-2 py-1 font-mono text-2xs text-ink-muted">
                {merged.database_url || "\u2014"}
              </p>
              <p className="hint">
                Configured via <span className="font-mono">NEXUS_DATABASE_URL</span>; change it in the environment and
                restart the API.
              </p>
            </div>

            <div className="mt-2.5 border-t border-line pt-2.5">
              <p className="label">Server binding</p>
              <p className="font-mono text-2xs text-ink-muted">
                {merged.host}:{merged.port} · serve frontend: {merged.serve_frontend ? "enabled" : "disabled"}
              </p>
            </div>
          </Panel>

          <Panel
            title="Tool detection"
            subtitle="External binaries available to the scanner"
            actions={
              <button type="button" className="btn-secondary" onClick={refreshTools} disabled={refreshing}>
                {refreshing ? <InlineSpinner label="Detecting" /> : <RefreshCw size={12} aria-hidden="true" />}
                Refresh detection
              </button>
            }
            bodyClassName="p-0"
          >
            {toolsError && (
              <div className="px-3.5 py-2">
                <ErrorBanner message={toolsError} onRetry={refreshTools} compact />
              </div>
            )}
            {(() => {
              const list = tools ?? fromApi;
              if (list.length === 0) {
                return (
                  <div className="p-3.5">
                    <EmptyState
                      title="No tools detected"
                      description="Run refresh detection, or check the integration paths above."
                      icon={<Wrench size={18} />}
                      compact
                    />
                  </div>
                );
              }
              const available = list.filter((tool) => tool.available).length;
              return (
                <>
                  <div className="flex items-center justify-between border-b border-line px-3.5 py-1.5 text-2xs text-ink-muted">
                    <span>
                      {available}/{list.length} available
                    </span>
                    <Chip tone={available > 0 ? "ok" : "warn"}>{available > 0 ? "operational" : "degraded"}</Chip>
                  </div>
                  <div className="max-h-[360px] overflow-y-auto scrollbar-thin">
                    <table className="table-shell">
                      <thead>
                        <tr>
                          <th className="table-head-cell">Tool</th>
                          <th className="table-head-cell w-24">Status</th>
                          <th className="table-head-cell">Path / version</th>
                        </tr>
                      </thead>
                      <tbody>
                        {list.map((tool) => (
                          <tr key={tool.name}>
                            <td className="table-cell">
                              <span className="flex items-center gap-1 text-xs text-ink">
                                <Terminal size={10} className="text-ink-faint" aria-hidden="true" />
                                <span className="font-mono">{tool.name}</span>
                              </span>
                              <span className="block text-2xs text-ink-faint">{tool.category}</span>
                            </td>
                            <td className="table-cell">
                              <span
                                className={clsx(
                                  "inline-flex rounded border px-1.5 py-0.5 text-2xs font-semibold",
                                  tool.available
                                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
                                    : "border-amber-400/40 bg-amber-400/10 text-amber-400",
                                )}
                              >
                                {tool.available ? "available" : "missing"}
                              </span>
                            </td>
                            <td className="table-cell">
                              <span className="block break-all font-mono text-2xs text-ink-muted">
                                {tool.path || "\u2014"}
                              </span>
                              {tool.version && (
                                <span className="block font-mono text-2xs text-ink-faint">{tool.version}</span>
                              )}
                              {tool.notes && <span className="block text-2xs text-ink-faint">{tool.notes}</span>}
                              {tool.last_checked && (
                                <span className="block text-2xs text-ink-faint">
                                  checked {formatDateTime(tool.last_checked)}
                                </span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              );
            })()}
          </Panel>

          <Panel title="Current configuration snapshot">
            <p className="text-2xs leading-relaxed text-ink-faint">
              {formatNumber(Object.keys(merged).length)} keys loaded from <span className="font-mono">GET /api/settings</span>.
              Saving sends only the fields you changed to <span className="font-mono">PUT /api/settings</span>.
            </p>
            <details className="mt-2">
              <summary className="cursor-pointer text-2xs text-ink-muted hover:text-ink">Show JSON</summary>
              <pre className="scrollbar-thin mt-1 max-h-64 overflow-auto rounded border border-line bg-canvas p-2 font-mono text-2xs text-ink-muted">
                {JSON.stringify(merged, null, 2)}
              </pre>
            </details>
          </Panel>
        </div>
      </div>
    </>
  );
}

function NumberField({
  label,
  value,
  onChange,
  error,
  min,
  max,
  step,
  hint,
}: {
  label: string;
  value: number | string | boolean;
  onChange: (value: number) => void;
  error?: string;
  min?: number;
  max?: number;
  step?: number;
  hint?: string;
}) {
  const id = label.toLowerCase().replace(/[^a-z0-9]+/g, "_");
  return (
    <Field label={label} htmlFor={id} error={error} hint={hint}>
      <input
        id={id}
        type="number"
        value={String(value ?? "")}
        min={min}
        max={max}
        step={step}
        onChange={(event) => onChange(Number(event.target.value))}
        className="input-sm font-mono"
      />
    </Field>
  );
}

/** Parse FastAPI 422 detail strings such as "rate_limit: Input should be >= 1". */
function parseValidation(detail: string): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const part of detail.split(";")) {
    const match = /^\s*([a-zA-Z0-9_.]+)\s*:\s*(.+)$/.exec(part);
    if (!match) continue;
    const field = match[1].split(".").pop();
    if (field) errors[field] = match[2].trim();
  }
  return errors;
}
