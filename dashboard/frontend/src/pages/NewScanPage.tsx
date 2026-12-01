import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, ChevronDown, ChevronUp, Play, RotateCcw, ShieldCheck } from "lucide-react";
import { api, ApiError, type CreateScanInput } from "../lib/api";
import { Field, PageHeader, Panel, Toggle } from "../components/LayoutParts";
import { ErrorBanner, InlineSpinner } from "../components/Feedback";
import { PHASE_CATALOGUE } from "../lib/phases";

interface ConfigState {
  request_timeout: number;
  rate_limit: number;
  concurrency: number;
  crawl_depth: number;
  max_response_bytes: number;
  respect_robots: boolean;
  enable_subdomain_enum: boolean;
  enable_osint: boolean;
  enable_cloud_checks: boolean;
  enable_disclosure_probing: boolean;
  enable_error_probing: boolean;
  enable_js_analysis: boolean;
  enable_auth_checks: boolean;
}

const DEFAULT_CONFIG: ConfigState = {
  request_timeout: 12,
  rate_limit: 8,
  concurrency: 8,
  crawl_depth: 3,
  max_response_bytes: 2_500_000,
  respect_robots: true,
  enable_subdomain_enum: true,
  enable_osint: true,
  enable_cloud_checks: true,
  enable_disclosure_probing: true,
  enable_error_probing: true,
  enable_js_analysis: true,
  enable_auth_checks: true,
};

const TOGGLES: { key: keyof ConfigState; label: string; description: string }[] = [
  {
    key: "enable_subdomain_enum",
    label: "Subdomain enumeration",
    description: "Passive certificate transparency and external subdomain tools (subfinder).",
  },
  {
    key: "enable_js_analysis",
    label: "JavaScript analysis",
    description: "Parse bundles for routes, endpoints, parameters and embedded configuration.",
  },
  {
    key: "enable_disclosure_probing",
    label: "Disclosure path probing",
    description: "Bounded checks of .env, VCS metadata, backups, CI/CD and debug paths.",
  },
  {
    key: "enable_error_probing",
    label: "Error-based probing",
    description: "Safe malformed-input requests to surface stack traces and framework errors.",
  },
  {
    key: "enable_auth_checks",
    label: "Auth & JWT checks",
    description: "Inspect anonymous data exposure, cookie flags and JWT claim structure.",
  },
  {
    key: "enable_cloud_checks",
    label: "Cloud & storage checks",
    description: "Detect S3/GCS/Azure/Firebase references and bounded bucket access.",
  },
  {
    key: "enable_osint",
    label: "GitHub & OSINT",
    description: "Public code, registry and archive lookups for the authorized organization.",
  },
  {
    key: "respect_robots",
    label: "Respect robots.txt",
    description: "Honor Disallow rules during crawling (disable only with authorization).",
  },
];

function normaliseUrl(raw: string): string | null {
  const value = raw.trim();
  if (!value) return null;
  const withScheme = /^https?:\/\//i.test(value) ? value : `https://${value}`;
  try {
    const parsed = new URL(withScheme);
    if (!parsed.hostname || !parsed.hostname.includes(".")) return null;
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.toString().replace(/\/$/, "");
  } catch {
    return null;
  }
}

export default function NewScanPage() {
  const navigate = useNavigate();
  const [targetInput, setTargetInput] = useState("");
  const [label, setLabel] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [config, setConfig] = useState<ConfigState>(DEFAULT_CONFIG);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [touched, setTouched] = useState(false);

  const normalizedUrl = useMemo(() => normaliseUrl(targetInput), [targetInput]);
  const urlError = touched && !normalizedUrl ? "Enter a valid http(s) URL including the hostname." : undefined;
  const canStart = Boolean(normalizedUrl) && authorized && !submitting;

  const setField = <K extends keyof ConfigState>(key: K, value: ConfigState[K]) =>
    setConfig((current) => ({ ...current, [key]: value }));

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (!normalizedUrl || !authorized) return;
    setSubmitting(true);
    setError(null);
    try {
      const payload: CreateScanInput = {
        target_url: normalizedUrl,
        authorization_confirmed: true,
        label: label.trim() ? label.trim() : undefined,
        auto_start: true,
        config: { ...config },
      };
      const scan = await api.createScan(payload);
      navigate(`/scan/${scan.id}`);
    } catch (caught: unknown) {
      setError(caught instanceof ApiError ? caught.detail : caught instanceof Error ? caught.message : "Failed to create scan");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <>
      <PageHeader
        title="New scan"
        description="Point Nexus at an authorized target. Every discovery is bounded by the configured rate limit, crawl depth and response budget."
      />

      <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-3 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <Panel title="Target" subtitle="Scope is derived from the hostname you enter">
            <div className="space-y-3">
              <Field
                label="Target URL"
                htmlFor="target_url"
                error={urlError}
                hint="Example: https://app.example.com — HTTPS is assumed when no scheme is provided."
              >
                <input
                  id="target_url"
                  name="target_url"
                  type="text"
                  inputMode="url"
                  autoComplete="url"
                  spellCheck={false}
                  value={targetInput}
                  onChange={(event) => setTargetInput(event.target.value)}
                  onBlur={() => setTouched(true)}
                  placeholder="https://app.example.com"
                  aria-invalid={Boolean(urlError)}
                  className="input font-mono"
                  required
                />
              </Field>

              {normalizedUrl && normalizedUrl !== targetInput.trim() && (
                <p className="text-2xs text-ink-faint">
                  Will scan <span className="font-mono text-ink-muted">{normalizedUrl}</span>
                </p>
              )}

              <Field label="Label (optional)" htmlFor="label" hint="Shown in scan lists, e.g. “Production API — Q4”.">
                <input
                  id="label"
                  name="label"
                  type="text"
                  value={label}
                  maxLength={200}
                  onChange={(event) => setLabel(event.target.value)}
                  placeholder="Production API"
                  className="input"
                />
              </Field>

              <label className="flex cursor-pointer items-start gap-2 rounded-md border border-line bg-panel-alt/40 px-2.5 py-2 hover:border-line-strong">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(event) => setAuthorized(event.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-line-strong bg-canvas accent-cyan-500"
                  required
                />
                <span className="text-xs leading-relaxed text-ink">
                  I confirm I am authorized to perform active security testing against this target.
                  <span className="mt-0.5 block text-2xs text-ink-faint">
                    Nexus sends real HTTP requests from this host to the target.
                  </span>
                </span>
              </label>
            </div>
          </Panel>

          <Panel
            title="Advanced configuration"
            subtitle="Overrides for this scan only"
            actions={
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setAdvancedOpen((open) => !open)}
                aria-expanded={advancedOpen}
                aria-controls="advanced-config"
              >
                {advancedOpen ? <ChevronUp size={13} aria-hidden="true" /> : <ChevronDown size={13} aria-hidden="true" />}
                {advancedOpen ? "Hide" : "Show"}
              </button>
            }
          >
            {!advancedOpen ? (
              <dl className="grid grid-cols-2 gap-2 text-2xs sm:grid-cols-4">
                <SummaryItem label="Timeout" value={`${config.request_timeout}s`} />
                <SummaryItem label="Rate limit" value={`${config.rate_limit}/s`} />
                <SummaryItem label="Concurrency" value={String(config.concurrency)} />
                <SummaryItem label="Crawl depth" value={String(config.crawl_depth)} />
              </dl>
            ) : (
              <div id="advanced-config" className="animate-fade-in space-y-3">
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
                  <Field label="Request timeout (s)" htmlFor="request_timeout" hint="1 – 120">
                    <input
                      id="request_timeout"
                      type="number"
                      min={1}
                      max={120}
                      step={1}
                      value={config.request_timeout}
                      onChange={(event) => setField("request_timeout", Number(event.target.value))}
                      className="input-sm font-mono"
                    />
                  </Field>
                  <Field label="Rate limit (req/s)" htmlFor="rate_limit" hint="1 – 100">
                    <input
                      id="rate_limit"
                      type="number"
                      min={1}
                      max={100}
                      step={1}
                      value={config.rate_limit}
                      onChange={(event) => setField("rate_limit", Number(event.target.value))}
                      className="input-sm font-mono"
                    />
                  </Field>
                  <Field label="Concurrency" htmlFor="concurrency" hint="Parallel requests, 1 – 50">
                    <input
                      id="concurrency"
                      type="number"
                      min={1}
                      max={50}
                      step={1}
                      value={config.concurrency}
                      onChange={(event) => setField("concurrency", Number(event.target.value))}
                      className="input-sm font-mono"
                    />
                  </Field>
                  <Field label="Crawl depth" htmlFor="crawl_depth" hint="0 – 10 link levels">
                    <input
                      id="crawl_depth"
                      type="number"
                      min={0}
                      max={10}
                      step={1}
                      value={config.crawl_depth}
                      onChange={(event) => setField("crawl_depth", Number(event.target.value))}
                      className="input-sm font-mono"
                    />
                  </Field>
                  <Field label="Max response size (bytes)" htmlFor="max_response_bytes" hint="Per response body cap">
                    <input
                      id="max_response_bytes"
                      type="number"
                      min={1024}
                      step={100_000}
                      value={config.max_response_bytes}
                      onChange={(event) => setField("max_response_bytes", Number(event.target.value))}
                      className="input-sm font-mono"
                    />
                  </Field>
                  <Field label="Preset" htmlFor="preset" hint="Load a known profile">
                    <select
                      id="preset"
                      className="input-sm"
                      value=""
                      onChange={(event) => {
                        const preset = event.target.value;
                        if (preset === "gentle") {
                          setConfig((current) => ({ ...current, rate_limit: 3, concurrency: 4, crawl_depth: 2 }));
                        } else if (preset === "balanced") {
                          setConfig((current) => ({ ...current, ...DEFAULT_CONFIG }));
                        } else if (preset === "deep") {
                          setConfig((current) => ({ ...current, rate_limit: 15, concurrency: 12, crawl_depth: 5 }));
                        }
                      }}
                    >
                      <option value="">Custom</option>
                      <option value="gentle">Gentle — production-safe</option>
                      <option value="balanced">Balanced — default</option>
                      <option value="deep">Deep — maximum coverage</option>
                    </select>
                  </Field>
                </div>

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {TOGGLES.map((toggle) => (
                    <Toggle
                      key={toggle.key}
                      label={toggle.label}
                      description={toggle.description}
                      checked={Boolean(config[toggle.key])}
                      onChange={(next) => setField(toggle.key, next as ConfigState[typeof toggle.key])}
                    />
                  ))}
                </div>

                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => setConfig(DEFAULT_CONFIG)}
                  aria-label="Reset configuration to defaults"
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  Reset to defaults
                </button>
              </div>
            )}
          </Panel>
        </div>

        <div className="space-y-3">
          <Panel title="Start" subtitle="Phases run in a fixed sequence">
            {error && <ErrorBanner title="Could not create scan" message={error} className="mb-2.5" compact />}
            <button type="submit" className="btn-primary w-full py-2" disabled={!canStart}>
              {submitting ? <InlineSpinner label="Creating…" /> : <Play size={13} aria-hidden="true" />}
              {submitting ? "Creating scan" : "Start scan"}
            </button>
            {!authorized && (
              <p className="mt-1.5 flex items-start gap-1 text-2xs text-amber-400">
                <ShieldCheck size={11} className="mt-0.5 shrink-0" aria-hidden="true" />
                Authorization confirmation is required to start.
              </p>
            )}
            <ul className="mt-3 space-y-1 border-t border-line pt-2.5">
              {PHASE_CATALOGUE.map((phase) => (
                <li key={phase.key} className="flex items-start gap-1.5 text-2xs text-ink-muted">
                  <span className="mt-0.5 w-4 shrink-0 font-mono text-ink-faint">{phase.number}</span>
                  <span className="min-w-0">
                    <span className="block truncate font-medium text-ink">{phase.name}</span>
                    <span className="block leading-relaxed text-ink-faint">{phase.description}</span>
                  </span>
                </li>
              ))}
            </ul>
          </Panel>

          <Panel title="Authorization notice">
            <p className="flex items-start gap-1.5 text-2xs leading-relaxed text-ink-muted">
              <AlertTriangle size={12} className="mt-0.5 shrink-0 text-amber-400" aria-hidden="true" />
              Only scan systems you own or have written permission to test. Requests are rate limited, but a
              misconfigured crawl depth can still generate significant load.
            </p>
          </Panel>
        </div>
      </form>
    </>
  );
}

function SummaryItem({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded border border-line bg-panel-alt/50 px-2 py-1">
      <dt className="text-2xs uppercase tracking-wider text-ink-faint">{label}</dt>
      <dd className="font-mono text-xs text-ink">{value}</dd>
    </div>
  );
}
