import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import clsx from "clsx";
import {
  ArrowUpRight,
  ChevronRight,
  ExternalLink,
  Filter,
  Globe2,
  Layers,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import {
  api,
  type Finding,
  type FindingListResponse,
  type SeverityValue,
} from "../lib/api";
import { useDebouncedValue, useResource, useScanSelector } from "../lib/hooks";
import { formatDateTime, formatNumber, formatPercent, truncate } from "../lib/format";
import {
  SEVERITY_ORDER,
  severityStyle,
  validationLabel,
} from "../lib/theme-tokens";
import { Chip, SeverityBadge, ValidationBadge } from "../components/Badges";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../components/Feedback";
import { PageHeader, Panel } from "../components/LayoutParts";
import { ScanSelector } from "../components/ScanSelector";
import { EvidencePanel } from "../components/EvidencePanel";
import { phaseByKey, phaseByNumber } from "../lib/phases";

type Mode = "scan" | "global";
const PAGE_SIZE = 50;

export default function VulnerabilitiesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selector = useScanSelector(searchParams.get("scan"));
  const scanId = selector.scanId;

  const mode: Mode = searchParams.get("mode") === "global" ? "global" : "scan";
  const [severity, setSeverity] = useState<string>(searchParams.get("severity") ?? "");
  const [search, setSearch] = useState(searchParams.get("q") ?? "");
  const [page, setPage] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const debouncedSearch = useDebouncedValue(search, 350);

  const fetcher = useCallback(
    (signal: AbortSignal) => {
      if (mode === "scan" && !scanId) return Promise.resolve<FindingListResponse | null>(null);
      const params = {
        severity: severity || undefined,
        search: debouncedSearch || undefined,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
        ...(mode === "global" ? { scan_id: scanId || undefined } : {}),
      };
      return mode === "scan"
        ? api.scanFindings(scanId as string, params, signal)
        : api.allFindings(params, signal);
    },
    [mode, scanId, severity, debouncedSearch, page],
  );

  const findings = useResource<FindingListResponse | null>(
    fetcher,
    [mode, scanId, severity, debouncedSearch, page],
    { enabled: mode === "global" || Boolean(scanId) },
  );

  const rows = findings.data?.items ?? [];
  const counts = findings.data?.counts ?? {};
  const total = findings.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const selected = useMemo(() => rows.find((row) => row.id === selectedId) ?? null, [rows, selectedId]);

  const updateParams = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(searchParams);
    for (const [key, value] of Object.entries(patch)) {
      if (value === null || value === "") next.delete(key);
      else next.set(key, value);
    }
    setSearchParams(next, { replace: true });
  };

  const setMode = (nextMode: Mode) => {
    setPage(0);
    setSelectedId(null);
    updateParams({ mode: nextMode === "global" ? "global" : null });
  };

  const onScanChange = (nextScanId: string) => {
    selector.setScanId(nextScanId);
    setPage(0);
    setSelectedId(null);
    updateParams({ scan: nextScanId });
  };

  const setSeverityFilter = (next: string) => {
    setSeverity(next);
    setPage(0);
    updateParams({ severity: next || null });
  };

  const countFor = (key: SeverityValue): number => Number(counts[key] ?? 0);
  const allCount = SEVERITY_ORDER.reduce((sum, key) => sum + countFor(key), 0);

  return (
    <>
      <PageHeader
        title="Vulnerability center"
        description="Evidence-backed disclosures with severity, confidence and validation status. Open a finding for request/response proof."
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="inline-flex overflow-hidden rounded-md border border-line" role="group" aria-label="Finding scope">
              <button
                type="button"
                onClick={() => setMode("scan")}
                aria-pressed={mode === "scan"}
                className={clsx(
                  "px-2.5 py-1.5 text-2xs font-semibold transition-colors",
                  mode === "scan" ? "bg-accent/15 text-accent" : "text-ink-muted hover:bg-panel-alt hover:text-ink",
                )}
              >
                Selected scan
              </button>
              <button
                type="button"
                onClick={() => setMode("global")}
                aria-pressed={mode === "global"}
                className={clsx(
                  "border-l border-line px-2.5 py-1.5 text-2xs font-semibold transition-colors",
                  mode === "global" ? "bg-accent/15 text-accent" : "text-ink-muted hover:bg-panel-alt hover:text-ink",
                )}
              >
                All scans
              </button>
            </div>
            <ScanSelector
              scans={selector.scans}
              scanId={scanId}
              onChange={onScanChange}
              loading={selector.loading}
              error={selector.error}
              label={mode === "global" ? "Filter scan" : "Scan"}
            />
          </div>
        }
      />

      {mode === "scan" && !scanId && !selector.loading ? (
        <Panel>
          <EmptyState
            title="No scan selected"
            description="Choose a scan, or switch to “All scans” to review findings across the workspace."
            icon={<ShieldAlert size={20} />}
            action={
              <div className="flex gap-1.5">
                <Link to="/scan/new" className="btn-primary">
                  Start a scan
                </Link>
                <button type="button" className="btn-secondary" onClick={() => setMode("global")}>
                  All scans
                </button>
              </div>
            }
          />
        </Panel>
      ) : (
        <>
          {findings.error && <ErrorBanner message={findings.error} onRetry={findings.reload} className="mb-3" />}

          <div className="mb-3 flex flex-wrap items-center gap-1.5">
            <span className="inline-flex items-center gap-1 pr-1 text-2xs uppercase tracking-wider text-ink-faint">
              <Filter size={11} aria-hidden="true" />
              Severity
            </span>
            <button
              type="button"
              onClick={() => setSeverityFilter("")}
              aria-pressed={severity === ""}
              className={clsx(
                "inline-flex items-center gap-1 rounded border px-2 py-1 text-2xs font-semibold transition-colors",
                severity === ""
                  ? "border-accent/50 bg-accent/10 text-accent"
                  : "border-line bg-panel text-ink-muted hover:border-line-strong hover:text-ink",
              )}
            >
              All
              <span className="font-mono tabular-nums opacity-75">{formatNumber(allCount)}</span>
            </button>
            {SEVERITY_ORDER.map((key) => {
              const style = severityStyle(key);
              const active = severity === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSeverityFilter(active ? "" : key)}
                  aria-pressed={active}
                  className={clsx(
                    "inline-flex items-center gap-1 rounded border px-2 py-1 text-2xs font-semibold transition-colors",
                    active ? style.badge : "border-line bg-panel text-ink-muted hover:border-line-strong hover:text-ink",
                  )}
                >
                  {style.label}
                  <span className="font-mono tabular-nums opacity-75">{formatNumber(countFor(key))}</span>
                </button>
              );
            })}

            <div className="relative ml-auto w-full max-w-xs">
              <Search
                size={12}
                className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-faint"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(0);
                }}
                placeholder="Search title, asset, category"
                aria-label="Search findings"
                className="input-sm pl-7"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-5">
            <Panel
              className={selected ? "xl:col-span-3" : "xl:col-span-5"}
              title="Findings"
              subtitle={`${formatNumber(total)} matching ${mode === "global" ? "across all scans" : "in this scan"}`}
              bodyClassName="p-0"
            >
              {findings.initialLoading ? (
                <div className="p-3.5">
                  <LoadingSkeleton rows={8} height="h-9" />
                </div>
              ) : rows.length === 0 ? (
                <div className="p-3.5">
                  <EmptyState
                    title="No findings match"
                    description={
                      severity || search
                        ? "Clear the severity chips or search text to see everything."
                        : "This scan produced no disclose findings. Phase messages explain any limitations."
                    }
                    icon={<ShieldAlert size={20} />}
                    action={
                      (severity || search) && (
                        <button type="button" className="btn-secondary" onClick={() => {
                          setSeverityFilter("");
                          setSearch("");
                        }}>
                          Clear filters
                        </button>
                      )
                    }
                  />
                </div>
              ) : (
                <ul className="divide-y divide-line/70">
                  {rows.map((finding) => {
                    const isSelected = finding.id === selectedId;
                    const phase = phaseByNumber(finding.phase) ?? phaseByKey(finding.phase_key);
                    return (
                      <li key={finding.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedId(isSelected ? null : finding.id)}
                          aria-current={isSelected}
                          className={clsx(
                            "flex w-full items-start gap-2.5 px-3.5 py-2.5 text-left transition-colors",
                            isSelected ? "bg-accent/[0.07]" : "hover:bg-panel-alt/60",
                          )}
                        >
                          <span
                            className={clsx("mt-1 h-2 w-2 shrink-0 rounded-full", severityStyle(finding.severity).bar)}
                            aria-hidden="true"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-xs font-semibold text-ink">{finding.title}</span>
                              <SeverityBadge severity={finding.severity} size="sm" />
                              <ValidationBadge status={finding.validation_status} />
                              {finding.cvss_score !== null && (
                                <Chip title="CVSS score">cvss {finding.cvss_score}</Chip>
                              )}
                            </div>
                            <div className="mt-1 flex flex-wrap items-center gap-2 text-2xs text-ink-faint">
                              <span className="font-mono text-ink-muted" title={finding.affected_url || finding.affected_asset}>
                                {truncate(finding.affected_url || finding.affected_asset || "\u2014", 60)}
                              </span>
                              <span className="text-line-strong">|</span>
                              <span>{finding.category}</span>
                              {phase && (
                                <>
                                  <span className="text-line-strong">|</span>
                                  <span>
                                    P{phase.number} {phase.name}
                                  </span>
                                </>
                              )}
                              <span className="text-line-strong">|</span>
                              <span title="Detection confidence">confidence {formatPercent(finding.confidence_pct)}</span>
                              {finding.cwe?.length > 0 && (
                                <>
                                  <span className="text-line-strong">|</span>
                                  <span className="font-mono">{finding.cwe.slice(0, 2).join(", ")}</span>
                                </>
                              )}
                            </div>
                          </div>
                          <ChevronRight
                            size={14}
                            className={clsx(
                              "mt-0.5 shrink-0 text-ink-faint transition-transform",
                              isSelected && "rotate-90 text-accent",
                            )}
                            aria-hidden="true"
                          />
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-3.5 py-2 text-2xs text-ink-faint">
                <span className="font-mono tabular-nums">
                  {total === 0 ? "0" : `${page * PAGE_SIZE + 1}\u2013${Math.min(total, (page + 1) * PAGE_SIZE)}`} of{" "}
                  {formatNumber(total)}
                </span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    className="btn-secondary px-2 py-1"
                    onClick={() => setPage((current) => Math.max(0, current - 1))}
                    disabled={page === 0}
                  >
                    Previous
                  </button>
                  <span className="font-mono tabular-nums">
                    {page + 1} / {totalPages}
                  </span>
                  <button
                    type="button"
                    className="btn-secondary px-2 py-1"
                    onClick={() => setPage((current) => Math.min(totalPages - 1, current + 1))}
                    disabled={page >= totalPages - 1}
                  >
                    Next
                  </button>
                </div>
              </div>
            </Panel>

            {selected && <FindingDrawer finding={selected} onClose={() => setSelectedId(null)} />}
          </div>
        </>
      )}
    </>
  );
}

function FindingDrawer({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const phase = phaseByNumber(finding.phase) ?? phaseByKey(finding.phase_key);

  useEffect(() => {
    closeRef.current?.focus();
    const handler = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onClose]);

  return (
    <aside
      className="panel animate-fade-in xl:col-span-2 xl:sticky xl:top-16 xl:max-h-[calc(100vh-5.5rem)] xl:overflow-y-auto scrollbar-thin"
      aria-label="Finding detail"
      role="region"
    >
      <header className="sticky top-0 z-10 flex items-start justify-between gap-2 border-b border-line bg-panel px-3.5 py-2.5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={finding.severity} />
            <ValidationBadge status={finding.validation_status} />
            {finding.cvss_score !== null && <Chip>CVSS {finding.cvss_score}</Chip>}
          </div>
          <h2 className="mt-1 text-sm font-semibold leading-snug text-ink">{finding.title}</h2>
        </div>
        <button
          ref={closeRef}
          type="button"
          onClick={onClose}
          className="btn-ghost shrink-0 px-1.5 py-1"
          aria-label="Close finding detail"
        >
          <X size={14} aria-hidden="true" />
        </button>
      </header>

      <div className="space-y-3 px-3.5 py-3">
        <dl className="grid grid-cols-2 gap-2 text-2xs">
          <Meta label="Category" value={finding.category || "\u2014"} />
          <Meta label="Confidence" value={formatPercent(finding.confidence_pct)} />
          <Meta label="Phase" value={phase ? `P${phase.number} ${phase.name}` : String(finding.phase || "\u2014")} />
          <Meta label="Validation" value={validationLabel(finding.validation_status)} />
          <Meta
            label="Detection"
            value={finding.detection_method || "\u2014"}
            className="col-span-2"
          />
          <Meta label="Discovered" value={formatDateTime(finding.first_discovered_at)} />
          <Meta label="Verified" value={formatDateTime(finding.last_verified_at)} />
        </dl>

        <section>
          <SectionTitle>Affected asset</SectionTitle>
          <div className="space-y-1">
            {finding.affected_url ? (
              <a
                href={finding.affected_url}
                target="_blank"
                rel="noreferrer noopener"
                className="link flex items-start gap-1 break-all font-mono text-2xs"
              >
                <Globe2 size={11} className="mt-0.5 shrink-0" aria-hidden="true" />
                {finding.affected_url}
                <ExternalLink size={9} className="mt-0.5 shrink-0" aria-hidden="true" />
              </a>
            ) : (
              <p className="text-2xs text-ink-faint">No URL recorded.</p>
            )}
            {finding.affected_asset && finding.affected_asset !== finding.affected_url && (
              <p className="font-mono text-2xs text-ink-muted">{finding.affected_asset}</p>
            )}
          </div>
        </section>

        {finding.description && (
          <section>
            <SectionTitle>Description</SectionTitle>
            <p className="whitespace-pre-wrap text-2xs leading-relaxed text-ink-muted">{finding.description}</p>
          </section>
        )}

        {finding.impact && (
          <section>
            <SectionTitle>Impact</SectionTitle>
            <p className="whitespace-pre-wrap text-2xs leading-relaxed text-ink-muted">{finding.impact}</p>
          </section>
        )}

        {finding.attack_scenario && (
          <section>
            <SectionTitle>Attack scenario</SectionTitle>
            <p className="whitespace-pre-wrap text-2xs leading-relaxed text-ink-muted">{finding.attack_scenario}</p>
          </section>
        )}

        {finding.remediation && (
          <section>
            <SectionTitle>Remediation</SectionTitle>
            <p className="whitespace-pre-wrap rounded border border-emerald-500/25 bg-emerald-500/[0.07] p-2 text-2xs leading-relaxed text-emerald-200/90">
              {finding.remediation}
            </p>
          </section>
        )}

        {(finding.cwe?.length > 0 || finding.cve?.length > 0 || finding.tags?.length > 0) && (
          <section>
            <SectionTitle>Classification</SectionTitle>
            <div className="flex flex-wrap gap-1">
              {finding.cwe?.map((cwe) => (
                <a
                  key={cwe}
                  href={`https://cwe.mitre.org/data/definitions/${cwe.replace(/\D/g, "")}.html`}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="chip border-sky-400/30 bg-sky-400/10 text-sky-400 hover:border-sky-400/60"
                >
                  {cwe}
                  <ArrowUpRight size={8} aria-hidden="true" />
                </a>
              ))}
              {finding.cve?.map((cve) => (
                <a
                  key={cve}
                  href={`https://nvd.nist.gov/vuln/detail/${cve}`}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="chip border-red-500/30 bg-red-500/10 text-red-400 hover:border-red-500/60"
                >
                  {cve}
                  <ArrowUpRight size={8} aria-hidden="true" />
                </a>
              ))}
              {finding.tags?.map((tag) => (
                <Chip key={tag}>{tag}</Chip>
              ))}
            </div>
          </section>
        )}

        <section>
          <SectionTitle>
            <span className="inline-flex items-center gap-1">
              <Layers size={11} aria-hidden="true" />
              Evidence ({finding.evidence?.length ?? 0})
            </span>
          </SectionTitle>
          <EvidencePanel evidence={finding.evidence} />
        </section>

        <p className="border-t border-line pt-2 font-mono text-2xs text-ink-faint">
          fingerprint: {finding.fingerprint || "\u2014"}
        </p>
      </div>
    </aside>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <h3 className="mb-1 text-2xs font-semibold uppercase tracking-wider text-ink-muted">{children}</h3>;
}

function Meta({ label, value, className }: { label: string; value: string; className?: string }) {
  return (
    <div className={clsx("min-w-0", className)}>
      <dt className="text-2xs uppercase tracking-wider text-ink-faint">{label}</dt>
      <dd className="truncate text-2xs text-ink" title={value}>
        {value}
      </dd>
    </div>
  );
}

