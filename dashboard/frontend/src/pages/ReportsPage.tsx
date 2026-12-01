import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import clsx from "clsx";
import { Download, FileBarChart, FileCode2, FileJson, FileSpreadsheet, RefreshCw, Sparkles } from "lucide-react";
import {
  api,
  type ReportFormat,
  type ReportListResponse,
  type Scan,
} from "../lib/api";
import { useResource, useScanSelector } from "../lib/hooks";
import { formatBytes, formatDateTime, formatNumber, formatRelative } from "../lib/format";
import { Chip, StatusBadge } from "../components/Badges";
import { EmptyState, ErrorBanner, InlineSpinner } from "../components/Feedback";
import { PageHeader, Panel } from "../components/LayoutParts";
import { ScanSelector } from "../components/ScanSelector";

const FORMATS: { format: ReportFormat; label: string; icon: React.ReactNode; hint: string }[] = [
  { format: "html", label: "HTML", icon: <FileCode2 size={12} />, hint: "Self-contained, shareable" },
  { format: "pdf", label: "PDF", icon: <FileBarChart size={12} />, hint: "Print / client delivery" },
  { format: "json", label: "JSON", icon: <FileJson size={12} />, hint: "Machine ingest" },
  { format: "csv", label: "CSV", icon: <FileSpreadsheet size={12} />, hint: "Spreadsheet triage" },
];

const TERMINAL = new Set(["completed", "partial", "failed", "cancelled"]);

export default function ReportsPage() {
  const selector = useScanSelector();
  const scanId = selector.scanId;
  const [generating, setGenerating] = useState<ReportFormat | null>(null);
  const [generateError, setGenerateError] = useState<string | null>(null);

  const fetcher = useCallback(
    (signal: AbortSignal) => {
      if (!scanId) return Promise.resolve<ReportListResponse | null>(null);
      return api.scanReports(scanId, signal);
    },
    [scanId],
  );
  const reports = useResource<ReportListResponse | null>(fetcher, [scanId], { enabled: Boolean(scanId) });

  const activeScan: Scan | null = useMemo(
    () => selector.scans.find((scan) => scan.id === scanId) ?? null,
    [selector.scans, scanId],
  );

  const items = reports.data?.items ?? [];
  const sorted = [...items].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? ""));

  const generate = async (format: ReportFormat) => {
    if (!scanId) return;
    setGenerating(format);
    setGenerateError(null);
    try {
      const created = await api.generateReport(scanId, format);
      reports.reload();
      if (created?.download_url) {
        window.open(api.reportDownloadUrl(scanId, created.id), "_blank", "noopener,noreferrer");
      }
    } catch (caught: unknown) {
      setGenerateError(caught instanceof Error ? caught.message : "Report generation failed");
    } finally {
      setGenerating(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Reports"
        description="Generate and download assessment artifacts. Reports are built from the persisted scan data and stored server-side."
        actions={
          <ScanSelector
            scans={selector.scans}
            scanId={scanId}
            onChange={selector.setScanId}
            loading={selector.loading}
            error={selector.error}
          />
        }
      />

      {!scanId && !selector.loading ? (
        <Panel>
          <EmptyState
            title="No scans to report on"
            description="Run a scan first, then generate HTML, PDF, JSON or CSV output."
            icon={<FileBarChart size={20} />}
            action={
              <Link to="/scan/new" className="btn-primary">
                Start a scan
              </Link>
            }
          />
        </Panel>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
            <Panel
              className="xl:col-span-2"
              title="Generate report"
              subtitle="POST /api/scans/{id}/reports with the chosen format"
            >
              {generateError && (
                <ErrorBanner title="Generation failed" message={generateError} className="mb-2.5" compact />
              )}

              {activeScan && !TERMINAL.has(activeScan.status) && (
                <div className="mb-2.5 flex flex-wrap items-center gap-2 rounded border border-amber-400/30 bg-amber-400/10 px-2.5 py-1.5 text-2xs text-amber-300">
                  <RefreshCw size={11} className="animate-spin" aria-hidden="true" />
                  Scan is still {activeScan.status} — reports will only include data persisted so far.
                </div>
              )}

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {FORMATS.map((entry) => (
                  <div
                    key={entry.format}
                    className="flex items-center justify-between gap-2 rounded-md border border-line bg-panel-alt/40 px-2.5 py-2"
                  >
                    <div className="min-w-0">
                      <p className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                        <span className="text-accent" aria-hidden="true">
                          {entry.icon}
                        </span>
                        {entry.label}
                      </p>
                      <p className="mt-0.5 text-2xs text-ink-faint">{entry.hint}</p>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <button
                        type="button"
                        className="btn-secondary px-2 py-1"
                        onClick={() => void generate(entry.format)}
                        disabled={generating !== null}
                        aria-label={`Generate ${entry.label} report`}
                      >
                        {generating === entry.format ? <InlineSpinner /> : <Sparkles size={11} aria-hidden="true" />}
                        Generate
                      </button>
                      <a
                        href={api.exportUrl(scanId as string, entry.format)}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="btn-ghost px-1.5 py-1"
                        aria-label={`Direct export ${entry.label}`}
                        title={`Direct export (GET /api/scans/{id}/export/${entry.format})`}
                      >
                        <Download size={11} aria-hidden="true" />
                      </a>
                    </div>
                  </div>
                ))}
              </div>

              <p className="mt-2.5 text-2xs text-ink-faint">
                “Generate” persists a report row and downloads it. The download icon streams a fresh export without
                storing a row.
              </p>
            </Panel>

            <Panel title="Selected scan" subtitle="Report scope">
              {activeScan ? (
                <dl className="space-y-1.5 text-2xs">
                  <Row label="Target" value={activeScan.target_url} mono />
                  <Row label="Label" value={activeScan.label || "\u2014"} />
                  <Row label="Status" node={<StatusBadge status={activeScan.status} />} />
                  <Row label="Progress" value={`${Math.round(activeScan.progress ?? 0)}%`} mono />
                  <Row label="Findings" value={formatNumber(Number(activeScan.summary?.findings ?? 0))} mono />
                  <Row label="Endpoints" value={formatNumber(Number(activeScan.summary?.endpoints ?? 0))} mono />
                  <Row label="Hosts" value={formatNumber(Number(activeScan.summary?.hosts ?? 0))} mono />
                  <Row label="Duration" value={activeScan.duration_seconds ? `${activeScan.duration_seconds}s` : "\u2014"} mono />
                  <Row label="Started" value={formatDateTime(activeScan.started_at)} />
                  <Row label="Finished" value={formatDateTime(activeScan.finished_at)} />
                </dl>
              ) : (
                <p className="text-2xs text-ink-faint">Select a scan to see its reporting scope.</p>
              )}
            </Panel>
          </div>

          <Panel
            className="mt-3"
            title="Stored reports"
            subtitle="Files already generated for this scan"
            actions={
              <div className="flex items-center gap-1.5">
                <Chip>{formatNumber(items.length)}</Chip>
                <button
                  type="button"
                  className="btn-ghost px-1.5 py-1"
                  onClick={reports.reload}
                  aria-label="Reload report list"
                >
                  <RefreshCw size={12} className={reports.loading ? "animate-spin" : undefined} aria-hidden="true" />
                </button>
              </div>
            }
            bodyClassName="p-0"
          >
            {reports.error && (
              <div className="px-3.5 py-2">
                <ErrorBanner message={reports.error} onRetry={reports.reload} compact />
              </div>
            )}
            {reports.initialLoading ? (
              <div className="space-y-2 p-3.5">
                {Array.from({ length: 4 }).map((_, index) => (
                  <div key={index} className="skeleton h-8 w-full" />
                ))}
              </div>
            ) : sorted.length === 0 ? (
              <div className="p-3.5">
                <EmptyState
                  title="No reports generated yet"
                  description="Use one of the generate buttons above to create the first artifact for this scan."
                  icon={<FileBarChart size={20} />}
                  compact
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="table-shell">
                  <thead>
                    <tr>
                      <th className="table-head-cell">Filename</th>
                      <th className="table-head-cell w-20">Format</th>
                      <th className="table-head-cell w-24 text-right">Size</th>
                      <th className="table-head-cell w-40">Created</th>
                      <th className="table-head-cell w-24 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sorted.map((report) => (
                      <tr key={report.id} className="hover:bg-panel-alt/60">
                        <td className="table-cell">
                          <span className="font-mono text-xs text-ink" title={report.filename}>
                            {report.filename}
                          </span>
                        </td>
                        <td className="table-cell">
                          <FormatBadge format={report.format} />
                        </td>
                        <td className="table-cell text-right font-mono text-2xs text-ink-muted">
                          {formatBytes(report.size_bytes)}
                        </td>
                        <td className="table-cell">
                          <span className="whitespace-nowrap text-2xs text-ink-muted" title={formatDateTime(report.created_at)}>
                            {formatRelative(report.created_at)}
                          </span>
                        </td>
                        <td className="table-cell text-right">
                          <a
                            href={api.reportDownloadUrl(scanId as string, report.id)}
                            target="_blank"
                            rel="noreferrer noopener"
                            className="btn-secondary px-2 py-1"
                            aria-label={`Download ${report.filename}`}
                          >
                            <Download size={11} aria-hidden="true" />
                            Download
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel className="mt-3" title="All scans" subtitle="Pick a different scan to report on">
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 xl:grid-cols-3">
              {selector.scans.slice(0, 12).map((scan) => (
                <button
                  key={scan.id}
                  type="button"
                  onClick={() => selector.setScanId(scan.id)}
                  className={clsx(
                    "flex items-center gap-2 rounded border px-2 py-1.5 text-left transition-colors",
                    scan.id === scanId
                      ? "border-accent/50 bg-accent/10"
                      : "border-line bg-panel-alt/40 hover:border-line-strong",
                  )}
                >
                  <StatusBadge status={scan.status} />
                  <span className="min-w-0 flex-1 truncate font-mono text-2xs text-ink" title={scan.target_url}>
                    {scan.target_url}
                  </span>
                  <span className="shrink-0 font-mono text-2xs tabular-nums text-ink-faint">
                    {formatNumber(Number(scan.summary?.findings ?? 0))}
                  </span>
                </button>
              ))}
            </div>
            {selector.scans.length === 0 && <p className="text-2xs text-ink-faint">No scans available.</p>}
          </Panel>
        </>
      )}
    </>
  );
}

function FormatBadge({ format }: { format: string }) {
  const label = format.toUpperCase();
  return <span className="chip border-accent/30 bg-accent/10 text-accent">{label}</span>;
}

function Row({ label, value, node, mono }: { label: string; value?: string; node?: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-2">
      <dt className="shrink-0 text-ink-faint">{label}</dt>
      <dd className={clsx("min-w-0 break-all text-right text-ink", mono && "font-mono")}>{node ?? value}</dd>
    </div>
  );
}
