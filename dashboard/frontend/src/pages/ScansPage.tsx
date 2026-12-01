import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import clsx from "clsx";
import {
  Ban,
  ChevronLeft,
  ChevronRight,
  Eye,
  FileBarChart,
  Play,
  RefreshCw,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { api, type Scan, type ScanListResponse } from "../lib/api";
import { useDebouncedValue, useResource } from "../lib/hooks";
import { formatDateTime, formatDuration, formatNumber, formatRelative } from "../lib/format";
import { scanStatusStyle } from "../lib/theme-tokens";
import { Chip, StatusBadge } from "../components/Badges";
import { SeverityMeter } from "../components/ProgressBar";
import { EmptyState, ErrorBanner, InlineSpinner } from "../components/Feedback";
import { PageHeader, Panel } from "../components/LayoutParts";

const STATUS_OPTIONS = ["", "pending", "running", "completed", "partial", "failed", "cancelled"];
const PAGE_SIZE = 25;
const TERMINAL = new Set(["completed", "partial", "failed", "cancelled"]);

type ConfirmAction = { scan: Scan; kind: "delete" | "stop" } | null;

export default function ScansPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [search, setSearch] = useState(searchParams.get("search") ?? "");
  const [status, setStatus] = useState(searchParams.get("status") ?? "");
  const [page, setPage] = useState(0);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<ConfirmAction>(null);

  const debouncedSearch = useDebouncedValue(search, 350);

  const fetcher = useCallback(
    (signal: AbortSignal) =>
      api.listScans(
        {
          status: status || undefined,
          search: debouncedSearch || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        },
        signal,
      ),
    [status, debouncedSearch, page],
  );

  const scans = useResource<ScanListResponse>(fetcher, [status, debouncedSearch, page]);

  useEffect(() => {
    const next = new URLSearchParams();
    if (status) next.set("status", status);
    if (debouncedSearch) next.set("search", debouncedSearch);
    setSearchParams(next, { replace: true });
  }, [status, debouncedSearch, setSearchParams]);

  const rows = scans.data?.items ?? [];
  const total = scans.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const runningCount = useMemo(() => rows.filter((scan) => scan.status === "running").length, [rows]);

  const act = async (scan: Scan, kind: "start" | "stop" | "delete") => {
    setBusyId(scan.id);
    setActionError(null);
    try {
      if (kind === "start") await api.startScan(scan.id);
      if (kind === "stop") await api.stopScan(scan.id);
      if (kind === "delete") await api.deleteScan(scan.id);
      setConfirm(null);
      scans.reload();
    } catch (caught: unknown) {
      setActionError(caught instanceof Error ? caught.message : `Failed to ${kind} scan`);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Scans"
        description="Full scan history with live status, progress and per-scan actions."
        actions={
          <>
            <button type="button" className="btn-secondary" onClick={scans.reload} disabled={scans.loading}>
              <RefreshCw size={13} className={scans.loading ? "animate-spin" : undefined} aria-hidden="true" />
              Refresh
            </button>
            <Link to="/scan/new" className="btn-primary">
              <Play size={13} aria-hidden="true" />
              New scan
            </Link>
          </>
        }
      />

      {actionError && <ErrorBanner title="Action failed" message={actionError} className="mb-3" onRetry={() => scans.reload()} />}

      <Panel
        title="Scan history"
        subtitle={`${formatNumber(total)} scans${status ? ` (${status})` : ""}${runningCount ? ` · ${runningCount} running on this page` : ""}`}
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="relative">
              <Search
                size={12}
                className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-ink-faint"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(0);
                }}
                placeholder="Search target or label"
                aria-label="Search scans"
                className="input-sm w-52 pl-7"
              />
            </div>
            <label htmlFor="status-filter" className="sr-only">
              Filter by status
            </label>
            <select
              id="status-filter"
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setPage(0);
              }}
              className="input-sm font-mono"
            >
              {STATUS_OPTIONS.map((value) => (
                <option key={value || "all"} value={value}>
                  {value || "All statuses"}
                </option>
              ))}
            </select>
            {(status || search) && (
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  setStatus("");
                  setSearch("");
                  setPage(0);
                }}
              >
                <X size={11} aria-hidden="true" />
                Clear
              </button>
            )}
          </div>
        }
        bodyClassName="p-0"
      >
        {scans.error && (
          <div className="px-3.5 py-2">
            <ErrorBanner message={scans.error} onRetry={scans.reload} compact />
          </div>
        )}

        {scans.initialLoading ? (
          <div className="space-y-2 p-3.5">
            {Array.from({ length: 8 }).map((_, index) => (
              <div key={index} className="skeleton h-10 w-full" />
            ))}
          </div>
        ) : rows.length === 0 ? (
          <div className="p-3.5">
            <EmptyState
              title={search || status ? "No scans match these filters" : "No scans yet"}
              description={
                search || status
                  ? "Clear the search text and status filter to see all scans."
                  : "Create your first scan to start building the discovery graph."
              }
              icon={<Play size={20} />}
              action={
                search || status ? (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => {
                      setSearch("");
                      setStatus("");
                    }}
                  >
                    Clear filters
                  </button>
                ) : (
                  <Link to="/scan/new" className="btn-primary">
                    Start a scan
                  </Link>
                )
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-shell">
              <thead>
                <tr>
                  <th className="table-head-cell">Target</th>
                  <th className="table-head-cell w-28">Status</th>
                  <th className="table-head-cell w-36">Progress</th>
                  <th className="table-head-cell w-32">Started</th>
                  <th className="table-head-cell w-24 text-right">Duration</th>
                  <th className="table-head-cell w-36">Findings</th>
                  <th className="table-head-cell w-48 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((scan) => {
                  const counts = {
                    critical: Number(scan.summary?.findings_critical ?? 0),
                    high: Number(scan.summary?.findings_high ?? 0),
                    medium: Number(scan.summary?.findings_medium ?? 0),
                    low: Number(scan.summary?.findings_low ?? 0),
                    informational: Number(scan.summary?.findings_informational ?? 0),
                  };
                  const isBusy = busyId === scan.id;
                  const running = scan.status === "running";
                  return (
                    <tr key={scan.id} className="group hover:bg-panel-alt/60">
                      <td className="table-cell">
                        <button
                          type="button"
                          onClick={() => navigate(`/scan/${scan.id}`)}
                          className="block max-w-[380px] truncate text-left font-mono text-xs text-ink hover:text-accent"
                          title={scan.target_url}
                        >
                          {scan.target_url}
                        </button>
                        <span className="flex items-center gap-1.5 text-2xs text-ink-faint">
                          {scan.label && <span className="truncate">{scan.label}</span>}
                          <span className="font-mono text-ink-faint/70">{scan.id.slice(0, 8)}</span>
                          {scan.error && (
                            <span className="truncate text-red-400" title={scan.error}>
                              · {scan.error.slice(0, 40)}
                            </span>
                          )}
                        </span>
                      </td>
                      <td className="table-cell">
                        <StatusBadge status={scan.status} />
                      </td>
                      <td className="table-cell">
                        <div className="flex items-center gap-1.5">
                          <span className="h-1.5 w-16 overflow-hidden rounded-full bg-panel-alt">
                            <span
                              className={clsx("block h-full rounded-full", scanStatusStyle(scan.status).dot.split(" ")[0])}
                              style={{ width: `${Math.max(2, Math.min(100, scan.progress ?? 0))}%` }}
                            />
                          </span>
                          <span className="font-mono text-2xs tabular-nums text-ink-muted">
                            {Math.round(scan.progress ?? 0)}%
                          </span>
                          {scan.current_phase !== null && running && (
                            <Chip title="Current phase">P{scan.current_phase}</Chip>
                          )}
                        </div>
                      </td>
                      <td className="table-cell">
                        <span
                          className="whitespace-nowrap text-2xs text-ink-muted"
                          title={formatDateTime(scan.started_at ?? scan.created_at)}
                        >
                          {formatRelative(scan.started_at ?? scan.created_at)}
                        </span>
                      </td>
                      <td className="table-cell text-right font-mono text-2xs text-ink-muted">
                        {formatDuration(scan.duration_seconds)}
                      </td>
                      <td className="table-cell">
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-xs tabular-nums text-ink">
                            {formatNumber(Number(scan.summary?.findings ?? 0))}
                          </span>
                          <SeverityMeter counts={counts} className="w-16" />
                        </div>
                      </td>
                      <td className="table-cell">
                        <div className="flex items-center justify-end gap-1">
                          <Link
                            to={`/scan/${scan.id}`}
                            className="btn-ghost px-1.5 py-1"
                            aria-label={`View scan of ${scan.target_url}`}
                            title="View live scan"
                          >
                            <Eye size={12} aria-hidden="true" />
                          </Link>
                          <Link
                            to={`/reports?scan=${scan.id}`}
                            className="btn-ghost px-1.5 py-1"
                            aria-label={`Reports for ${scan.target_url}`}
                            title="Reports"
                          >
                            <FileBarChart size={12} aria-hidden="true" />
                          </Link>
                          {scan.status === "pending" && (
                            <button
                              type="button"
                              className="btn-ghost px-1.5 py-1"
                              onClick={() => void act(scan, "start")}
                              disabled={isBusy}
                              aria-label={`Start scan of ${scan.target_url}`}
                              title="Start scan"
                            >
                              {isBusy ? <InlineSpinner /> : <Play size={12} aria-hidden="true" />}
                            </button>
                          )}
                          {running && (
                            <button
                              type="button"
                              className="btn-ghost px-1.5 py-1 text-amber-400"
                              onClick={() => setConfirm({ scan, kind: "stop" })}
                              disabled={isBusy}
                              aria-label={`Stop scan of ${scan.target_url}`}
                              title="Stop scan"
                            >
                              <Ban size={12} aria-hidden="true" />
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn-ghost px-1.5 py-1 text-red-400 opacity-70 group-hover:opacity-100"
                            onClick={() => setConfirm({ scan, kind: "delete" })}
                            disabled={isBusy}
                            aria-label={`Delete scan of ${scan.target_url}`}
                            title="Delete scan"
                          >
                            <Trash2 size={12} aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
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
              disabled={page === 0 || scans.loading}
              aria-label="Previous page"
            >
              <ChevronLeft size={12} aria-hidden="true" />
              Prev
            </button>
            <span className="font-mono tabular-nums">
              {page + 1} / {totalPages}
            </span>
            <button
              type="button"
              className="btn-secondary px-2 py-1"
              onClick={() => setPage((current) => Math.min(totalPages - 1, current + 1))}
              disabled={page >= totalPages - 1 || scans.loading}
              aria-label="Next page"
            >
              Next
              <ChevronRight size={12} aria-hidden="true" />
            </button>
          </div>
        </div>
      </Panel>

      {confirm && (
        <div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4 backdrop-blur-sm" role="dialog" aria-modal="true">
          <div className="panel w-full max-w-sm animate-fade-in p-4 shadow-pop">
            <h2 className="text-sm font-semibold text-ink">
              {confirm.kind === "delete" ? "Delete this scan?" : "Stop this scan?"}
            </h2>
            <p className="mt-1 text-2xs leading-relaxed text-ink-muted">
              {confirm.kind === "delete" ? (
                <>
                  All assets, endpoints, findings and reports for{" "}
                  <span className="font-mono text-ink">{confirm.scan.target_url}</span> will be removed. This cannot be
                  undone.
                </>
              ) : (
                <>
                  Nexus will request cancellation at the next checkpoint. Partial results are kept for{" "}
                  <span className="font-mono text-ink">{confirm.scan.target_url}</span>.
                </>
              )}
            </p>
            <div className="mt-3 flex justify-end gap-1.5">
              <button type="button" className="btn-secondary" onClick={() => setConfirm(null)}>
                Cancel
              </button>
              <button
                type="button"
                className={confirm.kind === "delete" ? "btn-danger" : "btn-primary"}
                onClick={() => void act(confirm.scan, confirm.kind)}
                disabled={busyId === confirm.scan.id}
              >
                {busyId === confirm.scan.id ? (
                  <InlineSpinner label="Working" />
                ) : confirm.kind === "delete" ? (
                  <Trash2 size={12} aria-hidden="true" />
                ) : (
                  <Ban size={12} aria-hidden="true" />
                )}
                {confirm.kind === "delete" ? "Delete scan" : "Stop scan"}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

export { TERMINAL };
