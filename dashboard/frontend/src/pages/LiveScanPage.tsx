import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowRight,
  Ban,
  Copy,
  FileBarChart,
  Globe2,
  ListTree,
  RefreshCw,
  ShieldAlert,
  SquareTerminal,
  Terminal,
  Wifi,
  WifiOff,
} from "lucide-react";
import { api, ApiError, type Scan, type ScanLog, type ScanPhase, type ScanProgressResponse } from "../lib/api";
import { useScanSocket, type ScanEvent } from "../lib/ws";
import { formatDateTime, formatDuration, formatNumber, formatRelative } from "../lib/format";
import { PageHeader, Panel } from "../components/LayoutParts";
import { StatusBadge, Chip } from "../components/Badges";
import { ProgressBar } from "../components/ProgressBar";
import { PhaseTimeline } from "../components/PhaseTimeline";
import { EmptyState, ErrorBanner, InlineSpinner, LoadingSkeleton } from "../components/Feedback";
import { PHASE_CATALOGUE } from "../lib/phases";

interface LiveState {
  status: string;
  progress: number;
  currentPhase: number | null;
  phases: ScanPhase[];
  summary: Record<string, unknown>;
  error: string | null;
  durationSeconds: number | null;
  startedAt: string | null;
  finishedAt: string | null;
}

const TERMINAL_STATUSES = new Set(["completed", "partial", "failed", "cancelled"]);

const EMPTY_STATE: LiveState = {
  status: "pending",
  progress: 0,
  currentPhase: null,
  phases: [],
  summary: {},
  error: null,
  durationSeconds: null,
  startedAt: null,
  finishedAt: null,
};

function num(source: Record<string, unknown> | undefined, key: string): number {
  const value = source?.[key];
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

function phaseFromEvent(event: ScanEvent, previous: ScanPhase[]): ScanPhase[] {
  const number = typeof event.number === "number" ? event.number : null;
  if (number === null) return previous;
  const key = typeof event.phase === "string" ? event.phase : "";
  const existing = previous.find((phase) => phase.number === number);
  const meta = PHASE_CATALOGUE.find((item) => item.number === number);

  if (event.event === "phase_started") {
    const next: ScanPhase = {
      number,
      key: key || existing?.key || meta?.key || "",
      name: (typeof event.name === "string" && event.name) || existing?.name || meta?.name || `Phase ${number}`,
      status: "running",
      message: (existing?.message ?? ""),
      stats: existing?.stats ?? {},
      limitations: existing?.limitations ?? [],
      error: null,
      requests_made: existing?.requests_made ?? 0,
      findings_count: existing?.findings_count ?? 0,
      started_at: new Date().toISOString(),
      finished_at: null,
      duration_seconds: null,
    };
    return upsertPhase(previous, next);
  }

  if (event.event === "phase_finished") {
    const status = typeof event.status === "string" ? event.status : "completed";
    const stats = (event.stats && typeof event.stats === "object" ? event.stats : {}) as ScanPhase["stats"];
    const limitations = Array.isArray(event.limitations) ? event.limitations.map(String) : [];
    const next: ScanPhase = {
      number,
      key: key || existing?.key || meta?.key || "",
      name: (typeof event.name === "string" && event.name) || existing?.name || meta?.name || `Phase ${number}`,
      // API values are PhaseStatus strings; keep them verbatim.
      status: status as ScanPhase["status"],
      message: typeof event.message === "string" ? event.message : existing?.message ?? "",
      stats,
      limitations,
      error: existing?.error ?? null,
      requests_made: existing?.requests_made ?? 0,
      findings_count: typeof event.findings === "number" ? event.findings : existing?.findings_count ?? 0,
      started_at: existing?.started_at ?? null,
      finished_at: new Date().toISOString(),
      duration_seconds: typeof event.duration === "number" ? event.duration : null,
    };
    return upsertPhase(previous, next);
  }

  return previous;
}

function upsertPhase(phases: ScanPhase[], next: ScanPhase): ScanPhase[] {
  const found = phases.some((phase) => phase.number === next.number);
  const merged = found
    ? phases.map((phase) => (phase.number === next.number ? next : phase))
    : [...phases, next];
  return merged.sort((a, b) => a.number - b.number);
}

export default function LiveScanPage() {
  const { scanId = "" } = useParams<{ scanId: string }>();
  const navigate = useNavigate();

  const [scan, setScan] = useState<Scan | null>(null);
  const [state, setState] = useState<LiveState>(EMPTY_STATE);
  const [logs, setLogs] = useState<ScanLog[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [stopping, setStopping] = useState(false);
  const [stopError, setStopError] = useState<string | null>(null);
  const [socketDown, setSocketDown] = useState(false);
  const [eventCount, setEventCount] = useState(0);

  const logBoxRef = useRef<HTMLDivElement | null>(null);
  const stateRef = useRef<LiveState>(EMPTY_STATE);
  stateRef.current = state;

  /* -------------------------------------------------- initial + polling */
  const applySnapshot = useCallback((payload: ScanProgressResponse) => {
    setState((current) => ({
      status: payload.status ?? current.status,
      progress: typeof payload.progress === "number" ? payload.progress : current.progress,
      currentPhase: payload.current_phase ?? current.currentPhase,
      phases: Array.isArray(payload.phases) && payload.phases.length > 0 ? payload.phases : current.phases,
      summary: (payload.summary ?? current.summary) as Record<string, unknown>,
      error: current.error,
      durationSeconds: num(payload.summary as Record<string, unknown>, "duration_seconds") || current.durationSeconds,
      startedAt: current.startedAt,
      finishedAt: current.finishedAt,
    }));
  }, []);

  const loadProgress = useCallback(async () => {
    try {
      const progress = await api.scanProgress(scanId);
      applySnapshot(progress);
      setLoadError(null);
      return progress;
    } catch (caught: unknown) {
      setLoadError(caught instanceof Error ? caught.message : "Failed to load scan progress");
      return null;
    }
  }, [scanId, applySnapshot]);

  const loadScan = useCallback(async () => {
    try {
      const result = await api.getScan(scanId);
      setScan(result);
      setState((current) => ({
        ...current,
        status: result.status ?? current.status,
        progress: typeof result.progress === "number" ? result.progress : current.progress,
        currentPhase: result.current_phase ?? current.currentPhase,
        phases: result.phases && result.phases.length > 0 ? result.phases : current.phases,
        summary: (result.summary ?? current.summary) as Record<string, unknown>,
        error: result.error,
        durationSeconds: result.duration_seconds ?? current.durationSeconds,
        startedAt: result.started_at,
        finishedAt: result.finished_at,
      }));
      setLoadError(null);
    } catch (caught: unknown) {
      if (caught instanceof ApiError && caught.status === 404) {
        setLoadError("This scan does not exist (it may have been deleted).");
      } else {
        setLoadError(caught instanceof Error ? caught.message : "Failed to load scan");
      }
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  const loadLogs = useCallback(async () => {
    try {
      const response = await api.scanLogs(scanId, 200);
      setLogs(response.items ?? []);
      setLogsError(null);
    } catch (caught: unknown) {
      setLogsError(caught instanceof Error ? caught.message : "Failed to load logs");
    }
  }, [scanId]);

  useEffect(() => {
    setLoading(true);
    setScan(null);
    setState(EMPTY_STATE);
    setLogs([]);
    setLoadError(null);
    void loadScan();
    void loadProgress();
    void loadLogs();
  }, [scanId, loadScan, loadProgress, loadLogs]);

  /* -------------------------------------------------- polling fallback */
  const polling = socketDown || !state.status;
  useEffect(() => {
    if (!polling) return undefined;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      void loadProgress();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [polling, loadProgress]);

  // Refresh the header/log tail less aggressively while the socket is healthy.
  useEffect(() => {
    if (TERMINAL_STATUSES.has(state.status)) return undefined;
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "hidden") void loadScan();
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [state.status, loadScan]);

  /* -------------------------------------------------- websocket */
  const handleEvent = useCallback(
    (event: ScanEvent) => {
      setEventCount((count) => count + 1);

      switch (event.event) {
        case "connected":
          setSocketDown(false);
          break;

        case "snapshot": {
          const payload = event as ScanEvent & {
            status?: string;
            progress?: number;
            phases?: ScanPhase[];
            summary?: Record<string, unknown>;
            current_phase?: number | null;
            error?: string | null;
            scan?: Scan;
            duration?: number;
          };
          if (payload.scan) setScan(payload.scan);
          setState((current) => ({
            ...current,
            status: payload.status ?? payload.scan?.status ?? current.status,
            progress:
              typeof payload.progress === "number"
                ? payload.progress
                : typeof payload.scan?.progress === "number"
                  ? payload.scan.progress
                  : current.progress,
            currentPhase:
              payload.current_phase !== undefined ? payload.current_phase : payload.scan?.current_phase ?? current.currentPhase,
            phases:
              Array.isArray(payload.phases) && payload.phases.length
                ? payload.phases
                : payload.scan?.phases?.length
                  ? payload.scan.phases
                  : current.phases,
            summary: (payload.summary ?? (payload.scan?.summary as Record<string, unknown> | undefined) ?? current.summary),
            error: payload.error ?? payload.scan?.error ?? current.error,
            durationSeconds:
              typeof payload.duration === "number"
                ? payload.duration
                : payload.scan?.duration_seconds ?? current.durationSeconds,
            startedAt: payload.scan?.started_at ?? current.startedAt,
            finishedAt: payload.scan?.finished_at ?? current.finishedAt,
          }));
          break;
        }

        case "scan_started":
          setState((current) => ({
            ...current,
            status: "running",
            startedAt: current.startedAt ?? new Date().toISOString(),
          }));
          break;

        case "scan_queued":
          setState((current) => ({ ...current, status: "pending" }));
          break;

        case "phase_started":
          setState((current) => ({
            ...current,
            status: "running",
            currentPhase: typeof event.number === "number" ? event.number : current.currentPhase,
            phases: phaseFromEvent(event, current.phases),
          }));
          break;

        case "phase_finished": {
          setState((current) => {
            const phases = phaseFromEvent(event, current.phases);
            const finished = phases.filter((phase) =>
              ["completed", "partially_completed", "failed", "skipped", "unsupported"].includes(phase.status),
            ).length;
            const progress =
              typeof event.progress === "number"
                ? event.progress
                : Math.round((finished / Math.max(1, PHASE_CATALOGUE.length)) * 100);
            return { ...current, phases, progress };
          });
          void loadScan();
          break;
        }

        case "phase_log": {
          const message = typeof event.message === "string" ? event.message : "";
          if (!message) break;
          const phaseKey = typeof event.phase === "string" ? event.phase : null;
          const level = typeof event.level === "string" ? event.level : "info";
          const entry: ScanLog = {
            id: `ws-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
            level,
            phase_key: phaseKey,
            message,
            created_at: new Date().toISOString(),
          };
          setLogs((current) => [...current.slice(-299), entry]);
          break;
        }

        case "assets_update": {
          const assets = (event.assets ?? {}) as Record<string, unknown>;
          const progress = typeof event.progress === "number" ? event.progress : undefined;
          setState((current) => ({
            ...current,
            summary: { ...current.summary, ...assets },
            progress: progress ?? current.progress,
          }));
          break;
        }

        case "scan_cancelling":
          setState((current) => ({ ...current, status: "cancelled" }));
          break;

        case "scan_cancelled":
          setState((current) => ({ ...current, status: "cancelled" }));
          void loadScan();
          break;

        case "scan_finished": {
          const summary = (event.summary ?? {}) as Record<string, unknown>;
          setState((current) => ({
            ...current,
            status: typeof event.status === "string" ? event.status : "completed",
            progress: 100,
            summary: { ...current.summary, ...summary },
            error: typeof event.error === "string" ? event.error : current.error,
            durationSeconds: typeof event.duration === "number" ? event.duration : current.durationSeconds,
            finishedAt: new Date().toISOString(),
            phases: current.phases,
          }));
          void loadScan();
          void loadLogs();
          break;
        }

        default:
          break;
      }
    },
    [loadScan, loadLogs],
  );

  const socket = useScanSocket(scanId, handleEvent, {
    enabled: Boolean(scanId),
    onClose: () => setSocketDown(true),
    onOpen: () => setSocketDown(false),
  });

  useEffect(() => {
    setSocketDown(socket.state !== "open");
  }, [socket.state]);

  /* -------------------------------------------------- auto-scroll logs */
  useEffect(() => {
    const box = logBoxRef.current;
    if (!box) return;
    const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
    if (nearBottom) box.scrollTop = box.scrollHeight;
  }, [logs]);

  /* -------------------------------------------------- derived values */
  const summary = state.summary ?? {};
  const phaseCount = PHASE_CATALOGUE.length;
  const finishedPhases = state.phases.filter((phase) =>
    ["completed", "partially_completed", "failed", "skipped", "unsupported"].includes(phase.status),
  ).length;
  const progress = state.progress > 0 ? state.progress : Math.round((finishedPhases / phaseCount) * 100);
  const isTerminal = TERMINAL_STATUSES.has(state.status);
  const totalFindings = num(summary, "findings");

  const limitations = useMemo(() => {
    const collected: string[] = [];
    for (const phase of state.phases) {
      for (const limitation of phase.limitations ?? []) collected.push(`P${phase.number}: ${limitation}`);
    }
    const fromSummary = summary.limitations;
    if (fromSummary && typeof fromSummary === "object" && !Array.isArray(fromSummary)) {
      for (const [key, values] of Object.entries(fromSummary as Record<string, unknown>)) {
        if (Array.isArray(values)) {
          for (const value of values) collected.push(`${key}: ${String(value)}`);
        }
      }
    }
    return Array.from(new Set(collected)).slice(0, 30);
  }, [state.phases, summary.limitations]);

  const stopScan = async () => {
    setStopping(true);
    setStopError(null);
    try {
      await api.stopScan(scanId);
      setState((current) => ({ ...current, status: "cancelled" }));
      void loadScan();
    } catch (caught: unknown) {
      setStopError(caught instanceof Error ? caught.message : "Failed to stop scan");
    } finally {
      setStopping(false);
    }
  };

  if (loading && !scan && state.phases.length === 0) {
    return (
      <>
        <PageHeader title="Live scan" description="Loading scan state…" />
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
          <div className="space-y-3 xl:col-span-2">
            <div className="panel p-3.5">
              <LoadingSkeleton rows={3} />
            </div>
            <div className="panel p-3.5">
              <LoadingSkeleton rows={6} />
            </div>
          </div>
          <div className="panel p-3.5">
            <LoadingSkeleton rows={8} />
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title={scan?.label || scan?.target_url || "Live scan"}
        description={scan?.label ? scan.target_url : undefined}
        breadcrumb={
          <span className="flex items-center gap-1">
            <Link to="/scans" className="hover:text-ink-muted">
              Scans
            </Link>
            <ArrowRight size={10} aria-hidden="true" />
            <span className="font-mono">{scanId.slice(0, 8)}</span>
          </span>
        }
        meta={
          <>
            <StatusBadge status={state.status} />
            <span className="font-mono">started {formatDateTime(state.startedAt ?? scan?.started_at ?? null)}</span>
            <span className="font-mono">
              duration {formatDuration(state.durationSeconds ?? scan?.duration_seconds ?? null)}
            </span>
            <span
              className="inline-flex items-center gap-1 font-mono"
              title={socket.connected ? "WebSocket connected" : `WebSocket down — polling every 3s (attempt ${socket.attempts})`}
            >
              {socket.connected ? (
                <Wifi size={11} className="text-emerald-400" aria-hidden="true" />
              ) : (
                <WifiOff size={11} className="text-amber-400" aria-hidden="true" />
              )}
              {socket.connected ? "live" : "polling"}
              {eventCount > 0 && <span className="text-ink-faint">· {eventCount} events</span>}
            </span>
          </>
        }
        actions={
          <>
            <button type="button" className="btn-secondary" onClick={() => void loadProgress()} aria-label="Refresh progress">
              <RefreshCw size={13} aria-hidden="true" />
              Refresh
            </button>
            {!isTerminal && (
              <button type="button" className="btn-danger" onClick={stopScan} disabled={stopping}>
                {stopping ? <InlineSpinner label="Stopping" /> : <Ban size={13} aria-hidden="true" />}
                Stop scan
              </button>
            )}
            {isTerminal && (
              <button type="button" className="btn-primary" onClick={() => navigate("/reports")}>
                <FileBarChart size={13} aria-hidden="true" />
                Reports
              </button>
            )}
          </>
        }
      />

      {loadError && <ErrorBanner message={loadError} onRetry={() => void loadScan()} className="mb-3" />}
      {stopError && <ErrorBanner title="Stop failed" message={stopError} className="mb-3" compact />}

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <Panel title="Overall progress" subtitle={`${finishedPhases} of ${phaseCount} phases finished`}>
            <ProgressBar
              value={progress}
              label={state.status === "running" ? "Scanning" : "Scan progress"}
              size="md"
              tone={state.status === "failed" ? "danger" : isTerminal ? "ok" : "accent"}
              indeterminate={state.status === "running" && progress === 0}
            />
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
              <LiveCounter label="Hosts" value={num(summary, "hosts")} icon={<Globe2 size={12} />} />
              <LiveCounter label="Endpoints" value={num(summary, "endpoints")} icon={<ListTree size={12} />} />
              <LiveCounter label="JS files" value={num(summary, "js_files")} icon={<SquareTerminal size={12} />} />
              <LiveCounter
                label="Findings"
                value={totalFindings}
                icon={<ShieldAlert size={12} />}
                tone={totalFindings > 0 ? "warn" : "neutral"}
              />
            </div>
            <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
              <LiveCounter label="Subdomains" value={num(summary, "subdomains")} />
              <LiveCounter label="Assets" value={num(summary, "assets")} />
              <LiveCounter label="API routes" value={num(summary, "api_routes")} />
              <LiveCounter label="Requests" value={num(summary, "requests")} />
            </div>
            {state.error && <ErrorBanner title="Scan error" message={state.error} className="mt-2.5" compact />}
            {isTerminal && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-2">
                <p className="text-2xs text-emerald-300">
                  Scan {state.status}. {formatNumber(totalFindings)} findings recorded
                  {state.durationSeconds ? ` in ${formatDuration(state.durationSeconds)}` : ""}.
                </p>
                <div className="flex gap-1.5">
                  <button type="button" className="btn-secondary" onClick={() => navigate("/reports")}>
                    Generate report
                  </button>
                  <button type="button" className="btn-ghost" onClick={() => navigate("/vulnerabilities")}>
                    Review findings
                  </button>
                </div>
              </div>
            )}
          </Panel>

          <Panel
            title="Phases"
            subtitle="Expand a row for stats, messages and limitations"
            actions={<Chip>{`current: ${state.currentPhase ?? "\u2014"}`}</Chip>}
          >
            <PhaseTimeline phases={state.phases} catalog={PHASE_CATALOGUE} />
          </Panel>

          <Panel
            title="Log tail"
            subtitle={socket.connected ? "Streaming over WebSocket" : "Socket unavailable — refreshed with progress polling"}
            actions={
              <div className="flex items-center gap-1.5">
                <Chip>{`${logs.length} lines`}</Chip>
                <button type="button" className="btn-ghost px-1.5 py-1" onClick={() => void loadLogs()} aria-label="Reload logs">
                  <RefreshCw size={12} aria-hidden="true" />
                </button>
              </div>
            }
            bodyClassName="p-0"
          >
            {logsError && (
              <div className="px-3.5 py-2">
                <ErrorBanner message={logsError} onRetry={() => void loadLogs()} compact />
              </div>
            )}
            <div
              ref={logBoxRef}
              className="scrollbar-thin max-h-[320px] min-h-[120px] overflow-y-auto bg-canvas px-3 py-2 font-mono text-2xs leading-relaxed"
            >
              {logs.length === 0 ? (
                <p className="py-6 text-center text-ink-faint">
                  {isTerminal ? "No log lines were persisted for this scan." : "Waiting for the first log line…"}
                </p>
              ) : (
                <ul className="space-y-0.5">
                  {logs.map((log) => (
                    <li key={log.id} className="flex gap-2">
                      <span className="shrink-0 text-ink-faint">{formatRelative(log.created_at)}</span>
                      <span
                        className={
                          log.level === "error"
                            ? "shrink-0 text-red-400"
                            : log.level === "warning"
                              ? "shrink-0 text-amber-400"
                              : "shrink-0 text-ink-faint"
                        }
                      >
                        {log.level.slice(0, 4).toUpperCase()}
                      </span>
                      {log.phase_key && <span className="shrink-0 text-accent/80">[{log.phase_key}]</span>}
                      <span className="min-w-0 break-words text-ink-muted">{log.message}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Panel>
        </div>

        <div className="space-y-3">
          <Panel title="Scan facts">
            <dl className="space-y-1.5 text-2xs">
              <FactRow label="Scan ID" value={scanId} mono copyable />
              <FactRow label="Target" value={scan?.target_url ?? "\u2014"} mono />
              <FactRow label="Root domain" value={scan?.root_domain ?? "\u2014"} mono />
              <FactRow label="Status" value={state.status} />
              <FactRow label="Current phase" value={state.currentPhase ? `P${state.currentPhase}` : "\u2014"} />
              <FactRow label="Started" value={formatDateTime(state.startedAt ?? scan?.started_at ?? null)} />
              <FactRow label="Finished" value={formatDateTime(state.finishedAt ?? scan?.finished_at ?? null)} />
              <FactRow
                label="Duration"
                value={formatDuration(state.durationSeconds ?? scan?.duration_seconds ?? null)}
              />
              <FactRow label="Authorization" value={scan?.authorization_confirmed ? "confirmed" : "not confirmed"} />
            </dl>
          </Panel>

          <Panel title="Severity mix" subtitle="Findings recorded so far">
            <ul className="space-y-1">
              {[
                ["critical", num(summary, "findings_critical")],
                ["high", num(summary, "findings_high")],
                ["medium", num(summary, "findings_medium")],
                ["low", num(summary, "findings_low")],
                ["informational", num(summary, "findings_informational")],
              ].map(([severity, count]) => (
                <li key={String(severity)} className="flex items-center justify-between gap-2 text-2xs">
                  <span className="text-ink-muted">{String(severity)}</span>
                  <span className="font-mono font-semibold tabular-nums text-ink">{formatNumber(Number(count))}</span>
                </li>
              ))}
            </ul>
            {totalFindings === 0 && (
              <EmptyState title="No findings yet" description="Findings appear as phases report evidence." compact />
            )}
          </Panel>

          <Panel
            title="Limitations"
            subtitle="Declared by phases and the orchestrator"
            actions={<Chip>{limitations.length}</Chip>}
          >
            {limitations.length === 0 ? (
              <p className="text-2xs text-ink-faint">No limitations reported.</p>
            ) : (
              <ul className="scrollbar-thin max-h-56 space-y-1 overflow-y-auto">
                {limitations.map((limitation) => (
                  <li key={limitation} className="flex items-start gap-1.5 text-2xs leading-relaxed text-ink-muted">
                    <Terminal size={10} className="mt-0.5 shrink-0 text-amber-400/80" aria-hidden="true" />
                    <span className="min-w-0 break-words">{limitation}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title="Shortcuts">
            <div className="grid grid-cols-2 gap-1.5">
              <Link to="/assets" className="btn-secondary justify-start">
                <Globe2 size={12} aria-hidden="true" />
                Assets
              </Link>
              <Link to="/endpoints" className="btn-secondary justify-start">
                <ListTree size={12} aria-hidden="true" />
                Endpoints
              </Link>
              <Link to="/vulnerabilities" className="btn-secondary justify-start">
                <ShieldAlert size={12} aria-hidden="true" />
                Findings
              </Link>
              <Link to="/reports" className="btn-secondary justify-start">
                <FileBarChart size={12} aria-hidden="true" />
                Reports
              </Link>
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}

function LiveCounter({
  label,
  value,
  icon,
  tone = "neutral",
}: {
  label: string;
  value: number;
  icon?: React.ReactNode;
  tone?: "neutral" | "warn";
}) {
  return (
    <div className="rounded border border-line bg-panel-alt/40 px-2 py-1.5">
      <div className="flex items-center gap-1 text-2xs uppercase tracking-wider text-ink-faint">
        {icon && <span aria-hidden="true">{icon}</span>}
        {label}
      </div>
      <div
        className={`mt-0.5 font-mono text-base font-semibold tabular-nums ${
          tone === "warn" && value > 0 ? "text-amber-400" : "text-ink"
        }`}
      >
        {formatNumber(value)}
      </div>
    </div>
  );
}

function FactRow({
  label,
  value,
  mono = false,
  copyable = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  copyable?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-start justify-between gap-2">
      <dt className="shrink-0 text-ink-faint">{label}</dt>
      <dd className={`min-w-0 break-all text-right text-ink ${mono ? "font-mono" : ""}`}>
        {value}
        {copyable && (
          <button
            type="button"
            className="ml-1 inline-flex align-middle text-ink-faint hover:text-accent"
            aria-label={`Copy ${label}`}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(value);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1500);
              } catch {
                setCopied(false);
              }
            }}
          >
            <Copy size={10} aria-hidden="true" className={copied ? "text-emerald-400" : undefined} />
          </button>
        )}
      </dd>
    </div>
  );
}
