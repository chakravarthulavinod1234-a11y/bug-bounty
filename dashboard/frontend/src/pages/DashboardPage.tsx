import { useCallback } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  Boxes,
  CheckCircle2,
  CircleSlash,
  Globe2,
  Link2,
  Radar,
  RefreshCw,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { api, type DashboardStats } from "../lib/api";
import { formatDuration, formatNumber, formatRelative } from "../lib/format";
import { useResource } from "../lib/hooks";
import { normaliseSeverity, severityStyle } from "../lib/theme-tokens";
import { PageHeader, Panel } from "../components/LayoutParts";
import { StatCard } from "../components/StatCard";
import { StatusBadge } from "../components/Badges";
import { SeverityMeter } from "../components/ProgressBar";
import { CategoryBars, SeverityDonut, SeverityStackedBars } from "../components/Charts";
import { EmptyState, ErrorBanner, StatSkeletonGrid } from "../components/Feedback";
import { DataTable, type Column } from "../components/DataTable";
import type { Scan } from "../lib/api";

export default function DashboardPage() {
  const navigate = useNavigate();
  const fetcher = useCallback((signal: AbortSignal) => api.stats(signal), []);
  const { data, error, initialLoading, loading, reload } = useResource<DashboardStats>(fetcher, []);

  const severityCounts = data?.severity_counts ?? {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };

  const categoryData = (data?.findings_by_category ?? [])
    .map((row) => ({ name: row.category || "other", value: row.count }))
    .sort((a, b) => b.value - a.value);

  const assetsData = (data?.assets_by_kind ?? [])
    .map((row) => ({ name: row.kind.replace(/_/g, " "), value: row.count }))
    .sort((a, b) => b.value - a.value);

  const severityByScan = (data?.severity_by_scan ?? []).slice(-8).map((row) => ({
    name: shortTarget(row.target_url),
    critical: row.critical,
    high: row.high,
    medium: row.medium,
    low: row.low,
    informational: row.informational,
  }));

  const recentScans = data?.recent_scans ?? [];

  const recentColumns: Column<Scan>[] = [
    {
      key: "target",
      header: "Target",
      render: (scan) => (
        <div className="min-w-0">
          <p className="truncate font-mono text-xs text-ink" title={scan.target_url}>
            {scan.target_url}
          </p>
          {scan.label && <p className="truncate text-2xs text-ink-faint">{scan.label}</p>}
        </div>
      ),
      sortValue: (scan) => scan.target_url,
    },
    {
      key: "status",
      header: "Status",
      render: (scan) => <StatusBadge status={scan.status} />,
      sortValue: (scan) => scan.status,
      width: "w-28",
    },
    {
      key: "progress",
      header: "Progress",
      render: (scan) => (
        <span className="font-mono text-2xs tabular-nums text-ink-muted">{Math.round(scan.progress ?? 0)}%</span>
      ),
      sortValue: (scan) => scan.progress ?? 0,
      align: "right",
      width: "w-20",
    },
    {
      key: "findings",
      header: "Findings",
      render: (scan) => {
        const counts = {
          critical: Number(scan.summary?.findings_critical ?? 0),
          high: Number(scan.summary?.findings_high ?? 0),
          medium: Number(scan.summary?.findings_medium ?? 0),
          low: Number(scan.summary?.findings_low ?? 0),
          informational: Number(scan.summary?.findings_informational ?? 0),
        };
        const total = Number(scan.summary?.findings ?? 0);
        return (
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs tabular-nums text-ink">{formatNumber(total)}</span>
            <SeverityMeter counts={counts} className="w-16" />
          </div>
        );
      },
      sortValue: (scan) => Number(scan.summary?.findings ?? 0),
      width: "w-32",
    },
    {
      key: "started",
      header: "Started",
      render: (scan) => (
        <span className="whitespace-nowrap text-2xs text-ink-muted">{formatRelative(scan.started_at ?? scan.created_at)}</span>
      ),
      sortValue: (scan) => scan.started_at ?? scan.created_at ?? "",
      width: "w-28",
    },
  ];

  return (
    <>
      <PageHeader
        title="Dashboard"
        description="Aggregate posture across every scan: attack surface, discovered endpoints and evidence-backed disclosures."
        actions={
          <button type="button" className="btn-secondary" onClick={reload} disabled={loading}>
            <RefreshCw size={13} className={loading ? "animate-spin" : undefined} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {error && <ErrorBanner message={error} onRetry={reload} className="mb-3" />}

      {initialLoading ? (
        <StatSkeletonGrid count={8} />
      ) : (
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-8">
          <StatCard
            label="Total scans"
            value={formatNumber(data?.total_scans ?? 0)}
            icon={<Radar size={14} />}
            hint="all time"
            onClick={() => navigate("/scans")}
          />
          <StatCard
            label="Completed"
            value={formatNumber(data?.completed_scans ?? 0)}
            icon={<CheckCircle2 size={14} />}
            tone="ok"
            hint={data?.failed_scans ? `${data.failed_scans} failed` : "no failures"}
          />
          <StatCard
            label="Running"
            value={formatNumber(data?.running_scans ?? 0)}
            icon={<Activity size={14} />}
            tone="accent"
            hint="in flight"
          />
          <StatCard
            label="Assets"
            value={formatNumber(data?.total_assets ?? 0)}
            icon={<Boxes size={14} />}
            hint="discovered"
            onClick={() => navigate("/assets")}
          />
          <StatCard
            label="Endpoints"
            value={formatNumber(data?.total_endpoints ?? 0)}
            icon={<Link2 size={14} />}
            hint="crawled + parsed"
            onClick={() => navigate("/endpoints")}
          />
          <StatCard
            label="Findings"
            value={formatNumber(data?.total_findings ?? 0)}
            icon={<ShieldAlert size={14} />}
            hint="needs triage"
            onClick={() => navigate("/vulnerabilities")}
          />
          <StatCard
            label="Critical"
            value={formatNumber(severityCounts.critical ?? 0)}
            icon={<AlertOctagon size={14} />}
            tone="critical"
            hint={severityStyle("critical").label}
          />
          <StatCard
            label="High"
            value={formatNumber(severityCounts.high ?? 0)}
            icon={<Zap size={14} />}
            tone="high"
            hint={severityStyle("high").label}
          />
        </div>
      )}

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-3">
        <Panel
          title="Severity distribution"
          subtitle="All findings across every scan"
          className="xl:col-span-1"
          actions={<span className="chip">{formatNumber(data?.total_findings ?? 0)} total</span>}
        >
          {initialLoading ? (
            <div className="skeleton h-[190px] w-full" />
          ) : (
            <SeverityDonut data={severityCounts as unknown as Record<string, number>} />
          )}
        </Panel>

        <Panel title="Findings by category" subtitle="Top discovery categories" className="xl:col-span-1">
          {initialLoading ? (
            <div className="skeleton h-[240px] w-full" />
          ) : (
            <CategoryBars data={categoryData} />
          )}
        </Panel>

        <Panel title="Assets by kind" subtitle="Discovery graph composition" className="xl:col-span-1">
          {initialLoading ? (
            <div className="skeleton h-[220px] w-full" />
          ) : (
            <VerticalPanel data={assetsData} />
          )}
        </Panel>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-5">
        <Panel
          title="Recent scans"
          subtitle="Click a row to open the live view"
          className="xl:col-span-3"
          actions={
            <button type="button" className="btn-ghost" onClick={() => navigate("/scans")}>
              View all
            </button>
          }
        >
          {initialLoading ? (
            <div className="space-y-2">
              {Array.from({ length: 4 }).map((_, index) => (
                <div key={index} className="skeleton h-9 w-full" />
              ))}
            </div>
          ) : recentScans.length === 0 ? (
            <EmptyState
              title="No scans yet"
              description="Create your first scan to enumerate attack surface, crawl endpoints and collect evidence-backed disclosures."
              icon={<CircleSlash size={20} />}
              action={
                <button type="button" className="btn-primary" onClick={() => navigate("/scan/new")}>
                  Start a scan
                </button>
              }
            />
          ) : (
            <DataTable
              columns={recentColumns}
              rows={recentScans}
              rowKey={(scan) => scan.id}
              onRowClick={(scan) => navigate(`/scan/${scan.id}`)}
              pageSize={8}
              dense
            />
          )}
        </Panel>

        <Panel
          title="Severity by scan"
          subtitle="Stacked finding profile of the latest scans"
          className="xl:col-span-2"
        >
          {initialLoading ? (
            <div className="skeleton h-[240px] w-full" />
          ) : (
            <SeverityStackedBars data={severityByScan} />
          )}
        </Panel>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Panel title="Findings by phase" subtitle="Which scanner phase produced the findings">
          {initialLoading ? (
            <div className="space-y-1.5">
              {Array.from({ length: 6 }).map((_, index) => (
                <div key={index} className="skeleton h-5 w-full" />
              ))}
            </div>
          ) : (data?.findings_by_phase ?? []).length === 0 ? (
            <EmptyState title="No phase findings yet" description="Phase attribution appears after the first scan completes." compact />
          ) : (
            <PhaseBarList rows={data?.findings_by_phase ?? []} />
          )}
        </Panel>

        <Panel title="Duration overview" subtitle="Runtime of the most recent completed scans">
          {initialLoading ? (
            <div className="space-y-1.5">
              {Array.from({ length: 5 }).map((_, index) => (
                <div key={index} className="skeleton h-6 w-full" />
              ))}
            </div>
          ) : recentScans.length === 0 ? (
            <EmptyState title="Nothing to chart" description="Run a scan to compare durations." compact />
          ) : (
            <ul className="divide-y divide-line/70">
              {recentScans.slice(0, 6).map((scan) => (
                <li key={scan.id} className="flex items-center gap-2 py-1.5">
                  <Globe2 size={12} className="shrink-0 text-ink-faint" aria-hidden="true" />
                  <button
                    type="button"
                    onClick={() => navigate(`/scan/${scan.id}`)}
                    className="min-w-0 flex-1 truncate text-left font-mono text-2xs text-ink-muted hover:text-accent"
                    title={scan.target_url}
                  >
                    {scan.target_url}
                  </button>
                  <span className="font-mono text-2xs tabular-nums text-ink">
                    {formatDuration(scan.duration_seconds)}
                  </span>
                  <SeverityBadgeInline severity={topSeverity(scan)} />
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}

function SeverityBadgeInline({ severity }: { severity: string }) {
  const style = severityStyle(normaliseSeverity(severity));
  return <span className={`h-2 w-2 shrink-0 rounded-full ${style.bar}`} title={style.label} aria-hidden="true" />;
}

function topSeverity(scan: Scan): string {
  const summary = scan.summary ?? {};
  if (Number(summary.findings_critical ?? 0) > 0) return "critical";
  if (Number(summary.findings_high ?? 0) > 0) return "high";
  if (Number(summary.findings_medium ?? 0) > 0) return "medium";
  if (Number(summary.findings_low ?? 0) > 0) return "low";
  return "informational";
}

function shortTarget(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.hostname.length > 18 ? `${parsed.hostname.slice(0, 17)}…` : parsed.hostname;
  } catch {
    return url.length > 18 ? `${url.slice(0, 17)}…` : url;
  }
}

function VerticalPanel({ data }: { data: { name: string; value: number }[] }) {
  return <CategoryBars data={data} height={220} unitLabel="assets" />;
}

function PhaseBarList({ rows }: { rows: { phase: number; count: number }[] }) {
  const max = Math.max(...rows.map((row) => row.count), 1);
  const sorted = [...rows].sort((a, b) => a.phase - b.phase);
  return (
    <ul className="space-y-1.5">
      {sorted.map((row) => (
        <li key={row.phase} className="flex items-center gap-2">
          <span className="w-16 shrink-0 font-mono text-2xs text-ink-faint">P{row.phase}</span>
          <span className="h-2 flex-1 overflow-hidden rounded-full bg-panel-alt">
            <span
              className="block h-full rounded-full bg-accent/80"
              style={{ width: `${Math.max(3, (row.count / max) * 100)}%` }}
            />
          </span>
          <span className="w-8 shrink-0 text-right font-mono text-2xs tabular-nums text-ink">{row.count}</span>
        </li>
      ))}
    </ul>
  );
}
