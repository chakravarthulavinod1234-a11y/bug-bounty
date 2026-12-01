/**
 * Recharts wrappers: a theme-aware axis/tooltip shell plus the three charts the
 * dashboard needs. All data is supplied by the caller from the API.
 */

import type { ReactNode } from "react";
import {
  Bar,
  BarChart,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipProps,
} from "recharts";
import { compactNumber } from "../lib/format";
import { SEVERITY_ORDER, severityStyle } from "../lib/theme-tokens";

const AXIS_STYLE = { fill: "rgb(var(--c-ink-faint))", fontSize: 10, fontFamily: "inherit" } as const;
const GRID_COLOR = "rgb(var(--c-line) / 0.8)";

function TooltipShell({ active, payload, label }: TooltipProps<number, string>) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="rounded-md border border-line bg-panel px-2.5 py-1.5 shadow-pop">
      {label !== undefined && label !== "" && (
        <p className="mb-1 font-mono text-2xs font-semibold text-ink">{String(label)}</p>
      )}
      <ul className="space-y-0.5">
        {payload.map((entry) => (
          <li key={`${entry.dataKey}-${entry.name}`} className="flex items-center gap-1.5 text-2xs">
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{ backgroundColor: entry.color ?? "rgb(var(--c-accent))" }}
              aria-hidden="true"
            />
            <span className="text-ink-muted">{entry.name}</span>
            <span className="ml-auto font-mono font-semibold tabular-nums text-ink">{entry.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ChartFrame({
  height = 220,
  children,
  empty,
}: {
  height?: number;
  children: ReactNode;
  empty?: boolean;
}) {
  if (empty) {
    return (
      <div style={{ height }} className="grid place-items-center rounded border border-dashed border-line">
        <p className="text-2xs text-ink-faint">No data for this scan yet.</p>
      </div>
    );
  }
  return (
    <div style={{ height }} className="w-full">
      <ResponsiveContainer width="100%" height="100%">
        {children as React.ReactElement}
      </ResponsiveContainer>
    </div>
  );
}

export interface NamedCount {
  name: string;
  value: number;
}

/** Severity distribution — donut with a severity-ordered legend. */
export function SeverityDonut({ data }: { data: Record<string, number> }) {
  const rows = SEVERITY_ORDER.map((severity) => ({
    severity,
    name: severityStyle(severity).label,
    value: Number(data?.[severity] ?? 0),
    hex: severityStyle(severity).hex,
  }));
  const total = rows.reduce((sum, row) => sum + row.value, 0);

  if (total === 0) {
    return <ChartFrame empty height={220} children={<div />} />;
  }

  const rendered = rows.filter((row) => row.value > 0);

  return (
    <div className="flex flex-col items-center gap-3 sm:flex-row">
      <div className="relative h-[190px] w-full max-w-[220px]">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={rendered}
              dataKey="value"
              nameKey="name"
              innerRadius="62%"
              outerRadius="92%"
              paddingAngle={1.5}
              stroke="rgb(var(--c-panel))"
              strokeWidth={1.5}
            >
              {rendered.map((row) => (
                <Cell key={row.severity} fill={row.hex} />
              ))}
            </Pie>
            <Tooltip content={<TooltipShell />} />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 grid place-content-center text-center">
          <span className="font-mono text-xl font-semibold tabular-nums text-ink">{total}</span>
          <span className="text-2xs uppercase tracking-wider text-ink-faint">findings</span>
        </div>
      </div>
      <ul className="w-full max-w-[220px] space-y-1">
        {rows.map((row) => (
          <li key={row.severity} className="flex items-center gap-1.5 text-2xs">
            <span className="h-2 w-2 shrink-0 rounded-sm" style={{ backgroundColor: row.hex }} aria-hidden="true" />
            <span className="flex-1 truncate text-ink-muted">{row.name}</span>
            <span className="font-mono font-semibold tabular-nums text-ink">{row.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Horizontal category bars (already sorted desc by the caller if desired). */
export function CategoryBars({
  data,
  height = 240,
  color = "rgb(var(--c-accent))",
  unitLabel = "count",
}: {
  data: NamedCount[];
  height?: number;
  color?: string;
  unitLabel?: string;
}) {
  const rows = data.filter((row) => row.value > 0).slice(0, 10);
  if (rows.length === 0) return <ChartFrame empty height={height} children={<div />} />;

  return (
    <ChartFrame height={height}>
      <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 12, bottom: 0, left: 4 }}>
        <XAxis
          type="number"
          tick={AXIS_STYLE}
          axisLine={{ stroke: GRID_COLOR }}
          tickLine={false}
          allowDecimals={false}
          tickFormatter={compactNumber}
        />
        <YAxis
          type="category"
          dataKey="name"
          tick={AXIS_STYLE}
          axisLine={false}
          tickLine={false}
          width={110}
          tickFormatter={(value: string) => (value.length > 18 ? `${value.slice(0, 17)}…` : value)}
        />
        <Tooltip content={<TooltipShell />} cursor={{ fill: "rgb(var(--c-line) / 0.35)" }} />
        <Bar dataKey="value" name={unitLabel} fill={color} radius={[0, 2, 2, 0]} barSize={10} />
      </BarChart>
    </ChartFrame>
  );
}

/** Vertical bars, used for assets-by-kind. */
export function VerticalBars({
  data,
  height = 220,
  color = "rgb(var(--c-accent))",
  unitLabel = "assets",
}: {
  data: NamedCount[];
  height?: number;
  color?: string;
  unitLabel?: string;
}) {
  const rows = data.filter((row) => row.value > 0).slice(0, 10);
  if (rows.length === 0) return <ChartFrame empty height={height} children={<div />} />;

  return (
    <ChartFrame height={height}>
      <BarChart data={rows} margin={{ top: 4, right: 8, bottom: 24, left: 0 }}>
        <XAxis
          dataKey="name"
          tick={AXIS_STYLE}
          axisLine={{ stroke: GRID_COLOR }}
          tickLine={false}
          interval={0}
          angle={-28}
          textAnchor="end"
          height={44}
          tickFormatter={(value: string) => (value.length > 12 ? `${value.slice(0, 11)}…` : value)}
        />
        <YAxis tick={AXIS_STYLE} axisLine={false} tickLine={false} allowDecimals={false} width={30} tickFormatter={compactNumber} />
        <Tooltip content={<TooltipShell />} cursor={{ fill: "rgb(var(--c-line) / 0.35)" }} />
        <Bar dataKey="value" name={unitLabel} fill={color} radius={[2, 2, 0, 0]} maxBarSize={28} />
      </BarChart>
    </ChartFrame>
  );
}

/** Stacked severity bars per scan — used on the dashboard for scan comparison. */
export function SeverityStackedBars({
  data,
  height = 240,
}: {
  data: { name: string; critical: number; high: number; medium: number; low: number; informational: number }[];
  height?: number;
}) {
  if (data.length === 0) return <ChartFrame empty height={height} children={<div />} />;

  return (
    <ChartFrame height={height}>
      <BarChart data={data} margin={{ top: 4, right: 8, bottom: 20, left: 0 }}>
        <XAxis dataKey="name" tick={AXIS_STYLE} axisLine={{ stroke: GRID_COLOR }} tickLine={false} interval={0} height={36} />
        <YAxis tick={AXIS_STYLE} axisLine={false} tickLine={false} allowDecimals={false} width={28} tickFormatter={compactNumber} />
        <Tooltip content={<TooltipShell />} cursor={{ fill: "rgb(var(--c-line) / 0.35)" }} />
        <Legend
          wrapperStyle={{ fontSize: 10, paddingTop: 4 }}
          iconType="circle"
          iconSize={6}
          formatter={(value: string) => <span style={{ color: "rgb(var(--c-ink-muted))" }}>{value}</span>}
        />
        {SEVERITY_ORDER.map((severity) => (
          <Bar
            key={severity}
            dataKey={severity}
            stackId="severity"
            name={severityStyle(severity).label}
            fill={severityStyle(severity).hex}
            maxBarSize={36}
          />
        ))}
      </BarChart>
    </ChartFrame>
  );
}
