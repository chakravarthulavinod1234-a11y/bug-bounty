import clsx from "clsx";
import { AlertTriangle, ChevronDown, ChevronRight, Clock, Info, ListChecks } from "lucide-react";
import { useState } from "react";
import type { PhaseMeta, ScanPhase } from "../lib/api";
import { formatDuration } from "../lib/format";
import { phaseStatusStyle } from "../lib/theme-tokens";
import { StatusBadge } from "./Badges";

type PhaseRow = Pick<
  ScanPhase,
  "number" | "key" | "name" | "status" | "message" | "stats" | "limitations" | "error" | "findings_count" | "duration_seconds"
>;

function statEntries(stats: Record<string, number | string | boolean | null> | undefined): [string, string][] {
  if (!stats) return [];
  return Object.entries(stats)
    .filter(([, value]) => value !== null && value !== undefined && value !== "" && typeof value !== "object")
    .slice(0, 8)
    .map(([key, value]) => [key.replace(/_/g, " "), String(value)]);
}

export function PhaseTimeline({
  phases,
  catalog,
  compact = false,
}: {
  phases: PhaseRow[];
  catalog?: PhaseMeta[];
  compact?: boolean;
}) {
  const [expanded, setExpanded] = useState<number[]>([]);

  const toggle = (number: number) =>
    setExpanded((current) =>
      current.includes(number) ? current.filter((value) => value !== number) : [...current, number],
    );

  const byNumber = new Map(phases.map((phase) => [phase.number, phase]));
  const ordered: PhaseRow[] = (catalog ?? []).length
    ? (catalog ?? []).map((meta) => {
        const found = byNumber.get(meta.number);
        return (
          found ?? {
            number: meta.number,
            key: meta.key,
            name: meta.name,
            status: "pending" as const,
            message: "",
            stats: {},
            limitations: [],
            error: null,
            findings_count: 0,
            duration_seconds: null,
          }
        );
      })
    : [...phases].sort((a, b) => a.number - b.number);

  if (ordered.length === 0) {
    return <p className="py-6 text-center text-xs text-ink-faint">No phase data reported yet.</p>;
  }

  return (
    <ol className="divide-y divide-line/70">
      {ordered.map((phase) => {
        const style = phaseStatusStyle(phase.status);
        const isOpen = expanded.includes(phase.number);
        const stats = statEntries(phase.stats);
        const hasDetail = stats.length > 0 || phase.limitations.length > 0 || Boolean(phase.error) || Boolean(phase.message);
        const running = phase.status === "running";

        return (
          <li key={phase.number} className={clsx("transition-colors", running && "bg-accent/[0.04]")}>
            <button
              type="button"
              onClick={() => hasDetail && toggle(phase.number)}
              aria-expanded={isOpen}
              className={clsx(
                "flex w-full items-start gap-2.5 px-1 py-2 text-left",
                hasDetail ? "cursor-pointer hover:bg-panel-alt/50" : "cursor-default",
                compact ? "py-1.5" : "py-2",
              )}
            >
              <span className="mt-0.5 shrink-0 text-ink-faint" aria-hidden="true">
                {hasDetail ? (
                  isOpen ? (
                    <ChevronDown size={13} />
                  ) : (
                    <ChevronRight size={13} />
                  )
                ) : (
                  <span className="inline-block h-3 w-3" />
                )}
              </span>

              <span
                className="mt-0.5 grid h-5 w-5 shrink-0 place-items-center rounded border border-line bg-panel-alt font-mono text-2xs font-semibold text-ink-muted"
                aria-hidden="true"
              >
                {phase.number}
              </span>

              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-1.5">
                  <span className="truncate text-xs font-medium text-ink">{phase.name}</span>
                  <StatusBadge status={phase.status} kind="phase" />
                  {phase.findings_count > 0 && (
                    <span className="chip border-accent/30 bg-accent/10 text-accent" title="Findings from this phase">
                      {phase.findings_count} finding{phase.findings_count === 1 ? "" : "s"}
                    </span>
                  )}
                </span>

                <span className="mt-0.5 flex flex-wrap items-center gap-2 text-2xs text-ink-faint">
                  {phase.duration_seconds !== null && phase.duration_seconds !== undefined && (
                    <span className="inline-flex items-center gap-1 font-mono">
                      <Clock size={10} aria-hidden="true" />
                      {formatDuration(phase.duration_seconds)}
                    </span>
                  )}
                  {phase.message && !isOpen && (
                    <span className="truncate text-ink-muted">{phase.message}</span>
                  )}
                  {phase.limitations.length > 0 && (
                    <span className="inline-flex items-center gap-1 text-amber-400/90">
                      <AlertTriangle size={10} aria-hidden="true" />
                      {phase.limitations.length} limitation{phase.limitations.length === 1 ? "" : "s"}
                    </span>
                  )}
                </span>

                {running && (
                  <span className="mt-1 block h-0.5 w-full overflow-hidden rounded-full bg-panel-alt">
                    <span className="block h-full w-1/3 animate-pulse-soft rounded-full bg-cyan-400" />
                  </span>
                )}
              </span>

              <span
                className={clsx("mt-1 h-1.5 w-1.5 shrink-0 rounded-full", style.dot)}
                aria-hidden="true"
              />
            </button>

            {isOpen && hasDetail && (
              <div className="animate-fade-in space-y-2 border-l-2 border-line py-1 pl-8 pr-1">
                {phase.message && (
                  <p className="text-2xs leading-relaxed text-ink-muted">
                    <Info size={10} className="mr-1 inline" aria-hidden="true" />
                    {phase.message}
                  </p>
                )}
                {phase.error && (
                  <p className="rounded border border-red-500/30 bg-red-500/10 px-2 py-1 font-mono text-2xs text-red-300">
                    {phase.error}
                  </p>
                )}
                {stats.length > 0 && (
                  <dl className="flex flex-wrap gap-1.5">
                    {stats.map(([key, value]) => (
                      <div key={key} className="rounded border border-line bg-panel-alt/60 px-1.5 py-0.5">
                        <dt className="inline text-2xs text-ink-faint">{key}: </dt>
                        <dd className="inline font-mono text-2xs text-ink">{value}</dd>
                      </div>
                    ))}
                  </dl>
                )}
                {phase.limitations.length > 0 && (
                  <div>
                    <p className="flex items-center gap-1 text-2xs font-semibold uppercase tracking-wider text-amber-400">
                      <ListChecks size={10} aria-hidden="true" />
                      Limitations
                    </p>
                    <ul className="mt-0.5 space-y-0.5">
                      {phase.limitations.map((limitation) => (
                        <li key={limitation} className="text-2xs leading-relaxed text-ink-muted">
                          — {limitation}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </li>
        );
      })}
    </ol>
  );
}
