import clsx from "clsx";
import type { ReactNode } from "react";
import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "neutral",
  trend,
  loading = false,
  onClick,
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon?: ReactNode;
  tone?: "neutral" | "critical" | "high" | "medium" | "low" | "info" | "accent" | "ok";
  trend?: { direction: "up" | "down" | "flat"; text: string };
  loading?: boolean;
  onClick?: () => void;
}) {
  const toneRing: Record<string, string> = {
    neutral: "text-ink-muted",
    accent: "text-accent",
    ok: "text-emerald-400",
    info: "text-sky-400",
    low: "text-sky-400",
    medium: "text-amber-400",
    high: "text-orange-500",
    critical: "text-red-500",
  };

  const content = (
    <>
      <div className="flex items-start justify-between gap-2">
        <span className="text-2xs font-semibold uppercase tracking-wider text-ink-muted">{label}</span>
        {icon && (
          <span className={clsx("shrink-0 opacity-80", toneRing[tone])} aria-hidden="true">
            {icon}
          </span>
        )}
      </div>
      {loading ? (
        <div className="skeleton mt-3 h-7 w-20" />
      ) : (
        <div className={clsx("mt-2 font-mono text-2xl font-semibold tabular-nums leading-none", toneRing[tone])}>
          {value}
        </div>
      )}
      <div className="mt-2 flex min-h-[1rem] items-center gap-1.5">
        {hint && <span className="truncate text-2xs text-ink-faint">{hint}</span>}
        {trend && (
          <span className="inline-flex items-center gap-0.5 text-2xs text-ink-faint">
            {trend.direction === "up" ? (
              <ArrowUpRight size={11} aria-hidden="true" />
            ) : trend.direction === "down" ? (
              <ArrowDownRight size={11} aria-hidden="true" />
            ) : (
              <Minus size={11} aria-hidden="true" />
            )}
            {trend.text}
          </span>
        )}
      </div>
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="panel group w-full px-3.5 py-3 text-left transition-colors hover:border-accent/50 focus-visible:border-accent"
      >
        {content}
      </button>
    );
  }

  return <div className="panel px-3.5 py-3">{content}</div>;
}
