import clsx from "clsx";

export function ProgressBar({
  value,
  label,
  showValue = true,
  size = "md",
  indeterminate = false,
  tone = "accent",
}: {
  value: number;
  label?: string;
  showValue?: boolean;
  size?: "xs" | "sm" | "md";
  indeterminate?: boolean;
  tone?: "accent" | "ok" | "warn" | "danger";
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
  const tones: Record<string, string> = {
    accent: "bg-accent",
    ok: "bg-emerald-500",
    warn: "bg-amber-400",
    danger: "bg-red-500",
  };
  const heights: Record<string, string> = {
    xs: "h-1",
    sm: "h-1.5",
    md: "h-2",
  };

  return (
    <div className="w-full">
      {(label || showValue) && (
        <div className="mb-1 flex items-baseline justify-between gap-2">
          {label && <span className="text-2xs font-medium uppercase tracking-wider text-ink-muted">{label}</span>}
          {showValue && (
            <span className="font-mono text-2xs tabular-nums text-ink-muted">{Math.round(clamped)}%</span>
          )}
        </div>
      )}
      <div
        className={clsx("w-full overflow-hidden rounded-full bg-panel-alt ring-1 ring-inset ring-line", heights[size])}
        role="progressbar"
        aria-valuenow={Math.round(clamped)}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={label ?? "Progress"}
      >
        <div
          className={clsx(
            "h-full rounded-full transition-[width] duration-500 ease-out",
            tones[tone],
            indeterminate && "animate-pulse-soft",
          )}
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  );
}

/** Stacked severity meter used in scan rows and the dashboard hero. */
export function SeverityMeter({
  counts,
  className,
}: {
  counts: { critical: number; high: number; medium: number; low: number; informational: number };
  className?: string;
}) {
  const segments = [
    { key: "critical", value: counts.critical, className: "bg-red-500" },
    { key: "high", value: counts.high, className: "bg-orange-500" },
    { key: "medium", value: counts.medium, className: "bg-amber-400" },
    { key: "low", value: counts.low, className: "bg-sky-400" },
    { key: "informational", value: counts.informational, className: "bg-slate-400" },
  ];
  const total = segments.reduce((sum, segment) => sum + segment.value, 0);

  return (
    <div className={clsx("flex h-1.5 w-full overflow-hidden rounded-full bg-panel-alt", className)}>
      {total === 0 ? (
        <div className="h-full w-full bg-line" />
      ) : (
        segments
          .filter((segment) => segment.value > 0)
          .map((segment) => (
            <div
              key={segment.key}
              className={clsx("h-full", segment.className)}
              style={{ width: `${(segment.value / total) * 100}%` }}
              title={`${segment.key}: ${segment.value}`}
            />
          ))
      )}
    </div>
  );
}
