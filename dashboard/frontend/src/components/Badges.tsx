import clsx from "clsx";
import type { ReactNode } from "react";
import { severityStyle, scanStatusStyle, phaseStatusStyle, validationBadgeClass, validationLabel } from "../lib/theme-tokens";

export function SeverityBadge({
  severity,
  count,
  className,
  size = "md",
}: {
  severity: string | null | undefined;
  count?: number;
  className?: string;
  size?: "sm" | "md";
}) {
  const style = severityStyle(severity);
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1 rounded border font-semibold uppercase tracking-wide",
        style.badge,
        size === "sm" ? "px-1.5 py-0.5 text-2xs" : "px-2 py-0.5 text-2xs",
        className,
      )}
    >
      {style.label}
      {count !== undefined && <span className="font-mono tabular-nums opacity-90">{count}</span>}
    </span>
  );
}

export function StatusBadge({
  status,
  kind = "scan",
  className,
}: {
  status: string | null | undefined;
  kind?: "scan" | "phase";
  className?: string;
}) {
  const style = kind === "phase" ? phaseStatusStyle(status) : scanStatusStyle(status);
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-2xs font-semibold uppercase tracking-wide",
        style.badge,
        className,
      )}
    >
      <span className={clsx("h-1.5 w-1.5 shrink-0 rounded-full", style.dot)} aria-hidden="true" />
      {style.label}
    </span>
  );
}

export function ValidationBadge({ status }: { status: string | null | undefined }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center rounded border px-1.5 py-0.5 text-2xs font-semibold",
        validationBadgeClass(status),
      )}
    >
      {validationLabel(status)}
    </span>
  );
}

export function Chip({
  children,
  title,
  className,
  tone = "neutral",
}: {
  children: ReactNode;
  title?: string;
  className?: string;
  tone?: "neutral" | "accent" | "ok" | "warn" | "danger";
}) {
  const tones: Record<string, string> = {
    neutral: "border-line bg-panel-alt text-ink-muted",
    accent: "border-accent/40 bg-accent/10 text-accent",
    ok: "border-emerald-500/40 bg-emerald-500/10 text-emerald-400",
    warn: "border-amber-400/40 bg-amber-400/10 text-amber-400",
    danger: "border-red-500/40 bg-red-500/10 text-red-500",
  };
  return (
    <span
      title={title}
      className={clsx(
        "inline-flex max-w-full items-center gap-1 truncate rounded border px-1.5 py-0.5 font-mono text-2xs",
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}
