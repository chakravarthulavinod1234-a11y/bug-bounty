import clsx from "clsx";
import type { ReactNode } from "react";
import { StatusBadge } from "./Badges";
import { formatRelative } from "../lib/format";

export function PageHeader({
  title,
  description,
  actions,
  meta,
  breadcrumb,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  meta?: ReactNode;
  breadcrumb?: ReactNode;
}) {
  return (
    <div className="mb-4 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        {breadcrumb && <div className="mb-1 text-2xs text-ink-faint">{breadcrumb}</div>}
        <h1 className="text-lg font-semibold tracking-tight text-ink sm:text-xl">{title}</h1>
        {description && <p className="mt-0.5 max-w-3xl text-xs text-ink-muted">{description}</p>}
        {meta && <div className="mt-2 flex flex-wrap items-center gap-2 text-2xs text-ink-faint">{meta}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-1.5">{actions}</div>}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  actions,
  children,
  className,
  bodyClassName,
  footer,
  id,
}: {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  footer?: ReactNode;
  id?: string;
}) {
  return (
    <section id={id} className={clsx("panel", className)}>
      {(title || actions) && (
        <header className="panel-header">
          <div className="min-w-0">
            {title && <h2 className="panel-title">{title}</h2>}
            {subtitle && <p className="panel-subtitle mt-0.5">{subtitle}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-1.5">{actions}</div>}
        </header>
      )}
      <div className={clsx("px-3.5 py-3", bodyClassName)}>{children}</div>
      {footer && <div className="border-t border-line px-3.5 py-2.5">{footer}</div>}
    </section>
  );
}

export function Field({
  label,
  hint,
  error,
  children,
  htmlFor,
  className,
}: {
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
  htmlFor?: string;
  className?: string;
}) {
  return (
    <div className={className}>
      <label className="label" htmlFor={htmlFor}>
        {label}
      </label>
      {children}
      {error ? (
        <p className="mt-1 text-2xs font-medium text-red-400">{error}</p>
      ) : (
        hint && <p className="hint">{hint}</p>
      )}
    </div>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  description,
  disabled = false,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  description?: string;
  disabled?: boolean;
}) {
  return (
    <label
      className={clsx(
        "flex cursor-pointer items-start justify-between gap-3 rounded-md border border-line bg-panel-alt/40 px-2.5 py-2 transition-colors",
        disabled ? "opacity-60" : "hover:border-line-strong",
      )}
    >
      <span className="min-w-0">
        <span className="block text-xs font-medium text-ink">{label}</span>
        {description && <span className="mt-0.5 block text-2xs leading-relaxed text-ink-faint">{description}</span>}
      </span>
      <input
        type="checkbox"
        role="switch"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
        className="peer sr-only"
      />
      <span
        aria-hidden="true"
        className={clsx(
          "relative mt-0.5 h-4 w-7 shrink-0 rounded-full ring-1 ring-inset transition-colors peer-focus-visible:ring-2 peer-focus-visible:ring-accent/70",
          checked ? "bg-accent/80 ring-accent/60" : "bg-canvas ring-line-strong",
        )}
      >
        <span
          className={clsx(
            "absolute top-0.5 h-3 w-3 rounded-full transition-all",
            checked ? "left-3.5 bg-canvas" : "left-0.5 bg-ink-faint",
          )}
        />
      </span>
    </label>
  );
}

export function ScanMeta({ scan }: { scan: { target_url: string; label: string | null; created_at: string | null; status: string } }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <StatusBadge status={scan.status} />
      <span className="font-mono text-2xs text-ink-muted">{scan.target_url}</span>
      {scan.label && <span className="text-2xs text-ink-faint">· {scan.label}</span>}
      {scan.created_at && <span className="text-2xs text-ink-faint">· {formatRelative(scan.created_at)}</span>}
    </div>
  );
}
