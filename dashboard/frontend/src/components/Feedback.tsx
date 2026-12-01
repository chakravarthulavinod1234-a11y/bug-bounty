import clsx from "clsx";
import { AlertTriangle, Inbox, Loader2, RefreshCw } from "lucide-react";
import type { ReactNode } from "react";

export function ErrorBanner({
  title = "Request failed",
  message,
  onRetry,
  compact = false,
  className,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
  compact?: boolean;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={clsx(
        "flex items-start gap-2.5 rounded-md border border-red-500/40 bg-red-500/10 text-red-300",
        compact ? "px-2.5 py-1.5" : "px-3 py-2.5",
        className,
      )}
    >
      <AlertTriangle size={compact ? 13 : 15} className="mt-0.5 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <p className={clsx("font-semibold", compact ? "text-2xs" : "text-xs")}>{title}</p>
        <p className={clsx("break-words text-red-300/85", compact ? "text-2xs" : "text-xs")}>{message}</p>
      </div>
      {onRetry && (
        <button type="button" onClick={onRetry} className="btn-secondary shrink-0 border-red-500/40 text-red-300">
          <RefreshCw size={12} aria-hidden="true" />
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon,
  compact = false,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
  icon?: ReactNode;
  compact?: boolean;
}) {
  return (
    <div
      className={clsx(
        "flex flex-col items-center justify-center rounded-md border border-dashed border-line text-center",
        compact ? "gap-1.5 px-4 py-6" : "gap-2 px-6 py-12",
      )}
    >
      <div className="text-ink-faint" aria-hidden="true">
        {icon ?? <Inbox size={compact ? 18 : 22} />}
      </div>
      <p className={clsx("font-semibold text-ink", compact ? "text-xs" : "text-sm")}>{title}</p>
      {description && (
        <p className={clsx("max-w-md text-balance text-ink-faint", compact ? "text-2xs" : "text-xs")}>
          {description}
        </p>
      )}
      {action && <div className="mt-1.5">{action}</div>}
    </div>
  );
}

export function LoadingSkeleton({
  rows = 4,
  height = "h-8",
  className,
  showHeader = false,
}: {
  rows?: number;
  height?: string;
  className?: string;
  showHeader?: boolean;
}) {
  return (
    <div className={clsx("w-full space-y-2", className)} aria-busy="true" aria-live="polite">
      <span className="sr-only">Loading</span>
      {showHeader && <div className="skeleton h-6 w-full" />}
      {Array.from({ length: rows }).map((_, index) => (
        <div
          key={index}
          className={clsx("skeleton", height)}
          style={{ width: `${100 - (index % 3) * 7}%` }}
        />
      ))}
    </div>
  );
}

export function StatSkeletonGrid({ count = 8 }: { count?: number }) {
  return (
    <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-8">
      {Array.from({ length: count }).map((_, index) => (
        <div key={index} className="panel px-3.5 py-3">
          <div className="skeleton h-2.5 w-16" />
          <div className="skeleton mt-3 h-6 w-12" />
          <div className="skeleton mt-2.5 h-2 w-20" />
        </div>
      ))}
    </div>
  );
}

export function InlineSpinner({ label, size = 13 }: { label?: string; size?: number }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-2xs text-ink-muted">
      <Loader2 size={size} className="animate-spin" aria-hidden="true" />
      {label}
    </span>
  );
}
