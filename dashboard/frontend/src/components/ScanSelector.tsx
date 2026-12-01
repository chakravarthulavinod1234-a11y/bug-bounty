import clsx from "clsx";
import { ChevronDown, FolderSearch } from "lucide-react";
import { Link } from "react-router-dom";
import type { Scan } from "../lib/api";
import { formatRelative } from "../lib/format";
import { scanStatusStyle } from "../lib/theme-tokens";
import { StatusBadge } from "./Badges";

/** Compact scan chooser shared by /assets, /endpoints, /vulnerabilities, /reports. */
export function ScanSelector({
  scans,
  scanId,
  onChange,
  loading = false,
  error,
  className,
  label = "Scan",
}: {
  scans: Scan[];
  scanId: string | null;
  onChange: (scanId: string) => void;
  loading?: boolean;
  error?: string | null;
  className?: string;
  label?: string;
}) {
  if (loading && scans.length === 0) {
    return <div className="skeleton h-8 w-72" />;
  }

  if (!loading && scans.length === 0) {
    return (
      <div className={clsx("flex items-center gap-2 text-2xs text-ink-faint", className)}>
        <FolderSearch size={13} aria-hidden="true" />
        <span>{error ?? "No scans yet."}</span>
        <Link to="/scan/new" className="link">
          Start one
        </Link>
      </div>
    );
  }

  return (
    <div className={clsx("flex items-center gap-1.5", className)}>
      <label htmlFor="scan-selector" className="text-2xs font-semibold uppercase tracking-wider text-ink-muted">
        {label}
      </label>
      <div className="relative">
        <select
          id="scan-selector"
          value={scanId ?? ""}
          onChange={(event) => onChange(event.target.value)}
          className="input-sm w-[min(28rem,70vw)] appearance-none pr-7 font-mono"
        >
          {!scanId && <option value="">Select a scan…</option>}
          {scans.map((scan) => {
            const style = scanStatusStyle(scan.status);
            return (
              <option key={scan.id} value={scan.id}>
                {`[${style.label}] ${scan.target_url}${scan.label ? ` — ${scan.label}` : ""} · ${formatRelative(
                  scan.started_at ?? scan.created_at,
                )}`}
              </option>
            );
          })}
        </select>
        <ChevronDown
          size={13}
          className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-ink-faint"
          aria-hidden="true"
        />
      </div>
      {scanId && scans.find((scan) => scan.id === scanId) && (
        <StatusBadge status={scans.find((scan) => scan.id === scanId)?.status ?? "pending"} />
      )}
    </div>
  );
}
