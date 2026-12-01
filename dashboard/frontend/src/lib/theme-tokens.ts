/**
 * Shared visual vocabulary: severity colours, status colours and label maps.
 * Severity palette is fixed by the product spec:
 * critical=red-500, high=orange-500, medium=amber-400, low=sky-400, informational=slate-400.
 */

import type { PhaseStatusValue, ScanStatus, SeverityValue } from "./api";

export interface SeverityStyle {
  /** Tailwind text colour class. */
  text: string;
  /** Tailwind background + border classes for a filled badge. */
  badge: string;
  /** Raw hex used for charts. */
  hex: string;
  /** Row accent / left bar. */
  bar: string;
  label: string;
}

export const SEVERITY_ORDER: SeverityValue[] = ["critical", "high", "medium", "low", "informational"];

export const SEVERITY_STYLES: Record<SeverityValue, SeverityStyle> = {
  critical: {
    text: "text-red-500",
    badge: "border-red-500/40 bg-red-500/10 text-red-500",
    hex: "#ef4444",
    bar: "bg-red-500",
    label: "Critical",
  },
  high: {
    text: "text-orange-500",
    badge: "border-orange-500/40 bg-orange-500/10 text-orange-500",
    hex: "#f97316",
    bar: "bg-orange-500",
    label: "High",
  },
  medium: {
    text: "text-amber-400",
    badge: "border-amber-400/40 bg-amber-400/10 text-amber-400",
    hex: "#fbbf24",
    bar: "bg-amber-400",
    label: "Medium",
  },
  low: {
    text: "text-sky-400",
    badge: "border-sky-400/40 bg-sky-400/10 text-sky-400",
    hex: "#38bdf8",
    bar: "bg-sky-400",
    label: "Low",
  },
  informational: {
    text: "text-slate-400",
    badge: "border-slate-400/40 bg-slate-400/10 text-slate-400",
    hex: "#94a3b8",
    bar: "bg-slate-400",
    label: "Info",
  },
};

export function severityStyle(severity: string | null | undefined): SeverityStyle {
  const key = normaliseSeverity(severity);
  return SEVERITY_STYLES[key];
}

export function normaliseSeverity(severity: string | null | undefined): SeverityValue {
  const value = (severity ?? "").toLowerCase();
  if (value === "critical") return "critical";
  if (value === "high") return "high";
  if (value === "medium") return "medium";
  if (value === "low") return "low";
  return "informational";
}

export interface StatusStyle {
  label: string;
  badge: string;
  dot: string;
  hex: string;
}

export const SCAN_STATUS_STYLES: Record<ScanStatus, StatusStyle> = {
  pending: {
    label: "Pending",
    badge: "border-slate-400/40 bg-slate-400/10 text-slate-400",
    dot: "bg-slate-400",
    hex: "#94a3b8",
  },
  running: {
    label: "Running",
    badge: "border-cyan-400/40 bg-cyan-400/10 text-cyan-300",
    dot: "bg-cyan-400 animate-pulse-soft",
    hex: "#22d3ee",
  },
  completed: {
    label: "Completed",
    badge: "border-emerald-500/40 bg-emerald-500/10 text-emerald-400",
    dot: "bg-emerald-500",
    hex: "#10b981",
  },
  partial: {
    label: "Partial",
    badge: "border-amber-400/40 bg-amber-400/10 text-amber-400",
    dot: "bg-amber-400",
    hex: "#fbbf24",
  },
  failed: {
    label: "Failed",
    badge: "border-red-500/40 bg-red-500/10 text-red-500",
    dot: "bg-red-500",
    hex: "#ef4444",
  },
  cancelled: {
    label: "Cancelled",
    badge: "border-zinc-500/40 bg-zinc-500/10 text-zinc-400",
    dot: "bg-zinc-500",
    hex: "#71717a",
  },
};

export function scanStatusStyle(status: string | null | undefined): StatusStyle {
  const key = (status ?? "").toLowerCase() as ScanStatus;
  return SCAN_STATUS_STYLES[key] ?? SCAN_STATUS_STYLES.pending;
}

export const PHASE_STATUS_STYLES: Record<PhaseStatusValue, StatusStyle> = {
  pending: {
    label: "Pending",
    badge: "border-line-strong bg-panelAlt text-ink-faint",
    dot: "bg-ink-faint",
    hex: "#64748b",
  },
  running: {
    label: "Running",
    badge: "border-cyan-400/40 bg-cyan-400/10 text-cyan-300",
    dot: "bg-cyan-400 animate-pulse-soft",
    hex: "#22d3ee",
  },
  completed: {
    label: "Completed",
    badge: "border-emerald-500/40 bg-emerald-500/10 text-emerald-400",
    dot: "bg-emerald-500",
    hex: "#10b981",
  },
  partially_completed: {
    label: "Partial",
    badge: "border-amber-400/40 bg-amber-400/10 text-amber-400",
    dot: "bg-amber-400",
    hex: "#fbbf24",
  },
  failed: {
    label: "Failed",
    badge: "border-red-500/40 bg-red-500/10 text-red-500",
    dot: "bg-red-500",
    hex: "#ef4444",
  },
  skipped: {
    label: "Skipped",
    badge: "border-zinc-500/40 bg-zinc-500/10 text-zinc-400",
    dot: "bg-zinc-500",
    hex: "#71717a",
  },
  unsupported: {
    label: "Unsupported",
    badge: "border-violet-400/40 bg-violet-400/10 text-violet-300",
    dot: "bg-violet-400",
    hex: "#a78bfa",
  },
};

export function phaseStatusStyle(status: string | null | undefined): StatusStyle {
  const key = (status ?? "").toLowerCase() as PhaseStatusValue;
  return PHASE_STATUS_STYLES[key] ?? PHASE_STATUS_STYLES.pending;
}

export const VALIDATION_LABELS: Record<string, string> = {
  confirmed: "Confirmed",
  suspected: "Suspected",
  needs_manual_verification: "Needs verification",
  false_positive: "False positive",
  resolved: "Resolved",
};

export function validationLabel(status: string | null | undefined): string {
  const key = (status ?? "").toLowerCase();
  return VALIDATION_LABELS[key] ?? (status || "Unknown");
}

export function validationBadgeClass(status: string | null | undefined): string {
  switch ((status ?? "").toLowerCase()) {
    case "confirmed":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-400";
    case "suspected":
      return "border-amber-400/40 bg-amber-400/10 text-amber-400";
    case "false_positive":
      return "border-zinc-500/40 bg-zinc-500/10 text-zinc-400";
    case "resolved":
      return "border-sky-400/40 bg-sky-400/10 text-sky-400";
    default:
      return "border-violet-400/40 bg-violet-400/10 text-violet-300";
  }
}

/** HTTP status code tone used across endpoint/host tables. */
export function httpStatusClass(code: number | null | undefined): string {
  if (code === null || code === undefined) return "text-ink-faint";
  if (code >= 200 && code < 300) return "text-emerald-400";
  if (code >= 300 && code < 400) return "text-sky-400";
  if (code >= 400 && code < 500) return "text-amber-400";
  if (code >= 500) return "text-red-500";
  return "text-ink-muted";
}

export const ASSET_KIND_LABELS: Record<string, string> = {
  domain: "Domain",
  subdomain: "Subdomain",
  host: "Host",
  ip: "IP address",
  technology: "Technology",
  service: "Service",
  api: "API",
  graphql: "GraphQL",
  admin_panel: "Admin panel",
  staging: "Staging",
  documentation: "Documentation",
  cdn: "CDN",
  object_storage: "Object storage",
  storage_bucket: "Storage bucket",
  upload_service: "Upload service",
  monitoring: "Monitoring",
  debug_interface: "Debug interface",
  integration: "Integration",
  cloud_reference: "Cloud reference",
  osint_artifact: "OSINT artifact",
  package: "Package",
  repository: "Repository",
  other: "Other",
};

export function assetKindLabel(kind: string | null | undefined): string {
  if (!kind) return "Other";
  return ASSET_KIND_LABELS[kind] ?? kind.replace(/_/g, " ");
}
