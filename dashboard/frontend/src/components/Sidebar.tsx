import clsx from "clsx";
import {
  Cloud,
  FileText,
  Gauge,
  History,
  LayoutDashboard,
  ListTree,
  ScanLine,
  Settings as SettingsIcon,
  ShieldAlert,
  Radar,
} from "lucide-react";
import { NavLink } from "react-router-dom";
import type { ReactNode } from "react";

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  end?: boolean;
  hint?: string;
}

const PRIMARY_NAV: NavItem[] = [
  { to: "/", label: "Dashboard", icon: <LayoutDashboard size={15} />, end: true },
  { to: "/scan/new", label: "New scan", icon: <Radar size={15} /> },
  { to: "/scans", label: "Scans", icon: <History size={15} /> },
  { to: "/assets", label: "Assets", icon: <Cloud size={15} /> },
  { to: "/endpoints", label: "Endpoints", icon: <ListTree size={15} /> },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: <ShieldAlert size={15} /> },
  { to: "/reports", label: "Reports", icon: <FileText size={15} /> },
];

const SECONDARY_NAV: NavItem[] = [
  { to: "/settings", label: "Settings", icon: <SettingsIcon size={15} /> },
];

function linkClass(isActive: boolean): string {
  return clsx(
    "group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors",
    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60",
    isActive
      ? "bg-accent/10 text-accent ring-1 ring-inset ring-accent/30"
      : "text-ink-muted hover:bg-panel-alt hover:text-ink",
  );
}

export function Sidebar({
  open,
  onNavigate,
  runningCount,
  mobile = false,
}: {
  open: boolean;
  onNavigate?: () => void;
  runningCount?: number;
  mobile?: boolean;
}) {
  return (
    <aside
      className={clsx(
        "flex h-full w-56 shrink-0 flex-col border-r border-line bg-panel",
        mobile ? "w-64" : "hidden lg:flex",
        !mobile && !open && "lg:hidden",
      )}
      aria-label="Main navigation"
    >
      <div className="flex h-14 items-center gap-2 border-b border-line px-3.5">
        <span className="grid h-7 w-7 place-items-center rounded-md bg-accent/15 ring-1 ring-inset ring-accent/40">
          <ScanLine size={15} className="text-accent" aria-hidden="true" />
        </span>
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold tracking-tight text-ink">Nexus</div>
          <div className="truncate text-2xs uppercase tracking-widest text-ink-faint">Security Scanner</div>
        </div>
      </div>

      <nav className="scrollbar-thin flex-1 space-y-0.5 overflow-y-auto px-2 py-3">
        <p className="px-2.5 pb-1 text-2xs font-semibold uppercase tracking-widest text-ink-faint">Workspace</p>
        {PRIMARY_NAV.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            onClick={onNavigate}
            className={({ isActive }) => linkClass(isActive)}
          >
            <span className="shrink-0 opacity-90" aria-hidden="true">
              {item.icon}
            </span>
            <span className="flex-1 truncate">{item.label}</span>
            {item.to === "/scans" && runningCount !== undefined && runningCount > 0 && (
              <span
                className="rounded bg-cyan-400/15 px-1.5 font-mono text-2xs font-semibold text-cyan-300"
                title={`${runningCount} running`}
              >
                {runningCount}
              </span>
            )}
          </NavLink>
        ))}

        <p className="px-2.5 pb-1 pt-4 text-2xs font-semibold uppercase tracking-widest text-ink-faint">
          System
        </p>
        {SECONDARY_NAV.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            onClick={onNavigate}
            className={({ isActive }) => linkClass(isActive)}
          >
            <span className="shrink-0 opacity-90" aria-hidden="true">
              {item.icon}
            </span>
            <span className="flex-1 truncate">{item.label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-line px-3.5 py-3">
        <div className="flex items-center gap-1.5 text-2xs text-ink-faint">
          <Gauge size={12} aria-hidden="true" />
          <span className="font-mono">v1.0.0</span>
          <span className="text-line-strong">|</span>
          <span>authorized use only</span>
        </div>
      </div>
    </aside>
  );
}
