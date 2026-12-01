import clsx from "clsx";
import { Activity, Menu, Moon, Plus, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type HealthResponse, type Scan } from "../lib/api";
import type { ThemeName } from "../lib/hooks";

function useHealth(): { health: HealthResponse | null; failed: boolean } {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const load = () => {
      api
        .health(controller.signal)
        .then((result) => {
          setHealth(result);
          setFailed(false);
        })
        .catch(() => {
          if (!controller.signal.aborted) setFailed(true);
        });
    };
    load();
    const timer = window.setInterval(load, 30_000);
    return () => {
      window.clearInterval(timer);
      controller.abort();
    };
  }, []);

  return { health, failed };
}

export function Topbar({
  theme,
  onToggleTheme,
  onOpenSidebar,
  runningScan,
}: {
  theme: ThemeName;
  onToggleTheme: () => void;
  onOpenSidebar: () => void;
  runningScan?: Scan | null;
}) {
  const { health, failed } = useHealth();

  const apiState: { label: string; className: string; dot: string } = failed
    ? { label: "API offline", className: "text-red-400 border-red-500/40 bg-red-500/10", dot: "bg-red-500" }
    : health
      ? {
          label: `API ${health.status}`,
          className: "text-emerald-400 border-emerald-500/40 bg-emerald-500/10",
          dot: "bg-emerald-500",
        }
      : { label: "API", className: "text-ink-faint border-line bg-panel-alt", dot: "bg-ink-faint" };

  return (
    <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-line bg-canvas/90 px-3 backdrop-blur supports-[backdrop-filter]:bg-canvas/75 sm:px-4">
      <button
        type="button"
        onClick={onOpenSidebar}
        className="btn-ghost -ml-1 px-1.5 py-1.5 lg:hidden"
        aria-label="Open navigation"
      >
        <Menu size={16} aria-hidden="true" />
      </button>

      <div className="min-w-0 flex-1">
        {runningScan ? (
          <Link
            to={`/scan/${runningScan.id}`}
            className="inline-flex max-w-full items-center gap-1.5 rounded px-1.5 py-0.5 text-2xs text-ink-muted transition-colors hover:bg-panel-alt hover:text-ink"
            title="Jump to the running scan"
          >
            <Activity size={12} className="shrink-0 animate-pulse-soft text-cyan-400" aria-hidden="true" />
            <span className="truncate font-mono">{runningScan.target_url}</span>
            <span className="shrink-0 font-mono tabular-nums text-cyan-300">
              {Math.round(runningScan.progress ?? 0)}%
            </span>
          </Link>
        ) : (
          <span className="text-2xs text-ink-faint">Authorized attack-surface discovery</span>
        )}
      </div>

      <span
        className={clsx(
          "hidden items-center gap-1.5 rounded border px-2 py-1 text-2xs font-semibold sm:inline-flex",
          apiState.className,
        )}
        title={health ? `database: ${health.database} · version ${health.version}` : undefined}
      >
        <span className={clsx("h-1.5 w-1.5 rounded-full", apiState.dot)} aria-hidden="true" />
        {apiState.label}
      </span>

      <Link to="/scan/new" className="btn-primary">
        <Plus size={13} aria-hidden="true" />
        <span className="hidden sm:inline">New scan</span>
      </Link>

      <button
        type="button"
        onClick={onToggleTheme}
        className="btn-secondary px-2 py-1.5"
        aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      >
        {theme === "dark" ? <Sun size={14} aria-hidden="true" /> : <Moon size={14} aria-hidden="true" />}
      </button>
    </header>
  );
}
