import clsx from "clsx";
import { X } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { api, type Scan } from "../lib/api";
import { useTheme } from "../lib/hooks";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

export function Layout() {
  const { theme, toggle } = useTheme();
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [runningScan, setRunningScan] = useState<Scan | null>(null);
  const [runningCount, setRunningCount] = useState(0);
  const location = useLocation();

  // Sidebar collapses on narrow viewports; user choice persists for the session.
  useEffect(() => {
    const media = window.matchMedia("(max-width: 1279px)");
    const apply = () => setSidebarOpen(!media.matches);
    apply();
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const loadRunning = useCallback(() => {
    api
      .listScans({ status: "running", limit: 5 })
      .then((result) => {
        setRunningScan(result.items[0] ?? null);
        setRunningCount(result.total ?? result.items.length);
      })
      .catch(() => {
        setRunningScan(null);
        setRunningCount(0);
      });
  }, []);

  useEffect(() => {
    loadRunning();
    const timer = window.setInterval(loadRunning, 15_000);
    return () => window.clearInterval(timer);
  }, [loadRunning]);

  return (
    <div className="flex min-h-screen bg-canvas">
      <Sidebar open={sidebarOpen} runningCount={runningCount} />

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <button
            type="button"
            className="absolute inset-0 bg-black/60 backdrop-blur-sm"
            aria-label="Close navigation"
            onClick={() => setMobileOpen(false)}
          />
          <div className="relative z-10 h-full animate-slide-in shadow-pop">
            <Sidebar open mobile onNavigate={() => setMobileOpen(false)} runningCount={runningCount} />
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="absolute right-2 top-3 rounded p-1 text-ink-muted hover:bg-panel-alt hover:text-ink"
              aria-label="Close navigation"
            >
              <X size={15} aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      <div className={clsx("flex min-w-0 flex-1 flex-col")}>
        <Topbar
          theme={theme}
          onToggleTheme={toggle}
          onOpenSidebar={() => setMobileOpen(true)}
          runningScan={runningScan}
        />
        <main className="mx-auto w-full max-w-[1600px] flex-1 px-3 py-4 sm:px-4 lg:px-5">
          <Outlet />
        </main>
        <footer className="border-t border-line px-4 py-3 text-2xs text-ink-faint">
          <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-1.5">
            <span>Nexus Security Scanner — findings require manual verification.</span>
            <span className="font-mono">
              {runningCount > 0 ? `${runningCount} scan${runningCount === 1 ? "" : "s"} running` : "idle"}
            </span>
          </div>
        </footer>
      </div>
    </div>
  );
}
