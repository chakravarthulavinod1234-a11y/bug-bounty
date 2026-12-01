import { Component, type ErrorInfo, type ReactNode } from "react";
import { Link, Route, Routes, useLocation } from "react-router-dom";
import { AlertTriangle, ArrowLeft } from "lucide-react";
import { Layout } from "./components/Layout";
import DashboardPage from "./pages/DashboardPage";
import NewScanPage from "./pages/NewScanPage";
import LiveScanPage from "./pages/LiveScanPage";
import AssetsPage from "./pages/AssetsPage";
import EndpointsPage from "./pages/EndpointsPage";
import VulnerabilitiesPage from "./pages/VulnerabilitiesPage";
import ReportsPage from "./pages/ReportsPage";
import SettingsPage from "./pages/SettingsPage";
import ScansPage from "./pages/ScansPage";

class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error: Error): { error: Error } {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    // Surface in the console once; the UI shows the message inline.
    console.error("dashboard render error", error, info.componentStack);
  }

  override render(): ReactNode {
    if (this.state.error) {
      return (
        <div className="mx-auto max-w-xl px-4 py-16">
          <div className="panel p-5">
            <h1 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <AlertTriangle size={16} className="text-amber-400" aria-hidden="true" />
              This view failed to render
            </h1>
            <pre className="mt-2 overflow-auto rounded border border-line bg-canvas p-2 font-mono text-2xs text-red-300">
              {this.state.error.message}
            </pre>
            <button
              type="button"
              className="btn-secondary mt-3"
              onClick={() => {
                this.setState({ error: null });
                window.location.reload();
              }}
            >
              Reload dashboard
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function NotFound() {
  const location = useLocation();
  return (
    <div className="mx-auto max-w-lg py-16 text-center">
      <p className="font-mono text-4xl font-semibold text-accent">404</p>
      <h1 className="mt-2 text-base font-semibold text-ink">No such route</h1>
      <p className="mt-1 break-all font-mono text-2xs text-ink-faint">{location.pathname}</p>
      <Link to="/" className="btn-secondary mt-4">
        <ArrowLeft size={13} aria-hidden="true" />
        Back to dashboard
      </Link>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/scan/new" element={<NewScanPage />} />
          <Route path="/scan/:scanId" element={<LiveScanPage />} />
          <Route path="/scans" element={<ScansPage />} />
          <Route path="/assets" element={<AssetsPage />} />
          <Route path="/endpoints" element={<EndpointsPage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </ErrorBoundary>
  );
}
