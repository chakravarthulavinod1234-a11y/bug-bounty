# Nexus Security Scanner — Dashboard

React 18 + TypeScript + Vite 5 + Tailwind CSS 3 front end for the Nexus Security Scanner.
Every view reads live data from the backend REST API (`/api/*`) and the scan WebSocket
(`/ws/scans/{id}`); there is no mock or seeded data in this app.

## Requirements

- Node.js 20+ (developed on Node 24)
- A running Nexus backend on `http://127.0.0.1:8000`

## Install

```bash
cd dashboard/frontend
npm install
```

## Development

```bash
npm run dev          # Vite dev server on http://localhost:5173
```

The dev server proxies `/api` and `/ws` to `http://127.0.0.1:8000`, so no CORS
configuration is needed. Point it somewhere else with `NEXUS_API_TARGET`:

```bash
NEXUS_API_TARGET=http://10.0.0.5:9000 npm run dev
```

If the dashboard is served from a different origin than the API, set
`VITE_API_BASE` (see `.env.example`) to the API base URL.

## Build

```bash
npm run build        # typecheck + production build into dist/
npm run preview      # serve dist/ on http://localhost:4173
npm run typecheck    # tsc --noEmit for the app and the Vite config
```

`python3 main.py` from the repository root serves `dist/` automatically when
`NEXUS_SERVE_FRONTEND` is enabled (default).

## API verification

`verify-api.mjs` exercises every endpoint this dashboard consumes and fails on a
shape mismatch against `CONTRACTS.md` §6:

```bash
node verify-api.mjs                       # against http://127.0.0.1:8000
node verify-api.mjs --base http://host:8000
node verify-api.mjs --create-scan         # also checks scan-scoped paths
node verify-api.mjs --json                # machine-readable report
```

## Routes

| Route | Purpose |
| --- | --- |
| `/` | Aggregate dashboard (stats, severity mix, recents) |
| `/scan/new` | Create a scan with advanced configuration |
| `/scan/:scanId` | Live scan progress over WebSocket with polling fallback |
| `/scans` | Scan history with per-scan actions |
| `/assets` | Hosts, subdomains, DNS, technologies, services, cloud refs |
| `/endpoints` | Discovered endpoints plus JS files and API routes |
| `/vulnerabilities` | Finding triage with evidence drawer |
| `/reports` | Generate and download HTML/PDF/JSON/CSV reports |
| `/settings` | Runtime settings and tool detection |

## Structure

```
src/
  lib/         api.ts (typed client), ws.ts (socket hook), hooks.ts, format.ts, phases.ts, theme-tokens.ts
  components/  Layout, Sidebar, Topbar, DataTable, StatCard, Badges, ProgressBar, PhaseTimeline,
               EvidencePanel, ScanSelector, Charts, Feedback, LayoutParts
  pages/       one module per route
```

No component library is used — styling is hand-rolled Tailwind with CSS-variable
design tokens (`src/index.css`), so dark (default) and light themes are pure CSS.
