import { useCallback, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import clsx from "clsx";
import { Braces, ExternalLink, FileCode2, ListTree, Lock, Unlock, Webhook } from "lucide-react";
import {
  api,
  type ApiRoute,
  type Endpoint,
  type EndpointListResponse,
  type JavascriptResponse,
  type JsFile,
} from "../lib/api";
import { useDebouncedValue, useResource, useScanSelector } from "../lib/hooks";
import { formatBytes, formatNumber, truncate } from "../lib/format";
import { httpStatusClass } from "../lib/theme-tokens";
import { Chip } from "../components/Badges";
import { DataTable, type Column } from "../components/DataTable";
import { EmptyState, ErrorBanner, InlineSpinner } from "../components/Feedback";
import { PageHeader, Panel } from "../components/LayoutParts";
import { ScanSelector } from "../components/ScanSelector";

const METHOD_FILTERS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

const PAGE_SIZE = 50;

function methodTone(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "border-sky-400/40 bg-sky-400/10 text-sky-400";
    case "POST":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-400";
    case "PUT":
    case "PATCH":
      return "border-amber-400/40 bg-amber-400/10 text-amber-400";
    case "DELETE":
      return "border-red-500/40 bg-red-500/10 text-red-500";
    default:
      return "border-line bg-panel-alt text-ink-muted";
  }
}

function kindTone(kind: string): "accent" | "warn" | "ok" | "neutral" {
  switch (kind.toLowerCase()) {
    case "graphql":
      return "accent";
    case "websocket":
      return "warn";
    case "rest":
      return "ok";
    default:
      return "neutral";
  }
}

export default function EndpointsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selector = useScanSelector(searchParams.get("scan"));
  const scanId = selector.scanId;

  const [search, setSearch] = useState("");
  const [method, setMethod] = useState("");
  const [page, setPage] = useState(0);
  const debouncedSearch = useDebouncedValue(search, 350);

  const endpointFetcher = useCallback(
    (signal: AbortSignal) => {
      if (!scanId) return Promise.resolve<EndpointListResponse | null>(null);
      return api.scanEndpoints(
        scanId,
        {
          search: debouncedSearch || undefined,
          method: method || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        },
        signal,
      );
    },
    [scanId, debouncedSearch, method, page],
  );

  const jsFetcher = useCallback(
    (signal: AbortSignal) => {
      if (!scanId) return Promise.resolve<JavascriptResponse | null>(null);
      return api.scanJavascript(scanId, signal);
    },
    [scanId],
  );

  const endpoints = useResource<EndpointListResponse | null>(endpointFetcher, [scanId, debouncedSearch, method, page], {
    enabled: Boolean(scanId),
  });
  const javascript = useResource<JavascriptResponse | null>(jsFetcher, [scanId], { enabled: Boolean(scanId) });

  const onScanChange = (nextScanId: string) => {
    selector.setScanId(nextScanId);
    setPage(0);
    const next = new URLSearchParams(searchParams);
    next.set("scan", nextScanId);
    setSearchParams(next, { replace: true });
  };

  const rows = endpoints.data?.items ?? [];
  const total = endpoints.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const paramSummary = useMemo(() => {
    const names = new Set<string>();
    for (const endpoint of rows) {
      for (const param of endpoint.params ?? []) {
        if (typeof param === "string") names.add(param);
        else if (param?.name) names.add(param.name);
      }
    }
    return names.size;
  }, [rows]);

  const columns: Column<Endpoint>[] = [
    {
      key: "url",
      header: "URL",
      render: (endpoint) => (
        <div className="min-w-0">
          <a
            href={endpoint.url}
            target="_blank"
            rel="noreferrer noopener"
            className="group inline-flex max-w-[560px] items-center gap-1 font-mono text-xs text-ink hover:text-accent"
            title={endpoint.url}
          >
            <span className="truncate">{endpoint.url}</span>
            <ExternalLink size={9} className="shrink-0 opacity-0 group-hover:opacity-70" aria-hidden="true" />
          </a>
          {endpoint.path && endpoint.path !== "/" && (
            <p className="truncate font-mono text-2xs text-ink-faint">{endpoint.path}</p>
          )}
        </div>
      ),
      sortValue: (endpoint) => endpoint.url,
    },
    {
      key: "method",
      header: "Method",
      render: (endpoint) => (
        <span
          className={clsx(
            "inline-flex rounded border px-1.5 py-0.5 font-mono text-2xs font-semibold",
            methodTone(endpoint.method),
          )}
        >
          {endpoint.method}
        </span>
      ),
      sortValue: (endpoint) => endpoint.method,
      width: "w-20",
    },
    {
      key: "status",
      header: "Status",
      render: (endpoint) => (
        <span className={clsx("font-mono text-xs tabular-nums", httpStatusClass(endpoint.status_code))}>
          {endpoint.status_code ?? "\u2014"}
        </span>
      ),
      sortValue: (endpoint) => endpoint.status_code ?? 0,
      align: "right",
      width: "w-16",
    },
    {
      key: "content_type",
      header: "Content type",
      render: (endpoint) => (
        <span className="truncate font-mono text-2xs text-ink-muted" title={endpoint.content_type ?? undefined}>
          {truncate(endpoint.content_type ?? "\u2014", 28)}
        </span>
      ),
      sortValue: (endpoint) => endpoint.content_type ?? "",
      width: "w-40",
    },
    {
      key: "params",
      header: "Parameters",
      render: (endpoint) => {
        const params = endpoint.params ?? [];
        if (params.length === 0) return <span className="text-2xs text-ink-faint">\u2014</span>;
        return (
          <div className="flex max-w-[220px] flex-wrap gap-1">
            {params.slice(0, 3).map((param, index) => {
              const label = typeof param === "string" ? param : param.name ?? `param${index}`;
              return (
                <Chip key={`${label}-${index}`} title={typeof param === "string" ? param : param.location}>
                  {label}
                </Chip>
              );
            })}
            {params.length > 3 && <Chip>+{params.length - 3}</Chip>}
          </div>
        );
      },
      sortValue: (endpoint) => endpoint.params?.length ?? 0,
      width: "w-48",
    },
    {
      key: "source",
      header: "Source",
      render: (endpoint) => <span className="font-mono text-2xs text-ink-faint">{endpoint.source || "\u2014"}</span>,
      sortValue: (endpoint) => endpoint.source,
      width: "w-28",
    },
    {
      key: "auth",
      header: "Auth",
      render: (endpoint) =>
        endpoint.requires_auth ? (
          <span className="inline-flex items-center gap-1 text-2xs text-amber-400" title="Requires authentication">
            <Lock size={10} aria-hidden="true" />
            required
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-2xs text-ink-faint" title="No authentication required">
            <Unlock size={10} aria-hidden="true" />
            open
          </span>
        ),
      sortValue: (endpoint) => (endpoint.requires_auth ? 0 : 1),
      width: "w-24",
    },
  ];

  return (
    <>
      <PageHeader
        title="Endpoints"
        description="Every URL discovered by crawling, sitemap parsing and JavaScript analysis, plus the API surface extracted from bundles."
        actions={
          <ScanSelector
            scans={selector.scans}
            scanId={scanId}
            onChange={onScanChange}
            loading={selector.loading}
            error={selector.error}
          />
        }
      />

      {!scanId && !selector.loading ? (
        <Panel>
          <EmptyState
            title="No scan selected"
            description="Endpoints are collected per scan. Start a scan or pick one from the selector."
            icon={<ListTree size={20} />}
            action={
              <Link to="/scan/new" className="btn-primary">
                Start a scan
              </Link>
            }
          />
        </Panel>
      ) : (
        <>
          {endpoints.error && (
            <ErrorBanner message={endpoints.error} onRetry={endpoints.reload} className="mb-3" />
          )}

          <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <MiniStat label="Endpoints" value={formatNumber(total)} />
            <MiniStat label="On this page" value={formatNumber(rows.length)} />
            <MiniStat label="Distinct params" value={formatNumber(paramSummary)} />
            <MiniStat
              label="API routes"
              value={formatNumber(javascript.data?.api_routes?.length ?? 0)}
              hint="from JavaScript"
            />
          </div>

          <Panel
            title="Discovered endpoints"
            subtitle="Server-side search, filter and pagination"
            actions={
              <div className="flex flex-wrap items-center gap-1.5">
                <div className="relative">
                  <input
                    type="search"
                    value={search}
                    onChange={(event) => {
                      setSearch(event.target.value);
                      setPage(0);
                    }}
                    placeholder="Search URL or path"
                    aria-label="Search endpoints"
                    className="input-sm w-52 pl-2"
                  />
                </div>
                <label htmlFor="method-filter" className="sr-only">
                  Filter by method
                </label>
                <select
                  id="method-filter"
                  value={method}
                  onChange={(event) => {
                    setMethod(event.target.value);
                    setPage(0);
                  }}
                  className="input-sm font-mono"
                >
                  {METHOD_FILTERS.map((value) => (
                    <option key={value || "all"} value={value}>
                      {value || "All methods"}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn-ghost px-1.5 py-1"
                  onClick={() => {
                    endpoints.reload();
                    javascript.reload();
                  }}
                  aria-label="Reload endpoints"
                >
                  {endpoints.loading || javascript.loading ? (
                    <InlineSpinner />
                  ) : (
                    <span className="text-2xs">Reload</span>
                  )}
                </button>
              </div>
            }
          >
            <DataTable
              columns={columns}
              rows={rows}
              rowKey={(endpoint) => endpoint.id}
              loading={endpoints.loading}
              initialSort={{ key: "url", direction: "asc" }}
              emptyTitle="No endpoints match"
              emptyDescription={
                search || method
                  ? "Adjust the search text or method filter."
                  : "Phase 2 records endpoints as it crawls. Check the phase message for crawl limits."
              }
              dense
            />

            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-2xs text-ink-faint">
              <span className="font-mono tabular-nums">
                {total === 0 ? "0" : `${page * PAGE_SIZE + 1}\u2013${Math.min(total, (page + 1) * PAGE_SIZE)}`} of{" "}
                {formatNumber(total)}
              </span>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  className="btn-secondary px-2 py-1"
                  onClick={() => setPage((current) => Math.max(0, current - 1))}
                  disabled={page === 0 || endpoints.loading}
                >
                  Previous
                </button>
                <span className="font-mono tabular-nums">
                  {page + 1} / {totalPages}
                </span>
                <button
                  type="button"
                  className="btn-secondary px-2 py-1"
                  onClick={() => setPage((current) => Math.min(totalPages - 1, current + 1))}
                  disabled={page >= totalPages - 1 || endpoints.loading}
                >
                  Next
                </button>
              </div>
            </div>
          </Panel>

          <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-2">
            <Panel
              title="JavaScript files"
              subtitle="Bundles analysed by phase 3"
              actions={<Chip>{formatNumber(javascript.data?.items?.length ?? 0)}</Chip>}
            >
              {javascript.error && (
                <ErrorBanner message={javascript.error} onRetry={javascript.reload} className="mb-2" compact />
              )}
              <JsTable files={javascript.data?.items ?? []} loading={javascript.initialLoading} />
            </Panel>

            <Panel
              title="API routes"
              subtitle="Routes extracted from bundles and config"
              actions={<Chip>{formatNumber(javascript.data?.api_routes?.length ?? 0)}</Chip>}
            >
              {javascript.error && (
                <ErrorBanner message={javascript.error} onRetry={javascript.reload} className="mb-2" compact />
              )}
              <ApiRouteTable routes={javascript.data?.api_routes ?? []} loading={javascript.initialLoading} />
            </Panel>
          </div>
        </>
      )}
    </>
  );
}

function MiniStat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="panel px-3 py-2">
      <p className="text-2xs uppercase tracking-wider text-ink-faint">{label}</p>
      <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-ink">{value}</p>
      {hint && <p className="text-2xs text-ink-faint">{hint}</p>}
    </div>
  );
}

function JsTable({ files, loading }: { files: JsFile[]; loading: boolean }) {
  const columns: Column<JsFile>[] = [
    {
      key: "url",
      header: "File",
      render: (file) => (
        <a
          href={file.url}
          target="_blank"
          rel="noreferrer noopener"
          className="inline-flex max-w-[380px] items-center gap-1 font-mono text-2xs text-ink hover:text-accent"
          title={file.url}
        >
          <FileCode2 size={11} className="shrink-0 text-ink-faint" aria-hidden="true" />
          <span className="truncate">{file.url}</span>
        </a>
      ),
      sortValue: (file) => file.url,
    },
    {
      key: "size",
      header: "Size",
      render: (file) => <span className="font-mono text-2xs text-ink-muted">{formatBytes(file.size)}</span>,
      sortValue: (file) => file.size ?? 0,
      align: "right",
      width: "w-20",
    },
    {
      key: "source",
      header: "Source",
      render: (file) => <span className="font-mono text-2xs text-ink-faint">{file.source || "\u2014"}</span>,
      sortValue: (file) => file.source,
      width: "w-24",
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={files}
      rowKey={(file) => file.id}
      loading={loading}
      pageSize={10}
      searchable
      searchPlaceholder="Filter JS files"
      searchFields={(file) => [file.url, file.source]}
      emptyTitle="No JavaScript files"
      emptyDescription="Enable JavaScript analysis or confirm the target ships no script bundles."
      dense
    />
  );
}

function ApiRouteTable({ routes, loading }: { routes: ApiRoute[]; loading: boolean }) {
  const columns: Column<ApiRoute>[] = [
    {
      key: "method",
      header: "Method",
      render: (route) => (
        <span
          className={clsx("inline-flex rounded border px-1.5 py-0.5 font-mono text-2xs font-semibold", methodTone(route.method))}
        >
          {route.method}
        </span>
      ),
      sortValue: (route) => route.method,
      width: "w-20",
    },
    {
      key: "url",
      header: "Route",
      render: (route) => (
        <span className="block max-w-[320px] truncate font-mono text-2xs text-ink" title={route.url}>
          {route.url}
        </span>
      ),
      sortValue: (route) => route.url,
    },
    {
      key: "kind",
      header: "Kind",
      render: (route) => (
        <Chip tone={kindTone(route.kind)}>
          {route.kind === "websocket" ? <Webhook size={9} aria-hidden="true" /> : <Braces size={9} aria-hidden="true" />}
          {route.kind}
        </Chip>
      ),
      sortValue: (route) => route.kind,
      width: "w-28",
    },
    {
      key: "source",
      header: "Source",
      render: (route) => <span className="font-mono text-2xs text-ink-faint">{route.source || "\u2014"}</span>,
      sortValue: (route) => route.source,
      width: "w-24",
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={routes}
      rowKey={(route) => route.id}
      loading={loading}
      pageSize={10}
      searchable
      searchPlaceholder="Filter API routes"
      searchFields={(route) => [route.url, route.method, route.kind, route.source]}
      emptyTitle="No API routes"
      emptyDescription="Routes are extracted from JavaScript bundles, OpenAPI documents and common API paths."
      dense
    />
  );
}
