import { useCallback, useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Boxes, Cloud, ExternalLink, Globe2, Network, Server, Tag } from "lucide-react";
import clsx from "clsx";
import {
  api,
  type Asset,
  type DnsRecord,
  type Host,
  type ScanAssetsResponse,
  type Subdomain,
  type Technology,
} from "../lib/api";
import { useResource, useScanSelector } from "../lib/hooks";
import { formatNumber, formatPercent } from "../lib/format";
import { assetKindLabel, httpStatusClass } from "../lib/theme-tokens";
import { Chip } from "../components/Badges";
import { DataTable, type Column } from "../components/DataTable";
import { EmptyState, ErrorBanner } from "../components/Feedback";
import { PageHeader, Panel } from "../components/LayoutParts";
import { ScanSelector } from "../components/ScanSelector";

type TabKey = "hosts" | "subdomains" | "dns" | "technologies" | "services" | "cloud";

const TABS: { key: TabKey; label: string; icon: React.ReactNode }[] = [
  { key: "hosts", label: "Hosts", icon: <Server size={12} /> },
  { key: "subdomains", label: "Subdomains", icon: <Globe2 size={12} /> },
  { key: "dns", label: "IP / DNS", icon: <Network size={12} /> },
  { key: "technologies", label: "Technologies", icon: <Tag size={12} /> },
  { key: "services", label: "Services", icon: <Boxes size={12} /> },
  { key: "cloud", label: "Cloud references", icon: <Cloud size={12} /> },
];

const SERVICE_KINDS = new Set([
  "service",
  "api",
  "graphql",
  "admin_panel",
  "staging",
  "documentation",
  "cdn",
  "object_storage",
  "upload_service",
  "monitoring",
  "debug_interface",
  "integration",
]);

const CLOUD_KINDS = new Set(["cloud_reference", "storage_bucket", "object_storage"]);

export default function AssetsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selector = useScanSelector(searchParams.get("scan"));
  const activeTab = (searchParams.get("tab") as TabKey | null) ?? "hosts";

  const scanId = selector.scanId;

  const fetcher = useCallback(
    (signal: AbortSignal) => {
      if (!scanId) return Promise.resolve(null);
      return api.scanAssets(scanId, undefined, signal);
    },
    [scanId],
  );
  const { data, error, loading, initialLoading, reload } = useResource<ScanAssetsResponse | null>(
    fetcher,
    [scanId],
    { enabled: Boolean(scanId) },
  );

  const hosts = data?.hosts ?? [];
  const subdomains = data?.subdomains ?? [];
  const dns = data?.dns ?? [];
  const technologies = data?.technologies ?? [];
  const assets = data?.items ?? [];

  const services = useMemo(() => assets.filter((asset) => SERVICE_KINDS.has(asset.kind)), [assets]);
  const cloudRefs = useMemo(() => assets.filter((asset) => CLOUD_KINDS.has(asset.kind)), [assets]);

  const counts: Record<TabKey, number> = {
    hosts: hosts.length,
    subdomains: subdomains.length,
    dns: dns.length,
    technologies: technologies.length,
    services: services.length,
    cloud: cloudRefs.length,
  };

  const setTab = (tab: TabKey) => {
    const next = new URLSearchParams(searchParams);
    next.set("tab", tab);
    if (scanId) next.set("scan", scanId);
    setSearchParams(next, { replace: true });
  };

  const onScanChange = (nextScanId: string) => {
    selector.setScanId(nextScanId);
    const next = new URLSearchParams(searchParams);
    next.set("scan", nextScanId);
    setSearchParams(next, { replace: true });
  };

  return (
    <>
      <PageHeader
        title="Assets"
        description="Everything the discovery graph registered for the selected scan: hosts, DNS, technologies and cloud references."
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
            description="Run a scan first — assets are stored per scan."
            icon={<Globe2 size={20} />}
            action={
              <Link to="/scan/new" className="btn-primary">
                Start a scan
              </Link>
            }
          />
        </Panel>
      ) : (
        <>
          {error && <ErrorBanner message={error} onRetry={reload} className="mb-3" />}

          <div className="mb-3 flex flex-wrap gap-1.5" role="tablist" aria-label="Asset categories">
            {TABS.map((tab) => {
              const active = activeTab === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setTab(tab.key)}
                  className={clsx(
                    "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-2xs font-semibold transition-colors",
                    active
                      ? "border-accent/50 bg-accent/10 text-accent"
                      : "border-line bg-panel text-ink-muted hover:border-line-strong hover:text-ink",
                  )}
                >
                  <span aria-hidden="true">{tab.icon}</span>
                  {tab.label}
                  <span className="rounded bg-panel-alt px-1 font-mono tabular-nums text-ink-faint">
                    {formatNumber(counts[tab.key])}
                  </span>
                </button>
              );
            })}
          </div>

          <Panel
            title={TABS.find((tab) => tab.key === activeTab)?.label ?? "Assets"}
            subtitle={
              activeTab === "hosts"
                ? "Live hosts resolved during attack-surface enumeration"
                : activeTab === "subdomains"
                  ? "Subdomains discovered passively and actively"
                  : activeTab === "dns"
                    ? "DNS records collected for the target domain"
                    : activeTab === "technologies"
                      ? "Fingerprinted technologies per host"
                      : activeTab === "services"
                        ? "Non-host services, APIs, panels and integrations"
                        : "Cloud storage and provider references"
            }
            actions={<Chip>{formatNumber(counts[activeTab])} records</Chip>}
            bodyClassName={activeTab === "dns" || activeTab === "cloud" ? "p-0" : undefined}
          >
            {initialLoading ? (
              <div className="space-y-2">
                {Array.from({ length: 6 }).map((_, index) => (
                  <div key={index} className="skeleton h-8 w-full" />
                ))}
              </div>
            ) : (
              <>
                {activeTab === "hosts" && <HostsTable hosts={hosts} loading={loading} />}
                {activeTab === "subdomains" && <SubdomainTable subdomains={subdomains} loading={loading} />}
                {activeTab === "dns" && <DnsTable records={dns} loading={loading} />}
                {activeTab === "technologies" && <TechnologyTable technologies={technologies} loading={loading} />}
                {activeTab === "services" && <AssetTable assets={services} loading={loading} kindLabel="Service" />}
                {activeTab === "cloud" && <AssetTable assets={cloudRefs} loading={loading} kindLabel="Reference" />}
              </>
            )}
          </Panel>
        </>
      )}
    </>
  );
}

function ScopeBadge({ inScope }: { inScope: boolean }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center rounded border px-1.5 py-0.5 text-2xs font-semibold",
        inScope
          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
          : "border-zinc-500/40 bg-zinc-500/10 text-zinc-400",
      )}
    >
      {inScope ? "in scope" : "out of scope"}
    </span>
  );
}

function HostsTable({ hosts, loading }: { hosts: Host[]; loading: boolean }) {
  const columns: Column<Host>[] = [
    {
      key: "hostname",
      header: "Hostname",
      render: (host) => (
        <div className="min-w-0">
          <p className="truncate font-mono text-xs text-ink" title={host.hostname}>
            {host.hostname}
          </p>
          {host.url && (
            <a
              href={host.url}
              target="_blank"
              rel="noreferrer noopener"
              className="link inline-flex items-center gap-0.5 truncate text-2xs"
            >
              <ExternalLink size={9} aria-hidden="true" />
              {host.scheme}://
            </a>
          )}
        </div>
      ),
      sortValue: (host) => host.hostname,
    },
    {
      key: "status",
      header: "Status",
      render: (host) => (
        <span className={clsx("font-mono text-xs tabular-nums", httpStatusClass(host.status_code))}>
          {host.status_code ?? "\u2014"}
        </span>
      ),
      sortValue: (host) => host.status_code ?? 0,
      align: "right",
      width: "w-16",
    },
    {
      key: "ip",
      header: "IP",
      render: (host) => <span className="font-mono text-2xs text-ink-muted">{host.ip ?? "\u2014"}</span>,
      sortValue: (host) => host.ip ?? "",
      width: "w-32",
    },
    {
      key: "server",
      header: "Server",
      render: (host) => (
        <span className="truncate font-mono text-2xs text-ink-muted" title={host.server ?? undefined}>
          {host.server ?? "\u2014"}
        </span>
      ),
      sortValue: (host) => host.server ?? "",
    },
    {
      key: "title",
      header: "Title",
      render: (host) => (
        <span className="block max-w-[240px] truncate text-2xs text-ink-muted" title={host.title ?? undefined}>
          {host.title ?? "\u2014"}
        </span>
      ),
      sortValue: (host) => host.title ?? "",
    },
    {
      key: "tech",
      header: "Technologies",
      render: (host) =>
        host.technologies.length === 0 ? (
          <span className="text-2xs text-ink-faint">{"\u2014"}</span>
        ) : (
          <div className="flex flex-wrap gap-1">
            {host.technologies.slice(0, 4).map((tech) => (
              <Chip key={tech} title={tech}>
                {tech}
              </Chip>
            ))}
            {host.technologies.length > 4 && <Chip>+{host.technologies.length - 4}</Chip>}
          </div>
        ),
      sortValue: (host) => host.technologies.length,
    },
    {
      key: "scope",
      header: "Scope",
      render: (host) => <ScopeBadge inScope={host.in_scope} />,
      sortValue: (host) => (host.in_scope ? 0 : 1),
      width: "w-28",
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={hosts}
      rowKey={(host) => host.id}
      loading={loading}
      pageSize={20}
      searchable
      searchPlaceholder="Filter hosts"
      searchFields={(host) => [host.hostname, host.ip, host.title, host.server, ...host.technologies]}
      initialSort={{ key: "hostname", direction: "asc" }}
      emptyTitle="No hosts discovered"
      emptyDescription="Phase 1 registers a host only when it responds. Check the scan log for DNS failures or rate limiting."
      numbered
      dense
    />
  );
}

function SubdomainTable({ subdomains, loading }: { subdomains: Subdomain[]; loading: boolean }) {
  const columns: Column<Subdomain>[] = [
    {
      key: "name",
      header: "Subdomain",
      render: (sub) => <span className="font-mono text-xs text-ink">{sub.name}</span>,
      sortValue: (sub) => sub.name,
    },
    {
      key: "resolved",
      header: "Resolved",
      render: (sub) => (
        <span
          className={clsx(
            "inline-flex rounded border px-1.5 py-0.5 text-2xs font-semibold",
            sub.resolved
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
              : "border-amber-400/40 bg-amber-400/10 text-amber-400",
          )}
        >
          {sub.resolved ? "yes" : "no"}
        </span>
      ),
      sortValue: (sub) => (sub.resolved ? 0 : 1),
      width: "w-24",
    },
    {
      key: "ips",
      header: "IPs",
      render: (sub) =>
        sub.ips.length === 0 ? (
          <span className="text-2xs text-ink-faint">{"\u2014"}</span>
        ) : (
          <div className="flex flex-wrap gap-1">
            {sub.ips.slice(0, 3).map((ip) => (
              <Chip key={ip}>{ip}</Chip>
            ))}
            {sub.ips.length > 3 && <Chip>+{sub.ips.length - 3}</Chip>}
          </div>
        ),
      sortValue: (sub) => sub.ips.length,
    },
    {
      key: "source",
      header: "Source",
      render: (sub) => <span className="font-mono text-2xs text-ink-muted">{sub.source || "\u2014"}</span>,
      sortValue: (sub) => sub.source,
    },
    {
      key: "scope",
      header: "Scope",
      render: (sub) => <ScopeBadge inScope={sub.in_scope} />,
      sortValue: (sub) => (sub.in_scope ? 0 : 1),
      width: "w-28",
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={subdomains}
      rowKey={(sub) => sub.id}
      loading={loading}
      pageSize={25}
      searchable
      searchPlaceholder="Filter subdomains"
      searchFields={(sub) => [sub.name, sub.source, ...sub.ips]}
      initialSort={{ key: "name", direction: "asc" }}
      emptyTitle="No subdomains recorded"
      emptyDescription="Enable subdomain enumeration in the scan config, or confirm the target has no child records."
      numbered
      dense
    />
  );
}

function DnsTable({ records, loading }: { records: DnsRecord[]; loading: boolean }) {
  const columns: Column<DnsRecord>[] = [
    {
      key: "name",
      header: "Name",
      render: (record) => <span className="font-mono text-xs text-ink">{record.name}</span>,
      sortValue: (record) => record.name,
    },
    {
      key: "type",
      header: "Type",
      render: (record) => <Chip tone="accent">{record.type}</Chip>,
      sortValue: (record) => record.type,
      width: "w-20",
    },
    {
      key: "value",
      header: "Value",
      render: (record) => (
        <span className="block max-w-[520px] break-all font-mono text-2xs text-ink-muted">{record.value}</span>
      ),
      sortValue: (record) => record.value,
    },
    {
      key: "ttl",
      header: "TTL",
      render: (record) => (
        <span className="font-mono text-2xs tabular-nums text-ink-muted">{record.ttl ?? "\u2014"}</span>
      ),
      sortValue: (record) => record.ttl ?? 0,
      align: "right",
      width: "w-20",
    },
    {
      key: "source",
      header: "Source",
      render: (record) => <span className="font-mono text-2xs text-ink-faint">{record.source}</span>,
      sortValue: (record) => record.source,
      width: "w-28",
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={records}
      rowKey={(record) => `${record.type}-${record.name}-${record.value}`}
      loading={loading}
      pageSize={25}
      searchable
      searchPlaceholder="Filter DNS records"
      searchFields={(record) => [record.name, record.value, record.type, record.source]}
      emptyTitle="No DNS records"
      emptyDescription="DNS collection depends on resolver access from the scanner host."
      numbered
      dense
    />
  );
}

function TechnologyTable({ technologies, loading }: { technologies: Technology[]; loading: boolean }) {
  const columns: Column<Technology>[] = [
    {
      key: "name",
      header: "Technology",
      render: (tech) => (
        <div className="flex items-center gap-1.5">
          <span className="text-xs font-medium text-ink">{tech.name}</span>
          {tech.version && <Chip>{tech.version}</Chip>}
        </div>
      ),
      sortValue: (tech) => tech.name,
    },
    {
      key: "category",
      header: "Category",
      render: (tech) => <span className="text-2xs text-ink-muted">{tech.category}</span>,
      sortValue: (tech) => tech.category,
      width: "w-32",
    },
    {
      key: "hostname",
      header: "Host",
      render: (tech) => <span className="font-mono text-2xs text-ink-muted">{tech.hostname}</span>,
      sortValue: (tech) => tech.hostname,
    },
    {
      key: "confidence",
      header: "Confidence",
      render: (tech) => (
        <div className="flex items-center gap-1.5">
          <span className="h-1 w-14 overflow-hidden rounded-full bg-panel-alt">
            <span className="block h-full rounded-full bg-accent/80" style={{ width: `${tech.confidence * 100}%` }} />
          </span>
          <span className="font-mono text-2xs tabular-nums text-ink-muted">{formatPercent(tech.confidence * 100)}</span>
        </div>
      ),
      sortValue: (tech) => tech.confidence,
      width: "w-36",
    },
    {
      key: "source",
      header: "Source",
      render: (tech) => <span className="font-mono text-2xs text-ink-faint">{tech.source}</span>,
      sortValue: (tech) => tech.source,
      width: "w-28",
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={technologies}
      rowKey={(tech) => tech.id}
      loading={loading}
      pageSize={25}
      searchable
      searchPlaceholder="Filter technologies"
      searchFields={(tech) => [tech.name, tech.category, tech.hostname, tech.version]}
      emptyTitle="No technologies fingerprinted"
      emptyDescription="Fingerprinting runs during phase 1 from response headers, cookies and body signatures."
      numbered
      dense
    />
  );
}

function AssetTable({
  assets,
  loading,
  kindLabel,
}: {
  assets: Asset[];
  loading: boolean;
  kindLabel: string;
}) {
  const columns: Column<Asset>[] = [
    {
      key: "kind",
      header: "Kind",
      render: (asset) => <Chip tone="accent">{assetKindLabel(asset.kind)}</Chip>,
      sortValue: (asset) => asset.kind,
      width: "w-36",
    },
    {
      key: "value",
      header: "Value",
      render: (asset) => (
        <div className="min-w-0">
          <p className="max-w-[520px] break-all font-mono text-xs text-ink" title={asset.value}>
            {asset.value}
          </p>
          {asset.url && asset.url !== asset.value && (
            <a
              href={asset.url}
              target="_blank"
              rel="noreferrer noopener"
              className="link inline-flex items-center gap-0.5 text-2xs"
            >
              <ExternalLink size={9} aria-hidden="true" />
              open
            </a>
          )}
        </div>
      ),
      sortValue: (asset) => asset.value,
    },
    {
      key: "source",
      header: "Source",
      render: (asset) => <span className="font-mono text-2xs text-ink-muted">{asset.source || "\u2014"}</span>,
      sortValue: (asset) => asset.source,
      width: "w-32",
    },
    {
      key: "meta",
      header: "Metadata",
      render: (asset) => {
        const entries = Object.entries(asset.meta ?? {}).filter(
          ([, value]) => value !== null && value !== undefined && typeof value !== "object",
        );
        if (entries.length === 0) return <span className="text-2xs text-ink-faint">{"\u2014"}</span>;
        return (
          <div className="flex flex-wrap gap-1">
            {entries.slice(0, 3).map(([key, value]) => (
              <Chip key={key} title={`${key}: ${String(value)}`}>
                {key}={String(value).slice(0, 24)}
              </Chip>
            ))}
          </div>
        );
      },
      sortValue: (asset) => Object.keys(asset.meta ?? {}).length,
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={assets}
      rowKey={(asset) => asset.id}
      loading={loading}
      pageSize={25}
      searchable
      searchPlaceholder={`Filter ${kindLabel.toLowerCase()} entries`}
      searchFields={(asset) => [asset.kind, asset.value, asset.source, asset.url]}
      initialSort={{ key: "value", direction: "asc" }}
      emptyTitle={`No ${kindLabel.toLowerCase()} entries`}
      emptyDescription="These references are registered by phases 1, 3 and 9 when they detect matching surfaces."
      numbered
      dense
    />
  );
}
