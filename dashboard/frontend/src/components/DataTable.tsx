import clsx from "clsx";
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, ChevronsUpDown, Search } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { EmptyState } from "./Feedback";

export interface Column<T> {
  /** Stable key used for sorting + React keys. */
  key: string;
  header: string;
  /** Cell renderer. */
  render: (row: T) => ReactNode;
  /** Provide a sortable accessor; omit for non-sortable columns. */
  sortValue?: (row: T) => string | number | null | undefined;
  align?: "left" | "right" | "center";
  className?: string;
  headerClassName?: string;
  /** Tailwind width hint, e.g. "w-24". */
  width?: string;
}

export type SortDirection = "asc" | "desc";

export interface DataTableProps<T> {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  loading?: boolean;
  /** Enables the built-in search box (over `searchFields`). */
  searchable?: boolean;
  searchPlaceholder?: string;
  searchFields?: (row: T) => (string | null | undefined)[];
  /** Enables client-side pagination. */
  pageSize?: number;
  initialSort?: { key: string; direction: SortDirection };
  emptyTitle?: string;
  emptyDescription?: string;
  onRowClick?: (row: T) => void;
  /** Extra controls rendered in the toolbar (right side). */
  toolbar?: ReactNode;
  /** Render a custom empty state instead of the default. */
  emptyState?: ReactNode;
  dense?: boolean;
  className?: string;
  /** Show row numbers. */
  numbered?: boolean;
}

function compare(a: string | number | null | undefined, b: string | number | null | undefined): number {
  const aEmpty = a === null || a === undefined || a === "";
  const bEmpty = b === null || b === undefined || b === "";
  if (aEmpty && bEmpty) return 0;
  if (aEmpty) return 1;
  if (bEmpty) return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  loading = false,
  searchable = false,
  searchPlaceholder = "Search",
  searchFields,
  pageSize,
  initialSort,
  emptyTitle = "Nothing to show",
  emptyDescription = "No records matched the current scan or filters.",
  onRowClick,
  toolbar,
  emptyState,
  dense = false,
  className,
  numbered = false,
}: DataTableProps<T>) {
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<string | null>(initialSort?.key ?? null);
  const [direction, setDirection] = useState<SortDirection>(initialSort?.direction ?? "asc");
  const [page, setPage] = useState(0);

  const filtered = useMemo(() => {
    if (!searchable || !query.trim() || !searchFields) return rows;
    const needle = query.trim().toLowerCase();
    return rows.filter((row) =>
      searchFields(row).some((field) => (field ?? "").toLowerCase().includes(needle)),
    );
  }, [rows, query, searchable, searchFields]);

  const sorted = useMemo(() => {
    if (!sortKey) return filtered;
    const column = columns.find((candidate) => candidate.key === sortKey);
    if (!column?.sortValue) return filtered;
    const accessor = column.sortValue;
    const next = [...filtered].sort((left, right) => compare(accessor(left), accessor(right)));
    return direction === "asc" ? next : next.reverse();
  }, [filtered, sortKey, direction, columns]);

  const totalPages = pageSize ? Math.max(1, Math.ceil(sorted.length / pageSize)) : 1;
  const safePage = Math.min(page, totalPages - 1);
  const visible = pageSize ? sorted.slice(safePage * pageSize, safePage * pageSize + pageSize) : sorted;

  const handleSort = (column: Column<T>) => {
    if (!column.sortValue) return;
    if (sortKey === column.key) {
      setDirection((current) => (current === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(column.key);
      setDirection("asc");
    }
    setPage(0);
  };

  const showToolbar = searchable || toolbar;

  return (
    <div className={clsx("w-full", className)}>
      {showToolbar && (
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          {searchable ? (
            <div className="relative w-full max-w-xs">
              <Search
                size={13}
                className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-faint"
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setPage(0);
                }}
                placeholder={searchPlaceholder}
                aria-label={searchPlaceholder}
                className="input-sm pl-7"
              />
            </div>
          ) : (
            <div />
          )}
          {toolbar && <div className="flex flex-wrap items-center gap-1.5">{toolbar}</div>}
        </div>
      )}

      <div className="overflow-x-auto rounded-md border border-line">
        <table className="table-shell">
          <thead>
            <tr>
              {numbered && <th className="table-head-cell w-10 text-right">#</th>}
              {columns.map((column) => {
                const active = sortKey === column.key;
                return (
                  <th
                    key={column.key}
                    scope="col"
                    className={clsx(
                      "table-head-cell",
                      column.width,
                      column.headerClassName,
                      column.align === "right" && "text-right",
                      column.align === "center" && "text-center",
                    )}
                    aria-sort={
                      active ? (direction === "asc" ? "ascending" : "descending") : column.sortValue ? "none" : undefined
                    }
                  >
                    {column.sortValue ? (
                      <button
                        type="button"
                        onClick={() => handleSort(column)}
                        className={clsx(
                          "inline-flex items-center gap-1 rounded transition-colors hover:text-ink",
                          active && "text-ink",
                          column.align === "right" && "flex-row-reverse",
                        )}
                      >
                        {column.header}
                        {active ? (
                          direction === "asc" ? (
                            <ArrowUp size={11} aria-hidden="true" />
                          ) : (
                            <ArrowDown size={11} aria-hidden="true" />
                          )
                        ) : (
                          <ChevronsUpDown size={11} className="opacity-45" aria-hidden="true" />
                        )}
                      </button>
                    ) : (
                      column.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {loading && visible.length === 0 ? (
              Array.from({ length: Math.min(pageSize ?? 5, 6) }).map((_, index) => (
                <tr key={`skeleton-${index}`}>
                  {numbered && <td className="table-cell" />}
                  {columns.map((column) => (
                    <td key={column.key} className="table-cell">
                      <div className="skeleton h-3.5 w-full max-w-[160px]" />
                    </td>
                  ))}
                </tr>
              ))
            ) : visible.length === 0 ? (
              <tr>
                <td className="table-cell border-b-0 p-0" colSpan={columns.length + (numbered ? 1 : 0)}>
                  {emptyState ?? (
                    <EmptyState title={emptyTitle} description={emptyDescription} compact icon={null} />
                  )}
                </td>
              </tr>
            ) : (
              visible.map((row, index) => (
                <tr
                  key={rowKey(row)}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  className={clsx(
                    "transition-colors",
                    onRowClick && "cursor-pointer hover:bg-panel-alt/70",
                    "focus-within:bg-panel-alt/60",
                  )}
                >
                  {numbered && (
                    <td className="table-cell text-right font-mono text-2xs text-ink-faint">
                      {pageSize ? safePage * pageSize + index + 1 : index + 1}
                    </td>
                  )}
                  {columns.map((column) => (
                    <td
                      key={column.key}
                      className={clsx(
                        "table-cell",
                        dense ? "py-1.5" : "py-2",
                        column.align === "right" && "text-right",
                        column.align === "center" && "text-center",
                        column.className,
                      )}
                    >
                      {column.render(row)}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-2xs text-ink-faint">
        <span className="font-mono tabular-nums">
          {sorted.length === 0 ? "0" : `${safePage * (pageSize ?? 0) + 1}\u2013${Math.min(sorted.length, (safePage + 1) * (pageSize ?? sorted.length))}`}
          {" of "}
          {sorted.length}
          {searchable && query.trim() && rows.length !== sorted.length ? ` (filtered from ${rows.length})` : ""}
        </span>
        {pageSize && totalPages > 1 && (
          <div className="flex items-center gap-1">
            <button
              type="button"
              className="btn-ghost px-1.5 py-1"
              onClick={() => setPage((current) => Math.max(0, current - 1))}
              disabled={safePage === 0}
              aria-label="Previous page"
            >
              <ChevronLeft size={13} aria-hidden="true" />
            </button>
            <span className="font-mono tabular-nums">
              {safePage + 1} / {totalPages}
            </span>
            <button
              type="button"
              className="btn-ghost px-1.5 py-1"
              onClick={() => setPage((current) => Math.min(totalPages - 1, current + 1))}
              disabled={safePage >= totalPages - 1}
              aria-label="Next page"
            >
              <ChevronRight size={13} aria-hidden="true" />
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
