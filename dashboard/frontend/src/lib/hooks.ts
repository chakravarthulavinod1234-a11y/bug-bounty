/**
 * Small, dependency-free React hooks shared by every page:
 * resource fetching with abort + reload, debounce, persisted theme, scan selection.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, type Scan } from "./api";

export interface AsyncResource<T> {
  data: T | null;
  error: string | null;
  /** HTTP status of the last failure, when known. */
  errorStatus: number | null;
  loading: boolean;
  /** True only for the very first load (skeletons), false for refetches. */
  initialLoading: boolean;
  reload: () => void;
  setData: (next: T | null) => void;
}

/**
 * Fetch a resource with cancellation and a manual reload. `fetcher` must be a
 * stable reference (module function or useCallback) to avoid fetch loops.
 */
export function useResource<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  deps: readonly unknown[],
  options?: { enabled?: boolean; pollMs?: number },
): AsyncResource<T> {
  const enabled = options?.enabled ?? true;
  const pollMs = options?.pollMs ?? 0;

  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [loading, setLoading] = useState<boolean>(enabled);
  const [hasLoaded, setHasLoaded] = useState(false);
  const [nonce, setNonce] = useState(0);

  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return undefined;
    }
    const controller = new AbortController();
    let cancelled = false;
    setLoading(true);

    fetcherRef
      .current(controller.signal)
      .then((result) => {
        if (cancelled || controller.signal.aborted) return;
        setData(result);
        setError(null);
        setErrorStatus(null);
      })
      .catch((caught: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        if (caught instanceof DOMException && caught.name === "AbortError") return;
        setError(caught instanceof Error ? caught.message : "Request failed");
        setErrorStatus(caught instanceof ApiError ? caught.status : null);
      })
      .finally(() => {
        if (cancelled || controller.signal.aborted) return;
        setLoading(false);
        setHasLoaded(true);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, nonce, ...deps]);

  useEffect(() => {
    if (!enabled || pollMs <= 0) return undefined;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      setNonce((value) => value + 1);
    }, pollMs);
    return () => window.clearInterval(timer);
  }, [enabled, pollMs]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);

  return {
    data,
    error,
    errorStatus,
    loading,
    initialLoading: loading && !hasLoaded,
    reload,
    setData,
  };
}

/** Debounce a rapidly changing value (search boxes). */
export function useDebouncedValue<T>(value: T, delayMs = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}

export type ThemeName = "dark" | "light";

const THEME_KEY = "nexus-theme";

function readStoredTheme(): ThemeName {
  if (typeof window === "undefined") return "dark";
  try {
    const stored = window.localStorage.getItem(THEME_KEY);
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    /* localStorage may be unavailable in private mode */
  }
  return "dark";
}

export function useTheme(): { theme: ThemeName; setTheme: (next: ThemeName) => void; toggle: () => void } {
  const [theme, setThemeState] = useState<ThemeName>(readStoredTheme);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle("dark", theme === "dark");
    root.dataset.theme = theme;
    root.style.colorScheme = theme;
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  const setTheme = useCallback((next: ThemeName) => setThemeState(next), []);
  const toggle = useCallback(() => setThemeState((current) => (current === "dark" ? "light" : "dark")), []);

  return { theme, setTheme, toggle };
}

/** Persisted "last viewed scan" so the scan-scoped pages open on something useful. */
const SELECTED_SCAN_KEY = "nexus-selected-scan";

export function useSelectedScanId(): [string | null, (scanId: string | null) => void] {
  const [scanId, setScanIdState] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    try {
      return window.localStorage.getItem(SELECTED_SCAN_KEY);
    } catch {
      return null;
    }
  });

  const setScanId = useCallback((next: string | null) => {
    setScanIdState(next);
    try {
      if (next) window.localStorage.setItem(SELECTED_SCAN_KEY, next);
      else window.localStorage.removeItem(SELECTED_SCAN_KEY);
    } catch {
      /* ignore */
    }
  }, []);

  return [scanId, setScanId];
}

export interface ScanSelectorState {
  scans: Scan[];
  total: number;
  scanId: string | null;
  setScanId: (scanId: string | null) => void;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

/** Load the newest scans and resolve a sensible default selection. */
export function useScanSelector(preferredScanId?: string | null): ScanSelectorState {
  const [storedScanId, setStoredScanId] = useSelectedScanId();

  const fetcher = useCallback(
    (signal: AbortSignal) => api.listScans({ limit: 100, offset: 0 }, signal),
    [],
  );
  const resource = useResource(fetcher, []);

  // Discovery never calls listScans on its own; wrap the shared fetcher once.
  const scans = useMemo(() => resource.data?.items ?? [], [resource.data]);
  const explicit = preferredScanId ?? storedScanId;

  const resolved = useMemo(() => {
    if (explicit && scans.some((scan) => scan.id === explicit)) return explicit;
    const running = scans.find((scan) => scan.status === "running");
    if (running) return running.id;
    return scans[0]?.id ?? null;
  }, [explicit, scans]);

  const setScanId = useCallback(
    (next: string | null) => {
      setStoredScanId(next);
    },
    [setStoredScanId],
  );

  return {
    scans,
    total: resource.data?.total ?? 0,
    scanId: resolved,
    setScanId,
    loading: resource.initialLoading,
    error: resource.error,
    reload: resource.reload,
  };
}

/** Convenience: run an async mutation with pending/error state. */
export function useMutation<TArgs extends unknown[], TResult>(
  action: (...args: TArgs) => Promise<TResult>,
): {
  run: (...args: TArgs) => Promise<TResult | null>;
  pending: boolean;
  error: string | null;
  reset: () => void;
} {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const run = useCallback(
    async (...args: TArgs): Promise<TResult | null> => {
      setPending(true);
      setError(null);
      try {
        const result = await action(...args);
        return result;
      } catch (caught: unknown) {
        const message = caught instanceof Error ? caught.message : "Request failed";
        if (mountedRef.current) setError(message);
        return null;
      } finally {
        if (mountedRef.current) setPending(false);
      }
    },
    [action],
  );

  const reset = useCallback(() => setError(null), []);

  return { run, pending, error, reset };
}

/** Poll while a predicate holds, used by the live scan fallback path. */
export function useInterval(callback: () => void, delayMs: number | null): void {
  const savedRef = useRef(callback);
  savedRef.current = callback;

  useEffect(() => {
    if (delayMs === null) return undefined;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      savedRef.current();
    }, delayMs);
    return () => window.clearInterval(timer);
  }, [delayMs]);
}
