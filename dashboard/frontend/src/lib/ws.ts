/**
 * WebSocket transport for live scan progress.
 *
 * The server (see CONTRACTS.md §6 and backend/core/orchestrator.py) publishes
 * `{"event": "<name>", "scan_id": "...", ...}` frames plus a `connected` frame on
 * connect and a `snapshot` frame for scans that are not currently running.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { API_BASE, apiUrl } from "./api";

export type ScanEventName =
  | "connected"
  | "snapshot"
  | "scan_started"
  | "scan_queued"
  | "phase_started"
  | "phase_finished"
  | "phase_log"
  | "assets_update"
  | "scan_finished"
  | "scan_cancelled"
  | "scan_cancelling"
  | string;

export interface ScanEvent {
  event: ScanEventName;
  scan_id?: string;
  ts?: number;
  [key: string]: unknown;
}

export type SocketState = "connecting" | "open" | "closed";

export interface UseScanSocketResult {
  state: SocketState;
  /** Number of consecutive failed connection attempts (0 while healthy). */
  attempts: number;
  /** True while the browser believes it is connected. */
  connected: boolean;
  lastEventAt: number | null;
  send: (payload: unknown) => void;
}

export function resolveWsUrl(scanId: string): string {
  const base = API_BASE.replace(/\/$/, "");
  if (base) {
    const wsBase = base.replace(/^http/i, "ws");
    return `${wsBase}/ws/scans/${encodeURIComponent(scanId)}`;
  }
  if (typeof window === "undefined") return `/ws/scans/${encodeURIComponent(scanId)}`;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/ws/scans/${encodeURIComponent(scanId)}`;
}

const BASE_DELAY_MS = 700;
const MAX_DELAY_MS = 15_000;

export function backoffDelay(attempt: number): number {
  const exponential = BASE_DELAY_MS * 2 ** Math.max(0, attempt - 1);
  const capped = Math.min(exponential, MAX_DELAY_MS);
  // ±20% jitter so multiple tabs do not reconnect in lockstep.
  const jitter = capped * 0.2 * Math.random();
  return Math.round(capped - capped * 0.1 + jitter);
}

/**
 * Subscribe to a scan's WebSocket feed with exponential-backoff reconnect and
 * full cleanup on unmount / scanId change.
 */
export function useScanSocket(
  scanId: string | null | undefined,
  onEvent: (event: ScanEvent) => void,
  options?: { enabled?: boolean; onOpen?: () => void; onClose?: () => void },
): UseScanSocketResult {
  const enabled = options?.enabled ?? true;
  const [state, setState] = useState<SocketState>("closed");
  const [attempts, setAttempts] = useState(0);
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);

  const socketRef = useRef<WebSocket | null>(null);
  const timerRef = useRef<number | null>(null);
  const attemptRef = useRef(0);
  const disposedRef = useRef(false);
  const handlerRef = useRef(onEvent);
  const openRef = useRef(options?.onOpen);
  const closeRef = useRef(options?.onClose);

  handlerRef.current = onEvent;
  openRef.current = options?.onOpen;
  closeRef.current = options?.onClose;

  useEffect(() => {
    if (!scanId || !enabled) {
      setState("closed");
      return undefined;
    }

    disposedRef.current = false;
    attemptRef.current = 0;
    setAttempts(0);

    const clearTimer = () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };

    const connect = () => {
      if (disposedRef.current) return;
      setState(attemptRef.current === 0 ? "connecting" : "connecting");
      let socket: WebSocket;
      try {
        socket = new WebSocket(resolveWsUrl(scanId));
      } catch {
        scheduleReconnect();
        return;
      }
      socketRef.current = socket;

      socket.onopen = () => {
        if (disposedRef.current) {
          socket.close();
          return;
        }
        attemptRef.current = 0;
        setAttempts(0);
        setState("open");
        openRef.current?.();
      };

      socket.onmessage = (message: MessageEvent<string>) => {
        if (disposedRef.current) return;
        let parsed: unknown;
        try {
          parsed = JSON.parse(message.data);
        } catch {
          return;
        }
        if (!parsed || typeof parsed !== "object") return;
        setLastEventAt(Date.now());
        handlerRef.current(parsed as ScanEvent);
      };

      socket.onerror = () => {
        // `onclose` always follows; nothing to do but let it reconnect.
      };

      socket.onclose = () => {
        if (disposedRef.current) return;
        socketRef.current = null;
        setState("closed");
        closeRef.current?.();
        scheduleReconnect();
      };
    };

    const scheduleReconnect = () => {
      if (disposedRef.current) return;
      attemptRef.current += 1;
      setAttempts(attemptRef.current);
      const delay = backoffDelay(attemptRef.current);
      clearTimer();
      timerRef.current = window.setTimeout(connect, delay);
    };

    connect();

    return () => {
      disposedRef.current = true;
      clearTimer();
      const socket = socketRef.current;
      socketRef.current = null;
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onclose = null;
        if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
          socket.close();
        }
      }
    };
  }, [scanId, enabled]);

  const send = useCallback((payload: unknown) => {
    const socket = socketRef.current;
    if (!socket || socket.readyState !== WebSocket.OPEN) return;
    socket.send(typeof payload === "string" ? payload : JSON.stringify(payload));
  }, []);

  return { state, attempts, connected: state === "open", lastEventAt, send };
}

/** Absolute download URL helper re-exported for callers that only import ws helpers. */
export { apiUrl };
