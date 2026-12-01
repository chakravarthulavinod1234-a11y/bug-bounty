"""WebSocket streaming for scan progress.

Protocol (CONTRACTS section 6):

1. server accepts and sends ``{"event": "connected", "scan_id": ...}``,
2. the last 100 events from :data:`backend.api.websocket.events.bus` are replayed,
3. if the scan is not live and already finished, a ``{"event": "snapshot", ...}``
   built from the database is sent (so a page refresh shows final state),
4. live events are streamed from the bus until the client disconnects,
5. ``{"event": "ping"}`` is sent every 25 s of idleness as a keepalive.

The client may send ``{"action": "cancel"}`` at any time - that is what the Stop
button uses; the scan is stopped through the task queue and an acknowledgement
event is returned.

A missing/invalid scan id closes the socket with application code ``4404`` and a
JSON ``{"event": "error", "detail": ...}`` frame so the frontend can explain itself.

Teardown contract
-----------------
Once the peer has gone away the handler must finish *immediately*: some ASGI
drivers (Starlette's ``TestClient``, for instance) cancel the application task as
soon as the client context exits, so any ``await`` performed after a disconnect can
be cancelled and reported as a failure even though the stream behaved correctly.
Cleanup therefore cancels the worker tasks, schedules the (cheap) unsubscribe and
close on the loop, and returns without further suspension.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from typing import Any, Awaitable, Callable

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from backend.api.websocket.events import bus
from backend.core.task_queue import ScanTaskQueue, default_queue

logger = logging.getLogger(__name__)

router = APIRouter(tags=["websocket"])

#: Application close code for an unknown scan id.
WS_CLOSE_NOT_FOUND = 4404
#: Keepalive interval in seconds.
PING_INTERVAL = 25.0
#: How many historical events to replay on connect.
HISTORY_LIMIT = 100
#: How often the pump/pinger wakes up to re-check its stop flag.
_TICK_SECONDS = 1.0
#: Statuses that mean "no more events will arrive for this scan".
_FINISHED = frozenset({"completed", "partial", "failed", "cancelled"})

SendFn = Callable[[dict[str, Any]], Awaitable[None]]


# --------------------------------------------------------------------------- #
# Database access (sync -> threadpool)
# --------------------------------------------------------------------------- #
def _load_snapshot(scan_id: str) -> dict[str, Any] | None:
    """Read the persisted scan state, or ``None`` when the id is unknown."""
    from backend.database.session import get_session_factory
    from backend.models.models import Scan, ScanPhase

    db = get_session_factory()()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return None
        phases = db.scalars(
            select(ScanPhase).where(ScanPhase.scan_id == scan_id).order_by(ScanPhase.number)
        ).all()
        return {
            "event": "snapshot",
            "scan_id": scan_id,
            "status": scan.status,
            "progress": int(scan.progress or 0),
            "current_phase": scan.current_phase,
            "summary": dict(scan.summary or {}),
            "target_url": scan.target_url,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "duration_seconds": scan.duration_seconds,
            "error": scan.error,
            "phases": [phase.to_dict() for phase in phases],
        }
    finally:
        db.close()


def _queue_for(websocket: WebSocket) -> ScanTaskQueue:
    """The queue owned by this app instance (falls back to the process default)."""
    queue = getattr(websocket.app.state, "scan_queue", None)
    return queue if isinstance(queue, ScanTaskQueue) else default_queue


def _spawn(coro: Awaitable[Any]) -> None:
    """Run ``coro`` on the loop without awaiting it (survives handler cancellation)."""
    try:
        asyncio.get_running_loop().create_task(coro)  # type: ignore[arg-type]
    except RuntimeError:  # pragma: no cover - no running loop (interpreter shutdown)
        if hasattr(coro, "close"):
            coro.close()  # type: ignore[union-attr]


# --------------------------------------------------------------------------- #
# Connection handler
# --------------------------------------------------------------------------- #
class _Session:
    """Owns the send lock and the last-send timestamp for one websocket."""

    def __init__(self, websocket: WebSocket) -> None:
        self.websocket = websocket
        self._lock = asyncio.Lock()
        self.last_send = asyncio.get_running_loop().time()

    async def send(self, payload: dict[str, Any]) -> None:
        async with self._lock:
            await self.websocket.send_json(payload)
            self.last_send = asyncio.get_running_loop().time()

    def idle_seconds(self) -> float:
        return asyncio.get_running_loop().time() - self.last_send


async def _pump(session: _Session, queue: asyncio.Queue, stop: asyncio.Event) -> None:
    """Forward bus events to the websocket until stopped."""
    while not stop.is_set():
        try:
            payload = await asyncio.wait_for(queue.get(), timeout=_TICK_SECONDS)
        except (asyncio.TimeoutError, TimeoutError):
            continue
        await session.send(payload)


async def _pinger(session: _Session, stop: asyncio.Event) -> None:
    """Send a keepalive frame whenever the socket has been quiet for a while."""
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=_TICK_SECONDS)
        except (asyncio.TimeoutError, TimeoutError):
            pass
        if stop.is_set():
            return
        if session.idle_seconds() >= PING_INTERVAL:
            await session.send({"event": "ping"})


async def _reader(
    session: _Session, scan_id: str, queue: ScanTaskQueue, stop: asyncio.Event
) -> None:
    """Handle inbound control frames (``{"action": "cancel"}``)."""
    websocket = session.websocket
    while not stop.is_set():
        message = await websocket.receive()
        if message.get("type") == "websocket.disconnect":
            raise WebSocketDisconnect(code=message.get("code") or 1000)
        text = message.get("text")
        if text is None and message.get("bytes") is not None:  # pragma: no cover - binary frames
            text = message["bytes"].decode("utf-8", "replace")
        if not text:
            continue
        try:
            data = json.loads(text)
        except (TypeError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        action = str(data.get("action") or "").strip().lower()
        if action in {"cancel", "stop"}:
            try:
                stopped = await queue.cancel(scan_id)
            except Exception:  # noqa: BLE001 - never kill the stream over a cancel
                logger.exception("ws cancel failed for scan %s", scan_id)
                stopped = False
            await session.send(
                {"event": "cancel_requested", "scan_id": scan_id, "accepted": bool(stopped)}
            )
        elif action == "ping":
            await session.send({"event": "ping"})
        elif action == "snapshot":
            snapshot = await run_in_threadpool(_load_snapshot, scan_id)
            if snapshot:
                await session.send(snapshot)


async def _replay(session: _Session, scan_id: str, queue: ScanTaskQueue) -> dict[str, Any]:
    """Send ``connected``, the cached history and (if finished) a snapshot."""
    snapshot = await run_in_threadpool(_load_snapshot, scan_id)
    await session.send({"event": "connected", "scan_id": scan_id})
    if snapshot is None:
        return {}
    for event in bus.history(scan_id, limit=HISTORY_LIMIT):
        await session.send(event)
    live = scan_id in queue.manager.running_ids()
    if snapshot["status"] in _FINISHED and not live:
        await session.send(snapshot)
    return snapshot


async def _cleanup(websocket: WebSocket, scan_id: str, bus_queue: asyncio.Queue | None) -> None:
    """Unsubscribe from the bus and close the socket (best effort)."""
    if bus_queue is not None:
        with contextlib.suppress(Exception):
            await bus.unsubscribe(scan_id, bus_queue)
    await _close(websocket)


async def _close(websocket: WebSocket, code: int = 1000) -> None:
    """Close the socket, tolerating a peer that has already gone away."""
    with contextlib.suppress(Exception):
        await websocket.close(code=code)


@router.websocket("/scans/{scan_id}")
async def scan_stream(websocket: WebSocket, scan_id: str) -> None:
    """Stream one scan's progress events."""
    await websocket.accept()
    session = _Session(websocket)
    queue = _queue_for(websocket)
    stop = asyncio.Event()
    bus_queue: asyncio.Queue | None = None
    tasks: list[asyncio.Task[None]] = []

    try:
        snapshot = await _replay(session, scan_id, queue)
        if not snapshot:
            await session.send(
                {"event": "error", "scan_id": scan_id, "detail": f"scan {scan_id} not found"}
            )
            # Closing is scheduled, not awaited: the peer may already be gone and an
            # await here can be cancelled by the ASGI driver mid-teardown.
            _spawn(_close(websocket, WS_CLOSE_NOT_FOUND))
            return

        bus_queue = await bus.subscribe(scan_id)
        tasks = [
            asyncio.create_task(_pump(session, bus_queue, stop), name=f"ws-pump-{scan_id[:8]}"),
            asyncio.create_task(_pinger(session, stop), name=f"ws-ping-{scan_id[:8]}"),
            asyncio.create_task(_reader(session, scan_id, queue, stop), name=f"ws-read-{scan_id[:8]}"),
        ]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            exc = task.exception()
            if exc and not isinstance(exc, WebSocketDisconnect):
                logger.debug("ws task ended with %s for scan %s", type(exc).__name__, scan_id)
    except (WebSocketDisconnect, asyncio.CancelledError):
        logger.debug("websocket client disconnected for scan %s", scan_id)
    except Exception:  # noqa: BLE001 - a stream failure must not 500 the app
        logger.exception("websocket stream failed for scan %s", scan_id)
    finally:
        # No awaits from here on: the driver may cancel this task at any moment.
        stop.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        _spawn(_cleanup(websocket, scan_id, bus_queue))


__all__ = ["PING_INTERVAL", "WS_CLOSE_NOT_FOUND", "router"]
