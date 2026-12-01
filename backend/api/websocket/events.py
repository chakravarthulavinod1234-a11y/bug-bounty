"""In-process pub/sub bus for scan progress streaming.

The scanner emits events; the orchestrator also mirrors them into the database log.
WebSocket handlers subscribe per scan id.
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from typing import Any


class EventBus:
    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue]] = defaultdict(set)
        self._history: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._lock = asyncio.Lock()
        self._max_history = 400

    async def subscribe(self, scan_id: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        async with self._lock:
            self._subscribers[scan_id].add(queue)
        return queue

    async def unsubscribe(self, scan_id: str, queue: asyncio.Queue) -> None:
        async with self._lock:
            self._subscribers[scan_id].discard(queue)

    async def publish(self, scan_id: str, event: dict[str, Any]) -> None:
        payload = {"ts": time.time(), **event}
        history = self._history[scan_id]
        history.append(payload)
        if len(history) > self._max_history:
            del history[: len(history) - self._max_history]
        for queue in list(self._subscribers.get(scan_id, ())):
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:  # pragma: no cover - slow client
                try:
                    queue.get_nowait()
                    queue.put_nowait(payload)
                except Exception:
                    pass

    def history(self, scan_id: str, limit: int = 100) -> list[dict[str, Any]]:
        return self._history.get(scan_id, [])[-limit:]

    def clear(self, scan_id: str) -> None:
        self._history.pop(scan_id, None)
        self._subscribers.pop(scan_id, None)


bus = EventBus()
