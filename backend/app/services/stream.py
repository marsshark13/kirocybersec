"""In-process async event broadcaster for Server-Sent Events (SSE).

Publishing is safe to call from worker threads (FastAPI sync endpoints run
in a threadpool) — messages are handed to the event loop via
``call_soon_threadsafe`` so live subscribers get them immediately.
"""

import asyncio
import json
import threading
from typing import Any, AsyncGenerator, Dict, Optional, Set


class TelemetryBroadcaster:
    def __init__(self) -> None:
        self._subscribers: Set[asyncio.Queue[str]] = set()
        self._lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def publish(self, event_type: str, payload: Dict[str, Any]) -> None:
        message = json.dumps({"type": event_type, "payload": payload}, default=str)
        with self._lock:
            subscribers = list(self._subscribers)
        loop = self._loop

        for queue in subscribers:
            if loop is not None and loop.is_running():
                # Schedule the put on the event loop (thread-safe).
                loop.call_soon_threadsafe(self._safe_put, queue, message)
            else:
                # No loop yet (startup) or already on the loop — put directly.
                self._safe_put(queue, message)

    def _safe_put(self, queue: "asyncio.Queue[str]", message: str) -> None:
        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:
            with self._lock:
                self._subscribers.discard(queue)

    async def subscribe(self) -> AsyncGenerator[str, None]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=200)
        with self._lock:
            self._subscribers.add(queue)
            if self._loop is None:
                try:
                    self._loop = asyncio.get_running_loop()
                except RuntimeError:
                    pass
        try:
            yield f"data: {json.dumps({'type': 'connected', 'payload': {'status': 'ok'}})}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            with self._lock:
                self._subscribers.discard(queue)


broadcaster = TelemetryBroadcaster()
