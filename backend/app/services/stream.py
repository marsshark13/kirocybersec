"""In-process async event broadcaster for Server-Sent Events (SSE)."""

import asyncio
import json
from typing import Any, AsyncGenerator, Dict, Set


class TelemetryBroadcaster:
    def __init__(self) -> None:
        self._subscribers: Set[asyncio.Queue[str]] = set()

    def publish(self, event_type: str, payload: Dict[str, Any]) -> None:
        message = json.dumps({"type": event_type, "payload": payload}, default=str)
        dead: list[asyncio.Queue[str]] = []
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                dead.append(queue)
        for q in dead:
            self._subscribers.discard(q)

    async def subscribe(self) -> AsyncGenerator[str, None]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=200)
        self._subscribers.add(queue)
        try:
            yield f"data: {json.dumps({'type': 'connected', 'payload': {'status': 'ok'}})}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            self._subscribers.discard(queue)


broadcaster = TelemetryBroadcaster()
