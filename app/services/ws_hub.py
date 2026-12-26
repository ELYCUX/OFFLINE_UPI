from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket


class WebSocketHub:
    """Broadcasts live telemetry events to dashboard WebSocket subscribers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._channels: dict[str, set[WebSocket]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket, channel: str = "global") -> None:
        await websocket.accept()
        with self._lock:
            self._channels.setdefault(channel, set()).add(websocket)

    def disconnect(self, websocket: WebSocket, channel: str = "global") -> None:
        with self._lock:
            conns = self._channels.get(channel)
            if conns:
                conns.discard(websocket)

    async def broadcast(self, channel: str, event_type: str, payload: dict[str, Any]) -> None:
        message = json.dumps(
            {
                "channel": channel,
                "type": event_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": payload,
            },
            default=str,
        )
        with self._lock:
            targets = list(self._channels.get(channel, set()))
            if channel != "global":
                targets.extend(self._channels.get("global", set()))

        stale: list[WebSocket] = []
        for ws in set(targets):
            try:
                await ws.send_text(message)
            except Exception:
                stale.append(ws)
        if stale:
            with self._lock:
                for conns in self._channels.values():
                    for ws in stale:
                        conns.discard(ws)

    def broadcast_sync(self, channel: str, event_type: str, payload: dict[str, Any]) -> None:
        """Best-effort broadcast callable from synchronous worker threads."""
        loop = self._loop
        if loop and loop.is_running():
            try:
                asyncio.run_coroutine_threadsafe(self.broadcast(channel, event_type, payload), loop)
            except Exception:
                pass


ws_hub = WebSocketHub()
