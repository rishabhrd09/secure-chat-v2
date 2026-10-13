"""Connected WebSocket registry used only for message-available notifications."""

from __future__ import annotations

import asyncio

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    async def register(self, device_id: str, websocket: WebSocket) -> None:
        """Track an accepted, authenticated socket for notifications."""
        async with self._lock:
            self._connections.setdefault(device_id, set()).add(websocket)

    async def disconnect(self, device_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            connections = self._connections.get(device_id)
            if connections is None:
                return
            connections.discard(websocket)
            if not connections:
                self._connections.pop(device_id, None)

    async def close_device(self, device_id: str, *, reason: str) -> None:
        """Close every socket of a device, for example after revocation."""
        async with self._lock:
            targets = list(self._connections.pop(device_id, set()))
        for websocket in targets:
            try:
                await websocket.close(code=1008, reason=reason)
            except RuntimeError:
                pass

    async def notify(self, device_id: str, payload: dict[str, object]) -> None:
        async with self._lock:
            targets = list(self._connections.get(device_id, set()))
        stale: list[WebSocket] = []
        for websocket in targets:
            try:
                await websocket.send_json(payload)
            except RuntimeError:
                stale.append(websocket)
        for websocket in stale:
            await self.disconnect(device_id, websocket)
