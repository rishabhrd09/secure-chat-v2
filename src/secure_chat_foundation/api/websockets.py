"""Connected WebSocket registry used only for message-available notifications."""

from __future__ import annotations

import asyncio

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect

# A device needs one socket per running client; more is a resource-exhaustion attempt.
MAX_SOCKETS_PER_DEVICE = 5
# A recipient that stops reading must not stall the sender's request.
NOTIFY_TIMEOUT_SECONDS = 2.0
# What a socket that went away raises on send or close (Starlette maps uvicorn's
# ClientDisconnected, an OSError, to WebSocketDisconnect).
_GONE = (RuntimeError, OSError, WebSocketDisconnect)


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    async def register(self, device_id: str, websocket: WebSocket) -> bool:
        """Track an accepted, authenticated socket; False if the device has too many."""
        async with self._lock:
            sockets = self._connections.setdefault(device_id, set())
            if len(sockets) >= MAX_SOCKETS_PER_DEVICE:
                return False
            sockets.add(websocket)
            return True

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
            except _GONE:
                pass

    async def notify(self, device_id: str, payload: dict[str, object]) -> None:
        async with self._lock:
            targets = list(self._connections.get(device_id, set()))
        stale: list[WebSocket] = []
        for websocket in targets:
            try:
                await asyncio.wait_for(websocket.send_json(payload), NOTIFY_TIMEOUT_SECONDS)
            except (*_GONE, TimeoutError):
                # The message is already stored; a lost hint must not fail the send.
                stale.append(websocket)
        for websocket in stale:
            await self.disconnect(device_id, websocket)
