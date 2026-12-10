from __future__ import annotations

import json
from typing import Any, Dict, List, Set
from fastapi import WebSocket


class DashboardHub:
    """Broadcasts live traffic events, telemetry ticks, and autonomous actions to War Room clients."""

    def __init__(self) -> None:
        self._clients: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    async def send_to(self, ws: WebSocket, payload: Dict[str, Any]) -> None:
        try:
            await ws.send_text(json.dumps(payload))
        except Exception:
            self.disconnect(ws)

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        if not self._clients:
            return
        raw = json.dumps(payload)
        dead: List[WebSocket] = []
        for ws in list(self._clients):
            try:
                await ws.send_text(raw)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

    @property
    def count(self) -> int:
        return len(self._clients)
