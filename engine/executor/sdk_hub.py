from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional
from fastapi import WebSocket


class SdkHub:
    """Manages authenticated persistent WebSocket connections to attached AegisOS SDK nodes."""

    def __init__(self) -> None:
        self._connections: Dict[WebSocket, Dict[str, Any]] = {}

    async def connect(self, ws: WebSocket, service_name: str = "default") -> None:
        await ws.accept()
        self._connections[ws] = {
            "sdk": "unknown",
            "service_name": service_name or "default",
            "replica_id": "unknown",
            "mode": "autonomous",
            "connected_at": time.time(),
            "last_heartbeat": time.time(),
        }

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.pop(ws, None)

    def update_metadata(self, ws: WebSocket, msg: Dict[str, Any]) -> None:
        if ws in self._connections:
            meta = self._connections[ws]
            for k in ("sdk", "service_name", "replica_id", "mode"):
                if msg.get(k):
                    meta[k] = msg[k]
            meta["last_heartbeat"] = time.time()
            if msg.get("sdk_stats"):
                meta["sdk_stats"] = msg["sdk_stats"]

    async def send_to(self, ws: WebSocket, payload: Dict[str, Any]) -> None:
        try:
            await ws.send_text(json.dumps(payload))
        except Exception:
            self.disconnect(ws)

    async def broadcast(self, payload: Dict[str, Any], service_name: Optional[str] = None) -> int:
        if not self._connections:
            return 0
        raw = json.dumps(payload)
        dead: List[WebSocket] = []
        sent = 0
        for ws, meta in list(self._connections.items()):
            if service_name and service_name != "*" and meta.get("service_name") != service_name:
                continue
            try:
                await ws.send_text(raw)
                sent += 1
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)
        return sent

    def list_connected(self, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        if service_name and service_name != "*":
            return [m for m in self._connections.values() if m.get("service_name") == service_name]
        return list(self._connections.values())

    @property
    def count(self) -> int:
        return len(self._connections)
