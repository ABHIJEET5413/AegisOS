from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, Optional


class RedisStateAdapter:
    """
    Optional async Redis distributed state adapter for Python SDK replicas.
    Gracefully falls back to local in-memory state with circuit-breaker backoff.
    """

    def __init__(self, redis_url: str = "", service_name: str = "default", key_prefix: str = "aegis") -> None:
        self.redis_url = (redis_url or "").strip()
        self.service_name = service_name
        self.prefix = key_prefix
        self._instance_id = uuid.uuid4().hex[:10]
        self._rl_seq = 0
        self._client: Any = None
        self.connected = False
        self._circuit_open_until = 0.0

    async def _ensure(self) -> Optional[Any]:
        if not self.redis_url or time.time() < self._circuit_open_until:
            return None
        if self._client is not None and self.connected:
            return self._client
        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(
                self.redis_url, encoding="utf-8", decode_responses=True, socket_connect_timeout=1.0, socket_timeout=1.0
            )
            await client.ping()
            self._client = client
            self.connected = True
            return client
        except Exception:
            self.connected = False
            self._circuit_open_until = time.time() + 10.0
            return None

    async def check_distributed_rate_limit(self, client_ip: str, limit: int, window_sec: float) -> Optional[bool]:
        client = await self._ensure()
        if client is None:
            return None
        key = f"{self.prefix}:rl:{self.service_name}:{client_ip}"
        now_ms = int(time.time() * 1000)
        window_ms = int(max(1.0, window_sec) * 1000)
        try:
            self._rl_seq += 1
            member = f"{now_ms}:{self._instance_id}:{self._rl_seq}"
            pipe = client.pipeline()
            pipe.zremrangebyscore(key, 0, now_ms - window_ms)
            pipe.zcard(key)
            pipe.zadd(key, {member: now_ms})
            pipe.pexpire(key, window_ms + 1000)
            res = await pipe.execute()
            return int(res[1]) < limit
        except Exception:
            self.connected = False
            self._circuit_open_until = time.time() + 10.0
            return None

    async def get_trapped_client(self, client_ip: str) -> Optional[Dict[str, Any]]:
        client = await self._ensure()
        if client is None:
            return None
        try:
            raw = await client.get(f"{self.prefix}:trapped:{self.service_name}:{client_ip}")
            return json.loads(raw) if raw else None
        except Exception:
            self.connected = False
            self._circuit_open_until = time.time() + 10.0
            return None
