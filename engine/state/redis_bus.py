from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Awaitable, Callable, Dict, Optional

logger = logging.getLogger("aegis.redis")


class RedisStateBus:
    """
    Optional distributed state & HA Pub/Sub layer backed by Redis.
    Provides:
      - Atomic sliding-window distributed rate limiting across replicas
      - Shared trapped/blocked client registry with TTL
      - Cross-Engine Pub/Sub synchronization for HA deployments
    Gracefully falls back to local in-memory state with circuit-breaker backoff
    whenever REDIS_URL is unset or Redis is temporarily unreachable.
    """

    def __init__(self, redis_url: str = "", key_prefix: str = "aegis") -> None:
        self.redis_url = (redis_url or "").strip()
        self.prefix = key_prefix.strip(":") or "aegis"
        self._client: Any = None
        self._pubsub_task: Optional[asyncio.Task[Any]] = None
        self._circuit_open_until: float = 0.0
        self._consecutive_errors: int = 0
        self.connected: bool = False

    def _k(self, *parts: str) -> str:
        return ":".join([self.prefix, *parts])

    async def connect(self) -> bool:
        if not self.redis_url:
            return False
        if time.time() < self._circuit_open_until:
            return False
        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(
                self.redis_url,
                encoding="utf-8",
                decode_responses=True,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
            )
            await client.ping()
            self._client = client
            self.connected = True
            self._consecutive_errors = 0
            logger.info("Connected to Redis distributed state bus (%s)", self.redis_url)
            return True
        except Exception as exc:
            self._record_failure(exc)
            return False

    def _record_failure(self, exc: Exception) -> None:
        self.connected = False
        self._consecutive_errors += 1
        backoff = min(30.0, 2.0 * (2 ** min(self._consecutive_errors, 4)))
        self._circuit_open_until = time.time() + backoff
        logger.warning("Redis unavailable (falling back to local memory for %.0fs): %s", backoff, exc)

    async def _ensure_client(self) -> Optional[Any]:
        if not self.redis_url:
            return None
        if self._client is not None and self.connected:
            return self._client
        if await self.connect():
            return self._client
        return None

    async def set_trapped_client(
        self, service_name: str, client_ip: str, payload: Dict[str, Any], ttl_sec: int
    ) -> bool:
        client = await self._ensure_client()
        if client is None:
            return False
        try:
            await client.setex(
                self._k("trapped", service_name, client_ip),
                max(10, int(ttl_sec)),
                json.dumps(payload),
            )
            return True
        except Exception as exc:
            self._record_failure(exc)
            return False

    async def get_trapped_client(self, service_name: str, client_ip: str) -> Optional[Dict[str, Any]]:
        client = await self._ensure_client()
        if client is None:
            return None
        try:
            raw = await client.get(self._k("trapped", service_name, client_ip))
            return json.loads(raw) if raw else None
        except Exception as exc:
            self._record_failure(exc)
            return None

    async def delete_trapped_client(self, service_name: str, client_ip: str) -> bool:
        client = await self._ensure_client()
        if client is None:
            return False
        try:
            await client.delete(self._k("trapped", service_name, client_ip))
            return True
        except Exception as exc:
            self._record_failure(exc)
            return False

    async def check_distributed_rate_limit(
        self, service_name: str, client_ip: str, limit: int, window_sec: float
    ) -> Optional[bool]:
        """
        Atomic ZSET sliding window check in Redis.
        Returns True (allowed), False (limited), or None if Redis is unavailable (caller uses local fallback).
        """
        client = await self._ensure_client()
        if client is None:
            return None
        key = self._k("rl", service_name, client_ip)
        now_ms = int(time.time() * 1000)
        window_ms = int(window_sec * 1000)
        try:
            pipe = client.pipeline()
            pipe.zremrangebyscore(key, 0, now_ms - window_ms)
            pipe.zcard(key)
            pipe.zadd(key, {f"{now_ms}:{id(pipe)}": now_ms})
            pipe.pexpire(key, window_ms + 1000)
            results = await pipe.execute()
            current_count = int(results[1])
            return current_count < limit
        except Exception as exc:
            self._record_failure(exc)
            return None

    async def publish_sync_event(self, event_type: str, payload: Dict[str, Any]) -> bool:
        client = await self._ensure_client()
        if client is None:
            return False
        try:
            msg = json.dumps({"type": event_type, "payload": payload, "ts": time.time()})
            await client.publish(self._k("events"), msg)
            return True
        except Exception as exc:
            self._record_failure(exc)
            return False

    async def start_subscriber(self, on_message: Callable[[Dict[str, Any]], Awaitable[None]]) -> None:
        if not self.redis_url:
            return

        async def _loop() -> None:
            while True:
                client = await self._ensure_client()
                if client is None:
                    await asyncio.sleep(3.0)
                    continue
                try:
                    pubsub = client.pubsub()
                    await pubsub.subscribe(self._k("events"))
                    async for item in pubsub.listen():
                        if item.get("type") == "message":
                            try:
                                data = json.loads(item["data"])
                                await on_message(data)
                            except Exception:
                                pass
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    self._record_failure(exc)
                    await asyncio.sleep(3.0)

        self._pubsub_task = asyncio.create_task(_loop())

    async def close(self) -> None:
        if self._pubsub_task:
            self._pubsub_task.cancel()
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None
            self.connected = False
