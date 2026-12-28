from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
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
        self._instance_id: str = uuid.uuid4().hex[:10]
        self._rl_seq: int = 0
        self._client: Any = None
        self._sub_client: Any = None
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
            self._rl_seq += 1
            member = f"{now_ms}:{self._instance_id}:{self._rl_seq}"
            pipe = client.pipeline()
            pipe.zremrangebyscore(key, 0, now_ms - window_ms)
            pipe.zcard(key)
            pipe.zadd(key, {member: now_ms})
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
        ready_evt = asyncio.Event()

        async def _loop() -> None:
            import redis.asyncio as aioredis

            while True:
                sub_client: Any = None
                pubsub: Any = None
                try:
                    # Dedicated Pub/Sub connection with socket_timeout=None so idle channels NEVER
                    # trigger socket timeouts or falsely trip the main command circuit breaker.
                    sub_client = aioredis.from_url(
                        self.redis_url,
                        encoding="utf-8",
                        decode_responses=True,
                        socket_connect_timeout=2.0,
                        socket_timeout=None,
                        socket_keepalive=True,
                    )
                    self._sub_client = sub_client
                    pubsub = sub_client.pubsub()
                    await pubsub.subscribe(self._k("events"))
                    ready_evt.set()
                    while True:
                        item = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                        if item and item.get("type") == "message":
                            try:
                                data = json.loads(item["data"])
                                await on_message(data)
                            except Exception:
                                pass
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    logger.warning("Redis Pub/Sub subscriber reconnecting: %s", exc)
                    ready_evt.set()
                    await asyncio.sleep(1.5)
                finally:
                    if pubsub is not None:
                        try:
                            await pubsub.aclose()
                        except Exception:
                            pass
                    if sub_client is not None:
                        try:
                            await sub_client.aclose()
                        except Exception:
                            pass
                    self._sub_client = None

        self._pubsub_task = asyncio.create_task(_loop())
        try:
            await asyncio.wait_for(ready_evt.wait(), timeout=2.5)
        except asyncio.TimeoutError:
            pass

    async def close(self) -> None:
        if self._pubsub_task:
            self._pubsub_task.cancel()
            try:
                await self._pubsub_task
            except (asyncio.CancelledError, Exception):
                pass
            self._pubsub_task = None
        if self._sub_client is not None:
            try:
                await self._sub_client.aclose()
            except Exception:
                pass
            self._sub_client = None
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None
            self.connected = False
