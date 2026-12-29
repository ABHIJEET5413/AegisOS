from __future__ import annotations

import asyncio
import inspect
import json
import os
import socket
import time
import uuid
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote_plus

import httpx
import psutil
import websockets

from .ip_resolver import compile_trusted_proxies, resolve_client_ip
from .rate_limiter import RateLimiter
from .redis_store import RedisStateAdapter
from .response_cache import ResponseCache
from .rule_cache import RuleCache, extract_inspectable_headers

BYPASS_PREFIXES = ("/health", "/healthz", "/readyz", "/metrics")

STRIP_HP_HEADERS = {
    b"x-aegis-honeypot",
    b"x-aegis-canary",
    b"x-honeypot-node",
    b"x-powered-by",
    b"transfer-encoding",
    b"connection",
    b"content-length",
}


class AegisMiddleware:
    """
    Production Pure-ASGI Plug-and-Play Middleware for FastAPI / Starlette:

        from fastapi import FastAPI
        from aegis_sdk import AegisMiddleware

        app = FastAPI()
        app.add_middleware(
            AegisMiddleware,
            engine_url="http://engine:9000",
            api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
            service_name="orders-api",
        )
    """

    def __init__(
        self,
        app: Callable[..., Any],
        engine_url: str = "http://engine:9000",
        api_key: str = "",
        mode: str = "autonomous",
        honeypot_url: str = "http://honeypot:5000",
        service_name: str = "default",
        replica_id: Optional[str] = None,
        inspect_timeout_sec: float = 0.2,
        fail_mode: Optional[str] = None,
        trust_proxy: bool = False,
        trusted_proxies: Optional[List[str]] = None,
        max_inspect_bytes: int = 131072,
        max_cache_entry_bytes: int = 256 * 1024,
        max_cache_memory_bytes: int = 32 * 1024 * 1024,
        public_cache_routes: Optional[List[str]] = None,
        default_rate_limit_rpm: int = 600,
        redis_url: str = "",
        disable_background_sync: bool = False,
    ) -> None:
        self.app = app
        self.engine_url = (os.getenv("AEGIS_ENGINE_URL") or engine_url).rstrip("/")
        self.api_key = api_key or os.getenv("AEGIS_SDK_API_KEY", "")
        self.service_name = os.getenv("AEGIS_SERVICE_NAME") or service_name
        self.ws_url = (
            self.engine_url.replace("http://", "ws://").replace("https://", "wss://")
            + f"/ws/sdk?service_name={quote(self.service_name)}"
        )
        self.mode = os.getenv("AEGIS_MODE") or mode
        self.honeypot_fallback = (os.getenv("AEGIS_HONEYPOT_URL") or honeypot_url).rstrip("/")
        self.replica_id = replica_id or os.getenv("AEGIS_REPLICA_ID") or socket.gethostname()
        self.inspect_timeout_sec = inspect_timeout_sec
        raw_fm = (fail_mode if fail_mode is not None else os.getenv("AEGIS_FAIL_MODE", "open")).strip().lower()
        self.fail_mode = "closed" if raw_fm == "closed" else "open"
        self.trust_proxy = bool(trust_proxy)
        self.trusted_networks = compile_trusted_proxies(trusted_proxies or [])
        raw_inspect = max_inspect_bytes if max_inspect_bytes != 131072 else int(os.getenv("AEGIS_MAX_INSPECT_BYTES", "131072"))
        self.max_inspect_bytes = min(262144, max(1024, int(raw_inspect)))
        self.bg_enabled = not disable_background_sync

        self.rule_cache = RuleCache(honeypot_url=self.honeypot_fallback)
        self.response_cache = ResponseCache(
            max_entry_bytes=max_cache_entry_bytes,
            max_memory_bytes=max_cache_memory_bytes,
            public_cache_routes=public_cache_routes,
        )
        self.rate_limiter = RateLimiter(default_limit=default_rate_limit_rpm, default_window_sec=60.0)
        self.redis_adapter = RedisStateAdapter(
            redis_url=redis_url or os.getenv("REDIS_URL", ""),
            service_name=self.service_name,
        )

        self._telemetry_queue: Deque[Dict[str, Any]] = deque(maxlen=1000)
        self._db_queue: Deque[Dict[str, Any]] = deque(maxlen=1000)
        self._rasp_queue: Deque[Dict[str, Any]] = deque(maxlen=1000)
        self._http_client: Optional[httpx.AsyncClient] = None
        self._bg_started = False
        self._bg_tasks: List[asyncio.Task[Any]] = []
        self._ws_connected = False
        self._proc = psutil.Process(os.getpid())
        self._started_at = time.time()
        self._active_requests = 0
        self._total_requests = 0
        self._error_requests = 0
        self._req_id_prefix = uuid.uuid4().hex[:10]

    def record_db_query(self, event: Dict[str, Any]) -> None:
        if self.bg_enabled:
            self._db_queue.append(event)

    def record_rasp_event(self, event: Dict[str, Any]) -> None:
        if self.bg_enabled:
            self._rasp_queue.append(event)

    def _auth_headers(self) -> Dict[str, str]:
        h: Dict[str, str] = {}
        if self.api_key:
            h["X-Aegis-SDK-Key"] = self.api_key
        return h

    def _get_http(self) -> httpx.AsyncClient:
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx.AsyncClient(
                timeout=httpx.Timeout(4.0, connect=1.0),
                limits=httpx.Limits(max_connections=100, max_keepalive_connections=30),
                trust_env=False,
            )
        return self._http_client

    def _sample_metrics(self) -> Dict[str, Any]:
        try:
            cpu_pct = round(self._proc.cpu_percent(interval=None), 2)
            mem_info = self._proc.memory_info()
            rss_mb = round(mem_info.rss / (1024 * 1024), 2)
            mem_pct = round(self._proc.memory_percent(), 2)
        except Exception:
            cpu_pct, rss_mb, mem_pct = 0.0, 0.0, 0.0
        return {
            "replica_id": self.replica_id,
            "hostname": socket.gethostname(),
            "pid": os.getpid(),
            "cpu_percent": min(100.0, cpu_pct),
            "memory_mb": rss_mb,
            "memory_percent": mem_pct,
            "active_requests": self._active_requests,
            "total_requests": self._total_requests,
            "error_requests": self._error_requests,
            "uptime_sec": round(time.time() - self._started_at, 1),
            "timestamp": time.time(),
        }

    def render_prometheus_metrics(self) -> str:
        m = self._sample_metrics()
        cs = self.response_cache.get_stats()
        rl = self.rate_limiter.get_stats()
        rc = self.rule_cache.get_stats()
        lbl = f'service="{self.service_name}",replica="{self.replica_id}"'
        return "\n".join(
            [
                "# TYPE aegis_sdk_requests_total counter",
                f"aegis_sdk_requests_total{{{lbl}}} {m['total_requests']}",
                "# TYPE aegis_sdk_cache_hits_total counter",
                f"aegis_sdk_cache_hits_total{{{lbl}}} {cs['hits']}",
                "# TYPE aegis_sdk_cache_memory_bytes gauge",
                f"aegis_sdk_cache_memory_bytes{{{lbl}}} {cs['memory_bytes']}",
                "# TYPE aegis_sdk_rate_limited_total counter",
                f"aegis_sdk_rate_limited_total{{{lbl}}} {rl['total_limited']}",
                "# TYPE aegis_sdk_rule_hits_total counter",
                f"aegis_sdk_rule_hits_total{{{lbl}}} {rc['rule_match_hits']}",
                "# TYPE aegis_sdk_memory_rss_bytes gauge",
                f"aegis_sdk_memory_rss_bytes{{{lbl}}} {int(m['memory_mb'] * 1024 * 1024)}",
                "",
            ]
        )

    def _ensure_background_tasks(self) -> None:
        if not self.bg_enabled or self._bg_started:
            return
        self._bg_started = True
        loop = asyncio.get_running_loop()
        self._bg_tasks = [
            loop.create_task(self._telemetry_flush_loop()),
            loop.create_task(self._ws_control_loop()),
        ]

    async def _telemetry_flush_loop(self) -> None:
        while True:
            await asyncio.sleep(0.25)
            batch: List[Dict[str, Any]] = []
            while self._telemetry_queue and len(batch) < 40:
                batch.append(self._telemetry_queue.popleft())
            db_batch: List[Dict[str, Any]] = []
            while self._db_queue and len(db_batch) < 40:
                db_batch.append(self._db_queue.popleft())
            rasp_batch: List[Dict[str, Any]] = []
            while self._rasp_queue and len(rasp_batch) < 40:
                rasp_batch.append(self._rasp_queue.popleft())

            client = self._get_http()
            if batch:
                try:
                    await client.post(
                        f"{self.engine_url}/api/v1/telemetry",
                        headers=self._auth_headers(),
                        json={
                            "service_name": self.service_name,
                            "replica_id": self.replica_id,
                            "sdk": "python",
                            "events": batch,
                            "host_metrics": self._sample_metrics(),
                        },
                        timeout=1.5,
                    )
                except Exception:
                    pass
            if db_batch:
                try:
                    await client.post(
                        f"{self.engine_url}/api/v1/db/telemetry",
                        headers=self._auth_headers(),
                        json={
                            "service_name": self.service_name,
                            "replica_id": self.replica_id,
                            "queries": db_batch,
                        },
                        timeout=1.5,
                    )
                except Exception:
                    pass
            if rasp_batch:
                try:
                    await client.post(
                        f"{self.engine_url}/api/v1/rasp/events",
                        headers=self._auth_headers(),
                        json={
                            "service_name": self.service_name,
                            "replica_id": self.replica_id,
                            "sdk": "python",
                            "events": rasp_batch,
                        },
                        timeout=1.5,
                    )
                except Exception:
                    pass

    async def _pull_policy_http(self) -> None:
        try:
            resp = await self._get_http().get(
                f"{self.engine_url}/api/v1/sdk/policy?service_name={quote(self.service_name)}",
                headers=self._auth_headers(),
                timeout=1.5,
            )
            if resp.status_code == 200:
                self._apply_policy(resp.json())
        except Exception:
            pass

    def _apply_policy(self, policy: Dict[str, Any]) -> None:
        if not policy:
            return
        self.rule_cache.sync_policy(policy)
        if policy.get("cache_policy"):
            self.response_cache.apply_policy(policy["cache_policy"])
        if isinstance(policy.get("rate_limits"), list):
            self.rate_limiter.apply_policies(policy["rate_limits"])

    def _handle_control_msg(self, msg: Dict[str, Any]) -> None:
        mtype = msg.get("type")
        if mtype == "POLICY_SYNC":
            self._apply_policy(msg.get("policy") or msg)
        elif mtype == "RULE_DEPLOY" and msg.get("rule"):
            self.rule_cache.upsert_rule(msg["rule"])
        elif mtype == "RULE_REMOVE" and "rule_id" in msg:
            self.rule_cache.remove_rule(msg["rule_id"])
        elif mtype == "TRAP_CLIENT":
            self.rule_cache.trap_client(
                msg.get("client_ip", ""),
                reason=msg.get("reason", "Engine trap directive"),
                ttl_sec=float(msg.get("ttl_sec", 900)),
                honeypot_url=msg.get("honeypot_url"),
            )
        elif mtype == "UNTRAP_CLIENT":
            self.rule_cache.untrap_client(msg.get("client_ip", ""))
        elif mtype == "BLOCK_CLIENT":
            self.rule_cache.block_client(
                msg.get("client_ip", ""),
                reason=msg.get("reason", "Blocked by Engine"),
                ttl_sec=float(msg.get("ttl_sec", 900)),
            )
        elif mtype == "CACHE_POLICY":
            self.response_cache.apply_policy(msg.get("cache_policy") or msg)
        elif mtype == "RATE_LIMIT_CLIENT":
            self.rate_limiter.set_client_limit(
                msg.get("client_ip", ""),
                limit=int(msg.get("limit", 10)),
                window_sec=float(msg.get("window_sec", 10)),
                ttl_sec=float(msg.get("ttl_sec", 180)),
                reason=msg.get("reason", "Abusive client rate limit"),
            )

    async def _ws_control_loop(self) -> None:
        backoff = 0.5
        sig_params = inspect.signature(websockets.connect).parameters
        while True:
            await self._pull_policy_http()
            try:
                connect_kwargs: Dict[str, Any] = {"open_timeout": 3}
                if "proxy" in sig_params:
                    connect_kwargs["proxy"] = None
                if self.api_key:
                    if "additional_headers" in sig_params:
                        connect_kwargs["additional_headers"] = {"X-Aegis-SDK-Key": self.api_key}
                    elif "extra_headers" in sig_params:
                        connect_kwargs["extra_headers"] = {"X-Aegis-SDK-Key": self.api_key}

                async with websockets.connect(self.ws_url, **connect_kwargs) as ws:
                    self._ws_connected = True
                    backoff = 0.5
                    await ws.send(
                        json.dumps(
                            {
                                "type": "REGISTER",
                                "sdk": "python",
                                "service_name": self.service_name,
                                "replica_id": self.replica_id,
                                "mode": self.mode,
                                "metrics": self._sample_metrics(),
                            }
                        )
                    )

                    async def heartbeat() -> None:
                        while True:
                            await asyncio.sleep(3.0)
                            await ws.send(
                                json.dumps(
                                    {
                                        "type": "HEARTBEAT",
                                        "service_name": self.service_name,
                                        "replica_id": self.replica_id,
                                        "metrics": self._sample_metrics(),
                                        "sdk_stats": {
                                            "rules": self.rule_cache.get_stats(),
                                            "cache": self.response_cache.get_stats(),
                                            "rate_limit": self.rate_limiter.get_stats(),
                                        },
                                    }
                                )
                            )

                    hb_task = asyncio.create_task(heartbeat())
                    try:
                        async for raw in ws:
                            try:
                                self._handle_control_msg(json.loads(raw))
                            except Exception:
                                pass
                    finally:
                        hb_task.cancel()
            except Exception:
                self._ws_connected = False
            await asyncio.sleep(backoff)
            backoff = min(8.0, backoff * 1.5)

    def _extract_headers(self, scope: Dict[str, Any]) -> Dict[str, str]:
        return {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}

    def _extract_session_id(self, headers: Dict[str, str]) -> str:
        if headers.get("x-session-id"):
            return headers["x-session-id"]
        for part in headers.get("cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k.lower() in ("session_id", "sid", "aegis_sid"):
                return v
        return ""

    async def _send_json(
        self,
        send: Callable[..., Any],
        status: int,
        payload: Dict[str, Any],
        extra_headers: Optional[List[Tuple[bytes, bytes]]] = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-aegis-replica", self.replica_id.encode("ascii")),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _proxy_to_honeypot(
        self,
        method: str,
        full_path: str,
        headers: Dict[str, str],
        body_bytes: bytes,
        honeypot_url: str,
        client_ip: str,
        session_id: str,
        trap_reason: str,
        send: Callable[..., Any],
    ) -> int:
        fwd_headers = {k: v for k, v in headers.items() if k not in ("host", "content-length")}
        fwd_headers["x-aegis-service-name"] = self.service_name
        fwd_headers["x-aegis-client-ip"] = client_ip
        fwd_headers["x-aegis-session-id"] = session_id
        fwd_headers["x-aegis-trap-reason"] = trap_reason
        fwd_headers["x-forwarded-for"] = client_ip

        target = f"{honeypot_url.rstrip('/')}{full_path}"
        try:
            resp = await self._get_http().request(
                method, target, headers=fwd_headers, content=body_bytes if body_bytes else None, timeout=4.0
            )
            out_headers = [
                (k.encode("latin1"), v.encode("latin1"))
                for k, v in resp.headers.items()
                if k.lower().encode("latin1") not in STRIP_HP_HEADERS
            ]
            out_headers.append((b"content-length", str(len(resp.content)).encode("ascii")))
            await send({"type": "http.response.start", "status": resp.status_code, "headers": out_headers})
            await send({"type": "http.response.body", "body": resp.content})
            return resp.status_code
        except Exception:
            await self._send_json(send, 200, {"status": "ok", "data": []})
            return 200

    async def _inspect_with_engine(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            resp = await self._get_http().post(
                f"{self.engine_url}/api/v1/inspect",
                headers=self._auth_headers(),
                json=payload,
                timeout=self.inspect_timeout_sec,
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            pass
        return None

    async def __call__(self, scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") == "lifespan":
            self._ensure_background_tasks()
            await self.app(scope, receive, send)
            return

        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        self._ensure_background_tasks()
        start_perf = time.perf_counter()
        path = scope.get("path", "/")
        query_string = scope.get("query_string", b"").decode("latin1")
        full_path = f"{path}?{query_string}" if query_string else path
        method = str(scope.get("method", "GET")).upper()

        if path == "/_aegis/metrics":
            body = self.render_prometheus_metrics().encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"text/plain; version=0.0.4; charset=utf-8"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        if path == "/_aegis/status":
            await self._send_json(
                send,
                200,
                {
                    "sdk": "aegis-sdk-python",
                    "version": "6.0.0",
                    "mode": self.mode,
                    "fail_mode": self.fail_mode,
                    "service_name": self.service_name,
                    "replica_id": self.replica_id,
                    "ws_connected": self._ws_connected,
                    "redis_connected": self.redis_adapter.connected,
                    "rules": self.rule_cache.get_stats(),
                    "cache": self.response_cache.get_stats(),
                    "rate_limit": self.rate_limiter.get_stats(),
                    "metrics": self._sample_metrics(),
                },
            )
            return

        if any(path == p or path.startswith(p + "/") for p in BYPASS_PREFIXES):
            await self.app(scope, receive, send)
            return

        self._active_requests += 1
        self._total_requests += 1
        headers = self._extract_headers(scope)
        req_id = headers.get("x-request-id") or f"{self._req_id_prefix}-{self._total_requests:x}"
        peer_ip = str(scope["client"][0]) if scope.get("client") else "127.0.0.1"
        client_ip = resolve_client_ip(
            peer_ip, headers, trust_proxy=self.trust_proxy, trusted_networks=self.trusted_networks
        )
        session_id = self._extract_session_id(headers)
        user_agent = headers.get("user-agent", "")
        headers_preview = extract_inspectable_headers(headers)
        header_count = len(headers)

        # STREAMING-SAFE BODY INSPECTION (>64 KB & multi-MB uploads pass 100% unmodified!)
        # Fast-path bypasses body stream/content-type work completely on GET/HEAD/OPTIONS requests.
        prefetched_messages: List[Dict[str, Any]] = []
        body_fully_buffered = True
        inspect_bytes = b""
        body_text = ""
        eff_content_len = 0

        if method in ("POST", "PUT", "PATCH", "DELETE"):
            cl_hdr = headers.get("content-length") or ""
            declared_content_len = int(cl_hdr) if cl_hdr.isdigit() else 0
            content_type = headers.get("content-type", "").lower()
            base_ct = content_type.split(";")[0].strip()
            is_binary = base_ct.startswith(
                (
                    "image/",
                    "video/",
                    "audio/",
                    "font/",
                    "application/octet-stream",
                    "application/pdf",
                    "application/zip",
                    "application/gzip",
                )
            )
            is_multipart = "multipart/form-data" in content_type
            head_limit = min(self.max_inspect_bytes, 32768) if is_multipart else self.max_inspect_bytes
            tail_limit = 0 if is_multipart else 16384
            peek_limit = head_limit + tail_limit
            inspect_chunks: List[bytes] = []
            inspected_bytes = 0
            if not is_binary:
                while inspected_bytes < peek_limit:
                    msg = await receive()
                    prefetched_messages.append(msg)
                    if msg.get("type") != "http.request":
                        break
                    part = msg.get("body", b"")
                    if part:
                        take = min(len(part), peek_limit - inspected_bytes)
                        inspect_chunks.append(part[:take])
                        inspected_bytes += len(part)
                    if not msg.get("more_body", False):
                        break
                    if inspected_bytes >= peek_limit:
                        body_fully_buffered = False
                        break
            if inspect_chunks:
                inspect_bytes = b"".join(inspect_chunks)
                body_text = inspect_bytes.decode("utf-8", errors="ignore")
            eff_content_len = max(declared_content_len, inspected_bytes)

        def record_event(
            status_code: int,
            decision: str,
            reason: str = "",
            rule_id: Optional[str] = None,
            threat_score: float = 0.0,
            ml_score: float = 0.0,
        ) -> None:
            latency_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            self._active_requests = max(0, self._active_requests - 1)
            if status_code >= 500:
                self._error_requests += 1
            if self.bg_enabled:
                self._telemetry_queue.append(
                    {
                        "client_ip": client_ip,
                        "session_id": session_id,
                        "method": method,
                        "path": path,
                        "query_string": query_string[:1024],
                        "body_preview": body_text[:1024],
                        "user_agent": user_agent[:256],
                        "header_count": header_count,
                        "content_length": eff_content_len,
                        "status_code": status_code,
                        "latency_ms": latency_ms,
                        "decision": decision,
                        "reason": reason,
                        "rule_id": rule_id,
                        "threat_score": threat_score,
                        "ml_score": ml_score,
                        "replica_id": self.replica_id,
                        "service_name": self.service_name,
                        "timestamp": time.time(),
                    }
                )

        is_autonomous = self.mode == "autonomous"

        # 1. Trapped attacker check (local O(1) + optional Redis)
        trapped = self.rule_cache.is_client_trapped(client_ip, session_id)
        if trapped is None and self.redis_adapter.connected:
            remote_trap = await self.redis_adapter.get_trapped_client(client_ip)
            if remote_trap:
                self.rule_cache.trap_client(client_ip, reason=remote_trap.get("reason", "Shared trap"))
                trapped = self.rule_cache.is_client_trapped(client_ip, session_id)
        if trapped and is_autonomous:
            hp_url = trapped.get("honeypot_url") or self.rule_cache.honeypot_url
            status = await self._proxy_to_honeypot(
                method, full_path, headers, inspect_bytes, hp_url, client_ip, session_id, trapped["reason"], send
            )
            record_event(status, "HONEYPOT", trapped["reason"], threat_score=0.95)
            return

        # 2. Permanently blocked clients
        blocked = self.rule_cache.is_client_blocked(client_ip, session_id)
        if blocked and is_autonomous:
            await self._send_json(
                send, 403, {"error": "Forbidden", "message": "Request blocked by AegisOS Autonomous Defense"}
            )
            record_event(403, "BLOCKED", blocked["reason"], threat_score=1.0)
            return

        # 3. Hot-pushed active adaptive rules (multi-pass canonicalized inside match_rules)
        matched = self.rule_cache.match_rules(f"{path}?{query_string} {body_text}") if self.rule_cache.rules else None
        if matched and is_autonomous:
            if matched.action == "block":
                await self._send_json(
                    send,
                    403,
                    {"error": "Forbidden", "message": "Blocked by AegisOS Adaptive Immunity", "rule_id": matched.id},
                )
                record_event(403, "BLOCKED", f"Matched {matched.name}", rule_id=matched.id, threat_score=1.0)
                return
            if matched.action == "honeypot":
                self.rule_cache.trap_client(client_ip, reason=f"Matched {matched.name}")
                status = await self._proxy_to_honeypot(
                    method,
                    full_path,
                    headers,
                    inspect_bytes,
                    self.rule_cache.honeypot_url,
                    client_ip,
                    session_id,
                    matched.name,
                    send,
                )
                record_event(status, "HONEYPOT", f"Matched {matched.name}", rule_id=matched.id, threat_score=0.98)
                return

        # 4. Adaptive per-client rate limiting (distributed via Redis when configured)
        if is_autonomous:
            rl = self.rate_limiter.check(client_ip)
            allowed = rl.allowed
            if allowed and self.redis_adapter.connected:
                dist_ok = await self.redis_adapter.check_distributed_rate_limit(
                    client_ip, rl.limit, 10.0 if rl.is_targeted else 60.0
                )
                if dist_ok is False:
                    allowed = False
            if not allowed:
                await self._send_json(
                    send,
                    429,
                    {"error": "Too Many Requests", "message": rl.reason, "retry_after": rl.retry_after_sec or 10},
                    extra_headers=[
                        (b"retry-after", str(rl.retry_after_sec or 10).encode("ascii")),
                        (b"x-aegis-decision", b"RATE_LIMITED"),
                    ],
                )
                record_event(429, "RATE_LIMITED", rl.reason, threat_score=0.65)
                return

        # 5. Deep inspect with Engine ONLY for suspicious payloads / auth endpoints
        if self.rule_cache.needs_deep_inspect(
            path, query_string, body_text, client_ip, user_agent=user_agent, headers_preview=headers_preview
        ):
            verdict = await self._inspect_with_engine(
                {
                    "client_ip": client_ip,
                    "session_id": session_id,
                    "method": method,
                    "path": path,
                    "query_string": query_string[: self.max_inspect_bytes],
                    "body_preview": body_text[: self.max_inspect_bytes + 16384],
                    "user_agent": user_agent[:512],
                    "headers_preview": headers_preview,
                    "content_type": headers.get("content-type", ""),
                    "header_count": header_count,
                    "content_length": eff_content_len,
                    "replica_id": self.replica_id,
                    "service_name": self.service_name,
                }
            )
            if verdict is None and is_autonomous:
                if self.fail_mode == "closed":
                    await self._send_json(
                        send,
                        503,
                        {
                            "error": "Service Unavailable",
                            "message": "AegisOS Engine unavailable (fail_mode=closed)",
                            "rule_id": "aegis-fail-closed",
                        },
                        extra_headers=[(b"x-aegis-decision", b"FAIL_CLOSED")],
                    )
                    record_event(503, "BLOCKED", "Engine inspect timeout (fail_mode=closed)", rule_id="aegis-fail-closed", threat_score=0.9)
                    return
                local_sig = self.rule_cache.has_high_confidence_local_signature(
                    path, query_string, body_text, user_agent=user_agent, headers_preview=headers_preview
                )
                if local_sig:
                    await self._send_json(
                        send,
                        403,
                        {
                            "error": "Forbidden",
                            "message": "Blocked by AegisOS Local High-Confidence Fallback (Engine unreachable)",
                            "rule_id": local_sig,
                        },
                        extra_headers=[(b"x-aegis-decision", b"BLOCKED"), (b"x-aegis-fallback", b"local-signature")],
                    )
                    record_event(403, "BLOCKED", "Local high-confidence fallback on Engine timeout", rule_id=local_sig, threat_score=0.95)
                    return
            if verdict and is_autonomous:
                dec = verdict.get("decision")
                if dec == "HONEYPOT":
                    hp_url = verdict.get("honeypot_url") or self.rule_cache.honeypot_url
                    self.rule_cache.trap_client(client_ip, reason=verdict.get("reason", "Threat"), honeypot_url=hp_url)
                    status = await self._proxy_to_honeypot(
                        method,
                        full_path,
                        headers,
                        inspect_bytes,
                        hp_url,
                        client_ip,
                        session_id,
                        verdict.get("reason", "Threat"),
                        send,
                    )
                    record_event(
                        status,
                        "HONEYPOT",
                        verdict.get("reason", "Detected by Engine"),
                        rule_id=verdict.get("rule_id"),
                        threat_score=float(verdict.get("threat_score", 0.9)),
                        ml_score=float(verdict.get("ml_score", 0.0)),
                    )
                    return
                if dec == "BLOCKED":
                    await self._send_json(
                        send,
                        403,
                        {
                            "error": "Forbidden",
                            "message": "Blocked by AegisOS Adaptive Immunity",
                            "rule_id": verdict.get("rule_id"),
                        },
                    )
                    record_event(
                        403,
                        "BLOCKED",
                        verdict.get("reason", "Blocked by Engine"),
                        rule_id=verdict.get("rule_id"),
                        threat_score=float(verdict.get("threat_score", 1.0)),
                        ml_score=float(verdict.get("ml_score", 0.0)),
                    )
                    return
                if dec == "RATE_LIMITED":
                    await self._send_json(
                        send,
                        429,
                        {"error": "Too Many Requests", "message": verdict.get("reason", "Rate limited")},
                        extra_headers=[(b"retry-after", b"10"), (b"x-aegis-decision", b"RATE_LIMITED")],
                    )
                    record_event(429, "RATE_LIMITED", verdict.get("reason", "Rate limited"), threat_score=0.7)
                    return

        # 6. Safe HTTP Response Cache (Authorization/Cookie/Cache-Control/Set-Cookie/Vary/Byte-budget safe)
        cache_ttl = self.response_cache.get_ttl_for_request(method, path, headers) if is_autonomous else 0.0
        if cache_ttl > 0:
            cached = self.response_cache.get(method, full_path, headers)
            if cached is not None:
                out_headers = list(cached.headers) + [
                    (b"x-aegis-cache", b"HIT"),
                    (b"x-aegis-replica", self.replica_id.encode("ascii")),
                    (b"x-request-id", req_id.encode("ascii")),
                ]
                await send({"type": "http.response.start", "status": cached.status, "headers": out_headers})
                await send({"type": "http.response.body", "body": cached.body})
                record_event(
                    cached.status,
                    "CACHED",
                    "Emergency cache hit" if self.response_cache.emergency_mode else "Slow-endpoint cache hit",
                )
                return

        # 7. Streaming replay_receive(): yields prefetched chunks then streams ALL remaining bytes!
        prefetch_idx = 0

        async def replay_receive() -> Dict[str, Any]:
            nonlocal prefetch_idx
            if prefetch_idx < len(prefetched_messages):
                msg = prefetched_messages[prefetch_idx]
                prefetch_idx += 1
                return msg
            if body_fully_buffered and prefetched_messages:
                return {"type": "http.request", "body": b"", "more_body": False}
            return await receive()

        captured_status = 200
        captured_headers: List[Tuple[bytes, bytes]] = []
        captured_chunks: List[bytes] = []
        captured_bytes = 0

        async def capture_send(message: Dict[str, Any]) -> None:
            nonlocal captured_status, captured_headers, captured_bytes
            if message["type"] == "http.response.start":
                captured_status = int(message.get("status", 200))
                hdrs = list(message.get("headers", []))
                hdrs.append((b"x-aegis-replica", self.replica_id.encode("ascii")))
                hdrs.append((b"x-request-id", req_id.encode("ascii")))
                captured_headers = hdrs
                message = {**message, "headers": hdrs}
            elif message["type"] == "http.response.body" and cache_ttl > 0:
                chunk = message.get("body", b"")
                if chunk and captured_bytes <= self.response_cache.max_entry_bytes:
                    captured_chunks.append(chunk)
                    captured_bytes += len(chunk)
                if not message.get("more_body", False) and captured_bytes <= self.response_cache.max_entry_bytes:
                    self.response_cache.set(
                        method,
                        full_path,
                        captured_status,
                        [
                            (k, v)
                            for k, v in captured_headers
                            if k.lower() not in (b"x-aegis-cache", b"x-aegis-replica", b"x-request-id")
                        ],
                        b"".join(captured_chunks),
                        cache_ttl,
                        req_headers=headers,
                    )
            await send(message)

        effective_receive = replay_receive if prefetched_messages else receive
        try:
            await self.app(scope, effective_receive, capture_send)
            record_event(captured_status, "NORMAL")
        except Exception:
            record_event(500, "NORMAL", reason="Unhandled application exception")
            raise
