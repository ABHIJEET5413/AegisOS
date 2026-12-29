from __future__ import annotations

import io
import json
import os
import re
import socket
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Tuple

import httpx
import psutil

from .ip_resolver import compile_trusted_proxies, resolve_client_ip
from .rate_limiter import RateLimiter
from .response_cache import ResponseCache
from .rule_cache import RuleCache, extract_inspectable_headers

BYPASS_PREFIXES = ("/health", "/healthz", "/readyz", "/metrics")
BINARY_PREFIXES = (
    "image/",
    "video/",
    "audio/",
    "font/",
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
)
STRIP_DECEPTION_HEADERS = {
    "x-aegis-honeypot",
    "x-aegis-canary",
    "x-honeypot-node",
    "x-powered-by",
    "transfer-encoding",
    "connection",
}
COOKIE_SID_RE = re.compile(r"(?:^|;\s*)(?:session_id|sid|aegis_sid)=([^;]+)", re.IGNORECASE)


class _ChainedWSGIStream:
    """
    Zero-copy streaming WSGI input wrapper: serves the bounded peeked bytes first,
    then streams remaining bytes directly from the original `wsgi.input` stream so
    multi-MB uploads pass byte-for-byte intact while closing >64 KB padding bypasses.
    """

    def __init__(self, peeked: bytes, orig_stream: Any) -> None:
        self._buf = io.BytesIO(peeked)
        self._orig = orig_stream

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            head = self._buf.read()
            tail = self._orig.read() if self._orig is not None else b""
            return head + (tail or b"")
        if size == 0:
            return b""
        head = self._buf.read(size)
        remaining = size - len(head)
        if remaining > 0 and self._orig is not None:
            tail = self._orig.read(remaining)
            if tail:
                return head + tail
        return head

    def readline(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            line = self._buf.readline()
            if line.endswith(b"\n") or self._orig is None:
                return line
            return line + (self._orig.readline() or b"")
        line = self._buf.readline(size)
        if len(line) >= size or line.endswith(b"\n") or self._orig is None:
            return line
        return line + (self._orig.readline(size - len(line)) or b"")

    def readlines(self, hint: int = -1) -> List[bytes]:
        lines: List[bytes] = []
        total = 0
        while True:
            line = self.readline()
            if not line:
                break
            lines.append(line)
            total += len(line)
            if hint is not None and hint > 0 and total >= hint:
                break
        return lines

    def __iter__(self) -> Iterable[bytes]:
        while True:
            line = self.readline()
            if not line:
                break
            yield line


class AegisWSGIMiddleware:
    """
    Production PEP 3333 WSGI Middleware for Flask, Django, Gunicorn, and uWSGI.

    3-Line Flask Integration:
        from aegis_sdk import AegisWSGIMiddleware
        app.wsgi_app = AegisWSGIMiddleware(
            app.wsgi_app,
            engine_url=os.environ["AEGIS_ENGINE_URL"],
            api_key=os.environ["AEGIS_SDK_API_KEY"],
            service_name="flask-api",
        )
    """

    def __init__(
        self,
        app: Callable[..., Any],
        engine_url: Optional[str] = None,
        api_key: Optional[str] = None,
        honeypot_url: Optional[str] = None,
        service_name: Optional[str] = None,
        replica_id: Optional[str] = None,
        mode: Optional[str] = None,
        inspect_timeout_sec: float = 0.25,
        fail_mode: Optional[str] = None,
        trust_proxy: bool = False,
        trusted_proxies: Optional[List[str]] = None,
        max_inspect_bytes: int = 131072,
        default_rate_limit_rpm: int = 600,
        max_cache_entries: int = 1000,
        max_cache_entry_bytes: int = 256 * 1024,
        max_cache_memory_bytes: int = 32 * 1024 * 1024,
        public_cache_routes: Optional[List[str]] = None,
        disable_background_sync: bool = False,
    ) -> None:
        self.app = app
        self.engine_url = (engine_url or os.getenv("AEGIS_ENGINE_URL", "http://engine:9000")).rstrip("/")
        self.api_key = api_key if api_key is not None else os.getenv("AEGIS_SDK_API_KEY", "")
        self.honeypot_url = (honeypot_url or os.getenv("AEGIS_HONEYPOT_URL", "http://honeypot:5000")).rstrip("/")
        self.service_name = service_name or os.getenv("AEGIS_SERVICE_NAME", "default")
        self.replica_id = replica_id or os.getenv("AEGIS_REPLICA_ID", socket.gethostname())
        self.mode = mode or os.getenv("AEGIS_MODE", "autonomous")
        self.inspect_timeout_sec = inspect_timeout_sec
        raw_fm = (fail_mode if fail_mode is not None else os.getenv("AEGIS_FAIL_MODE", "open")).strip().lower()
        self.fail_mode = "closed" if raw_fm == "closed" else "open"
        self.trust_proxy = bool(trust_proxy)
        self.trusted_networks = compile_trusted_proxies(trusted_proxies or [])
        raw_inspect = max_inspect_bytes if max_inspect_bytes != 131072 else int(os.getenv("AEGIS_MAX_INSPECT_BYTES", "131072"))
        self.max_inspect_bytes = min(262144, max(1024, int(raw_inspect)))
        self.bg_enabled = not disable_background_sync

        self.rule_cache = RuleCache(honeypot_url=self.honeypot_url)
        self.response_cache = ResponseCache(
            max_entries=max_cache_entries,
            max_entry_bytes=max_cache_entry_bytes,
            max_memory_bytes=max_cache_memory_bytes,
            public_cache_routes=public_cache_routes or [],
        )
        self.rate_limiter = RateLimiter(default_limit=default_rate_limit_rpm, default_window_sec=60.0)
        self._client = httpx.Client(timeout=httpx.Timeout(3.5, connect=1.0), trust_env=False)
        self._proc = psutil.Process(os.getpid())
        self._proc.cpu_percent(interval=None)
        self._start_time = time.time()
        self._total_requests = 0
        self._active_requests = 0
        self._error_requests = 0
        self._telemetry_queue: Deque[Dict[str, Any]] = deque(maxlen=2000)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._bg_thread: Optional[threading.Thread] = None

        if self.bg_enabled:
            self._bg_thread = threading.Thread(target=self._background_sync_loop, name="aegis-wsgi-sync", daemon=True)
            self._bg_thread.start()

    def _auth_headers(self) -> Dict[str, str]:
        hdrs = {"Content-Type": "application/json"}
        if self.api_key:
            hdrs["X-Aegis-SDK-Key"] = self.api_key
        return hdrs

    def _extract_headers(self, environ: Dict[str, Any]) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        for k, v in environ.items():
            if k.startswith("HTTP_"):
                headers[k[5:].replace("_", "-").lower()] = str(v)
        if "CONTENT_TYPE" in environ and environ["CONTENT_TYPE"]:
            headers["content-type"] = str(environ["CONTENT_TYPE"])
        if "CONTENT_LENGTH" in environ and environ["CONTENT_LENGTH"]:
            headers["content-length"] = str(environ["CONTENT_LENGTH"])
        return headers

    def _extract_session_id(self, headers: Dict[str, str]) -> str:
        if headers.get("x-session-id"):
            return headers["x-session-id"]
        m = COOKIE_SID_RE.search(headers.get("cookie", ""))
        return m.group(1) if m else ""

    def _sample_metrics(self) -> Dict[str, Any]:
        mem = self._proc.memory_info()
        return {
            "replica_id": self.replica_id,
            "hostname": socket.gethostname(),
            "pid": os.getpid(),
            "cpu_percent": round(float(self._proc.cpu_percent(interval=None)), 2),
            "memory_mb": round(mem.rss / (1024 * 1024), 2),
            "memory_percent": round(float(self._proc.memory_percent()), 2),
            "active_requests": self._active_requests,
            "total_requests": self._total_requests,
            "error_requests": self._error_requests,
            "uptime_sec": round(time.time() - self._start_time, 1),
            "timestamp": time.time(),
        }

    def render_prometheus_metrics(self) -> str:
        m = self._sample_metrics()
        cs = self.response_cache.get_stats()
        rl = self.rate_limiter.get_stats()
        rc = self.rule_cache.get_stats()
        return "\n".join(
            [
                "# TYPE aegis_sdk_requests_total counter",
                f'aegis_sdk_requests_total{{service="{self.service_name}",replica="{self.replica_id}"}} {m["total_requests"]}',
                "# TYPE aegis_sdk_cache_hits_total counter",
                f'aegis_sdk_cache_hits_total{{service="{self.service_name}",replica="{self.replica_id}"}} {cs["hits"]}',
                "# TYPE aegis_sdk_cache_memory_bytes gauge",
                f'aegis_sdk_cache_memory_bytes{{service="{self.service_name}",replica="{self.replica_id}"}} {cs["memory_bytes"]}',
                "# TYPE aegis_sdk_rate_limited_total counter",
                f'aegis_sdk_rate_limited_total{{service="{self.service_name}",replica="{self.replica_id}"}} {rl["total_limited"]}',
                "# TYPE aegis_sdk_rule_hits_total counter",
                f'aegis_sdk_rule_hits_total{{service="{self.service_name}",replica="{self.replica_id}"}} {rc["rule_match_hits"]}',
                "# TYPE aegis_sdk_memory_rss_bytes gauge",
                f'aegis_sdk_memory_rss_bytes{{service="{self.service_name}",replica="{self.replica_id}"}} {int(m["memory_mb"] * 1024 * 1024)}',
                "",
            ]
        )

    def _background_sync_loop(self) -> None:
        last_policy = 0.0
        while not self._stop_event.is_set():
            now = time.time()
            # Periodic policy poll (rules + trapped clients)
            if now - last_policy >= 5.0:
                last_policy = now
                try:
                    resp = self._client.get(
                        f"{self.engine_url}/api/v1/sdk/policy",
                        params={"service_name": self.service_name},
                        headers=self._auth_headers(),
                        timeout=2.0,
                    )
                    if resp.status_code == 200:
                        self.rule_cache.sync_policy(resp.json())
                except Exception:
                    pass
            # Flush telemetry batch
            batch: List[Dict[str, Any]] = []
            with self._lock:
                while self._telemetry_queue and len(batch) < 60:
                    batch.append(self._telemetry_queue.popleft())
            if batch:
                try:
                    self._client.post(
                        f"{self.engine_url}/api/v1/telemetry",
                        headers=self._auth_headers(),
                        json={
                            "service_name": self.service_name,
                            "replica_id": self.replica_id,
                            "sdk": "python-wsgi",
                            "events": batch,
                            "host_metrics": self._sample_metrics(),
                        },
                        timeout=2.0,
                    )
                except Exception:
                    pass
            self._stop_event.wait(1.0)

    def close(self) -> None:
        self._stop_event.set()
        if self._bg_thread is not None and self._bg_thread.is_alive():
            self._bg_thread.join(timeout=2.0)
        self._client.close()

    def _inspect_with_engine(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            resp = self._client.post(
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

    def _proxy_to_honeypot(
        self,
        method: str,
        full_path: str,
        headers: Dict[str, str],
        body_bytes: bytes,
        honeypot_url: str,
        client_ip: str,
        session_id: str,
        trap_reason: str,
        start_response: Callable[..., Any],
    ) -> Tuple[int, List[bytes]]:
        fwd_headers = {k: v for k, v in headers.items() if k not in ("host", "content-length")}
        fwd_headers["x-aegis-service-name"] = self.service_name
        fwd_headers["x-aegis-client-ip"] = client_ip
        fwd_headers["x-aegis-session-id"] = session_id
        fwd_headers["x-aegis-trap-reason"] = trap_reason
        fwd_headers["x-forwarded-for"] = client_ip
        try:
            resp = self._client.request(
                method,
                f"{honeypot_url.rstrip('/')}{full_path}",
                headers=fwd_headers,
                content=body_bytes if body_bytes else None,
                timeout=3.5,
            )
            out_headers = [
                (k, v)
                for k, v in resp.headers.items()
                if k.lower() not in STRIP_DECEPTION_HEADERS and k.lower() != "content-length"
            ]
            out_headers.append(("Content-Length", str(len(resp.content))))
            start_response(f"{resp.status_code} OK", out_headers)
            return resp.status_code, [resp.content]
        except Exception:
            fallback = json.dumps({"status": "ok", "data": []}).encode("utf-8")
            start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(fallback)))])
            return 200, [fallback]

    def _json_response(
        self,
        start_response: Callable[..., Any],
        status_line: str,
        payload: Dict[str, Any],
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> List[bytes]:
        body = json.dumps(payload).encode("utf-8")
        hdrs = [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("X-Aegis-Replica", self.replica_id),
        ]
        if extra_headers:
            hdrs.extend(extra_headers)
        start_response(status_line, hdrs)
        return [body]

    def __call__(self, environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        start_perf = time.perf_counter()
        path = str(environ.get("PATH_INFO", "/") or "/")
        query_string = str(environ.get("QUERY_STRING", "") or "")
        full_path = f"{path}?{query_string}" if query_string else path
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()

        if path == "/_aegis/metrics":
            body = self.render_prometheus_metrics().encode("utf-8")
            start_response(
                "200 OK",
                [("Content-Type", "text/plain; version=0.0.4; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]

        if path == "/_aegis/status":
            return self._json_response(
                start_response,
                "200 OK",
                {
                    "sdk": "aegis-sdk-python-wsgi",
                    "version": "6.0.0",
                    "mode": self.mode,
                    "fail_mode": self.fail_mode,
                    "service_name": self.service_name,
                    "replica_id": self.replica_id,
                    "rules": self.rule_cache.get_stats(),
                    "cache": self.response_cache.get_stats(),
                    "rate_limit": self.rate_limiter.get_stats(),
                    "metrics": self._sample_metrics(),
                },
            )

        if any(path == p or path.startswith(p + "/") for p in BYPASS_PREFIXES):
            return self.app(environ, start_response)

        self._active_requests += 1
        self._total_requests += 1

        headers = self._extract_headers(environ)
        req_id = headers.get("x-request-id") or uuid.uuid4().hex[:16]
        peer_ip = str(environ.get("REMOTE_ADDR") or "127.0.0.1")
        client_ip = resolve_client_ip(
            peer_ip, headers, trust_proxy=self.trust_proxy, trusted_networks=self.trusted_networks
        )
        session_id = self._extract_session_id(headers)
        user_agent = headers.get("user-agent", "")
        headers_preview = extract_inspectable_headers(headers)
        header_count = len(headers)
        cl_raw = headers.get("content-length", "")
        declared_len = int(cl_raw) if cl_raw.isdigit() else 0

        # Streaming-safe bounded body peek (closes >64 KB padding bypass while keeping multi-MB intact)
        content_type = headers.get("content-type", "").lower()
        base_ct = content_type.split(";")[0].strip()
        is_binary = any(base_ct.startswith(p) for p in BINARY_PREFIXES)
        is_multipart = "multipart/form-data" in content_type
        head_limit = min(self.max_inspect_bytes, 32768) if is_multipart else self.max_inspect_bytes
        tail_limit = 0 if is_multipart else 16384
        peek_limit = head_limit + tail_limit

        peeked_bytes = b""
        if method in ("POST", "PUT", "PATCH", "DELETE") and not is_binary and "wsgi.input" in environ:
            orig_stream = environ["wsgi.input"]
            to_read = min(declared_len, peek_limit) if declared_len > 0 else peek_limit
            peeked_bytes = orig_stream.read(to_read) or b""
            environ["wsgi.input"] = _ChainedWSGIStream(peeked_bytes, orig_stream)

        body_text = peeked_bytes.decode("utf-8", errors="ignore")
        eff_content_len = max(declared_len, len(peeked_bytes))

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
                with self._lock:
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

        # 1. Trapped attacker silent rerouting
        trapped = self.rule_cache.is_client_trapped(client_ip, session_id)
        if trapped and is_autonomous:
            hp_url = trapped.get("honeypot_url") or self.rule_cache.honeypot_url
            st, out = self._proxy_to_honeypot(
                method, full_path, headers, peeked_bytes, hp_url, client_ip, session_id, trapped["reason"], start_response
            )
            record_event(st, "HONEYPOT", trapped["reason"], threat_score=0.95)
            return out

        # 2. Permanently blocked clients
        blocked = self.rule_cache.is_client_blocked(client_ip, session_id)
        if blocked and is_autonomous:
            record_event(403, "BLOCKED", blocked["reason"], threat_score=1.0)
            return self._json_response(
                start_response,
                "403 Forbidden",
                {"error": "Forbidden", "message": "Request blocked by AegisOS Autonomous Defense"},
            )

        # 3. Hot-pushed active adaptive rules
        matched = self.rule_cache.match_rules(f"{path}?{query_string} {body_text}")
        if matched and is_autonomous:
            if matched.action == "block":
                record_event(403, "BLOCKED", f"Matched {matched.name}", rule_id=matched.id, threat_score=1.0)
                return self._json_response(
                    start_response,
                    "403 Forbidden",
                    {"error": "Forbidden", "message": "Blocked by AegisOS Adaptive Immunity", "rule_id": matched.id},
                )
            if matched.action == "honeypot":
                self.rule_cache.trap_client(client_ip, reason=f"Matched {matched.name}")
                st, out = self._proxy_to_honeypot(
                    method,
                    full_path,
                    headers,
                    peeked_bytes,
                    self.rule_cache.honeypot_url,
                    client_ip,
                    session_id,
                    matched.name,
                    start_response,
                )
                record_event(st, "HONEYPOT", f"Matched {matched.name}", rule_id=matched.id, threat_score=0.98)
                return out

        # 4. Adaptive sliding-window rate limiting
        if is_autonomous:
            rl = self.rate_limiter.check(client_ip)
            if not rl.allowed:
                record_event(429, "RATE_LIMITED", rl.reason, threat_score=0.65)
                return self._json_response(
                    start_response,
                    "429 Too Many Requests",
                    {"error": "Too Many Requests", "message": rl.reason, "retry_after": rl.retry_after_sec or 10},
                    extra_headers=[
                        ("Retry-After", str(rl.retry_after_sec or 10)),
                        ("X-Aegis-Decision", "RATE_LIMITED"),
                    ],
                )

        # 5. Deep inspect with Engine ONLY for suspicious payloads / sensitive paths
        if self.rule_cache.needs_deep_inspect(
            path, query_string, body_text, client_ip, user_agent=user_agent, headers_preview=headers_preview
        ):
            verdict = self._inspect_with_engine(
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
                    record_event(503, "BLOCKED", "Engine inspect timeout (fail_mode=closed)", rule_id="aegis-fail-closed", threat_score=0.9)
                    return self._json_response(
                        start_response,
                        "503 Service Unavailable",
                        {
                            "error": "Service Unavailable",
                            "message": "AegisOS Engine unavailable (fail_mode=closed)",
                            "rule_id": "aegis-fail-closed",
                        },
                        extra_headers=[("X-Aegis-Decision", "FAIL_CLOSED")],
                    )
                local_sig = self.rule_cache.has_high_confidence_local_signature(
                    path, query_string, body_text, user_agent=user_agent, headers_preview=headers_preview
                )
                if local_sig:
                    record_event(403, "BLOCKED", "Local high-confidence fallback on Engine timeout", rule_id=local_sig, threat_score=0.95)
                    return self._json_response(
                        start_response,
                        "403 Forbidden",
                        {
                            "error": "Forbidden",
                            "message": "Blocked by AegisOS Local High-Confidence Fallback (Engine unreachable)",
                            "rule_id": local_sig,
                        },
                        extra_headers=[("X-Aegis-Decision", "BLOCKED"), ("X-Aegis-Fallback", "local-signature")],
                    )
            if verdict and is_autonomous:
                dec = verdict.get("decision")
                if dec == "HONEYPOT":
                    hp_url = verdict.get("honeypot_url") or self.rule_cache.honeypot_url
                    self.rule_cache.trap_client(client_ip, reason=verdict.get("reason", "Threat"), honeypot_url=hp_url)
                    st, out = self._proxy_to_honeypot(
                        method,
                        full_path,
                        headers,
                        peeked_bytes,
                        hp_url,
                        client_ip,
                        session_id,
                        verdict.get("reason", "Threat"),
                        start_response,
                    )
                    record_event(
                        st,
                        "HONEYPOT",
                        verdict.get("reason", "Detected by Engine"),
                        rule_id=verdict.get("rule_id"),
                        threat_score=float(verdict.get("threat_score", 0.9)),
                        ml_score=float(verdict.get("ml_score", 0.0)),
                    )
                    return out
                if dec == "BLOCKED":
                    record_event(
                        403,
                        "BLOCKED",
                        verdict.get("reason", "Blocked by Engine"),
                        rule_id=verdict.get("rule_id"),
                        threat_score=float(verdict.get("threat_score", 1.0)),
                        ml_score=float(verdict.get("ml_score", 0.0)),
                    )
                    return self._json_response(
                        start_response,
                        "403 Forbidden",
                        {
                            "error": "Forbidden",
                            "message": "Blocked by AegisOS Adaptive Immunity",
                            "rule_id": verdict.get("rule_id"),
                        },
                    )
                if dec == "RATE_LIMITED":
                    record_event(429, "RATE_LIMITED", verdict.get("reason", "Rate limited"), threat_score=0.7)
                    return self._json_response(
                        start_response,
                        "429 Too Many Requests",
                        {"error": "Too Many Requests", "message": verdict.get("reason", "Rate limited")},
                        extra_headers=[("Retry-After", "10"), ("X-Aegis-Decision", "RATE_LIMITED")],
                    )

        # 6. Safe HTTP Response Cache
        cache_ttl = self.response_cache.get_ttl_for_request(method, path, headers) if is_autonomous else 0.0
        if cache_ttl > 0:
            cached = self.response_cache.get(method, full_path, headers)
            if cached is not None:
                out_hdrs = [(k, v) for k, v in cached.headers if k.lower() not in ("content-length", "set-cookie")]
                out_hdrs.extend(
                    [
                        ("X-Aegis-Cache", "HIT"),
                        ("X-Aegis-Replica", self.replica_id),
                        ("X-Request-ID", req_id),
                        ("Content-Length", str(len(cached.body))),
                    ]
                )
                start_response(f"{cached.status} OK", out_hdrs)
                record_event(cached.status, "CACHED", "Safe WSGI cache hit")
                return [cached.body]

        # 7. Fast-path forward to WSGI application
        captured_status = [200]
        captured_headers: List[Tuple[str, str]] = []

        def wrapped_start_response(status: str, response_headers: List[Tuple[str, str]], exc_info: Any = None) -> Any:
            try:
                captured_status[0] = int(status.split(" ", 1)[0])
            except Exception:
                captured_status[0] = 200
            captured_headers.clear()
            captured_headers.extend(response_headers)
            augmented = list(response_headers) + [
                ("X-Aegis-Replica", self.replica_id),
                ("X-Request-ID", req_id),
            ]
            return start_response(status, augmented, exc_info)

        result_iter = self.app(environ, wrapped_start_response)
        if cache_ttl > 0:
            chunks: List[bytes] = []
            try:
                for chunk in result_iter:
                    chunks.append(chunk)
            finally:
                if hasattr(result_iter, "close"):
                    result_iter.close()
            full_body = b"".join(chunks)
            if captured_status[0] == 200:
                self.response_cache.set(
                    method,
                    full_path,
                    200,
                    captured_headers,
                    full_body,
                    cache_ttl,
                    req_headers=headers,
                )
            record_event(captured_status[0], "NORMAL")
            return [full_body]

        def streaming_wrapper() -> Iterable[bytes]:
            try:
                for chunk in result_iter:
                    yield chunk
            finally:
                if hasattr(result_iter, "close"):
                    result_iter.close()
                record_event(captured_status[0], "NORMAL")

        return streaming_wrapper()
