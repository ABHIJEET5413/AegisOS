from __future__ import annotations

import math
import re
import time
from collections import defaultdict, deque
from functools import lru_cache
from typing import Any, Deque, Dict, List, Optional, Tuple

UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
HEX_HASH_SEGMENT_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
INT_SEGMENT_RE = re.compile(r"^\d+$")


@lru_cache(maxsize=4096)
def normalize_route(path: str) -> str:
    """
    Normalizes dynamic path segments (numeric IDs, UUIDs, long hex hashes) so
    per-endpoint latency tracking stays strictly bounded in cardinality.
    Example: /api/v1/users/49123/orders/550e8400-e29b-41d4-a716-446655440000
          -> /api/v1/users/{id}/orders/{uuid}
    """
    if not path or path == "/":
        return "/"
    clean = path.split("?", 1)[0]
    parts = clean.split("/")
    normalized: List[str] = []
    for seg in parts:
        if not seg:
            continue
        if UUID_SEGMENT_RE.match(seg):
            normalized.append("{uuid}")
        elif INT_SEGMENT_RE.match(seg):
            normalized.append("{id}")
        elif HEX_HASH_SEGMENT_RE.match(seg):
            normalized.append("{hash}")
        else:
            normalized.append(seg)
    return "/" + "/".join(normalized)


def _percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (p / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(idx))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac, 2)


class ServiceTelemetryBucket:
    """Bounded per-service sliding-window telemetry container."""

    def __init__(self) -> None:
        self.req_timestamps: Deque[float] = deque(maxlen=15000)
        self.client_timestamps: Dict[str, Deque[float]] = {}
        self.client_errors: Dict[str, Deque[float]] = {}
        self.client_auth_failures: Dict[str, Deque[float]] = {}
        self.client_last_seen: Dict[str, float] = {}
        self.endpoint_latencies: Dict[str, Deque[Tuple[float, float]]] = {}
        self.replica_metrics: Dict[str, Dict[str, Any]] = {}
        self.timeseries: Deque[Dict[str, Any]] = deque(maxlen=120)
        self.normal_corpus: Deque[str] = deque(maxlen=500)
        self.db_queries: Deque[Dict[str, Any]] = deque(maxlen=300)
        self.db_pool_latest: Dict[str, Dict[str, Any]] = {}
        self.total_requests: int = 0
        self.decision_counts: Dict[str, int] = defaultdict(int)


class TelemetryMonitor:
    """
    Multi-service, memory-bounded MAPE-K Monitor Module.
    Keyed by `service_name` with route normalization, per-service live normal traffic ring
    buffers (for Adaptive Immunity FP regression), DB health metrics, and TTL client eviction.
    """

    def __init__(self, max_tracked_clients: int = 25000, client_idle_ttl_sec: float = 600.0) -> None:
        self.max_tracked_clients = max_tracked_clients
        self.client_idle_ttl_sec = client_idle_ttl_sec
        self._services: Dict[str, ServiceTelemetryBucket] = {}
        self._last_eviction_ts: float = time.time()

    def _bucket(self, service_name: str) -> ServiceTelemetryBucket:
        key = (service_name or "default").strip() or "default"
        b = self._services.get(key)
        if b is None:
            b = ServiceTelemetryBucket()
            self._services[key] = b
        return b

    def list_services(self) -> List[str]:
        return sorted(self._services.keys())

    def record_request(self, event: Dict[str, Any]) -> str:
        svc = str(event.get("service_name") or "default")
        b = self._bucket(svc)
        now = float(event.get("timestamp") or time.time())

        b.req_timestamps.append(now)
        b.total_requests += 1

        decision = str(event.get("decision") or "NORMAL")
        b.decision_counts[decision] += 1

        client_ip = str(event.get("client_ip") or "127.0.0.1")
        if client_ip not in b.client_timestamps:
            b.client_timestamps[client_ip] = deque(maxlen=500)
        b.client_timestamps[client_ip].append(now)
        b.client_last_seen[client_ip] = now

        status = int(event.get("status_code") or 200)
        raw_path = str(event.get("path") or "/")
        norm_path = normalize_route(raw_path)
        method = str(event.get("method") or "GET").upper()
        latency_ms = float(event.get("latency_ms") or 0.0)

        if status >= 400:
            if client_ip not in b.client_errors:
                b.client_errors[client_ip] = deque(maxlen=300)
            b.client_errors[client_ip].append(now)

        if status in (401, 403) and any(k in norm_path.lower() for k in ("/login", "/auth", "/signin", "/token")):
            if client_ip not in b.client_auth_failures:
                b.client_auth_failures[client_ip] = deque(maxlen=100)
            b.client_auth_failures[client_ip].append(now)

        # Track normalized endpoint latencies (bounded max 200 distinct route templates per service)
        if decision == "NORMAL" and not norm_path.startswith(("/health", "/healthz", "/readyz", "/_aegis")):
            ep_key = f"{method} {norm_path}"
            if ep_key not in b.endpoint_latencies and len(b.endpoint_latencies) < 200:
                b.endpoint_latencies[ep_key] = deque(maxlen=300)
            if ep_key in b.endpoint_latencies:
                b.endpoint_latencies[ep_key].append((now, latency_ms))

            # Feed real normal traffic into the per-service Adaptive Immunity benign ring buffer
            if 200 <= status < 400:
                qs = str(event.get("query_string") or "")[:300]
                body = str(event.get("body_preview") or "")[:300]
                sample = f"{raw_path}?{qs} {body}".strip() if (qs or body) else raw_path
                b.normal_corpus.append(sample)

        if now - self._last_eviction_ts > 30.0:
            self.evict_stale_clients()

        return norm_path

    def evict_stale_clients(self) -> int:
        now = time.time()
        self._last_eviction_ts = now
        cutoff = now - self.client_idle_ttl_sec
        evicted = 0
        for b in self._services.values():
            stale = [ip for ip, ts in b.client_last_seen.items() if ts < cutoff]
            for ip in stale:
                b.client_last_seen.pop(ip, None)
                b.client_timestamps.pop(ip, None)
                b.client_errors.pop(ip, None)
                b.client_auth_failures.pop(ip, None)
                evicted += 1
            # Hard cardinality cap if under distributed DDoS from > max_tracked_clients unique IPs
            if len(b.client_last_seen) > self.max_tracked_clients:
                oldest = sorted(b.client_last_seen.items(), key=lambda kv: kv[1])[
                    : len(b.client_last_seen) - self.max_tracked_clients
                ]
                for ip, _ in oldest:
                    b.client_last_seen.pop(ip, None)
                    b.client_timestamps.pop(ip, None)
                    b.client_errors.pop(ip, None)
                    b.client_auth_failures.pop(ip, None)
                    evicted += 1
        return evicted

    def get_normal_corpus(self, service_name: str) -> List[str]:
        b = self._services.get(service_name)
        return list(b.normal_corpus) if b else []

    def record_host_metrics(self, service_name: str, replica_id: str, metrics: Dict[str, Any]) -> None:
        b = self._bucket(service_name)
        m = dict(metrics)
        m["service_name"] = service_name
        m["replica_id"] = replica_id
        m["last_seen"] = time.time()
        b.replica_metrics[replica_id] = m

    def remove_replica_metrics(self, service_name: str, replica_id: str) -> None:
        b = self._services.get(service_name)
        if b:
            b.replica_metrics.pop(replica_id, None)

    def record_db_queries(self, service_name: str, queries: List[Dict[str, Any]]) -> None:
        b = self._bucket(service_name)
        for q in queries:
            b.db_queries.append(q)
            if int(q.get("pool_total") or 0) > 0:
                db_type = str(q.get("db_type") or "postgres")
                b.db_pool_latest[db_type] = {
                    "db_type": db_type,
                    "pool_total": int(q.get("pool_total") or 0),
                    "pool_active": int(q.get("pool_active") or 0),
                    "pool_idle": int(q.get("pool_idle") or 0),
                    "pool_waiting": int(q.get("pool_waiting") or 0),
                    "saturation_pct": round(
                        (int(q.get("pool_active") or 0) / max(1, int(q.get("pool_total") or 1))) * 100.0, 1
                    ),
                    "updated_at": time.time(),
                }

    def get_db_health_summary(self, service_name: Optional[str] = None, slow_ms: float = 150.0) -> Dict[str, Any]:
        buckets = (
            [self._services[service_name]]
            if (service_name and service_name != "*" and service_name in self._services)
            else list(self._services.values())
        )
        all_q: List[Dict[str, Any]] = []
        pools: List[Dict[str, Any]] = []
        for b in buckets:
            all_q.extend(b.db_queries)
            pools.extend(b.db_pool_latest.values())
        durations = sorted([float(q.get("duration_ms") or 0.0) for q in all_q])
        slow_queries = [q for q in all_q if float(q.get("duration_ms") or 0.0) >= slow_ms]
        error_queries = [q for q in all_q if q.get("error")]
        return {
            "total_queries": len(all_q),
            "slow_query_count": len(slow_queries),
            "error_count": len(error_queries),
            "p50_ms": _percentile(durations, 50),
            "p95_ms": _percentile(durations, 95),
            "p99_ms": _percentile(durations, 99),
            "pools": pools,
            "recent_slow_queries": slow_queries[-20:][::-1],
        }

    def get_rps(self, service_name: Optional[str] = None, window_sec: float = 5.0) -> float:
        cutoff = time.time() - window_sec
        buckets = (
            [self._services[service_name]]
            if (service_name and service_name != "*" and service_name in self._services)
            else list(self._services.values())
        )
        count = 0
        for b in buckets:
            for ts in reversed(b.req_timestamps):
                if ts >= cutoff:
                    count += 1
                else:
                    break
        return round(count / max(0.5, window_sec), 2)

    def get_client_rpm(self, service_name: str, client_ip: str) -> float:
        b = self._services.get(service_name)
        if not b:
            return 0.0
        q = b.client_timestamps.get(client_ip)
        if not q:
            return 0.0
        cutoff = time.time() - 60.0
        while q and q[0] < cutoff:
            q.popleft()
        return float(len(q))

    def get_client_error_ratio(self, service_name: str, client_ip: str, window_sec: float = 60.0) -> float:
        b = self._services.get(service_name)
        if not b:
            return 0.0
        total_q = b.client_timestamps.get(client_ip)
        if not total_q:
            return 0.0
        cutoff = time.time() - window_sec
        if window_sec == 60.0:
            while total_q and total_q[0] < cutoff:
                total_q.popleft()
            total = len(total_q)
        else:
            total = sum(1 for ts in total_q if ts >= cutoff)
        if total == 0:
            return 0.0
        err_q = b.client_errors.get(client_ip)
        if not err_q:
            return 0.0
        if window_sec == 60.0:
            while err_q and err_q[0] < cutoff:
                err_q.popleft()
            errs = len(err_q)
        else:
            errs = sum(1 for ts in err_q if ts >= cutoff)
        return round(min(1.0, errs / total), 3)

    def get_client_auth_failures(self, service_name: str, client_ip: str, window_sec: float = 60.0) -> int:
        b = self._services.get(service_name)
        if not b:
            return 0
        q = b.client_auth_failures.get(client_ip)
        if not q:
            return 0
        cutoff = time.time() - window_sec
        while q and q[0] < cutoff:
            q.popleft()
        return len(q)

    def get_top_clients_rps(self, service_name: str, window_sec: float = 5.0) -> List[Tuple[str, float]]:
        b = self._services.get(service_name)
        if not b:
            return []
        cutoff = time.time() - window_sec
        results: List[Tuple[str, float]] = []
        for ip, q in list(b.client_timestamps.items()):
            cnt = 0
            for ts in reversed(q):
                if ts >= cutoff:
                    cnt += 1
                else:
                    break
            if cnt > 0:
                results.append((ip, round(cnt / max(0.5, window_sec), 2)))
        results.sort(key=lambda x: x[1], reverse=True)
        return results[:25]

    def get_endpoint_stats(
        self,
        service_name: Optional[str] = None,
        cached_routes: Optional[Dict[str, float]] = None,
        window_sec: float = 120.0,
    ) -> List[Dict[str, Any]]:
        cutoff = time.time() - window_sec
        cached_routes = cached_routes or {}
        svc_items = (
            [(service_name, self._services[service_name])]
            if (service_name and service_name != "*" and service_name in self._services)
            else list(self._services.items())
        )
        out: List[Dict[str, Any]] = []
        for sname, b in svc_items:
            for key, q in list(b.endpoint_latencies.items()):
                vals = sorted([lat for ts, lat in q if ts >= cutoff])
                if not vals:
                    continue
                method, _, path = key.partition(" ")
                out.append(
                    {
                        "service_name": sname,
                        "endpoint": key,
                        "method": method,
                        "path": path,
                        "samples": len(vals),
                        "avg_ms": round(sum(vals) / len(vals), 2),
                        "p50_ms": _percentile(vals, 50),
                        "p95_ms": _percentile(vals, 95),
                        "p99_ms": _percentile(vals, 99),
                        "cache_enabled": path in cached_routes,
                        "cache_ttl_sec": cached_routes.get(path, 0),
                    }
                )
        out.sort(key=lambda x: x["p95_ms"], reverse=True)
        return out

    def get_aggregate_resources(self, service_name: Optional[str] = None) -> Dict[str, Any]:
        now = time.time()
        buckets = (
            [self._services[service_name]]
            if (service_name and service_name != "*" and service_name in self._services)
            else list(self._services.values())
        )
        active: List[Dict[str, Any]] = []
        for b in buckets:
            for m in b.replica_metrics.values():
                if now - float(m.get("last_seen", 0)) < 20.0:
                    active.append(m)
        if not active:
            return {"cpu_percent": 0.0, "memory_mb": 0.0, "memory_percent": 0.0, "active_hosts": 0}
        return {
            "cpu_percent": min(100.0, round(sum(float(m.get("cpu_percent", 0.0)) for m in active) / len(active), 2)),
            "memory_mb": round(sum(float(m.get("memory_mb", 0.0)) for m in active), 2),
            "memory_percent": min(
                100.0, round(sum(float(m.get("memory_percent", 0.0)) for m in active) / len(active), 2)
            ),
            "active_hosts": len(active),
        }

    def snapshot_tick(
        self,
        service_name: str,
        active_replicas: int,
        avg_mttr: float,
        emergency_cache: bool,
    ) -> Dict[str, Any]:
        b = self._bucket(service_name)
        res = self.get_aggregate_resources(service_name)
        tick = {
            "service_name": service_name,
            "timestamp": time.time(),
            "rps": self.get_rps(service_name, 5.0),
            "cpu_percent": res["cpu_percent"],
            "memory_mb": res["memory_mb"],
            "memory_percent": res["memory_percent"],
            "active_replicas": active_replicas,
            "avg_mttr": avg_mttr,
            "emergency_cache": emergency_cache,
            "total_requests": b.total_requests,
            "decisions": dict(b.decision_counts),
        }
        b.timeseries.append(tick)
        return tick

    def get_timeseries(self, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        if service_name and service_name != "*":
            b = self._services.get(service_name)
            return list(b.timeseries) if b else []
        # Aggregate across all services by rounding timestamp buckets
        merged: List[Dict[str, Any]] = []
        for b in self._services.values():
            merged.extend(b.timeseries)
        merged.sort(key=lambda x: x["timestamp"])
        return merged[-90:]
