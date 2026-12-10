from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

NEVER_CACHE_PREFIXES = ("/health", "/healthz", "/readyz", "/metrics", "/_aegis")


def parse_cache_control(header_val: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"no_store": False, "no_cache": False, "private": False, "max_age": None, "s_maxage": None}
    if not header_val:
        return out
    for raw in header_val.lower().split(","):
        tok = raw.strip()
        if tok == "no-store":
            out["no_store"] = True
        elif tok == "no-cache":
            out["no_cache"] = True
        elif tok == "private":
            out["private"] = True
        elif tok.startswith("max-age="):
            try:
                val = int(tok[8:])
                if val >= 0:
                    out["max_age"] = val
            except ValueError:
                pass
        elif tok.startswith("s-maxage="):
            try:
                val = int(tok[9:])
                if val >= 0:
                    out["s_maxage"] = val
            except ValueError:
                pass
    return out


@dataclass
class CachedResponse:
    status: int
    headers: List[Tuple[bytes, bytes]]
    body: bytes
    size_bytes: int
    expires_at: float
    vary_headers: List[str] = field(default_factory=list)


class ResponseCache:
    """
    Safe HTTP response cache:
      - Never caches requests with Authorization, Cookie, or Proxy-Authorization
      - Respects request & response Cache-Control (no-store, no-cache, private, max-age, s-maxage)
      - Rejects responses setting Set-Cookie or Vary: *
      - Incorporates Vary header values into cache keys
      - Enforces max_entry_bytes and total max_memory_bytes with byte-accurate LRU eviction
    """

    def __init__(
        self,
        max_entries: int = 1000,
        max_entry_bytes: int = 256 * 1024,
        max_memory_bytes: int = 32 * 1024 * 1024,
        default_emergency_ttl_sec: float = 15.0,
        public_cache_routes: Optional[List[str]] = None,
    ) -> None:
        self.max_entries = max_entries
        self.max_entry_bytes = max_entry_bytes
        self.max_memory_bytes = max_memory_bytes
        self.public_cache_routes = set(public_cache_routes or [])
        self.emergency_mode = False
        self.emergency_ttl_sec = default_emergency_ttl_sec
        self.cached_routes: Dict[str, float] = {}
        self._store: OrderedDict[str, CachedResponse] = OrderedDict()
        self._vary_index: Dict[str, List[str]] = {}
        self.current_memory_bytes = 0
        self.hits = 0
        self.misses = 0

    def set_emergency_mode(self, enabled: bool, ttl_sec: float = 15.0) -> None:
        self.emergency_mode = bool(enabled)
        if ttl_sec > 0:
            self.emergency_ttl_sec = float(ttl_sec)
        if not self.emergency_mode and not self.cached_routes:
            self.clear()

    def set_route_caching(self, route_prefix: str, ttl_sec: float = 30.0, enabled: bool = True) -> None:
        if not route_prefix:
            return
        if not enabled:
            self.cached_routes.pop(route_prefix, None)
        else:
            self.cached_routes[route_prefix] = float(ttl_sec)

    def apply_policy(self, cache_policy: Dict[str, Any]) -> None:
        if not cache_policy:
            return
        if "emergency_enabled" in cache_policy:
            self.set_emergency_mode(
                bool(cache_policy["emergency_enabled"]),
                float(cache_policy.get("emergency_ttl_sec", 15.0)),
            )
        if isinstance(cache_policy.get("cached_routes"), dict):
            self.cached_routes.clear()
            for route, ttl in cache_policy["cached_routes"].items():
                if float(ttl) > 0:
                    self.cached_routes[route] = float(ttl)

    def clear(self) -> None:
        self._store.clear()
        self._vary_index.clear()
        self.current_memory_bytes = 0

    def is_request_cacheable(self, method: str, path: str, req_headers: Optional[Dict[str, str]] = None) -> bool:
        if method.upper() not in ("GET", "HEAD"):
            return False
        for prefix in NEVER_CACHE_PREFIXES:
            if path.startswith(prefix):
                return False
        hdrs = req_headers or {}
        req_cc = parse_cache_control(hdrs.get("cache-control", ""))
        if req_cc["no_store"] or req_cc["no_cache"] or req_cc["max_age"] == 0:
            return False
        is_public = any(path == p or path.startswith(p + "/") for p in self.public_cache_routes)
        if not is_public:
            if hdrs.get("authorization") or hdrs.get("cookie") or hdrs.get("proxy-authorization"):
                return False
        return True

    def get_ttl_for_request(self, method: str, path: str, req_headers: Optional[Dict[str, str]] = None) -> float:
        if not self.is_request_cacheable(method, path, req_headers):
            return 0.0
        for prefix, ttl in self.cached_routes.items():
            if path == prefix or path.startswith(prefix + "/"):
                return ttl
        if self.emergency_mode:
            return self.emergency_ttl_sec
        return 0.0

    def _build_key(self, base_key: str, req_headers: Dict[str, str], vary_headers: List[str]) -> str:
        if not vary_headers:
            return base_key
        suffix = "|".join(f"{h}={req_headers.get(h, '').lower()}" for h in vary_headers)
        return f"{base_key}::vary:{suffix}"

    def _delete_key(self, key: str) -> None:
        existing = self._store.pop(key, None)
        if existing is not None:
            self.current_memory_bytes = max(0, self.current_memory_bytes - existing.size_bytes)

    def get(self, method: str, full_path: str, req_headers: Optional[Dict[str, str]] = None) -> Optional[CachedResponse]:
        base_key = f"{method}:{full_path}"
        vary_headers = self._vary_index.get(base_key, [])
        key = self._build_key(base_key, req_headers or {}, vary_headers)
        entry = self._store.get(key)
        if entry is None:
            self.misses += 1
            return None
        if entry.expires_at <= time.time():
            self._delete_key(key)
            self.misses += 1
            return None
        self._store.move_to_end(key)
        self.hits += 1
        return entry

    def set(
        self,
        method: str,
        full_path: str,
        status: int,
        headers: List[Tuple[bytes, bytes]],
        body: bytes,
        ttl_sec: float,
        req_headers: Optional[Dict[str, str]] = None,
    ) -> bool:
        if ttl_sec <= 0 or status < 200 or status >= 300:
            return False
        if len(body) > self.max_entry_bytes or len(body) > self.max_memory_bytes:
            return False

        hdr_map: Dict[str, str] = {}
        for k, v in headers:
            lk = k.decode("latin1").lower()
            if lk == "set-cookie":
                return False
            hdr_map[lk] = v.decode("latin1")

        res_cc = parse_cache_control(hdr_map.get("cache-control", ""))
        if res_cc["no_store"] or res_cc["no_cache"] or res_cc["private"]:
            return False
        if res_cc["max_age"] == 0 or res_cc["s_maxage"] == 0:
            return False

        vary_raw = hdr_map.get("vary", "").strip()
        if vary_raw == "*":
            return False
        vary_headers = sorted([h.strip().lower() for h in vary_raw.split(",") if h.strip()]) if vary_raw else []

        eff_ttl = float(ttl_sec)
        if res_cc["s_maxage"] is not None:
            eff_ttl = min(eff_ttl, float(res_cc["s_maxage"]))
        elif res_cc["max_age"] is not None:
            eff_ttl = min(eff_ttl, float(res_cc["max_age"]))
        if eff_ttl <= 0:
            return False

        base_key = f"{method}:{full_path}"
        if vary_headers:
            self._vary_index[base_key] = vary_headers
        key = self._build_key(base_key, req_headers or {}, vary_headers)
        if key in self._store:
            self._delete_key(key)

        while self._store and (
            len(self._store) >= self.max_entries or self.current_memory_bytes + len(body) > self.max_memory_bytes
        ):
            oldest_k, oldest_v = self._store.popitem(last=False)
            self.current_memory_bytes = max(0, self.current_memory_bytes - oldest_v.size_bytes)

        self._store[key] = CachedResponse(
            status=status,
            headers=headers,
            body=body,
            size_bytes=len(body),
            expires_at=time.time() + eff_ttl,
            vary_headers=vary_headers,
        )
        self.current_memory_bytes += len(body)
        return True

    def get_stats(self) -> Dict[str, Any]:
        return {
            "emergency_mode": self.emergency_mode,
            "cached_routes": list(self.cached_routes.keys()),
            "entries": len(self._store),
            "memory_bytes": self.current_memory_bytes,
            "max_memory_bytes": self.max_memory_bytes,
            "hits": self.hits,
            "misses": self.misses,
        }
