from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, Optional, Tuple

# Extract object identifier segments from REST URLs:
#   /api/v1/orders/1042          -> template=/api/v1/orders/{id}, object_id=1042, kind=int
#   /api/v1/invoices/550e8400-... -> template=/api/v1/invoices/{uuid}, object_id=550e8400-..., kind=uuid
#   /api/users/usr_98af12c4/docs -> template=/api/users/{oid}/docs, object_id=usr_98af12c4, kind=opaque
_UUID_SEG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_NUM_SEG_RE = re.compile(r"^\d{1,18}$")
_HEX_SEG_RE = re.compile(r"^[0-9a-f]{16,64}$", re.IGNORECASE)
_PREFIXED_ID_RE = re.compile(r"^[a-z]{2,8}_[a-z0-9]{6,32}$", re.IGNORECASE)


@dataclass(frozen=True)
class BOLASignal:
    detected: bool
    service_name: str
    actor_hash: str
    route_template: str
    distinct_ids: int
    sequential_steps: int
    auth_probe_ratio: float
    total_requests: int
    action: str  # monitor | rate_limit | block | honeypot
    score: float
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "service_name": self.service_name,
            "actor_hash": self.actor_hash,
            "route_template": self.route_template,
            "distinct_ids": self.distinct_ids,
            "sequential_steps": self.sequential_steps,
            "auth_probe_ratio": round(self.auth_probe_ratio, 3),
            "total_requests": self.total_requests,
            "action": self.action,
            "score": round(self.score, 3),
            "reason": self.reason,
        }


def derive_actor_hash(
    client_ip: str,
    session_id: str = "",
    auth_header: str = "",
) -> str:
    """
    Derives a privacy-preserving, deterministic actor identity hash from sanitized auth/session tokens
    (when present) or client IP (when anonymous). Never stores raw JWTs or session secrets.
    """
    basis = ""
    if auth_header:
        basis = f"auth:{auth_header.strip()}"
    elif session_id:
        basis = f"sid:{session_id.strip()}"
    else:
        basis = f"ip:{(client_ip or 'unknown').strip()}"
    return hashlib.sha256(basis.encode("utf-8", errors="ignore")).hexdigest()[:20]


def extract_object_reference(path: str) -> Optional[Tuple[str, str, Optional[int]]]:
    """
    Extracts `(route_template, object_id, numeric_value_or_None)` for parameterized object routes.
    Returns None if the path has no dynamic object-identifier segment.
    """
    clean = (path or "/").split("?")[0]
    parts = [p for p in clean.split("/") if p]
    if not parts:
        return None
    template_parts = []
    object_ids = []
    last_num: Optional[int] = None

    for seg in parts:
        if _UUID_SEG_RE.match(seg):
            template_parts.append("{uuid}")
            object_ids.append(seg.lower())
        elif _NUM_SEG_RE.match(seg):
            template_parts.append("{id}")
            object_ids.append(seg)
            try:
                last_num = int(seg)
            except ValueError:
                pass
        elif _HEX_SEG_RE.match(seg):
            template_parts.append("{hex}")
            object_ids.append(seg.lower())
        elif _PREFIXED_ID_RE.match(seg):
            template_parts.append("{oid}")
            object_ids.append(seg.lower())
        else:
            template_parts.append(seg)

    if not object_ids:
        return None
    return "/" + "/".join(template_parts), ":".join(object_ids), last_num


class _ActorRouteWindow:
    __slots__ = ("events", "last_seen")

    def __init__(self) -> None:
        # Tuples of (timestamp, object_id, numeric_val_or_None, status_code)
        self.events: Deque[Tuple[float, str, Optional[int], int]] = deque(maxlen=256)
        self.last_seen: float = 0.0


class BOLADetector:
    """
    Memory-bounded sliding-window BOLA / IDOR (OWASP API1:2023) behavioral enumeration detector.
    Detects:
      1. High distinct object-ID cardinality by a single actor on one parameterized endpoint in a short window
      2. Sequential numeric ID crawling (`1001 -> 1002 -> 1003 -> 1004 ...`)
      3. High 403/404 authorization-probe failure ratio across distinct IDs
    Supports optional Redis shared counters for HA multi-Engine clusters with automatic local LRU fallback.
    """

    def __init__(
        self,
        *,
        window_sec: float = 60.0,
        distinct_id_threshold: int = 15,
        sequential_threshold: int = 6,
        probe_error_threshold: int = 6,
        probe_ratio_threshold: float = 0.55,
        max_tracked_keys: int = 10000,
        default_action: str = "rate_limit",
        redis_bus: Any = None,
    ) -> None:
        self.window_sec = float(window_sec)
        self.distinct_id_threshold = int(distinct_id_threshold)
        self.sequential_threshold = int(sequential_threshold)
        self.probe_error_threshold = int(probe_error_threshold)
        self.probe_ratio_threshold = float(probe_ratio_threshold)
        self.max_tracked_keys = int(max_tracked_keys)
        self.default_action = default_action
        self._redis_bus = redis_bus
        self._lock = threading.Lock()
        self._windows: "OrderedDict[Tuple[str, str, str], _ActorRouteWindow]" = OrderedDict()

    def attach_redis(self, redis_bus: Any) -> None:
        self._redis_bus = redis_bus

    def _evict_expired(self, now: float) -> None:
        cutoff = now - self.window_sec * 2.0
        while self._windows:
            first_key = next(iter(self._windows))
            if len(self._windows) > self.max_tracked_keys or self._windows[first_key].last_seen < cutoff:
                self._windows.popitem(last=False)
            else:
                break

    def _redis_track_distinct(self, service_name: str, actor_hash: str, route_tpl: str, obj_id: str) -> Optional[int]:
        """Optional HA Redis HyperLogLog/Set tracking across Engine replicas (fails open cleanly)."""
        bus = self._redis_bus
        if bus is None or not getattr(bus, "connected", False):
            return None
        client = getattr(bus, "_client", None)
        if client is None:
            return None
        try:
            bucket = int(time.time() // max(10, int(self.window_sec)))
            key = f"{getattr(bus, 'prefix', 'aegis')}:bola:{service_name}:{actor_hash}:{route_tpl}:{bucket}"
            pipe = client.pipeline(transaction=False)
            pipe.sadd(key, obj_id)
            pipe.expire(key, int(self.window_sec * 2))
            pipe.scard(key)
            res = pipe.execute()
            return int(res[-1]) if res else None
        except Exception:
            return None

    def observe(
        self,
        *,
        service_name: str,
        path: str,
        client_ip: str,
        session_id: str = "",
        auth_header: str = "",
        status_code: int = 0,
        action_override: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Optional[BOLASignal]:
        ref = extract_object_reference(path)
        if ref is None:
            return None
        route_tpl, obj_id, num_val = ref
        svc = service_name or "default"
        actor = derive_actor_hash(client_ip, session_id=session_id, auth_header=auth_header)
        ts = now if now is not None else time.time()
        key = (svc, actor, route_tpl)

        with self._lock:
            win = self._windows.get(key)
            if win is None:
                win = _ActorRouteWindow()
                self._windows[key] = win
            else:
                self._windows.move_to_end(key)
            win.last_seen = ts
            win.events.append((ts, obj_id, num_val, int(status_code or 0)))

            # Prune events outside sliding window
            cutoff = ts - self.window_sec
            while win.events and win.events[0][0] < cutoff:
                win.events.popleft()

            snapshot = list(win.events)
            if len(self._windows) > self.max_tracked_keys:
                self._evict_expired(ts)

        distinct_ids = len({ev[1] for ev in snapshot})
        # Merge Redis cluster distinct count if HA Redis is connected
        redis_distinct = self._redis_track_distinct(svc, actor, route_tpl, obj_id)
        if redis_distinct is not None and redis_distinct > distinct_ids:
            distinct_ids = redis_distinct

        # Count sequential numeric enumeration steps (delta == +1 or -1 across consecutive distinct IDs)
        seq_steps = 0
        max_seq_run = 0
        prev_num: Optional[int] = None
        for _, _, n_val, _ in snapshot:
            if n_val is None:
                continue
            if prev_num is not None:
                if abs(n_val - prev_num) == 1:
                    seq_steps += 1
                    if seq_steps > max_seq_run:
                        max_seq_run = seq_steps
                elif n_val != prev_num:
                    seq_steps = 0
            prev_num = n_val

        # Compute 403/404 authorization probe ratio across recorded status codes
        status_events = [ev for ev in snapshot if ev[3] > 0]
        auth_probe_fails = sum(1 for ev in status_events if ev[3] in (401, 403, 404))
        probe_ratio = (auth_probe_fails / len(status_events)) if status_events else 0.0

        reasons = []
        score = 0.0
        action = action_override or self.default_action

        if max_seq_run >= self.sequential_threshold:
            reasons.append(f"sequential object-ID scan ({max_seq_run + 1} consecutive IDs on {route_tpl})")
            score = max(score, 0.94)
            if action == "rate_limit":
                action = "honeypot"

        if distinct_ids >= self.distinct_id_threshold:
            reasons.append(f"high object-ID enumeration ({distinct_ids} distinct IDs in {int(self.window_sec)}s on {route_tpl})")
            score = max(score, 0.90)

        if (
            auth_probe_fails >= self.probe_error_threshold
            and distinct_ids >= max(4, self.probe_error_threshold - 1)
            and probe_ratio >= self.probe_ratio_threshold
        ):
            reasons.append(
                f"authorization probe burst ({auth_probe_fails}/{len(status_events)} 401/403/404 across {distinct_ids} IDs)"
            )
            score = max(score, 0.92)
            if action == "rate_limit":
                action = "honeypot"

        if not reasons:
            return None

        return BOLASignal(
            detected=True,
            service_name=svc,
            actor_hash=actor,
            route_template=route_tpl,
            distinct_ids=distinct_ids,
            sequential_steps=max_seq_run,
            auth_probe_ratio=probe_ratio,
            total_requests=len(snapshot),
            action=action,
            score=score,
            reason="BOLA/IDOR enumeration detected: " + "; ".join(reasons),
        )

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "tracked_actor_routes": len(self._windows),
                "window_sec": self.window_sec,
                "distinct_id_threshold": self.distinct_id_threshold,
                "sequential_threshold": self.sequential_threshold,
            }
