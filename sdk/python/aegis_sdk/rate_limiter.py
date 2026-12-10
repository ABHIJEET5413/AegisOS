from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class RateCheckResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_sec: int
    reason: str = ""
    is_targeted: bool = False


class RateLimiter:
    def __init__(self, default_limit: int = 600, default_window_sec: float = 60.0) -> None:
        self.default_limit = default_limit
        self.default_window_sec = default_window_sec
        self.client_policies: Dict[str, Dict[str, Any]] = {}
        self.counters: Dict[str, Dict[str, float]] = {}
        self.total_limited = 0

    def set_client_limit(
        self,
        client_ip: str,
        limit: int = 5,
        window_sec: float = 10.0,
        ttl_sec: float = 180.0,
        reason: str = "Abusive client rate limit",
    ) -> None:
        if not client_ip:
            return
        self.client_policies[str(client_ip)] = {
            "limit": max(1, int(limit)),
            "window_sec": max(1.0, float(window_sec)),
            "expires_at": time.time() + float(ttl_sec),
            "reason": reason,
        }

    def clear_client_limit(self, client_ip: str) -> None:
        self.client_policies.pop(str(client_ip), None)

    def apply_policies(self, rate_limits: List[Dict[str, Any]]) -> None:
        now = time.time()
        self.client_policies.clear()
        for rl in rate_limits or []:
            ip = rl.get("client_ip")
            if not ip:
                continue
            if rl.get("expires_at") and float(rl["expires_at"]) <= now:
                continue
            self.set_client_limit(
                ip,
                limit=int(rl.get("limit", 5)),
                window_sec=float(rl.get("window_sec", 10.0)),
                ttl_sec=float(rl.get("ttl_sec", 180.0)),
                reason=str(rl.get("reason", "Engine adaptive throttle")),
            )

    def check(self, client_ip: str) -> RateCheckResult:
        key = str(client_ip or "unknown")
        now = time.time()

        policy: Optional[Dict[str, Any]] = self.client_policies.get(key)
        if policy and policy["expires_at"] <= now:
            self.client_policies.pop(key, None)
            policy = None

        limit = int(policy["limit"]) if policy else self.default_limit
        window_sec = float(policy["window_sec"]) if policy else self.default_window_sec
        counter_key = f"custom:{key}" if policy else f"global:{key}"

        state = self.counters.get(counter_key)
        if state is None:
            state = {"window_start": now, "count": 0.0, "prev_count": 0.0}
            self.counters[counter_key] = state

        elapsed = now - state["window_start"]
        if elapsed >= window_sec * 2:
            state["prev_count"] = 0.0
            state["count"] = 0.0
            state["window_start"] = now
        elif elapsed >= window_sec:
            state["prev_count"] = state["count"]
            state["count"] = 0.0
            state["window_start"] += window_sec

        weight = max(0.0, 1.0 - (now - state["window_start"]) / window_sec)
        estimated = state["prev_count"] * weight + state["count"]

        if estimated >= limit:
            self.total_limited += 1
            retry_after = max(1, math.ceil(window_sec - (now - state["window_start"])))
            return RateCheckResult(
                allowed=False,
                limit=limit,
                remaining=0,
                retry_after_sec=retry_after,
                reason=policy["reason"] if policy else "Global rate limit exceeded",
                is_targeted=policy is not None,
            )

        state["count"] += 1.0
        return RateCheckResult(
            allowed=True,
            limit=limit,
            remaining=max(0, int(limit - estimated - 1)),
            retry_after_sec=0,
            is_targeted=policy is not None,
        )

    def get_stats(self) -> Dict[str, int]:
        return {
            "targeted_clients": len(self.client_policies),
            "tracked_counters": len(self.counters),
            "total_limited": self.total_limited,
        }
