from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from typing import Any, Callable, Dict, List, Optional

import httpx

from config import ServiceConfig
from .base import ManagedReplica, OrchestratorDriver

logger = logging.getLogger("aegis.driver.webhook")


class WebhookDriver(OrchestratorDriver):
    """
    Pluggable HMAC-SHA256 signed webhook orchestrator driver for external compute fleets
    (AWS ECS, HashiCorp Nomad, Fly.io, bare-metal/VM autoscalers).
    Emits signed lifecycle events (`scale_up`, `scale_down`, `heal_replica`) to `svc.webhook_url`.
    """

    driver_name = "webhook"

    def __init__(self) -> None:
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(6.0, connect=2.0), trust_env=False)

    async def _emit(self, svc: ServiceConfig, event_type: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not svc.webhook_url:
            logger.warning("WebhookDriver for '%s' has no webhook_url configured", svc.name)
            return None
        body = {
            "event": event_type,
            "service_name": svc.name,
            "timestamp": time.time(),
            "payload": payload,
        }
        raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Aegis-Event": event_type,
            "X-Aegis-Service": svc.name,
        }
        if svc.webhook_secret:
            sig = hmac.new(svc.webhook_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
            headers["X-Aegis-Signature-256"] = f"sha256={sig}"

        try:
            resp = await self._http.post(svc.webhook_url, content=raw, headers=headers)
            if 200 <= resp.status_code < 300:
                try:
                    return resp.json()
                except Exception:
                    return {"ok": True}
            logger.warning("WebhookDriver %s -> HTTP %s", event_type, resp.status_code)
            return None
        except Exception as exc:
            logger.warning("WebhookDriver %s error: %s", event_type, exc)
            return None

    async def discover(self, svc: ServiceConfig) -> List[ManagedReplica]:
        return []

    async def poll_health(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> List[Dict[str, Any]]:
        failures: List[Dict[str, Any]] = []
        now = time.time()
        for rid, rep in list(replicas.items()):
            if rep.memory_mb >= svc.memory_leak_threshold_mb:
                rep.status = "unhealthy"
                failures.append(
                    {
                        "service_name": svc.name,
                        "replica_id": rid,
                        "reason": f"Memory threshold exceeded ({rep.memory_mb:.1f} MB)",
                    }
                )
            elif rep.last_health_check > 0 and (now - rep.last_health_check) > 30.0:
                rep.status = "unhealthy"
                failures.append(
                    {
                        "service_name": svc.name,
                        "replica_id": rid,
                        "reason": "SDK heartbeat lost for >30s",
                    }
                )
        return failures

    async def scale_up(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[ManagedReplica]:
        target = min(svc.scaling.max_replicas, len(replicas) + 1)
        res = await self._emit(
            svc,
            "scale_up",
            {"current_replicas": len(replicas), "desired_replicas": target},
        )
        if res is None:
            return None
        new_id = str(res.get("replica_id") or f"{svc.name}-ext-{target}")
        rep = ManagedReplica(
            service_name=svc.name,
            replica_id=new_id,
            url=str(res.get("url") or ""),
            driver_type="webhook",
            port=svc.internal_port,
            status="healthy",
        )
        replicas[new_id] = rep
        return rep

    async def scale_down(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[str]:
        if len(replicas) <= svc.scaling.min_replicas:
            return None
        victim = sorted(replicas.values(), key=lambda r: r.started_at, reverse=True)[0]
        res = await self._emit(
            svc,
            "scale_down",
            {
                "current_replicas": len(replicas),
                "desired_replicas": len(replicas) - 1,
                "replica_id": victim.replica_id,
            },
        )
        if res is None:
            return None
        replicas.pop(victim.replica_id, None)
        return victim.replica_id

    async def heal_replica(
        self,
        svc: ServiceConfig,
        replica: ManagedReplica,
        failure_reason: str,
        on_started: Callable[..., Any],
        on_resolved: Callable[..., Any],
        extra_crash_logs: str = "",
    ) -> Optional[Dict[str, Any]]:
        detected_at = time.time()
        incident = await on_started(svc.name, replica.replica_id, failure_reason, extra_crash_logs, detected_at)
        res = await self._emit(
            svc,
            "heal_replica",
            {"replica_id": replica.replica_id, "reason": failure_reason, "crash_logs": extra_crash_logs[:2000]},
        )
        if res is None:
            return None
        healed_at = time.time()
        new_id = str(res.get("new_replica_id") or f"{svc.name}-healed-{int(healed_at)}")
        new_rep = ManagedReplica(
            service_name=svc.name,
            replica_id=new_id,
            url=str(res.get("url") or ""),
            driver_type="webhook",
            port=svc.internal_port,
            status="healthy",
        )
        return {
            "incident": await on_resolved(incident["id"], new_id, healed_at, extra_crash_logs),
            "new_replica": new_rep,
        }

    async def close(self) -> None:
        await self._http.aclose()
