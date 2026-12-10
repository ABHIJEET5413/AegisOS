from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional

from config import ServiceConfig
from .base import ManagedReplica, OrchestratorDriver


class PassiveDriver(OrchestratorDriver):
    """
    Non-invasive driver for teams managing compute externally: provides full security,
    Shadow Honeypot active deception, Adaptive Immunity, SDK response caching,
    targeted rate-limiting, DB health monitoring, Prometheus metrics, and alerting
    without mutating containers or pods.
    """

    driver_name = "passive"

    async def discover(self, svc: ServiceConfig) -> List[ManagedReplica]:
        return []

    async def poll_health(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> List[Dict[str, Any]]:
        now = time.time()
        for rep in list(replicas.values()):
            if rep.last_health_check > 0 and (now - rep.last_health_check) > 30.0:
                rep.status = "unhealthy"
        return []

    async def scale_up(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[ManagedReplica]:
        return None

    async def scale_down(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[str]:
        return None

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
        await on_started(svc.name, replica.replica_id, failure_reason, extra_crash_logs, detected_at)
        return None
