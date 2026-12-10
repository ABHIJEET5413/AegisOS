from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from config import ServiceConfig


@dataclass
class ManagedReplica:
    service_name: str
    replica_id: str
    url: str
    driver_type: str  # docker | kubernetes | webhook | passive
    container_id: str = ""
    port: int = 8000
    status: str = "healthy"  # starting | healthy | unhealthy | healing | draining
    consecutive_failures: int = 0
    started_at: float = field(default_factory=time.time)
    last_health_check: float = 0.0
    last_health_ms: float = 0.0
    memory_mb: float = 0.0
    cpu_percent: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "service_name": self.service_name,
            "replica_id": self.replica_id,
            "url": self.url,
            "driver_type": self.driver_type,
            "container_id": self.container_id[:16] if self.container_id else "",
            "port": self.port,
            "status": self.status,
            "consecutive_failures": self.consecutive_failures,
            "uptime_sec": round(max(0.0, time.time() - self.started_at), 1),
            "last_health_ms": round(self.last_health_ms, 2),
            "memory_mb": round(self.memory_mb, 2),
            "cpu_percent": round(self.cpu_percent, 2),
        }


class OrchestratorDriver(ABC):
    driver_name: str = "base"

    @abstractmethod
    async def discover(self, svc: ServiceConfig) -> List[ManagedReplica]:
        ...

    @abstractmethod
    async def poll_health(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> List[Dict[str, Any]]:
        ...

    @abstractmethod
    async def scale_up(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[ManagedReplica]:
        ...

    @abstractmethod
    async def scale_down(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[str]:
        ...

    @abstractmethod
    async def heal_replica(
        self,
        svc: ServiceConfig,
        replica: ManagedReplica,
        failure_reason: str,
        on_started: Callable[..., Any],
        on_resolved: Callable[..., Any],
        extra_crash_logs: str = "",
    ) -> Optional[Dict[str, Any]]:
        ...

    async def close(self) -> None:
        return None
