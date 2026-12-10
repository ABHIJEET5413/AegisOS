from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from typing import Any, Callable, Dict, List, Optional

import httpx

from config import EngineConfig, ServiceConfig
from .drivers import (
    DockerDriver,
    KubernetesDriver,
    ManagedReplica,
    OrchestratorDriver,
    PassiveDriver,
    WebhookDriver,
)

logger = logging.getLogger("aegis.orchestrator")


class MultiServiceOrchestrator:
    """
    Routes per-service scaling, health monitoring, and self-healing operations
    to each service's configured OrchestratorDriver (docker | kubernetes | webhook | passive)
    and synchronizes live healthy upstreams with the authenticated Gateway control plane.
    """

    def __init__(self, config: EngineConfig) -> None:
        self.config = config
        self.drivers: Dict[str, OrchestratorDriver] = {
            "docker": DockerDriver(config),
            "kubernetes": KubernetesDriver(),
            "webhook": WebhookDriver(),
            "passive": PassiveDriver(),
        }
        self._replicas: Dict[str, Dict[str, ManagedReplica]] = defaultdict(dict)
        self._healing_locks: set[str] = set()
        self._scale_locks: Dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(2.5, connect=1.0), trust_env=False)

    def get_driver(self, svc: ServiceConfig) -> OrchestratorDriver:
        return self.drivers.get(svc.driver, self.drivers["passive"])

    def driver_capabilities(self) -> Dict[str, bool]:
        docker_d = self.drivers["docker"]
        k8s_d = self.drivers["kubernetes"]
        return {
            "docker": bool(getattr(docker_d, "available", False)),
            "kubernetes": bool(getattr(k8s_d, "available", False)),
            "webhook": True,
            "passive": True,
        }

    async def bootstrap(self) -> None:
        for svc_name, svc_cfg in list(self.config.services.items()):
            driver = self.get_driver(svc_cfg)
            discovered = await driver.discover(svc_cfg)
            for rep in discovered:
                self._replicas[svc_name][rep.replica_id] = rep
            if discovered:
                await self.sync_gateway_upstreams(svc_name)

    def register_heartbeat_replica(
        self, service_name: str, replica_id: str, metrics: Dict[str, Any]
    ) -> ManagedReplica:
        svc_cfg = self.config.get_or_create_service(service_name)
        pool = self._replicas[service_name]
        rep = pool.get(replica_id)
        if rep is None:
            rep = ManagedReplica(
                service_name=service_name,
                replica_id=replica_id,
                url=str(metrics.get("url") or ""),
                driver_type=svc_cfg.driver,
                container_id=f"pid-{metrics.get('pid', '')}" if metrics.get("pid") else "",
                port=svc_cfg.internal_port,
                status="healthy",
            )
            pool[replica_id] = rep
        rep.cpu_percent = float(metrics.get("cpu_percent", rep.cpu_percent))
        rep.memory_mb = float(metrics.get("memory_mb", rep.memory_mb))
        rep.last_health_check = time.time()
        if rep.status != "healing":
            rep.status = "healthy"
        return rep

    def list_replicas(self, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        if service_name and service_name != "*":
            return [r.to_dict() for r in self._replicas.get(service_name, {}).values()]
        out: List[Dict[str, Any]] = []
        for pool in self._replicas.values():
            out.extend(r.to_dict() for r in pool.values())
        return out

    def healthy_replica_count(self, service_name: Optional[str] = None) -> int:
        if service_name and service_name != "*":
            return sum(1 for r in self._replicas.get(service_name, {}).values() if r.status == "healthy")
        return sum(1 for pool in self._replicas.values() for r in pool.values() if r.status == "healthy")

    def total_replica_count(self, service_name: str) -> int:
        return len(self._replicas.get(service_name, {}))

    def get_replica(self, service_name: str, replica_id: str) -> Optional[ManagedReplica]:
        return self._replicas.get(service_name, {}).get(replica_id)

    async def sync_gateway_upstreams(self, service_name: str) -> None:
        pool = self._replicas.get(service_name, {})
        svc_cfg = self.config.get_or_create_service(service_name)
        healthy_urls = [
            {"id": r.replica_id, "url": r.url, "service": service_name, "healthy": True}
            for r in pool.values()
            if r.status == "healthy" and r.url
        ]
        if not healthy_urls:
            return
        headers = {"Content-Type": "application/json"}
        if self.config.gateway_control_token:
            headers["X-Aegis-Gateway-Token"] = self.config.gateway_control_token
        payload: Dict[str, Any] = {
            "service": service_name,
            "upstreams": healthy_urls,
        }
        if svc_cfg.host_match:
            payload["host_match"] = list(svc_cfg.host_match)
        if svc_cfg.path_prefix:
            payload["path_prefix"] = svc_cfg.path_prefix
        try:
            await self._http.post(
                f"{self.config.gateway_control_url}/upstreams",
                json=payload,
                headers=headers,
            )
        except Exception:
            pass

    async def poll_all_health(self) -> List[Dict[str, Any]]:
        all_failures: List[Dict[str, Any]] = []
        for svc_name, svc_cfg in list(self.config.services.items()):
            driver = self.get_driver(svc_cfg)
            pool = self._replicas[svc_name]
            try:
                fails = await driver.poll_health(svc_cfg, pool)
                all_failures.extend(fails)
            except Exception as exc:
                logger.warning("Health poll failed for %s (%s): %s", svc_name, svc_cfg.driver, exc)
        return all_failures

    async def scale_up(self, service_name: str) -> Optional[ManagedReplica]:
        svc_cfg = self.config.get_or_create_service(service_name)
        driver = self.get_driver(svc_cfg)
        async with self._scale_locks[service_name]:
            rep = await driver.scale_up(svc_cfg, self._replicas[service_name])
            if rep is not None:
                await self.sync_gateway_upstreams(service_name)
            return rep

    async def scale_down(self, service_name: str) -> Optional[str]:
        svc_cfg = self.config.get_or_create_service(service_name)
        driver = self.get_driver(svc_cfg)
        async with self._scale_locks[service_name]:
            removed = await driver.scale_down(svc_cfg, self._replicas[service_name])
            if removed is not None:
                await self.sync_gateway_upstreams(service_name)
            return removed

    async def heal_replica(
        self,
        service_name: str,
        replica_id: str,
        failure_reason: str,
        on_started: Callable[..., Any],
        on_resolved: Callable[..., Any],
        extra_crash_logs: str = "",
    ) -> Optional[Dict[str, Any]]:
        lock_key = f"{service_name}:{replica_id}"
        if lock_key in self._healing_locks:
            return None
        pool = self._replicas.get(service_name, {})
        rep = pool.get(replica_id)
        if rep is None:
            return None

        svc_cfg = self.config.get_or_create_service(service_name)
        driver = self.get_driver(svc_cfg)
        self._healing_locks.add(lock_key)
        try:
            rep.status = "healing"
            await self.sync_gateway_upstreams(service_name)
            result = await driver.heal_replica(
                svc_cfg, rep, failure_reason, on_started, on_resolved, extra_crash_logs
            )
            if result and result.get("new_replica"):
                pool.pop(replica_id, None)
                new_rep: ManagedReplica = result["new_replica"]
                pool[new_rep.replica_id] = new_rep
                await self.sync_gateway_upstreams(service_name)
                return result.get("incident")
            return None
        finally:
            self._healing_locks.discard(lock_key)

    async def shutdown(self) -> None:
        for drv in self.drivers.values():
            await drv.close()
        await self._http.aclose()
