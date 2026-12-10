from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Callable, Dict, List, Optional

from config import ServiceConfig
from .base import ManagedReplica, OrchestratorDriver

logger = logging.getLogger("aegis.driver.kubernetes")


class KubernetesDriver(OrchestratorDriver):
    """
    Production Kubernetes driver powered by the official `kubernetes` Python client.
      - Discovers Pods via label selector in `svc.kubernetes_namespace`
      - Detects CrashLoopBackOff, OOMKilled, Failed, and Unready Pod conditions
      - Scales Deployments via `AppsV1Api.patch_namespaced_deployment_scale`
      - Captures Pod logs (`read_namespaced_pod_log`) and evicts/deletes unhealthy Pods
        so the Deployment ReplicaSet schedules a clean replacement, recording exact MTTR.
    """

    driver_name = "kubernetes"

    def __init__(self) -> None:
        self._core: Any = None
        self._apps: Any = None
        self._try_connect()

    def _try_connect(self) -> bool:
        if self._core is not None:
            return True
        try:
            from kubernetes import client, config

            try:
                config.load_incluster_config()
            except Exception:
                config.load_kube_config()
            self._core = client.CoreV1Api()
            self._apps = client.AppsV1Api()
            return True
        except Exception as exc:
            logger.debug("Kubernetes API unavailable: %s", exc)
            return False

    @property
    def available(self) -> bool:
        return self._core is not None

    def _pod_to_replica(self, svc: ServiceConfig, pod: Any) -> ManagedReplica:
        name = pod.metadata.name
        pod_ip = pod.status.pod_ip or name
        ready = False
        for cond in pod.status.conditions or []:
            if cond.type == "Ready" and cond.status == "True":
                ready = True
                break
        phase = (pod.status.phase or "").lower()
        status = "healthy" if (phase == "running" and ready) else "starting" if phase == "pending" else "unhealthy"
        return ManagedReplica(
            service_name=svc.name,
            replica_id=name,
            url=f"http://{pod_ip}:{svc.internal_port}",
            driver_type="kubernetes",
            container_id=str(pod.metadata.uid or ""),
            port=svc.internal_port,
            status=status,
        )

    async def discover(self, svc: ServiceConfig) -> List[ManagedReplica]:
        if not self._try_connect():
            return []

        def _list() -> List[ManagedReplica]:
            pods = self._core.list_namespaced_pod(
                namespace=svc.kubernetes_namespace,
                label_selector=svc.kubernetes_label_selector or f"app={svc.name}",
            )
            return [self._pod_to_replica(svc, p) for p in pods.items]

        return await asyncio.to_thread(_list)

    async def poll_health(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> List[Dict[str, Any]]:
        if not self._try_connect():
            return []

        def _inspect() -> List[Dict[str, Any]]:
            failures: List[Dict[str, Any]] = []
            pods = self._core.list_namespaced_pod(
                namespace=svc.kubernetes_namespace,
                label_selector=svc.kubernetes_label_selector or f"app={svc.name}",
            )
            seen = set()
            for pod in pods.items:
                name = pod.metadata.name
                seen.add(name)
                rep = self._pod_to_replica(svc, pod)
                replicas[name] = rep
                reason = None
                if pod.status.phase == "Failed":
                    reason = f"Pod entered Failed phase ({pod.status.reason or 'unknown'})"
                else:
                    for cs in pod.status.container_statuses or []:
                        if cs.state and cs.state.waiting and cs.state.waiting.reason in (
                            "CrashLoopBackOff",
                            "ImagePullBackOff",
                            "ErrImagePull",
                        ):
                            reason = f"Container {cs.name} in {cs.state.waiting.reason}"
                            break
                        if cs.last_state and cs.last_state.terminated and cs.last_state.terminated.reason == "OOMKilled":
                            reason = f"Container {cs.name} terminated with OOMKilled"
                            break
                        if not cs.ready and (cs.restart_count or 0) >= svc.health_fail_threshold:
                            reason = f"Container {cs.name} unready after {cs.restart_count} restarts"
                            break
                if reason:
                    rep.status = "unhealthy"
                    failures.append({"service_name": svc.name, "replica_id": name, "reason": reason})
            for rid in list(replicas.keys()):
                if rid not in seen:
                    replicas.pop(rid, None)
            return failures

        return await asyncio.to_thread(_inspect)

    async def _patch_scale(self, svc: ServiceConfig, delta: int) -> Optional[int]:
        if not self._try_connect():
            return None

        def _scale() -> Optional[int]:
            dep_name = svc.kubernetes_deployment or svc.name
            scale_obj = self._apps.read_namespaced_deployment_scale(
                name=dep_name, namespace=svc.kubernetes_namespace
            )
            current = int(scale_obj.spec.replicas or 1)
            target = max(svc.scaling.min_replicas, min(svc.scaling.max_replicas, current + delta))
            if target == current:
                return None
            self._apps.patch_namespaced_deployment_scale(
                name=dep_name,
                namespace=svc.kubernetes_namespace,
                body={"spec": {"replicas": target}},
            )
            return target

        return await asyncio.to_thread(_scale)

    async def scale_up(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[ManagedReplica]:
        target = await self._patch_scale(svc, +1)
        if target is None:
            return None
        # Wait briefly for new pod scheduling
        deadline = time.time() + 25.0
        before = set(replicas.keys())
        while time.time() < deadline:
            discovered = await self.discover(svc)
            for rep in discovered:
                replicas[rep.replica_id] = rep
                if rep.replica_id not in before and rep.status == "healthy":
                    return rep
            await asyncio.sleep(1.0)
        return ManagedReplica(
            service_name=svc.name,
            replica_id=f"{svc.kubernetes_deployment or svc.name}-scale-{target}",
            url="",
            driver_type="kubernetes",
            status="starting",
        )

    async def scale_down(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[str]:
        target = await self._patch_scale(svc, -1)
        if target is None:
            return None
        return f"{svc.kubernetes_deployment or svc.name}->replicas={target}"

    async def heal_replica(
        self,
        svc: ServiceConfig,
        replica: ManagedReplica,
        failure_reason: str,
        on_started: Callable[..., Any],
        on_resolved: Callable[..., Any],
        extra_crash_logs: str = "",
    ) -> Optional[Dict[str, Any]]:
        if not self._try_connect():
            return None
        detected_at = time.time()

        def _fetch_logs_and_evict() -> str:
            try:
                logs = self._core.read_namespaced_pod_log(
                    name=replica.replica_id,
                    namespace=svc.kubernetes_namespace,
                    tail_lines=100,
                )
            except Exception as exc:
                logs = f"(Pod log read failed: {exc})"
            try:
                self._core.delete_namespaced_pod(
                    name=replica.replica_id,
                    namespace=svc.kubernetes_namespace,
                    grace_period_seconds=5,
                )
            except Exception as exc:
                logger.error("Failed to delete unhealthy pod %s: %s", replica.replica_id, exc)
            return logs

        logs = await asyncio.to_thread(_fetch_logs_and_evict)
        if extra_crash_logs:
            logs = f"{logs}\n--- SDK CRASH HOOK ---\n{extra_crash_logs}".strip()

        incident = await on_started(svc.name, replica.replica_id, failure_reason, logs, detected_at)

        # Wait for Kubernetes ReplicaSet controller to bring up a fresh Ready Pod
        deadline = time.time() + 45.0
        replacement: Optional[ManagedReplica] = None
        while time.time() < deadline:
            pods = await self.discover(svc)
            for p in pods:
                if p.replica_id != replica.replica_id and p.status == "healthy":
                    replacement = p
                    break
            if replacement:
                break
            await asyncio.sleep(1.0)

        healed_at = time.time()
        new_id = replacement.replica_id if replacement else f"{svc.name}-rescheduled"
        return {
            "incident": await on_resolved(incident["id"], new_id, healed_at, logs),
            "new_replica": replacement,
        }
