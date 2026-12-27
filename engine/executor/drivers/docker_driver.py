from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Callable, Dict, List, Optional

import httpx

from config import EngineConfig, ServiceConfig
from .base import ManagedReplica, OrchestratorDriver

logger = logging.getLogger("aegis.driver.docker")


class DockerDriver(OrchestratorDriver):
    """
    Production Docker SDK driver managing any container labeled `aegis.service=<service_name>`.
    Supports container discovery, OOM/exit detection, HTTP health probing, crash log capture,
    clean container replacement, and horizontal replica scaling.
    """

    driver_name = "docker"

    def __init__(self, engine_cfg: EngineConfig) -> None:
        self.engine_cfg = engine_cfg
        self._client: Any = None
        self._seq: int = 1
        self._connect_attempted: bool = False
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(1.8, connect=0.8), trust_env=False)

    def _try_connect(self) -> bool:
        if self._client is not None:
            return True
        self._connect_attempted = True
        try:
            import docker

            client = docker.from_env(timeout=2)
            client.ping()
            self._client = client
            return True
        except Exception as exc:
            logger.debug("Docker daemon unavailable: %s", exc)
            self._client = None
            return False

    @property
    def available(self) -> bool:
        return self._client is not None

    async def discover(self, svc: ServiceConfig) -> List[ManagedReplica]:
        if not await asyncio.to_thread(self._try_connect):
            return []

        def _list() -> List[ManagedReplica]:
            found: List[ManagedReplica] = []
            containers = self._client.containers.list(
                all=True,
                filters={"label": f"aegis.service={svc.name}"},
            )
            for c in containers:
                if c.status == "running":
                    found.append(
                        ManagedReplica(
                            service_name=svc.name,
                            replica_id=c.name,
                            url=f"http://{c.name}:{svc.internal_port}",
                            driver_type="docker",
                            container_id=c.id,
                            port=svc.internal_port,
                            status="healthy",
                        )
                    )
            return found

        return await asyncio.to_thread(_list)

    async def _wait_healthy(self, url: str, health_path: str, timeout_sec: float = 20.0) -> bool:
        deadline = time.time() + timeout_sec
        hp = health_path if health_path.startswith("/") else f"/{health_path}"
        while time.time() < deadline:
            try:
                r = await self._http.get(f"{url}{hp}", timeout=1.2)
                if r.status_code == 200:
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.25)
        return False

    def _spawn_sync(self, svc: ServiceConfig, replica_id: str, template_cid: str = "") -> Optional[ManagedReplica]:
        if not self._try_connect():
            return None
        try:
            try:
                old = self._client.containers.get(replica_id)
                old.remove(force=True)
            except Exception:
                pass

            image = svc.docker_image
            env_list: List[str] = []
            if template_cid:
                try:
                    tmpl = self._client.containers.get(template_cid)
                    if not image:
                        image = tmpl.image.tags[0] if tmpl.image.tags else tmpl.image.id
                    env_list = list(tmpl.attrs.get("Config", {}).get("Env") or [])
                except Exception:
                    pass

            if not image:
                logger.warning("Cannot scale Docker service '%s': no docker_image configured or discoverable", svc.name)
                return None

            env_map: Dict[str, str] = {}
            for item in env_list:
                if "=" in item:
                    k, v = item.split("=", 1)
                    env_map[k] = v
            env_map.update(
                {
                    "PORT": str(svc.internal_port),
                    "AEGIS_SERVICE_NAME": svc.name,
                    "AEGIS_REPLICA_ID": replica_id,
                    "AEGIS_ENGINE_URL": f"http://engine:{self.engine_cfg.port}",
                    "AEGIS_HONEYPOT_URL": self.engine_cfg.honeypot_url,
                    "AEGIS_SDK_API_KEY": self.engine_cfg.sdk_api_key,
                    "AEGIS_MODE": svc.mode,
                }
            )

            container = self._client.containers.run(
                image,
                name=replica_id,
                hostname=replica_id,
                detach=True,
                network=svc.docker_network,
                environment=env_map,
                labels={"aegis.managed": "true", "aegis.service": svc.name},
                restart_policy={"Name": "no"},
            )
            return ManagedReplica(
                service_name=svc.name,
                replica_id=replica_id,
                url=f"http://{replica_id}:{svc.internal_port}",
                driver_type="docker",
                container_id=container.id,
                port=svc.internal_port,
                status="starting",
            )
        except Exception as exc:
            logger.error("Docker spawn failed for %s/%s: %s", svc.name, replica_id, exc)
            return None

    async def _capture_logs(self, replica: ManagedReplica) -> str:
        if not self._try_connect():
            return ""

        def _fetch() -> str:
            try:
                c = self._client.containers.get(replica.container_id or replica.replica_id)
                return c.logs(tail=100, timestamps=True).decode("utf-8", errors="replace")
            except Exception as exc:
                return f"(Docker log capture error: {exc})"

        return await asyncio.to_thread(_fetch)

    async def _remove_container(self, replica: ManagedReplica) -> None:
        if not self._try_connect():
            return

        def _rm() -> None:
            try:
                c = self._client.containers.get(replica.container_id or replica.replica_id)
                c.remove(force=True)
            except Exception:
                pass

        await asyncio.to_thread(_rm)

    async def poll_health(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> List[Dict[str, Any]]:
        if not self._try_connect():
            return []
        failures: List[Dict[str, Any]] = []
        hp = svc.health_path if svc.health_path.startswith("/") else f"/{svc.health_path}"

        for rid, rep in list(replicas.items()):
            if rep.status in ("healing", "draining"):
                continue
            if rep.status == "starting" and (time.time() - rep.started_at) < 20.0:
                continue

            def _check_state(cid: str) -> Optional[str]:
                try:
                    c = self._client.containers.get(cid)
                    c.reload()
                    st = c.attrs.get("State", {})
                    if st.get("OOMKilled"):
                        return "Container OOMKilled (memory limit exhausted)"
                    if c.status != "running":
                        return f"Container exited (status={c.status}, exit_code={st.get('ExitCode')})"
                    return None
                except Exception:
                    return "Container missing from Docker daemon"

            state_err = await asyncio.to_thread(_check_state, rep.container_id or rid)
            if state_err:
                rep.status = "unhealthy"
                failures.append({"service_name": svc.name, "replica_id": rid, "reason": state_err})
                continue

            t0 = time.perf_counter()
            try:
                r = await self._http.get(f"{rep.url}{hp}", timeout=1.5)
                rep.last_health_ms = (time.perf_counter() - t0) * 1000.0
                rep.last_health_check = time.time()
                if r.status_code == 200:
                    rep.status = "healthy"
                    rep.consecutive_failures = 0
                else:
                    rep.consecutive_failures += 1
                    if rep.consecutive_failures >= svc.health_fail_threshold:
                        rep.status = "unhealthy"
                        failures.append(
                            {
                                "service_name": svc.name,
                                "replica_id": rid,
                                "reason": f"Health probe {hp} returned HTTP {r.status_code}",
                            }
                        )
            except Exception as exc:
                rep.consecutive_failures += 1
                if rep.consecutive_failures >= svc.health_fail_threshold:
                    rep.status = "unhealthy"
                    failures.append(
                        {
                            "service_name": svc.name,
                            "replica_id": rid,
                            "reason": f"Health probe {hp} unreachable ({type(exc).__name__})",
                        }
                    )
        return failures

    async def scale_up(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[ManagedReplica]:
        if len(replicas) >= svc.scaling.max_replicas:
            return None
        template_cid = next((r.container_id for r in replicas.values() if r.container_id), "")
        rid = f"aegis-{svc.name}-{self._seq}"
        self._seq += 1
        rep = await asyncio.to_thread(self._spawn_sync, svc, rid, template_cid)
        if not rep:
            return None
        if await self._wait_healthy(rep.url, svc.health_path):
            rep.status = "healthy"
            replicas[rep.replica_id] = rep
            return rep
        await self._remove_container(rep)
        return None

    async def scale_down(self, svc: ServiceConfig, replicas: Dict[str, ManagedReplica]) -> Optional[str]:
        if len(replicas) <= svc.scaling.min_replicas:
            return None
        victim = sorted(replicas.values(), key=lambda r: r.started_at, reverse=True)[0]
        victim.status = "draining"
        await asyncio.sleep(0.3)
        await self._remove_container(victim)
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
        logs = await self._capture_logs(replica)
        if extra_crash_logs:
            logs = f"{logs}\n--- SDK CRASH HOOK ---\n{extra_crash_logs}".strip()
        incident = await on_started(svc.name, replica.replica_id, failure_reason, logs, detected_at)

        template_cid = replica.container_id
        new_rid = f"aegis-{svc.name}-healed-{self._seq}"
        self._seq += 1
        new_rep = await asyncio.to_thread(self._spawn_sync, svc, new_rid, template_cid)
        await self._remove_container(replica)
        if not new_rep:
            return None

        ready = await self._wait_healthy(new_rep.url, svc.health_path)
        healed_at = time.time()
        if ready:
            new_rep.status = "healthy"
            return {
                "incident": await on_resolved(incident["id"], new_rep.replica_id, healed_at, logs),
                "new_replica": new_rep,
            }
        return None

    async def close(self) -> None:
        await self._http.aclose()
