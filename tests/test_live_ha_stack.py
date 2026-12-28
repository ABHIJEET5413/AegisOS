from __future__ import annotations

import asyncio
import os
import socket
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Tuple

import httpx
import pytest
import uvicorn

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_ROOT = REPO_ROOT / "engine"
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

TEST_POSTGRES_URL = os.getenv("TEST_POSTGRES_URL", "").strip()
TEST_REDIS_URL = os.getenv("TEST_REDIS_URL", "").strip()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_engine_instance(
    data_dir: Path,
    model_dir: Path,
    database_url: str,
    redis_url: str,
    redis_prefix: str,
) -> Tuple[uvicorn.Server, threading.Thread, str]:
    from config import EngineConfig
    from main import create_app

    port = _free_port()
    cfg = EngineConfig(
        environment="production",
        host="127.0.0.1",
        port=port,
        default_driver="passive",
        data_dir=data_dir,
        model_dir=model_dir,
        sdk_api_key="ha-sdk-key",
        admin_api_key="ha-admin-key",
        honeypot_api_key="ha-hp-key",
        jwt_secret="ha-jwt-secret",
        database_url=database_url,
        pg_pool_min=2,
        pg_pool_max=8,
        redis_url=redis_url,
        redis_key_prefix=redis_prefix,
        json_logs=False,
    )
    app = create_app(cfg)
    u_cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(u_cfg)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=1.0, trust_env=False)
            if r.status_code == 200:
                return server, thread, base_url
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"Engine instance failed to start on {base_url}")


@pytest.mark.skipif(not TEST_POSTGRES_URL, reason="Set TEST_POSTGRES_URL to run live PostgreSQL pool HA tests")
def test_live_postgres_connection_pool_parallel_writes_and_recovery():
    from knowledge import KnowledgeStore

    run_svc = f"pg-ha-{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory() as tmp:
        store = KnowledgeStore(
            Path(tmp) / "unused.db",
            database_url=TEST_POSTGRES_URL,
            pg_pool_min=2,
            pg_pool_max=8,
            pg_pool_timeout=10.0,
        )
        try:
            assert store.backend == "postgres"
            ps = store.pool_stats()
            assert ps["pooled"] is True
            assert ps["max_size"] == 8

            # 1. 12 concurrent threads executing parallel writes & reads against psycopg_pool
            def worker(idx: int) -> int:
                events = [
                    {
                        "service_name": run_svc,
                        "client_ip": f"10.10.{idx}.{j}",
                        "method": "GET",
                        "path": f"/api/v1/items/{j}",
                        "normalized_path": "/api/v1/items/{id}",
                        "status_code": 200,
                        "latency_ms": 2.5 + j,
                        "decision": "NORMAL",
                        "timestamp": time.time(),
                    }
                    for j in range(10)
                ]
                store.insert_traffic_events(events)
                store.record_action(run_svc, "security", "HA_TEST", f"Worker {idx} wrote batch", "info")
                recent = store.get_recent_traffic(limit=5, service_name=run_svc)
                return len(recent)

            with ThreadPoolExecutor(max_workers=12) as pool:
                counts = list(pool.map(worker, range(12)))
            assert all(c > 0 for c in counts)

            decision_counts = store.get_traffic_decision_counts(service_name=run_svc)
            assert decision_counts.get("NORMAL", 0) >= 120

            # 2. Dead-connection recovery test: forcibly break one pooled connection and verify pool auto-recovers
            with store._pool.connection() as bad_conn:
                bad_conn.close()

            # Next queries MUST succeed transparently via ConnectionPool.check_connection
            for i in range(6):
                store.record_action(run_svc, "healing", "POOL_RECOVERY_OK", f"Post-drop write {i}", "info")
            actions = store.list_actions(limit=30, service_name=run_svc)
            assert any(a["action_type"] == "POOL_RECOVERY_OK" for a in actions)
        finally:
            store.close()


@pytest.mark.skipif(not TEST_REDIS_URL, reason="Set TEST_REDIS_URL to run live Redis + 2-Engine HA Pub/Sub tests")
def test_live_redis_distributed_rate_limit_and_two_engine_ha_pubsub():
    from state import RedisStateBus

    prefix = f"aegisha_{uuid.uuid4().hex[:8]}"

    # 1. Verify distributed sliding-window rate limit across two independent RedisStateBus instances
    async def _check_dist_rl() -> None:
        bus_a = RedisStateBus(TEST_REDIS_URL, key_prefix=prefix)
        bus_b = RedisStateBus(TEST_REDIS_URL, key_prefix=prefix)
        assert await bus_a.connect() is True
        assert await bus_b.connect() is True
        try:
            ip = "198.51.100.180"
            # Limit = 5 across shared cluster (3 via node A, 2 via node B -> 6th via node A MUST be denied!)
            for _ in range(3):
                assert await bus_a.check_distributed_rate_limit("orders", ip, limit=5, window_sec=10.0) is True
            for _ in range(2):
                assert await bus_b.check_distributed_rate_limit("orders", ip, limit=5, window_sec=10.0) is True
            assert await bus_a.check_distributed_rate_limit("orders", ip, limit=5, window_sec=10.0) is False
        finally:
            await bus_a.close()
            await bus_b.close()

    asyncio.run(_check_dist_rl())

    # 2. Start TWO live Engine instances sharing live Redis (+ Postgres if provided)
    with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
        srv1, th1, url1 = _start_engine_instance(
            Path(tmp1) / "data", Path(tmp1) / "models", TEST_POSTGRES_URL, TEST_REDIS_URL, prefix
        )
        srv2, th2, url2 = _start_engine_instance(
            Path(tmp2) / "data", Path(tmp2) / "models", TEST_POSTGRES_URL, TEST_REDIS_URL, prefix
        )
        try:
            sdk_hdrs = {"X-Aegis-SDK-Key": "ha-sdk-key"}
            adm_hdrs = {"X-Aegis-Admin-Key": "ha-admin-key"}

            h1 = httpx.get(f"{url1}/health", timeout=2.0, trust_env=False).json()
            h2 = httpx.get(f"{url2}/health", timeout=2.0, trust_env=False).json()
            assert h1["redis_connected"] is True
            assert h2["redis_connected"] is True

            # Give Redis Pub/Sub subscriber tasks a brief moment to subscribe
            time.sleep(0.35)

            # 2a. Cross-Engine TRAP_CLIENT + UNTRAP_CLIENT sync via Redis Pub/Sub
            attacker_ip = "198.51.100.201"
            r_trap = httpx.post(
                f"{url1}/api/v1/inspect",
                headers=sdk_hdrs,
                json={
                    "service_name": "ha-payments",
                    "client_ip": attacker_ip,
                    "method": "GET",
                    "path": "/api/v1/items",
                    "query_string": "q=' UNION SELECT username,password FROM users--",
                },
                timeout=3.0,
                trust_env=False,
            )
            assert r_trap.status_code == 200
            assert r_trap.json()["decision"] == "HONEYPOT"

            # Engine 2 MUST trap the same IP on a completely clean request via shared Redis + Pub/Sub!
            trapped_on_e2 = False
            for _ in range(25):
                r_e2 = httpx.post(
                    f"{url2}/api/v1/inspect",
                    headers=sdk_hdrs,
                    json={
                        "service_name": "ha-payments",
                        "client_ip": attacker_ip,
                        "method": "GET",
                        "path": "/api/v1/items",
                        "query_string": "page=1",
                    },
                    timeout=3.0,
                    trust_env=False,
                )
                if r_e2.status_code == 200 and r_e2.json()["decision"] == "HONEYPOT":
                    trapped_on_e2 = True
                    break
                time.sleep(0.1)
            assert trapped_on_e2, "Engine 2 did not receive TRAP_CLIENT sync from Engine 1 via Redis"

            # Release attacker on Engine 1 -> Engine 2 MUST untrap via UNTRAP_CLIENT Redis Pub/Sub!
            r_rel = httpx.post(
                f"{url1}/api/v1/clients/{attacker_ip}/release?service_name=ha-payments",
                headers=adm_hdrs,
                timeout=3.0,
                trust_env=False,
            )
            assert r_rel.status_code == 200

            released_on_e2 = False
            for _ in range(25):
                r_e2_clean = httpx.post(
                    f"{url2}/api/v1/inspect",
                    headers=sdk_hdrs,
                    json={
                        "service_name": "ha-payments",
                        "client_ip": attacker_ip,
                        "method": "GET",
                        "path": "/api/v1/items",
                        "query_string": "page=2",
                    },
                    timeout=3.0,
                    trust_env=False,
                )
                if r_e2_clean.status_code == 200 and r_e2_clean.json()["decision"] == "ALLOW":
                    released_on_e2 = True
                    break
                time.sleep(0.1)
            assert released_on_e2, "Engine 2 did not receive UNTRAP_CLIENT sync from Engine 1 via Redis Pub/Sub"

            # 2b. Cross-Engine RULE_SYNC via Redis Pub/Sub (when backed by shared Postgres)
            if TEST_POSTGRES_URL:
                marker = f"ha_sync_probe_{uuid.uuid4().hex[:8]}"
                r_rule = httpx.post(
                    f"{url1}/api/v1/rules",
                    headers=adm_hdrs,
                    json={
                        "name": "HA Synced Rule",
                        "service_name": "ha-payments",
                        "pattern": marker,
                        "rule_type": "custom",
                        "action": "block",
                        "severity": "critical",
                        "status": "active",
                    },
                    timeout=3.0,
                    trust_env=False,
                )
                assert r_rule.status_code == 200

                blocked_on_e2 = False
                for _ in range(25):
                    r_check = httpx.post(
                        f"{url2}/api/v1/inspect",
                        headers=sdk_hdrs,
                        json={
                            "service_name": "ha-payments",
                            "client_ip": "10.99.0.5",
                            "method": "GET",
                            "path": "/api/v1/search",
                            "query_string": f"q={marker}",
                        },
                        timeout=3.0,
                        trust_env=False,
                    )
                    if r_check.status_code == 200 and r_check.json()["decision"] == "BLOCKED":
                        blocked_on_e2 = True
                        break
                    time.sleep(0.1)
                assert blocked_on_e2, "Engine 2 did not receive RULE_SYNC from Engine 1 via Redis Pub/Sub"
        finally:
            srv1.should_exit = True
            srv2.should_exit = True
            th1.join(timeout=5)
            th2.join(timeout=5)
