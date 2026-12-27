from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, Optional

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

ENGINE_ROOT = Path(__file__).resolve().parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from analyzer import (
    AdaptiveImmunityExtractor,
    HealthAndPerformanceAnalyzer,
    HeuristicRuleEngine,
    PerServiceMLManager,
    ThreatFeedManager,
    extract_literal_hint,
    is_redos_safe,
)
from config import EngineConfig, ServiceConfig, load_config
from executor import DashboardHub, MultiServiceOrchestrator, SdkHub
from knowledge import KnowledgeStore
from monitor import TelemetryMonitor
from notifier import AlertDispatcher
from observability import EngineMetrics, configure_logging, configure_otel, set_request_id
from planner import DecisionPlanner
from schemas import (
    AdminLoginRequest,
    DbTelemetryBatchIn,
    HoneypotEventIn,
    HoneypotSpecUploadIn,
    InspectRequest,
    InspectResponse,
    RuleCreateIn,
    ServicePolicyUpdateIn,
    TelemetryBatchIn,
)
from security import AuthManager, constant_time_equals
from state import RedisStateBus

logger = logging.getLogger("aegis.engine")


class CorrelationIdMiddleware:
    """Zero-overhead pure ASGI correlation-ID middleware (avoids Starlette BaseHTTPMiddleware task-group overhead)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        req_id = ""
        for k, v in scope.get("headers") or ():
            if k == b"x-request-id":
                req_id = v.decode("latin-1", errors="ignore")
                break
        if not req_id:
            req_id = uuid.uuid4().hex[:16]
        req_id_bytes = req_id.encode("latin-1")
        tok = set_request_id(req_id)

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or ())
                headers.append((b"x-request-id", req_id_bytes))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            from observability.metrics import _request_id_ctx

            _request_id_ctx.reset(tok)


def create_app(config: EngineConfig | None = None) -> FastAPI:
    cfg = config or load_config()
    configure_logging(cfg.log_level, cfg.json_logs)
    configure_otel(cfg.otel_endpoint)

    auth = AuthManager(cfg)
    metrics = EngineMetrics()
    knowledge = KnowledgeStore(
    cfg.data_dir / "aegis_knowledge.db",
    database_url=cfg.database_url,
    pg_pool_min=cfg.pg_pool_min,
    pg_pool_max=cfg.pg_pool_max,
    pg_pool_timeout=cfg.pg_pool_timeout,
)
    monitor = TelemetryMonitor(
        max_tracked_clients=cfg.max_tracked_clients,
        client_idle_ttl_sec=cfg.client_idle_ttl_sec,
    )
    rule_engine = HeuristicRuleEngine()
    ml_manager = PerServiceMLManager(cfg.model_dir)
    immunity = AdaptiveImmunityExtractor()
    health_analyzer = HealthAndPerformanceAnalyzer()
    sdk_hub = SdkHub()
    dashboard_hub = DashboardHub()
    orchestrator = MultiServiceOrchestrator(cfg)
    redis_bus = RedisStateBus(cfg.redis_url, cfg.redis_key_prefix)
    alert_dispatcher = AlertDispatcher(cfg.alerting)
    threat_feeds = ThreatFeedManager(cfg.threat_feeds, cfg.threat_feed_refresh_sec)

    planner = DecisionPlanner(
        config=cfg,
        knowledge=knowledge,
        monitor=monitor,
        rule_engine=rule_engine,
        ml_manager=ml_manager,
        immunity=immunity,
        health_analyzer=health_analyzer,
        sdk_hub=sdk_hub,
        dashboard_hub=dashboard_hub,
        orchestrator=orchestrator,
        redis_bus=redis_bus,
        metrics=metrics,
        alert_dispatcher=alert_dispatcher,
        threat_feeds=threat_feeds,
    )

    bg_tasks: list[asyncio.Task[Any]] = []

    async def health_poll_loop() -> None:
        while True:
            try:
                failures = await orchestrator.poll_all_health()
                for fail in failures:
                    asyncio.create_task(
                        planner.trigger_self_heal(
                            service_name=fail["service_name"],
                            replica_id=fail["replica_id"],
                            failure_reason=fail["reason"],
                        )
                    )
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("health_poll_loop error: %s", exc)
            await asyncio.sleep(cfg.health_poll_interval_sec)

    async def control_loop() -> None:
        while True:
            try:
                await planner.run_control_tick()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("control_loop error: %s", exc)
            await asyncio.sleep(cfg.control_loop_interval_sec)

    async def retention_loop() -> None:
        while True:
            try:
                await asyncio.sleep(cfg.prune_interval_seconds)
                pruned = await asyncio.to_thread(
                    knowledge.prune_old_records, cfg.retention_days, cfg.max_traffic_rows
                )
                evicted = monitor.evict_stale_clients()
                logger.info("Retention pass complete: pruned=%s evicted_clients=%d", pruned, evicted)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("retention_loop error: %s", exc)

    async def threat_feed_refresh_loop() -> None:
        while True:
            try:
                await asyncio.sleep(max(30.0, cfg.threat_feed_refresh_sec))
                await threat_feeds.refresh_all()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("threat_feed_refresh_loop error: %s", exc)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await redis_bus.connect()
        await redis_bus.start_subscriber(planner.handle_redis_sync_event)
        if cfg.threat_feeds:
            await threat_feeds.refresh_all()
            bg_tasks.append(asyncio.create_task(threat_feed_refresh_loop()))
        await orchestrator.bootstrap()
        bg_tasks.append(asyncio.create_task(health_poll_loop()))
        bg_tasks.append(asyncio.create_task(control_loop()))
        bg_tasks.append(asyncio.create_task(retention_loop()))
        try:
            yield
        finally:
            for t in bg_tasks:
                t.cancel()
            await planner.close()
            await alert_dispatcher.close()
            await redis_bus.close()
            await orchestrator.shutdown()
            knowledge.close()

    app = FastAPI(
        title="AegisOS Autonomous MAPE-K Engine",
        version="4.0.0",
        description="Production Multi-Service Autonomous Cyber-Immune & Self-Healing Control Plane",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Aegis-Admin-Key", "X-Aegis-SDK-Key", "X-Request-ID"],
    )
    app.add_middleware(CorrelationIdMiddleware)

    # Expose internal handles for testing and standalone runner
    app.state.config = cfg
    app.state.auth = auth
    app.state.metrics = metrics
    app.state.knowledge = knowledge
    app.state.monitor = monitor
    app.state.rule_engine = rule_engine
    app.state.ml_manager = ml_manager
    app.state.orchestrator = orchestrator
    app.state.redis_bus = redis_bus
    app.state.planner = planner
    app.state.sdk_hub = sdk_hub
    app.state.dashboard_hub = dashboard_hub
    app.state.threat_feeds = threat_feeds

    # ---- Public Liveness & Observability ----
    @app.get("/health")
    async def health() -> Dict[str, Any]:
        return {
            "status": "healthy",
            "service": "aegis-engine",
            "version": "3.1.0",
            "environment": cfg.environment,
            "storage_backend": knowledge.backend,
            "storage_pool": knowledge.pool_stats(),
            "redis_connected": redis_bus.connected,
            "threat_feeds": threat_feeds.stats(),
            "drivers": orchestrator.driver_capabilities(),
            "connected_sdks": sdk_hub.count,
            "active_replicas": orchestrator.healthy_replica_count(),
        }

    @app.get("/metrics")
    async def prometheus_metrics() -> Response:
        return Response(content=metrics.render_prometheus(), media_type="text/plain; version=0.0.4; charset=utf-8")

    # ---- Admin Auth Login (Exchanges Admin API Key for Signed JWT) ----
    @app.post("/api/v1/auth/login")
    async def admin_login(body: AdminLoginRequest) -> Dict[str, Any]:
        if not constant_time_equals(body.api_key, cfg.admin_api_key):
            raise HTTPException(status_code=401, detail="Invalid admin API key")
        return auth.issue_admin_jwt(subject="war-room-admin")

    # ---- SDK Scoped Data & Control Endpoints ----
    @app.post("/api/v1/inspect", dependencies=[Depends(auth.require_sdk)])
    async def inspect_request(req: InspectRequest) -> Response:
        verdict = await planner.inspect_request(req)
        return Response(content=verdict.model_dump_json(), media_type="application/json")

    @app.post("/api/v1/telemetry", dependencies=[Depends(auth.require_sdk)])
    async def ingest_telemetry(request: Request) -> Dict[str, Any]:
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid JSON payload: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Telemetry payload must be a JSON object")
        return await planner.process_telemetry_batch_raw(payload)

    @app.post("/api/v1/db/telemetry", dependencies=[Depends(auth.require_sdk)])
    async def ingest_db_telemetry(batch: DbTelemetryBatchIn) -> Dict[str, Any]:
        return await planner.process_db_telemetry(batch)

    @app.get("/api/v1/sdk/policy", dependencies=[Depends(auth.require_sdk)])
    async def get_sdk_policy(service_name: str = "default") -> Dict[str, Any]:
        return await asyncio.to_thread(planner.build_sdk_policy, service_name)

    # ---- Honeypot Scoped Forensic Ingestion ----
    @app.post("/api/v1/honeypot/events", dependencies=[Depends(auth.require_honeypot)])
    async def ingest_honeypot_event(ev: HoneypotEventIn) -> Dict[str, Any]:
        return await planner.process_honeypot_event(ev)

    # ---- Admin Scoped Control Plane ----
    @app.get("/api/v1/state", dependencies=[Depends(auth.require_admin)])
    async def get_state(service_name: Optional[str] = None) -> Dict[str, Any]:
        return await planner.get_full_state(service_name)

    @app.get("/api/v1/services", dependencies=[Depends(auth.require_admin)])
    async def list_services() -> Dict[str, Any]:
        names = sorted(set(cfg.services.keys()) | set(monitor.list_services()))
        return {"services": {n: cfg.get_or_create_service(n).to_dict() for n in names}}

    @app.put("/api/v1/services/{service_name}", dependencies=[Depends(auth.require_admin)])
    async def update_service_policy(service_name: str, body: ServicePolicyUpdateIn) -> Dict[str, Any]:
        existing = cfg.get_or_create_service(service_name).to_dict()
        patch = body.model_dump(exclude_none=True)
        for k, v in patch.items():
            if isinstance(v, dict) and isinstance(existing.get(k), dict):
                existing[k].update(v)
            else:
                existing[k] = v
        updated_cfg = ServiceConfig.from_dict(service_name, existing)
        cfg.services[service_name] = updated_cfg
        await asyncio.to_thread(knowledge.upsert_service_config, service_name, updated_cfg.to_dict())
        if "host_match" in patch or "path_prefix" in patch:
            await orchestrator.sync_gateway_upstreams(service_name)
        await planner._emit_action(
            service_name=service_name,
            pillar="performance",
            action_type="SERVICE_POLICY_UPDATED",
            summary=f"Service policy updated for '{service_name}' (driver={updated_cfg.driver}, governance={updated_cfg.security.rule_governance})",
            severity="info",
        )
        return {"updated": True, "service": updated_cfg.to_dict()}

    @app.get("/api/v1/rules", dependencies=[Depends(auth.require_admin)])
    async def list_rules(service_name: Optional[str] = None, status: Optional[str] = None) -> Dict[str, Any]:
        rules = await asyncio.to_thread(knowledge.list_rules, False, service_name, status)
        return {"rules": rules}

    @app.post("/api/v1/rules", dependencies=[Depends(auth.require_admin)])
    async def create_rule(body: RuleCreateIn) -> Dict[str, Any]:
        safe, reason = is_redos_safe(body.pattern)
        if not safe:
            raise HTTPException(status_code=400, detail=f"Unsafe regex rejected: {reason}")
        rule = await asyncio.to_thread(
            knowledge.upsert_rule,
            {
                "id": f"manual-{uuid.uuid4().hex[:8]}",
                "service_name": body.service_name or "*",
                "name": body.name,
                "pattern": body.pattern,
                "literal_hint": extract_literal_hint(body.pattern),
                "rule_type": body.rule_type,
                "action": body.action,
                "severity": body.severity,
                "source": body.source,
                "status": body.status,
                "active": body.status in ("active", "shadow"),
            },
        )
        await planner.refresh_rules()
        if rule["status"] == "active":
            await sdk_hub.broadcast({"type": "RULE_DEPLOY", "rule": rule}, service_name=rule["service_name"])
            if redis_bus.connected:
                await redis_bus.publish_sync_event("RULE_SYNC", {"rule": rule})
        await dashboard_hub.broadcast({"type": "RULE_DEPLOYED", "rule": rule})
        return {"created": True, "rule": rule}

    @app.post("/api/v1/rules/{rule_id}/approve", dependencies=[Depends(auth.require_admin)])
    async def approve_rule(rule_id: str) -> Dict[str, Any]:
        updated = await planner.approve_or_promote_rule(rule_id)
        if not updated:
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"approved": True, "rule": updated}

    @app.post("/api/v1/rules/{rule_id}/reject", dependencies=[Depends(auth.require_admin)])
    async def reject_rule(rule_id: str) -> Dict[str, Any]:
        updated = await planner.reject_rule(rule_id)
        if not updated:
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"rejected": True, "rule": updated}

    @app.delete("/api/v1/rules/{rule_id}", dependencies=[Depends(auth.require_admin)])
    async def delete_rule(rule_id: str) -> Dict[str, Any]:
        deleted = await asyncio.to_thread(knowledge.delete_rule, rule_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Rule not found")
        await planner.refresh_rules()
        await sdk_hub.broadcast({"type": "RULE_REMOVE", "rule_id": rule_id})
        return {"deleted": True, "rule_id": rule_id}

    @app.post("/api/v1/clients/{client_ip}/release", dependencies=[Depends(auth.require_admin)])
    async def release_client(client_ip: str, service_name: Optional[str] = None) -> Dict[str, Any]:
        await asyncio.to_thread(knowledge.release_trapped_client, client_ip, service_name)
        if service_name and service_name != "*":
            planner._trapped_cache.get(service_name, {}).pop(client_ip, None)
            if redis_bus.connected:
                await redis_bus.delete_trapped_client(service_name, client_ip)
        else:
            for sname, m in planner._trapped_cache.items():
                m.pop(client_ip, None)
                if redis_bus.connected:
                    await redis_bus.delete_trapped_client(sname, client_ip)
        await sdk_hub.broadcast({"type": "UNTRAP_CLIENT", "client_ip": client_ip}, service_name=service_name)
        if redis_bus.connected:
            await redis_bus.publish_sync_event(
                "UNTRAP_CLIENT",
                {"service_name": service_name or "*", "client_ip": client_ip},
            )
        return {"released": True, "client_ip": client_ip}

    @app.get("/api/v1/honeypot/logs", dependencies=[Depends(auth.require_admin)])
    async def get_honeypot_logs(limit: int = 80, service_name: Optional[str] = None) -> Dict[str, Any]:
        logs = await asyncio.to_thread(knowledge.list_honeypot_logs, limit, service_name)
        return {"logs": logs}

    @app.post("/api/v1/honeypot/specs/{service_name}", dependencies=[Depends(auth.require_admin)])
    async def upload_honeypot_spec(service_name: str, body: HoneypotSpecUploadIn) -> Dict[str, Any]:
        if "paths" not in body.spec or not isinstance(body.spec["paths"], dict):
            raise HTTPException(status_code=400, detail="Valid OpenAPI 3.x spec with 'paths' object required")
        await asyncio.to_thread(knowledge.upsert_honeypot_spec, service_name, body.spec)
        synced = False
        try:
            async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
                r = await client.post(
                    f"{cfg.honeypot_url}/_honeypot/specs/{service_name}",
                    json={"spec": body.spec},
                    headers={"X-Aegis-Honeypot-Key": cfg.honeypot_api_key},
                )
                synced = 200 <= r.status_code < 300
        except Exception:
            synced = False
        await planner._emit_action(
            service_name=service_name,
            pillar="security",
            action_type="HONEYPOT_SPEC_UPDATED",
            summary=f"OpenAPI spec registered for Shadow Honeypot '{service_name}' ({len(body.spec['paths'])} paths, synced={synced})",
            severity="info",
        )
        return {"saved": True, "synced_to_honeypot": synced, "path_count": len(body.spec["paths"])}

    @app.get("/api/v1/incidents", dependencies=[Depends(auth.require_admin)])
    async def get_incidents(limit: int = 50, service_name: Optional[str] = None) -> Dict[str, Any]:
        incidents = await asyncio.to_thread(knowledge.list_incidents, limit, service_name)
        avg = await asyncio.to_thread(knowledge.get_average_mttr, service_name)
        return {"incidents": incidents, "avg_mttr": avg}

    @app.get("/api/v1/scaling", dependencies=[Depends(auth.require_admin)])
    async def get_scaling(limit: int = 50, service_name: Optional[str] = None) -> Dict[str, Any]:
        events = await asyncio.to_thread(knowledge.list_scaling_events, limit, service_name)
        return {
            "replicas": orchestrator.list_replicas(service_name),
            "emergency_cache_enabled": dict(planner.emergency_cache_enabled),
            "events": events,
        }

    @app.get("/api/v1/endpoints", dependencies=[Depends(auth.require_admin)])
    async def get_endpoints(service_name: Optional[str] = None) -> Dict[str, Any]:
        cached = planner.cached_routes.get(service_name, {}) if service_name else {}
        return {"endpoints": monitor.get_endpoint_stats(service_name, cached)}

    @app.get("/api/v1/db/health", dependencies=[Depends(auth.require_admin)])
    async def get_db_health(service_name: Optional[str] = None) -> Dict[str, Any]:
        return monitor.get_db_health_summary(service_name)

    @app.get("/api/v1/ml/{service_name}/status", dependencies=[Depends(auth.require_admin)])
    async def get_ml_status(service_name: str) -> Dict[str, Any]:
        svc_cfg = cfg.get_or_create_service(service_name)
        model = ml_manager.get_model(
            service_name,
            svc_cfg.security.ml_anomaly_threshold,
            svc_cfg.security.min_baseline_samples,
            svc_cfg.security.ml_mode,
        )
        return model.get_status()

    @app.post("/api/v1/ml/{service_name}/retrain", dependencies=[Depends(auth.require_admin)])
    async def retrain_service_ml(service_name: str, mode: Optional[str] = None) -> Dict[str, Any]:
        svc_cfg = cfg.get_or_create_service(service_name)
        try:
            meta = await asyncio.to_thread(
                ml_manager.train_service,
                service_name,
                mode,
                svc_cfg.security.ml_anomaly_threshold,
                svc_cfg.security.min_baseline_samples,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await planner._emit_action(
            service_name=service_name,
            pillar="security",
            action_type="ML_RETRAINED",
            summary=f"IsolationForest retrained for '{service_name}' on {meta['training_samples']} real baseline requests ({meta['train_duration_ms']}ms)",
            severity="info",
            details=meta,
        )
        return {"retrained": True, "metadata": meta}

    # ---- Authenticated WebSockets ----
    @app.websocket("/ws/sdk")
    async def ws_sdk(ws: WebSocket) -> None:
        if not auth.authenticate_ws_sdk(ws):
            await ws.close(code=4401, reason="Unauthorized SDK API key")
            return
        initial_svc = ws.query_params.get("service_name", "default")
        await sdk_hub.connect(ws, service_name=initial_svc)
        try:
            policy = await asyncio.to_thread(planner.build_sdk_policy, initial_svc)
            await sdk_hub.send_to(ws, {"type": "POLICY_SYNC", "policy": policy})
            while True:
                raw = await ws.receive_text()
                try:
                    msg = json.loads(raw)
                except Exception:
                    continue
                sdk_hub.update_metadata(ws, msg)
                svc_name = str(msg.get("service_name") or initial_svc or "default")
                if msg.get("type") == "REGISTER" and svc_name != initial_svc:
                    initial_svc = svc_name
                    policy = await asyncio.to_thread(planner.build_sdk_policy, svc_name)
                    await sdk_hub.send_to(ws, {"type": "POLICY_SYNC", "policy": policy})
                if msg.get("metrics") and msg.get("replica_id"):
                    monitor.record_host_metrics(svc_name, msg["replica_id"], msg["metrics"])
                    orchestrator.register_heartbeat_replica(svc_name, msg["replica_id"], msg["metrics"])
        except WebSocketDisconnect:
            sdk_hub.disconnect(ws)
        except Exception:
            sdk_hub.disconnect(ws)

    @app.websocket("/ws/dashboard")
    async def ws_dashboard(ws: WebSocket) -> None:
        if not auth.authenticate_ws_admin(ws):
            await ws.close(code=4401, reason="Unauthorized admin token")
            return
        await dashboard_hub.connect(ws)
        svc_filter = ws.query_params.get("service_name") or None
        try:
            state = await planner.get_full_state(svc_filter)
            await dashboard_hub.send_to(ws, {"type": "SNAPSHOT", "state": state})
            while True:
                msg = await ws.receive_text()
                if msg.startswith("refresh"):
                    parts = msg.split(":", 1)
                    req_svc = parts[1] if len(parts) > 1 and parts[1] != "*" else None
                    state = await planner.get_full_state(req_svc)
                    await dashboard_hub.send_to(ws, {"type": "SNAPSHOT", "state": state})
        except WebSocketDisconnect:
            dashboard_hub.disconnect(ws)
        except Exception:
            dashboard_hub.disconnect(ws)

    return app


if __name__ == "__main__":
    import uvicorn

    cfg = load_config()
    access_log = os.getenv("AEGIS_ACCESS_LOG", "false").lower() == "true"
    uvicorn.run(
        create_app(cfg),
        host=cfg.host,
        port=cfg.port,
        reload=False,
        access_log=access_log,
    )
