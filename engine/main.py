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
    BOLADetector,
    HealthAndPerformanceAnalyzer,
    HeuristicRuleEngine,
    LLMAdvisor,
    OpenAPISchemaValidator,
    PerServiceMLManager,
    ThreatFeedManager,
    build_federated_export,
    extract_literal_hint,
    is_redos_safe,
    sign_federated_payload,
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
    RaspBatchIn,
    RuleCreateIn,
    SandboxProbeIn,
    SchemaModeUpdateIn,
    ServicePolicyUpdateIn,
    TelemetryBatchIn,
)
from security import AuthManager, AuthPrincipal, constant_time_equals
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
    threat_feeds = ThreatFeedManager(
        cfg.threat_feeds,
        cfg.threat_feed_refresh_sec,
        peer_sources=cfg.peer_feeds,
        peer_hmac_secret=cfg.federated_hmac_secret,
    )
    schema_validator = OpenAPISchemaValidator()
    bola_detector = BOLADetector(redis_bus=redis_bus)
    llm_advisor = LLMAdvisor()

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
        schema_validator=schema_validator,
        bola_detector=bola_detector,
        llm_advisor=llm_advisor,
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
        if cfg.threat_feeds or cfg.peer_feeds:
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
        version="7.0.0",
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
    app.state.schema_validator = schema_validator
    app.state.bola_detector = bola_detector
    app.state.llm_advisor = llm_advisor

    # ---- Public Liveness & Observability ----
    @app.get("/health")
    async def health() -> Dict[str, Any]:
        return {
            "status": "healthy",
            "service": "aegis-engine",
            "version": "7.0.0",
            "environment": cfg.environment,
            "readonly_demo": cfg.readonly_demo,
            "oidc_enabled": auth.oidc_enabled(),
            "rbac_roles": ["viewer", "secops", "sre", "admin"],
            "storage_backend": knowledge.backend,
            "storage_pool": knowledge.pool_stats(),
            "redis_connected": redis_bus.connected,
            "threat_feeds": threat_feeds.stats(),
            "llm_advisor": llm_advisor.status(),
            "drivers": orchestrator.driver_capabilities(),
            "connected_sdks": sdk_hub.count,
            "active_replicas": orchestrator.healthy_replica_count(),
        }

    @app.get("/metrics")
    async def prometheus_metrics() -> Response:
        return Response(content=metrics.render_prometheus(), media_type="text/plain; version=0.0.4; charset=utf-8")

    # ---- RBAC / Admin Auth Login (Exchanges Admin or RBAC API Key for Signed Scoped JWT) ----
    @app.post("/api/v1/auth/login")
    async def admin_login(body: AdminLoginRequest) -> Dict[str, Any]:
        principal = auth.resolve_api_key_principal(body.api_key)
        if principal is None:
            raise HTTPException(status_code=401, detail="Invalid admin or RBAC API key")
        return auth.issue_admin_jwt(
            subject=principal.subject,
            role=principal.role,
            allowed_services=principal.allowed_services,
        )

    @app.get("/api/v1/auth/me")
    async def auth_me(principal: AuthPrincipal = Depends(auth.require_admin)) -> Dict[str, Any]:
        return {**principal.to_dict(), "oidc_enabled": auth.oidc_enabled()}

    @app.post("/api/v1/auth/sandbox-token")
    async def sandbox_viewer_token() -> Dict[str, Any]:
        if not cfg.readonly_demo:
            raise HTTPException(status_code=404, detail="Sandbox viewer token disabled outside AEGIS_READONLY_DEMO=true")
        return {
            **auth.issue_admin_jwt(subject="sandbox-viewer", ttl_seconds=3600, role="viewer"),
            "readonly": True,
        }

    # ---- Envoy HTTP ext_authz Integration (v5.0) ----
    async def _handle_envoy_ext_authz(request: Request, forwarded_path: str = "") -> Response:
        raw_orig = request.headers.get("x-envoy-original-path") or (
            f"/{forwarded_path}" if forwarded_path else "/"
        )
        if "?" in raw_orig:
            target_path, target_qs = raw_orig.split("?", 1)
        else:
            target_path = raw_orig if raw_orig.startswith("/") else f"/{raw_orig}"
            target_qs = request.url.query or ""

        xff = request.headers.get("x-forwarded-for", "")
        client_ip = (
            request.headers.get("x-aegis-client-ip")
            or (xff.split(",")[0].strip() if xff else "")
            or (request.client.host if request.client else "127.0.0.1")
        )
        service_name = request.headers.get("x-aegis-service", "default")
        raw_body = await request.body()
        body_preview = raw_body[:131072].decode("utf-8", errors="ignore") if raw_body else ""
        skip_hdrs = {
            "host",
            "connection",
            "content-length",
            "content-type",
            "accept",
            "accept-encoding",
            "accept-language",
            "authorization",
            "x-aegis-sdk-key",
            "x-aegis-client-ip",
            "x-forwarded-for",
            "user-agent",
        }
        hdr_parts = []
        for hk, hv in request.headers.items():
            lk = hk.lower()
            if lk in skip_hdrs or lk.startswith("x-envoy-"):
                continue
            hdr_parts.append(f"{lk}:{hv}")
        headers_preview = " ".join(hdr_parts)[:2048]

        inspect_req = InspectRequest(
            client_ip=client_ip,
            session_id=request.headers.get("x-session-id", ""),
            method=request.method.upper(),
            path=target_path,
            query_string=target_qs[:131072],
            body_preview=body_preview,
            user_agent=request.headers.get("user-agent", "")[:512],
            headers_preview=headers_preview,
            content_type=request.headers.get("content-type", ""),
            auth_header=request.headers.get("authorization", ""),
            header_count=len(request.headers),
            content_length=len(raw_body),
            replica_id="envoy-ext-authz",
            service_name=service_name,
        )
        verdict = await planner.inspect_request(inspect_req)
        base_headers = {
            "X-Aegis-Decision": verdict.decision,
            "X-Aegis-Service": service_name,
            "X-Aegis-Rule-Id": verdict.rule_id or "",
        }
        if verdict.decision == "ALLOW":
            base_headers["X-Aegis-Route"] = "upstream"
            return Response(status_code=200, headers=base_headers)
        if verdict.decision == "RATE_LIMITED":
            base_headers["X-Aegis-Route"] = "throttle"
            base_headers["Retry-After"] = "10"
            return Response(
                status_code=429,
                content=json.dumps({"error": "Too Many Requests", "reason": verdict.reason}),
                media_type="application/json",
                headers=base_headers,
            )
        base_headers["X-Aegis-Route"] = "honeypot" if verdict.decision == "HONEYPOT" else "block"
        return Response(
            status_code=403,
            content=json.dumps(
                {
                    "error": "Forbidden",
                    "decision": verdict.decision,
                    "rule_id": verdict.rule_id,
                    "reason": verdict.reason,
                }
            ),
            media_type="application/json",
            headers=base_headers,
        )

    @app.api_route(
        "/api/v1/ext_authz",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        dependencies=[Depends(auth.require_sdk)],
    )
    async def envoy_ext_authz_root(request: Request) -> Response:
        return await _handle_envoy_ext_authz(request, "")

    @app.api_route(
        "/api/v1/ext_authz/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        dependencies=[Depends(auth.require_sdk)],
    )
    async def envoy_ext_authz_catchall(full_path: str, request: Request) -> Response:
        return await _handle_envoy_ext_authz(request, full_path)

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

    @app.post("/api/v1/rasp/events", dependencies=[Depends(auth.require_sdk)])
    async def ingest_rasp_events(batch: RaspBatchIn) -> Dict[str, Any]:
        return await planner.process_rasp_batch(batch)

    @app.post("/api/v1/runtime/alerts", dependencies=[Depends(auth.require_sdk_or_admin)])
    async def ingest_runtime_alert(request: Request) -> Dict[str, Any]:
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid runtime alert JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Runtime alert payload must be a JSON object")
        return await planner.process_runtime_alert(payload)

    @app.get("/api/v1/threat-intel/export", dependencies=[Depends(auth.require_sdk_or_admin)])
    async def export_federated_threat_intel(format: str = "compact") -> Response:
        if not cfg.federated_export_enabled:
            raise HTTPException(
                status_code=403,
                detail="Federated threat-intel export is disabled (set AEGIS_FEDERATED_EXPORT_ENABLED=true to opt in).",
            )
        trapped = await asyncio.to_thread(knowledge.list_trapped_clients, True, None)
        hp_logs = await asyncio.to_thread(knowledge.list_honeypot_logs, 200, None)
        bundle = build_federated_export(
            trapped_clients=trapped,
            honeypot_logs=hp_logs,
            fmt=format,
        )
        raw_bytes = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {"X-Aegis-Federated-Format": format.lower()}
        if cfg.federated_hmac_secret:
            headers["X-Aegis-Signature"] = sign_federated_payload(raw_bytes, cfg.federated_hmac_secret)
        return Response(content=raw_bytes, media_type="application/json", headers=headers)

    @app.get("/api/v1/sdk/policy", dependencies=[Depends(auth.require_sdk)])
    async def get_sdk_policy(service_name: str = "default") -> Dict[str, Any]:
        return await asyncio.to_thread(planner.build_sdk_policy, service_name)

    @app.get("/api/v1/ml/{service_name}/snapshot", dependencies=[Depends(auth.require_sdk)])
    async def get_ml_model_snapshot(service_name: str) -> Dict[str, Any]:
        snap = await asyncio.to_thread(ml_manager.export_service_snapshot, service_name)
        return {
            "available": snap is not None,
            "service_name": service_name,
            "snapshot": snap,
        }

    @app.get("/api/v1/schemas/{service_name}/spec", dependencies=[Depends(auth.require_sdk)])
    async def get_schema_spec_for_sdk(service_name: str) -> Dict[str, Any]:
        bundle = schema_validator.get_spec(service_name)
        if bundle is None:
            return {"available": False, "service_name": service_name, "mode": "off", "spec": None}
        return {
            "available": True,
            "service_name": service_name,
            "mode": bundle["mode"],
            "spec": bundle["spec"],
        }

    # ---- Honeypot Scoped Forensic Ingestion ----
    @app.post("/api/v1/honeypot/events", dependencies=[Depends(auth.require_honeypot)])
    async def ingest_honeypot_event(ev: HoneypotEventIn) -> Dict[str, Any]:
        return await planner.process_honeypot_event(ev)

    # ---- RBAC Helper Dependencies & Tamper-Evident Audit Recorder ----
    require_secops = auth.require_role("secops", "admin")
    require_sre = auth.require_role("sre", "admin")

    async def _audit(
        principal: AuthPrincipal,
        action: str,
        resource: str,
        service_name: str = "*",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        await asyncio.to_thread(
            knowledge.record_audit_log,
            actor=principal.subject,
            role=principal.role,
            action=action,
            resource=resource,
            service_name=service_name or "*",
            details=details or {},
        )

    # ---- Admin & RBAC Scoped Control Plane ----
    @app.get("/api/v1/state")
    async def get_state(
        service_name: Optional[str] = None,
        principal: AuthPrincipal = Depends(auth.require_admin),
    ) -> Dict[str, Any]:
        state = await planner.get_full_state(service_name)
        if "*" not in principal.allowed_services and principal.role != "admin":
            allowed = set(principal.allowed_services)
            state["services"] = {k: v for k, v in state["services"].items() if k in allowed}
        return state

    @app.get("/api/v1/services")
    async def list_services(principal: AuthPrincipal = Depends(auth.require_admin)) -> Dict[str, Any]:
        names = sorted(set(cfg.services.keys()) | set(monitor.list_services()))
        if "*" not in principal.allowed_services and principal.role != "admin":
            names = [n for n in names if principal.can_access_service(n)]
        return {"services": {n: cfg.get_or_create_service(n).to_dict() for n in names}}

    @app.put("/api/v1/services/{service_name}")
    async def update_service_policy(
        service_name: str,
        body: ServicePolicyUpdateIn,
        principal: AuthPrincipal = Depends(require_sre),
    ) -> Dict[str, Any]:
        existing = cfg.get_or_create_service(service_name).to_dict()
        patch = body.model_dump(exclude_none=True)
        for k, v in patch.items():
            if isinstance(v, dict) and isinstance(existing.get(k), dict):
                existing[k].update(v)
            else:
                existing[k] = v
        updated_cfg = ServiceConfig.from_dict(service_name, existing)
        cfg.services[service_name] = updated_cfg
        if schema_validator.has_spec(service_name):
            schema_validator.set_mode(service_name, updated_cfg.security.schema_mode)
            await planner.broadcast_schema_sync(service_name)
        await asyncio.to_thread(knowledge.upsert_service_config, service_name, updated_cfg.to_dict())
        if "host_match" in patch or "path_prefix" in patch:
            await orchestrator.sync_gateway_upstreams(service_name)
        await _audit(
            principal,
            "SERVICE_POLICY_UPDATED",
            f"/api/v1/services/{service_name}",
            service_name=service_name,
            details={"driver": updated_cfg.driver, "fields": sorted(patch.keys())},
        )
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

    @app.post("/api/v1/rules")
    async def create_rule(
        body: RuleCreateIn,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        if body.service_name and not principal.can_access_service(body.service_name):
            raise HTTPException(
                status_code=403,
                detail=f"Role '{principal.role}' is not authorized to modify service '{body.service_name}'",
            )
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
        await _audit(
            principal,
            "RULE_CREATED",
            f"/api/v1/rules/{rule['id']}",
            service_name=rule["service_name"],
            details={"name": rule["name"], "status": rule["status"], "action": rule["action"]},
        )
        await dashboard_hub.broadcast({"type": "RULE_DEPLOYED", "rule": rule})
        return {"created": True, "rule": rule}

    @app.post("/api/v1/rules/{rule_id}/approve")
    async def approve_rule(
        rule_id: str,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        updated = await planner.approve_or_promote_rule(rule_id)
        if not updated:
            raise HTTPException(status_code=404, detail="Rule not found")
        await _audit(
            principal,
            "RULE_APPROVED",
            f"/api/v1/rules/{rule_id}",
            service_name=str(updated.get("service_name") or "*"),
            details={"rule_id": rule_id, "status": updated.get("status")},
        )
        return {"approved": True, "rule": updated}

    @app.post("/api/v1/rules/{rule_id}/reject")
    async def reject_rule(
        rule_id: str,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        updated = await planner.reject_rule(rule_id)
        if not updated:
            raise HTTPException(status_code=404, detail="Rule not found")
        await _audit(
            principal,
            "RULE_REJECTED",
            f"/api/v1/rules/{rule_id}",
            service_name=str(updated.get("service_name") or "*"),
            details={"rule_id": rule_id},
        )
        return {"rejected": True, "rule": updated}

    @app.delete("/api/v1/rules/{rule_id}")
    async def delete_rule(
        rule_id: str,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        deleted = await asyncio.to_thread(knowledge.delete_rule, rule_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Rule not found")
        await planner.refresh_rules()
        await sdk_hub.broadcast({"type": "RULE_REMOVE", "rule_id": rule_id})
        await _audit(principal, "RULE_DELETED", f"/api/v1/rules/{rule_id}", details={"rule_id": rule_id})
        return {"deleted": True, "rule_id": rule_id}

    @app.post("/api/v1/clients/{client_ip}/release")
    async def release_client(
        client_ip: str,
        service_name: Optional[str] = None,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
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
        await _audit(
            principal,
            "CLIENT_RELEASED",
            f"/api/v1/clients/{client_ip}/release",
            service_name=service_name or "*",
            details={"client_ip": client_ip},
        )
        return {"released": True, "client_ip": client_ip}

    @app.get("/api/v1/honeypot/logs", dependencies=[Depends(auth.require_admin)])
    async def get_honeypot_logs(limit: int = 80, service_name: Optional[str] = None) -> Dict[str, Any]:
        logs = await asyncio.to_thread(knowledge.list_honeypot_logs, limit, service_name)
        return {"logs": logs}

    async def _register_openapi_spec(
        service_name: str,
        spec: Dict[str, Any],
        mode: Optional[str] = None,
        principal: Optional[AuthPrincipal] = None,
    ) -> Dict[str, Any]:
        if "paths" not in spec or not isinstance(spec["paths"], dict):
            raise HTTPException(status_code=400, detail="Valid OpenAPI 3.x spec with 'paths' object required")
        svc_cfg = cfg.get_or_create_service(service_name)
        eff_mode = mode if mode in ("off", "monitor", "enforce") else svc_cfg.security.schema_mode
        route_count = schema_validator.register_spec(service_name, spec, mode=eff_mode)
        svc_cfg.security.schema_mode = eff_mode
        await asyncio.to_thread(knowledge.upsert_honeypot_spec, service_name, spec)
        await asyncio.to_thread(knowledge.upsert_service_config, service_name, svc_cfg.to_dict())
        planner._invalidate_verdict_cache()
        await planner.broadcast_schema_sync(service_name)
        synced = False
        try:
            async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
                r = await client.post(
                    f"{cfg.honeypot_url}/_honeypot/specs/{service_name}",
                    json={"spec": spec},
                    headers={"X-Aegis-Honeypot-Key": cfg.honeypot_api_key},
                )
                synced = 200 <= r.status_code < 300
        except Exception:
            synced = False
        if principal is not None:
            await _audit(
                principal,
                "OPENAPI_SPEC_REGISTERED",
                f"/api/v1/schemas/{service_name}",
                service_name=service_name,
                details={"path_count": route_count, "mode": eff_mode},
            )
        await planner._emit_action(
            service_name=service_name,
            pillar="security",
            action_type="OPENAPI_SPEC_REGISTERED",
            summary=f"OpenAPI spec registered for '{service_name}' ({route_count} paths, schema_mode={eff_mode}, honeypot_synced={synced})",
            severity="info",
        )
        return {
            "saved": True,
            "synced_to_honeypot": synced,
            "path_count": route_count,
            "schema_mode": eff_mode,
        }

    @app.post("/api/v1/honeypot/specs/{service_name}")
    async def upload_honeypot_spec(
        service_name: str,
        body: HoneypotSpecUploadIn,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        return await _register_openapi_spec(service_name, body.spec, body.mode, principal)

    @app.post("/api/v1/schemas/{service_name}")
    async def upload_openapi_schema(
        service_name: str,
        body: HoneypotSpecUploadIn,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        return await _register_openapi_spec(service_name, body.spec, body.mode, principal)

    @app.put("/api/v1/schemas/{service_name}/mode")
    async def set_schema_mode(
        service_name: str,
        body: SchemaModeUpdateIn,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        try:
            eff_mode = schema_validator.set_mode(service_name, body.mode)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        svc_cfg = cfg.get_or_create_service(service_name)
        svc_cfg.security.schema_mode = eff_mode
        await asyncio.to_thread(knowledge.upsert_service_config, service_name, svc_cfg.to_dict())
        planner._invalidate_verdict_cache()
        await planner.broadcast_schema_sync(service_name)
        await _audit(
            principal,
            "SCHEMA_MODE_UPDATED",
            f"/api/v1/schemas/{service_name}/mode",
            service_name=service_name,
            details={"mode": eff_mode},
        )
        return {"updated": True, "service_name": service_name, "mode": eff_mode}

    @app.get("/api/v1/audit/logs", dependencies=[Depends(auth.require_admin)])
    async def get_audit_logs(
        limit: int = 100,
        service_name: Optional[str] = None,
        actor: Optional[str] = None,
    ) -> Dict[str, Any]:
        logs = await asyncio.to_thread(knowledge.list_audit_logs, limit, service_name, actor)
        chain = await asyncio.to_thread(knowledge.verify_audit_chain)
        return {"logs": logs, "chain": chain}

    @app.get("/api/v1/audit/verify", dependencies=[Depends(auth.require_admin)])
    async def verify_audit_logs() -> Dict[str, Any]:
        return await asyncio.to_thread(knowledge.verify_audit_chain)

    @app.get("/api/v1/schemas", dependencies=[Depends(auth.require_admin)])
    async def list_schemas(limit: int = 50, service_name: Optional[str] = None) -> Dict[str, Any]:
        violations = await asyncio.to_thread(knowledge.list_schema_violations, limit, service_name)
        return {"schemas": schema_validator.list_services(), "violations": violations}

    @app.get("/api/v1/bola/alerts", dependencies=[Depends(auth.require_admin)])
    async def get_bola_alerts(limit: int = 50, service_name: Optional[str] = None) -> Dict[str, Any]:
        alerts = await asyncio.to_thread(knowledge.list_bola_alerts, limit, service_name)
        return {"alerts": alerts, "stats": bola_detector.get_stats()}

    @app.get("/api/v1/runtime/alerts", dependencies=[Depends(auth.require_admin)])
    async def get_runtime_alerts(limit: int = 50, service_name: Optional[str] = None) -> Dict[str, Any]:
        alerts = await asyncio.to_thread(knowledge.list_runtime_alerts, limit, service_name)
        return {"alerts": alerts}

    @app.get("/api/v1/rasp/events", dependencies=[Depends(auth.require_admin)])
    async def get_rasp_events(limit: int = 50, service_name: Optional[str] = None) -> Dict[str, Any]:
        events = await asyncio.to_thread(knowledge.list_rasp_events, limit, service_name)
        return {"events": events}

    @app.get("/api/v1/llm/status", dependencies=[Depends(auth.require_admin)])
    async def get_llm_status() -> Dict[str, Any]:
        return llm_advisor.status()

    @app.post("/api/v1/incidents/{incident_id}/postmortem")
    async def generate_incident_postmortem(
        incident_id: int,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        res = await planner.generate_incident_postmortem(incident_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        await _audit(principal, "INCIDENT_POSTMORTEM", f"/api/v1/incidents/{incident_id}/postmortem")
        return res

    @app.post("/api/v1/incidents/{incident_id}/suggest-rule")
    async def suggest_incident_rule(
        incident_id: int,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
        res = await planner.suggest_incident_rule(incident_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        await _audit(principal, "INCIDENT_RULE_SUGGESTED", f"/api/v1/incidents/{incident_id}/suggest-rule")
        return res

    @app.post("/api/v1/sandbox/probe", dependencies=[Depends(auth.require_admin)])
    async def run_sandbox_probe(body: SandboxProbeIn) -> Dict[str, Any]:
        """Safe read-only probe simulator (evaluates Layer 1 rules + tokenizer + protocol parser without trapping IP)."""
        from analyzer import prepare_request as _prep

        prep = _prep(
            method=body.method,
            path=body.path,
            query_string=body.query_string,
            body_preview=body.body_preview[:32768],
            content_type=body.content_type,
        )
        hit = rule_engine.evaluate(
            body.method,
            body.path,
            body.query_string,
            body.body_preview[:32768],
            service_name=body.service_name,
            prepared=prep,
        )
        schema_res = schema_validator.validate(
            service_name=body.service_name,
            method=body.method,
            path=body.path,
            query_string=body.query_string,
            body_preview=body.body_preview[:32768],
            content_type=body.content_type,
        )
        return {
            "simulated": True,
            "decision": ("BLOCKED" if hit.action == "block" else "HONEYPOT") if hit else "ALLOW",
            "rule_id": hit.rule_id if hit else None,
            "rule_name": hit.rule_name if hit else None,
            "attack_type": hit.attack_type if hit else "",
            "score": hit.score if hit else 0.0,
            "protocol": prep.protocol_result.protocol if prep.protocol_result else "http",
            "schema": schema_res.to_dict() if schema_res else None,
        }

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

    @app.post("/api/v1/ml/{service_name}/retrain")
    async def retrain_service_ml(
        service_name: str,
        mode: Optional[str] = None,
        principal: AuthPrincipal = Depends(require_secops),
    ) -> Dict[str, Any]:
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
        await planner.broadcast_ml_snapshot(service_name)
        await _audit(
            principal,
            "ML_RETRAINED",
            f"/api/v1/ml/{service_name}/retrain",
            service_name=service_name,
            details={"training_samples": meta.get("training_samples"), "mode": meta.get("mode")},
        )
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
    async def _push_initial_layer2_ws(ws: WebSocket, svc_name: str) -> None:
        snap = await asyncio.to_thread(ml_manager.export_service_snapshot, svc_name)
        if snap is not None:
            await sdk_hub.send_to(ws, {"type": "ML_MODEL_SYNC", "service_name": svc_name, "snapshot": snap})
        bundle = schema_validator.get_spec(svc_name)
        if bundle is not None:
            await sdk_hub.send_to(
                ws,
                {
                    "type": "SCHEMA_SYNC",
                    "service_name": svc_name,
                    "mode": bundle["mode"],
                    "spec": bundle["spec"],
                },
            )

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
            await _push_initial_layer2_ws(ws, initial_svc)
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
                    await _push_initial_layer2_ws(ws, svc_name)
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
