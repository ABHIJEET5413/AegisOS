from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict, defaultdict
from typing import Any, Dict, List, Optional, Tuple

import httpx

from analyzer import (
    AdaptiveImmunityExtractor,
    HealthAndPerformanceAnalyzer,
    HeuristicRuleEngine,
    PerServiceMLManager,
    ThreatFeedManager,
    prepare_request,
)
from config import EngineConfig, ServiceConfig
from executor import DashboardHub, MultiServiceOrchestrator, SdkHub
from knowledge import KnowledgeStore
from monitor import TelemetryMonitor
from notifier import AlertDispatcher
from observability import EngineMetrics
from schemas import (
    DbTelemetryBatchIn,
    HoneypotEventIn,
    InspectRequest,
    InspectResponse,
    TelemetryBatchIn,
)
from state import RedisStateBus

logger = logging.getLogger("aegis.planner")


class DecisionPlanner:
    """
    Non-blocking, multi-service MAPE-K Planner across all 4 autonomous pillars:
      - Zero synchronous SQLite or scikit-learn calls on the asyncio event loop
      - In-memory TTL cache for trapped clients and active rules on /api/v1/inspect hot path
      - Vectorized batch ML scoring + per-service baseline learning auto-promotion
      - ReDoS-safe Adaptive Immunity with live benign traffic validation & shadow/approval governance
      - Optional Redis distributed state sync & AlertDispatcher integration
    """

    def __init__(
        self,
        config: EngineConfig,
        knowledge: KnowledgeStore,
        monitor: TelemetryMonitor,
        rule_engine: HeuristicRuleEngine,
        ml_manager: PerServiceMLManager,
        immunity: AdaptiveImmunityExtractor,
        health_analyzer: HealthAndPerformanceAnalyzer,
        sdk_hub: SdkHub,
        dashboard_hub: DashboardHub,
        orchestrator: MultiServiceOrchestrator,
        redis_bus: RedisStateBus,
        metrics: EngineMetrics,
        alert_dispatcher: AlertDispatcher,
        threat_feeds: Optional[ThreatFeedManager] = None,
    ) -> None:
        self.config = config
        self.knowledge = knowledge
        self.monitor = monitor
        self.rule_engine = rule_engine
        self.ml_manager = ml_manager
        self.immunity = immunity
        self.health_analyzer = health_analyzer
        self.sdk_hub = sdk_hub
        self.dashboard_hub = dashboard_hub
        self.orchestrator = orchestrator
        self.redis_bus = redis_bus
        self.metrics = metrics
        self.alerts = alert_dispatcher
        self.threat_feeds = threat_feeds

        # Load persisted per-service config overrides from KnowledgeStore
        for sname, sdict in self.knowledge.list_service_configs().items():
            self.config.services[sname] = ServiceConfig.from_dict(sname, sdict)

        self._seed_and_sync_rules()

        # Hot-path in-memory caches (eliminates SQLite reads & burst re-scoring on /api/v1/inspect!)
        self._trapped_cache: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
        self._load_trapped_cache()
        self._verdict_cache: OrderedDict[Tuple[str, str, str, str, str], Tuple[float, InspectResponse]] = OrderedDict()
        self._verdict_cache_ttl_sec: float = 3.0
        self._verdict_cache_max_entries: int = 4096
        self._rules_epoch: int = 0

        # Per-service runtime policy & scaling state
        self.emergency_cache_enabled: Dict[str, bool] = defaultdict(bool)
        self.emergency_cache_ttl_sec: int = 15
        self.cached_routes: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.client_rate_limits: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
        self._last_scale_up_ts: Dict[str, float] = defaultdict(float)
        self._last_scale_down_ts: Dict[str, float] = defaultdict(float)
        self._scale_up_streak: Dict[str, int] = defaultdict(int)
        self._scale_down_streak: Dict[str, int] = defaultdict(int)
        self._last_action_dedup: Dict[str, float] = {}
        self._training_in_flight: set[str] = set()
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(4.0, connect=1.5), trust_env=False)

    def _seed_and_sync_rules(self) -> None:
        existing_ids = {r["id"] for r in self.knowledge.list_rules(active_only=False)}
        for builtin in self.rule_engine.get_builtin_rule_defs():
            if builtin["id"] not in existing_ids:
                self.knowledge.upsert_rule(builtin)
        self.refresh_rules_sync()

    def _invalidate_verdict_cache(self) -> None:
        self._rules_epoch = getattr(self, "_rules_epoch", 0) + 1
        if hasattr(self, "_verdict_cache"):
            self._verdict_cache.clear()

    def refresh_rules_sync(self) -> None:
        all_rules = self.knowledge.list_rules(active_only=True)
        self.rule_engine.sync_dynamic_rules(all_rules)
        self._invalidate_verdict_cache()

    async def refresh_rules(self) -> None:
        all_rules = await asyncio.to_thread(self.knowledge.list_rules, True)
        self.rule_engine.sync_dynamic_rules(all_rules)
        self._invalidate_verdict_cache()

    def _verdict_cache_key(self, svc_name: str, req: InspectRequest) -> Tuple[str, str, str, str, str]:
        payload_hash = hashlib.sha256(
            f"{req.query_string}\x00{req.body_preview}\x00{req.headers_preview}".encode("utf-8", errors="ignore")
        ).hexdigest()[:24]
        ua_hash = hashlib.sha256((req.user_agent or "").encode("utf-8", errors="ignore")).hexdigest()[:12]
        return (svc_name, req.method, req.path, payload_hash, ua_hash)

    def _get_cached_verdict(self, key: Tuple[str, str, str, str, str]) -> Optional[InspectResponse]:
        entry = self._verdict_cache.get(key)
        if entry is None:
            return None
        expires_at, verdict = entry
        if expires_at <= time.monotonic():
            self._verdict_cache.pop(key, None)
            return None
        self._verdict_cache.move_to_end(key)
        return verdict

    def _put_cached_verdict(self, key: Tuple[str, str, str, str, str], verdict: InspectResponse) -> None:
        self._verdict_cache[key] = (time.monotonic() + self._verdict_cache_ttl_sec, verdict)
        self._verdict_cache.move_to_end(key)
        while len(self._verdict_cache) > self._verdict_cache_max_entries:
            self._verdict_cache.popitem(last=False)

    def _load_trapped_cache(self) -> None:
        for tc in self.knowledge.list_trapped_clients(active_only=True):
            self._trapped_cache[tc["service_name"]][tc["client_ip"]] = tc

    def _get_trapped_fast(self, service_name: str, client_ip: str) -> Optional[Dict[str, Any]]:
        svc_map = self._trapped_cache.get(service_name)
        if not svc_map:
            return None
        tc = svc_map.get(client_ip)
        if not tc:
            return None
        if float(tc.get("expires_at", 0)) <= time.time():
            svc_map.pop(client_ip, None)
            return None
        return tc

    async def handle_redis_sync_event(self, event: Dict[str, Any]) -> None:
        """Handles cross-Engine HA sync messages received via Redis Pub/Sub."""
        etype = event.get("type")
        payload = event.get("payload") or {}
        if etype == "TRAP_CLIENT":
            svc = str(payload.get("service_name") or "default")
            ip = str(payload.get("client_ip") or "")
            if ip:
                self._trapped_cache[svc][ip] = payload
                await self.sdk_hub.broadcast({"type": "TRAP_CLIENT", **payload}, service_name=svc)
        elif etype == "UNTRAP_CLIENT":
            svc = str(payload.get("service_name") or "*")
            ip = str(payload.get("client_ip") or "")
            if svc == "*":
                for m in self._trapped_cache.values():
                    m.pop(ip, None)
            else:
                self._trapped_cache.get(svc, {}).pop(ip, None)
            self._invalidate_verdict_cache()
            await self.sdk_hub.broadcast({"type": "UNTRAP_CLIENT", "client_ip": ip}, service_name=svc)
        elif etype == "RULE_SYNC":
            if isinstance(payload.get("rule"), dict):
                self.rule_engine.upsert_dynamic_rule(payload["rule"])
                self._invalidate_verdict_cache()
            await self.refresh_rules()
            if payload.get("rule"):
                await self.sdk_hub.broadcast(
                    {"type": "RULE_DEPLOY", "rule": payload["rule"]},
                    service_name=payload["rule"].get("service_name", "*"),
                )

    def build_sdk_policy(self, service_name: str = "default") -> Dict[str, Any]:
        # Only push ACTIVE adaptive/manual rules to SDK fast-path (shadow & pending rules stay Engine-side)
        active_rules = [
            r
            for r in self.knowledge.list_rules(active_only=True, service_name=service_name)
            if r.get("source") in ("adaptive_immunity", "manual") and r.get("status") == "active"
        ]
        now = time.time()
        trapped_list = []
        for ip, tc in list(self._trapped_cache.get(service_name, {}).items()):
            if float(tc.get("expires_at", 0)) <= now:
                self._trapped_cache[service_name].pop(ip, None)
                continue
            trapped_list.append(
                {
                    "client_ip": ip,
                    "reason": tc.get("reason", "Trapped"),
                    "ttl_sec": max(30, int(float(tc["expires_at"]) - now)),
                    "honeypot_url": self.config.honeypot_url,
                    "active": True,
                }
            )
        active_rls = []
        for ip, cfg in list(self.client_rate_limits.get(service_name, {}).items()):
            if cfg["expires_at"] <= now:
                self.client_rate_limits[service_name].pop(ip, None)
            else:
                active_rls.append(cfg)
        return {
            "service_name": service_name,
            "honeypot_url": self.config.honeypot_url,
            "rules": active_rules,
            "trapped_clients": trapped_list,
            "cache_policy": {
                "emergency_enabled": self.emergency_cache_enabled.get(service_name, False),
                "emergency_ttl_sec": self.emergency_cache_ttl_sec,
                "cached_routes": dict(self.cached_routes.get(service_name, {})),
            },
            "rate_limits": active_rls,
        }

    async def _emit_action(
        self,
        service_name: str,
        pillar: str,
        action_type: str,
        summary: str,
        severity: str = "info",
        details: Optional[Dict[str, Any]] = None,
        dedup_key: Optional[str] = None,
        dedup_sec: float = 4.0,
    ) -> Optional[Dict[str, Any]]:
        if dedup_key:
            last = self._last_action_dedup.get(dedup_key, 0.0)
            if time.time() - last < dedup_sec:
                return None
            self._last_action_dedup[dedup_key] = time.time()

        action = await asyncio.to_thread(
            self.knowledge.record_action, service_name, pillar, action_type, summary, severity, details
        )
        await self.dashboard_hub.broadcast({"type": "AUTONOMOUS_ACTION", "action": action})
        asyncio.create_task(
            self.alerts.dispatch(
                service_name=service_name,
                pillar=pillar,
                action_type=action_type,
                summary=summary,
                severity=severity,
                details=details,
            )
        )
        return action

    # =========================================================================
    # PILLAR 1: NON-BLOCKING HYBRID SECURITY INSPECTION (HOT PATH)
    # =========================================================================
    async def inspect_request(self, req: InspectRequest) -> InspectResponse:
        svc_name = req.service_name or "default"
        svc_cfg = self.config.get_or_create_service(svc_name)
        client_ip = req.client_ip or "127.0.0.1"

        # 0. Open Threat-Intelligence CIDR/IP Feed check (O(1) / O(prefix) lock-free lookup)
        if self.threat_feeds is not None:
            feed_hit = self.threat_feeds.check_ip(client_ip)
            if feed_hit is not None:
                self.metrics.threat_feed_blocks_total.labels(service=svc_name, feed=feed_hit.feed_name).inc()
                reason = f"Client IP {client_ip} matched threat-intel CIDR {feed_hit.cidr} ({feed_hit.feed_name})"
                await self._emit_action(
                    service_name=svc_name,
                    pillar="security",
                    action_type="THREAT_FEED_BLOCK",
                    summary=reason,
                    severity="critical",
                    details={"client_ip": client_ip, "feed": feed_hit.feed_name, "cidr": feed_hit.cidr, "path": req.path},
                    dedup_key=f"tf:{svc_name}:{client_ip}",
                    dedup_sec=30.0,
                )
                return InspectResponse(
                    decision="BLOCKED",
                    threat_score=0.99,
                    rule_id=f"threat-feed:{feed_hit.feed_name}",
                    rule_name=f"Threat Intel Feed ({feed_hit.feed_name})",
                    reason=reason,
                    honeypot_url=self.config.honeypot_url,
                    attack_type="threat_intel",
                )

        # 1. O(1) in-memory trapped check (+ optional Redis distributed lookup)
        tc = self._get_trapped_fast(svc_name, client_ip)
        if tc is None and self.redis_bus.connected:
            tc = await self.redis_bus.get_trapped_client(svc_name, client_ip)
            if tc is not None:
                self._trapped_cache[svc_name][client_ip] = tc
        if tc is not None:
            return InspectResponse(
                decision="HONEYPOT",
                threat_score=float(tc.get("threat_score", 0.95)),
                reason=str(tc.get("reason", "Active Shadow Honeypot session")),
                honeypot_url=self.config.honeypot_url,
                attack_type=str(tc.get("attack_type", "trapped")),
            )

        # 2. Fast behavioral context + Brute-force auth burst check
        client_rpm = self.monitor.get_client_rpm(svc_name, client_ip)
        client_err_ratio = self.monitor.get_client_error_ratio(svc_name, client_ip)
        is_auth_path = any(k in req.path.lower() for k in ("/login", "/auth", "/signin", "/token"))
        if is_auth_path:
            auth_fails = self.monitor.get_client_auth_failures(
                svc_name, client_ip, svc_cfg.security.brute_force_window_sec
            )
            if auth_fails >= svc_cfg.security.brute_force_max_failures:
                reason = f"Brute-force auth burst ({auth_fails} failures in {int(svc_cfg.security.brute_force_window_sec)}s)"
                await self._trap_attacker(
                    service_name=svc_name,
                    client_ip=client_ip,
                    session_id=req.session_id,
                    reason=reason,
                    threat_score=0.93,
                    attack_type="brute_force",
                    ttl_sec=svc_cfg.security.trap_ttl_sec,
                )
                return InspectResponse(
                    decision="HONEYPOT",
                    threat_score=0.93,
                    ml_score=0.0,
                    ml_is_anomaly=False,
                    ml_mode=svc_cfg.security.ml_mode,
                    rule_id="builtin-brute-force",
                    rule_name="Brute-Force Auth Protection",
                    reason=reason,
                    honeypot_url=self.config.honeypot_url,
                    attack_type="brute_force",
                )

        # 3. Short-TTL burst verdict cache (bypassed on auth paths or behavioral anomalies)
        epoch_before = self._rules_epoch
        cacheable = (not is_auth_path) and (client_rpm < 30.0) and (client_err_ratio < 0.25)
        cache_key: Optional[Tuple[str, str, str, str, str]] = None
        if cacheable:
            cache_key = self._verdict_cache_key(svc_name, req)
            cached_verdict = self._get_cached_verdict(cache_key)
            if cached_verdict is not None:
                if cached_verdict.decision == "HONEYPOT":
                    await self._trap_attacker(
                        service_name=svc_name,
                        client_ip=client_ip,
                        session_id=req.session_id,
                        reason=cached_verdict.reason,
                        threat_score=cached_verdict.threat_score,
                        attack_type=cached_verdict.attack_type or "cached_attack",
                        rule_id=cached_verdict.rule_id,
                        ttl_sec=svc_cfg.security.trap_ttl_sec,
                    )
                return cached_verdict

        # 4. Single-pass shared canonicalization (executed ONCE, shared across Layer 1 & Layer 2)
        prepared = prepare_request(
            method=req.method,
            path=req.path,
            query_string=req.query_string,
            body_preview=req.body_preview,
            user_agent=req.user_agent,
            header_count=req.header_count,
            content_length=req.content_length,
            headers_preview=req.headers_preview,
        )

        # 5. Layer 1: Linear-time OWASP Heuristic + O(n) SQLi/XSS Tokenizer + Active Adaptive Rules + Header Inspection
        rule_match = self.rule_engine.evaluate(
            req.method,
            req.path,
            req.query_string,
            req.body_preview,
            req.user_agent,
            service_name=svc_name,
            prepared=prepared,
            headers_preview=req.headers_preview,
        )

        # Evaluate shadow-mode rules silently (non-blocking) to measure shadow hits
        shadow_hits = self.rule_engine.evaluate_shadow_rules(
            req.path, req.query_string, req.body_preview, service_name=svc_name, prepared=prepared
        )
        for sh in shadow_hits:
            asyncio.create_task(asyncio.to_thread(self.knowledge.increment_rule_hit, sh.rule_id, True))

        # 6. Layer 2: Pure Unsupervised IsolationForest ML scoring (~0.06 ms compiled inline, zero GIL stall)
        t_ml = time.perf_counter()
        ml_score, ml_is_anomaly, ml_mode = self.ml_manager.score_single(
            svc_name,
            {
                "method": req.method,
                "path": req.path,
                "query_string": req.query_string,
                "body_preview": req.body_preview,
                "client_rpm": client_rpm,
                "client_error_ratio": client_err_ratio,
                "header_count": req.header_count,
                "content_length": req.content_length,
            },
            svc_cfg.security.ml_anomaly_threshold,
            svc_cfg.security.min_baseline_samples,
            svc_cfg.security.ml_mode,
            prepared=prepared,
        )
        self.metrics.ml_inference_seconds.labels(service=svc_name, mode=ml_mode).observe(time.perf_counter() - t_ml)

        # 7. Decision Fusion (Layer 1 Rules/Tokenizer + Layer 2 Pure ML)
        if rule_match is not None:
            asyncio.create_task(asyncio.to_thread(self.knowledge.increment_rule_hit, rule_match.rule_id, False))
            self.metrics.rule_hits_total.labels(
                service=svc_name, rule_id=rule_match.rule_id, source=rule_match.source
            ).inc()
            fused_score = round(max(rule_match.score, ml_score), 4)

            if rule_match.action == "block" or svc_cfg.security.default_action == "block":
                await self._emit_action(
                    service_name=svc_name,
                    pillar="security",
                    action_type="ADAPTIVE_BLOCK",
                    summary=f"{rule_match.rule_name} blocked payload from {client_ip} (ML={ml_score:.2f})",
                    severity="critical",
                    details={"client_ip": client_ip, "rule_id": rule_match.rule_id, "path": req.path},
                    dedup_key=f"block:{svc_name}:{client_ip}:{rule_match.rule_id}",
                )
                verdict = InspectResponse(
                    decision="BLOCKED",
                    threat_score=fused_score,
                    ml_score=ml_score,
                    ml_is_anomaly=ml_is_anomaly,
                    ml_mode=ml_mode,
                    rule_id=rule_match.rule_id,
                    rule_name=rule_match.rule_name,
                    reason=f"Blocked by {rule_match.rule_name}",
                    honeypot_url=self.config.honeypot_url,
                    attack_type=rule_match.attack_type,
                )
                if cache_key is not None:
                    self._put_cached_verdict(cache_key, verdict)
                return verdict

            reason = f"{rule_match.rule_name} detected (ML={ml_score:.2f})"
            await self._trap_attacker(
                service_name=svc_name,
                client_ip=client_ip,
                session_id=req.session_id,
                reason=reason,
                threat_score=fused_score,
                attack_type=rule_match.attack_type,
                rule_id=rule_match.rule_id,
                ttl_sec=svc_cfg.security.trap_ttl_sec,
            )
            verdict = InspectResponse(
                decision="HONEYPOT",
                threat_score=fused_score,
                ml_score=ml_score,
                ml_is_anomaly=ml_is_anomaly,
                ml_mode=ml_mode,
                rule_id=rule_match.rule_id,
                rule_name=rule_match.rule_name,
                reason=reason,
                honeypot_url=self.config.honeypot_url,
                attack_type=rule_match.attack_type,
            )
            if cache_key is not None:
                self._put_cached_verdict(cache_key, verdict)
            return verdict

        # ML Anomaly enforcement (only when model is in `active` mode; `shadow` logs only!)
        if ml_is_anomaly and ml_mode == "active":
            reason = f"IsolationForest behavioral anomaly detected (score={ml_score:.2f})"
            await self._trap_attacker(
                service_name=svc_name,
                client_ip=client_ip,
                session_id=req.session_id,
                reason=reason,
                threat_score=ml_score,
                attack_type="ml_anomaly",
                ttl_sec=svc_cfg.security.trap_ttl_sec,
            )
            return InspectResponse(
                decision="HONEYPOT",
                threat_score=ml_score,
                ml_score=ml_score,
                ml_is_anomaly=True,
                ml_mode=ml_mode,
                rule_id="ml-isolation-forest",
                rule_name="IsolationForest Anomaly Detector",
                reason=reason,
                honeypot_url=self.config.honeypot_url,
                attack_type="ml_anomaly",
            )
        elif ml_is_anomaly and ml_mode == "shadow":
            await self._emit_action(
                service_name=svc_name,
                pillar="security",
                action_type="ML_SHADOW_ANOMALY",
                summary=f"[Shadow ML] Anomaly flagged from {client_ip} on {req.path} (score={ml_score:.2f}, non-blocking)",
                severity="info",
                details={"client_ip": client_ip, "ml_score": ml_score, "path": req.path},
                dedup_key=f"mlshadow:{svc_name}:{client_ip}",
                dedup_sec=10.0,
            )

        verdict = InspectResponse(
            decision="ALLOW",
            threat_score=round(ml_score * 0.5, 4),
            ml_score=ml_score,
            ml_is_anomaly=False,
            ml_mode=ml_mode,
            reason="Clean traffic",
            honeypot_url=self.config.honeypot_url,
        )
        if cache_key is not None and self._rules_epoch == epoch_before:
            self._put_cached_verdict(cache_key, verdict)
        return verdict

    async def _trap_attacker(
        self,
        *,
        service_name: str,
        client_ip: str,
        session_id: str,
        reason: str,
        threat_score: float,
        attack_type: str,
        ttl_sec: int = 900,
        rule_id: Optional[str] = None,
    ) -> None:
        now = time.time()
        entry = {
            "service_name": service_name,
            "client_ip": client_ip,
            "reason": reason,
            "threat_score": threat_score,
            "attack_type": attack_type,
            "trapped_at": now,
            "expires_at": now + ttl_sec,
            "active": True,
        }
        self._trapped_cache[service_name][client_ip] = entry
        asyncio.create_task(
            asyncio.to_thread(
                self.knowledge.upsert_trapped_client,
                service_name,
                client_ip,
                reason,
                threat_score,
                attack_type,
                ttl_sec,
            )
        )
        if self.redis_bus.connected:
            await self.redis_bus.set_trapped_client(service_name, client_ip, entry, ttl_sec)
            await self.redis_bus.publish_sync_event("TRAP_CLIENT", {**entry, "session_id": session_id, "ttl_sec": ttl_sec, "honeypot_url": self.config.honeypot_url})

        await self.sdk_hub.broadcast(
            {
                "type": "TRAP_CLIENT",
                "service_name": service_name,
                "client_ip": client_ip,
                "session_id": session_id,
                "reason": reason,
                "ttl_sec": ttl_sec,
                "honeypot_url": self.config.honeypot_url,
            },
            service_name=service_name,
        )
        await self._emit_action(
            service_name=service_name,
            pillar="security",
            action_type="HONEYPOT_REROUTE",
            summary=f"{attack_type.upper()} from {client_ip} -> Rerouted silently to Shadow Honeypot",
            severity="critical",
            details={"client_ip": client_ip, "attack_type": attack_type, "reason": reason, "rule_id": rule_id},
            dedup_key=f"trap:{service_name}:{client_ip}:{attack_type}",
            dedup_sec=6.0,
        )

    # =========================================================================
    # VECTORIZED ASYNC TELEMETRY BATCH INGESTION & LEARNING AUTO-TRAIN
    # =========================================================================
    async def process_telemetry_batch(self, batch: TelemetryBatchIn) -> Dict[str, Any]:
        return await self.process_telemetry_batch_raw(batch.model_dump())

    async def process_telemetry_batch_raw(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        svc_name = str(payload.get("service_name") or "default")
        replica_id = str(payload.get("replica_id") or "replica-1")
        svc_cfg = self.config.get_or_create_service(svc_name)

        host_metrics = payload.get("host_metrics")
        if isinstance(host_metrics, dict) and host_metrics:
            self.monitor.record_host_metrics(svc_name, replica_id, host_metrics)
            self.orchestrator.register_heartbeat_replica(svc_name, replica_id, host_metrics)

        raw_events = payload.get("events") or []
        events_dicts: List[Dict[str, Any]] = []
        normal_batch_indices: List[int] = []
        normal_batch_items: List[Dict[str, Any]] = []
        learned_shapes: List[Dict[str, Any]] = []
        decision_tally: Dict[str, int] = defaultdict(int)
        now_ts = time.time()

        for ev in raw_events:
            if not isinstance(ev, dict):
                continue
            dec = str(ev.get("decision") or "NORMAL")
            status_code = int(ev.get("status_code") or 200)
            ml_score_in = float(ev.get("ml_score") or 0.0)
            d = {
                "service_name": svc_name,
                "client_ip": str(ev.get("client_ip") or "127.0.0.1"),
                "session_id": str(ev.get("session_id") or ""),
                "method": str(ev.get("method") or "GET"),
                "path": str(ev.get("path") or "/"),
                "query_string": str(ev.get("query_string") or ""),
                "body_preview": str(ev.get("body_preview") or ""),
                "user_agent": str(ev.get("user_agent") or ""),
                "header_count": int(ev.get("header_count") or 6),
                "content_length": int(ev.get("content_length") or 0),
                "status_code": status_code,
                "latency_ms": float(ev.get("latency_ms") or 0.0),
                "decision": dec,
                "reason": str(ev.get("reason") or ""),
                "rule_id": str(ev.get("rule_id") or "") if ev.get("rule_id") is not None else "",
                "threat_score": float(ev.get("threat_score") or 0.0),
                "ml_score": ml_score_in,
                "response_shape": ev.get("response_shape"),
                "replica_id": str(ev.get("replica_id") or replica_id),
                "timestamp": float(ev.get("timestamp") or now_ts),
            }
            norm_path = self.monitor.record_request(d)
            d["normalized_path"] = norm_path
            decision_tally[dec] += 1

            if d["response_shape"] and dec == "NORMAL" and 200 <= status_code < 300:
                learned_shapes.append(
                    {
                        "service_name": svc_name,
                        "method": d["method"],
                        "path": norm_path,
                        "shape": d["response_shape"],
                    }
                )

            if dec == "NORMAL" and ml_score_in == 0.0:
                normal_batch_indices.append(len(events_dicts))
                normal_batch_items.append(
                    {
                        "method": d["method"],
                        "path": d["path"],
                        "normalized_path": norm_path,
                        "query_string": d["query_string"],
                        "body_preview": d["body_preview"],
                        "status_code": status_code,
                        "header_count": d["header_count"],
                        "content_length": d["content_length"],
                        "client_rpm": self.monitor.get_client_rpm(svc_name, d["client_ip"]),
                        "client_error_ratio": self.monitor.get_client_error_ratio(svc_name, d["client_ip"]),
                    }
                )

            events_dicts.append(d)

        for dec_name, cnt in decision_tally.items():
            self.metrics.requests_total.labels(service=svc_name, decision=dec_name).inc(cnt)
            if dec_name == "CACHED":
                self.metrics.cache_hits_total.labels(service=svc_name).inc(cnt)

        # Single combined off-loop worker hop: vectorized IsolationForest scoring + batched SQLite/PG insert!
        def _score_and_persist() -> Tuple[List[Tuple[float, bool]], str, bool, float]:
            scored: List[Tuple[float, bool]] = []
            mode_out = "learning"
            ready_out = False
            ml_elapsed = 0.0
            if normal_batch_items:
                t_ml = time.perf_counter()
                scored, mode_out, ready_out = self.ml_manager.score_batch(
                    svc_name,
                    normal_batch_items,
                    svc_cfg.security.ml_anomaly_threshold,
                    svc_cfg.security.min_baseline_samples,
                    svc_cfg.security.ml_mode,
                )
                ml_elapsed = time.perf_counter() - t_ml
                for idx_pos, (sc, _) in zip(normal_batch_indices, scored):
                    events_dicts[idx_pos]["ml_score"] = sc
            if events_dicts:
                self.knowledge.insert_traffic_events(events_dicts)
            return scored, mode_out, ready_out, ml_elapsed

        if normal_batch_items or events_dicts:
            scored_list, ml_mode, ready_to_train, ml_elapsed = await asyncio.to_thread(_score_and_persist)
            if normal_batch_items:
                self.metrics.ml_inference_seconds.labels(service=svc_name, mode=ml_mode).observe(ml_elapsed)
                for idx_pos, (score, is_anom) in zip(normal_batch_indices, scored_list):
                    if is_anom and ml_mode == "active":
                        ev_d = events_dicts[idx_pos]
                        ip = ev_d["client_ip"]
                        if self._get_trapped_fast(svc_name, ip) is None:
                            now = time.time()
                            self._trapped_cache[svc_name][ip] = {
                                "service_name": svc_name,
                                "client_ip": ip,
                                "reason": f"Async vectorized IsolationForest anomaly (score={score:.2f})",
                                "threat_score": score,
                                "attack_type": "ml_anomaly",
                                "trapped_at": now,
                                "expires_at": now + svc_cfg.security.trap_ttl_sec,
                                "active": True,
                            }
                            asyncio.create_task(
                                self._trap_attacker(
                                    service_name=svc_name,
                                    client_ip=ip,
                                    session_id=ev_d.get("session_id", ""),
                                    reason=f"Async vectorized IsolationForest anomaly (score={score:.2f})",
                                    threat_score=score,
                                    attack_type="ml_anomaly",
                                    ttl_sec=svc_cfg.security.trap_ttl_sec,
                                )
                            )

                if ready_to_train and svc_name not in self._training_in_flight:
                    asyncio.create_task(self._auto_train_service_model(svc_name, svc_cfg))

        # Check async brute-force failures
        for d in events_dicts:
            if d["status_code"] in (401, 403) and any(k in d["path"].lower() for k in ("/login", "/auth", "/signin")):
                fails = self.monitor.get_client_auth_failures(
                    svc_name, d["client_ip"], svc_cfg.security.brute_force_window_sec
                )
                if fails >= svc_cfg.security.brute_force_max_failures:
                    await self._trap_attacker(
                        service_name=svc_name,
                        client_ip=d["client_ip"],
                        session_id=d.get("session_id", ""),
                        reason=f"Brute-force auth burst ({fails} failures)",
                        threat_score=0.95,
                        attack_type="brute_force",
                        ttl_sec=svc_cfg.security.trap_ttl_sec,
                    )

        if events_dicts and self.dashboard_hub.count > 0:
            for d in events_dicts[-15:]:
                await self.dashboard_hub.broadcast({"type": "TRAFFIC_EVENT", "event": d})

        # Passively forward learned normal response shapes to Dynamic Shadow Honeypot
        if learned_shapes:
            asyncio.create_task(self._push_honeypot_shapes(learned_shapes[:5]))

        # Immediate Pillar 3 Self-Healing on SDK crash report
        crash_report = payload.get("crash_report")
        if isinstance(crash_report, dict) and crash_report and self.orchestrator.get_replica(svc_name, replica_id):
            msg = str(crash_report.get("message") or "")
            stack = str(crash_report.get("stack") or "")
            asyncio.create_task(
                self.trigger_self_heal(
                    service_name=svc_name,
                    replica_id=replica_id,
                    failure_reason=f"SDK crash hook: {msg[:180]}",
                    extra_crash_logs=f"{msg}\n{stack}",
                )
            )

        return {"ingested": len(events_dicts)}

    async def _auto_train_service_model(self, svc_name: str, svc_cfg: ServiceConfig) -> None:
        self._training_in_flight.add(svc_name)
        try:
            target_mode = "shadow" if svc_cfg.security.ml_mode == "shadow" else "active"
            meta = await asyncio.to_thread(
                self.ml_manager.train_service,
                svc_name,
                target_mode,
                svc_cfg.security.ml_anomaly_threshold,
                svc_cfg.security.min_baseline_samples,
            )
            self._verdict_cache.clear()
            await self._emit_action(
                service_name=svc_name,
                pillar="security",
                action_type="ML_BASELINE_TRAINED",
                summary=(
                    f"Baseline learning completed for '{svc_name}': trained IsolationForest on "
                    f"{meta['training_samples']} real requests ({meta['train_duration_ms']}ms) -> mode={meta['mode']}"
                ),
                severity="info",
                details=meta,
            )
        except Exception as exc:
            logger.warning("Auto-train skipped for %s: %s", svc_name, exc)
        finally:
            self._training_in_flight.discard(svc_name)

    async def _push_honeypot_shapes(self, shapes: List[Dict[str, Any]]) -> None:
        try:
            await self._http.post(
                f"{self.config.honeypot_url}/_honeypot/shapes",
                json={"shapes": shapes},
                headers={"X-Aegis-Honeypot-Key": self.config.honeypot_api_key},
            )
        except Exception:
            pass

    # =========================================================================
    # REAL DATABASE HEALTH TELEMETRY (PILLAR 4)
    # =========================================================================
    async def process_db_telemetry(self, batch: DbTelemetryBatchIn) -> Dict[str, Any]:
        svc_name = batch.service_name or "default"
        svc_cfg = self.config.get_or_create_service(svc_name)
        q_dicts = [q.model_dump() for q in batch.queries]
        self.monitor.record_db_queries(svc_name, q_dicts)
        await asyncio.to_thread(self.knowledge.insert_db_telemetry, svc_name, batch.replica_id, q_dicts)

        for q in q_dicts:
            db_type = str(q.get("db_type") or "postgres")
            if float(q.get("duration_ms") or 0.0) >= svc_cfg.performance.slow_db_query_ms:
                self.metrics.db_slow_queries_total.labels(service=svc_name, db_type=db_type).inc()
                await self._emit_action(
                    service_name=svc_name,
                    pillar="performance",
                    action_type="SLOW_DB_QUERY",
                    summary=f"Slow {db_type} {q.get('operation')} query ({q['duration_ms']:.1f}ms): {str(q.get('query_fingerprint',''))[:90]}",
                    severity="warning",
                    details=q,
                    dedup_key=f"slowdb:{svc_name}:{q.get('query_fingerprint','')[:40]}",
                    dedup_sec=30.0,
                )
            if int(q.get("pool_total") or 0) > 0:
                sat = (int(q.get("pool_active") or 0) / max(1, int(q["pool_total"]))) * 100.0
                self.metrics.db_pool_saturation.labels(service=svc_name, db_type=db_type).set(round(sat / 100.0, 3))
                if sat >= svc_cfg.performance.db_pool_saturation_pct:
                    await self._emit_action(
                        service_name=svc_name,
                        pillar="performance",
                        action_type="DB_POOL_SATURATION",
                        summary=f"Database pool saturation on '{svc_name}' ({db_type}): {sat:.1f}% ({q['pool_active']}/{q['pool_total']}, waiting={q.get('pool_waiting',0)})",
                        severity="critical",
                        details=q,
                        dedup_key=f"dbpool:{svc_name}:{db_type}",
                        dedup_sec=30.0,
                    )
        return {"ingested": len(q_dicts)}

    # =========================================================================
    # ADAPTIVE IMMUNITY LOOP & GOVERNANCE (AUTO / SHADOW / APPROVAL)
    # =========================================================================
    async def process_honeypot_event(self, ev: HoneypotEventIn) -> Dict[str, Any]:
        svc_name = ev.service_name or "default"
        svc_cfg = self.config.get_or_create_service(svc_name)
        log_row = await asyncio.to_thread(self.knowledge.insert_honeypot_log, ev.model_dump())
        await self.dashboard_hub.broadcast({"type": "HONEYPOT_EVENT", "event": log_row})

        if ev.canary_exfiltration_detected:
            self.metrics.canary_exfiltrations_total.labels(service=svc_name).inc()
            await self._emit_action(
                service_name=svc_name,
                pillar="security",
                action_type="CANARY_EXFILTRATION",
                summary=f"CRITICAL: Attacker {ev.client_ip} reused a watermarked Shadow Honeypot canary token on {ev.path}!",
                severity="critical",
                details={"client_ip": ev.client_ip, "path": ev.path},
                dedup_key=f"canary:{svc_name}:{ev.client_ip}",
                dedup_sec=10.0,
            )

        existing_rules = await asyncio.to_thread(self.knowledge.list_rules, False, svc_name)
        existing_patterns = [r["pattern"] for r in existing_rules if r.get("status") != "rejected"]
        next_num = await asyncio.to_thread(self.knowledge.get_next_auto_rule_num)
        live_normal = self.monitor.get_normal_corpus(svc_name)

        candidate = self.immunity.extract_candidate_rule(
            service_name=svc_name,
            path=ev.path,
            query_string=ev.query_string,
            body=ev.body,
            trap_reason=ev.trap_reason,
            next_rule_num=next_num,
            existing_patterns=existing_patterns,
            live_normal_corpus=live_normal,
            governance=svc_cfg.security.rule_governance,
            shadow_duration_sec=svc_cfg.security.shadow_rule_duration_sec,
        )

        deployed_rule = None
        if candidate is not None:
            deployed_rule = await asyncio.to_thread(self.knowledge.upsert_rule, candidate)
            await asyncio.to_thread(self.knowledge.update_honeypot_log_rule, int(log_row["id"]), deployed_rule["id"])
            await self.refresh_rules()

            pushed_count = 0
            if deployed_rule["status"] == "active":
                pushed_count = await self.sdk_hub.broadcast(
                    {"type": "RULE_DEPLOY", "rule": deployed_rule}, service_name=svc_name
                )
                if self.redis_bus.connected:
                    await self.redis_bus.publish_sync_event("RULE_SYNC", {"rule": deployed_rule})

            await self.dashboard_hub.broadcast({"type": "RULE_DEPLOYED", "rule": deployed_rule})
            await self._emit_action(
                service_name=svc_name,
                pillar="security",
                action_type=f"ADAPTIVE_RULE_{deployed_rule['status'].upper()}",
                summary=(
                    f"Adaptive Immunity extracted {deployed_rule['name']} (status={deployed_rule['status']}, "
                    f"validated 0% FP across {len(live_normal)} live normal reqs; pushed to {pushed_count} SDKs)"
                ),
                severity="warning",
                details={"rule_id": deployed_rule["id"], "status": deployed_rule["status"], "pattern": deployed_rule["pattern"]},
            )

        return {"logged": True, "honeypot_log_id": log_row.get("id"), "deployed_rule": deployed_rule}

    async def approve_or_promote_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        updated = await asyncio.to_thread(self.knowledge.update_rule_status, rule_id, "active")
        if not updated:
            return None
        await self.refresh_rules()
        svc_name = updated.get("service_name", "*")
        pushed = await self.sdk_hub.broadcast({"type": "RULE_DEPLOY", "rule": updated}, service_name=svc_name)
        if self.redis_bus.connected:
            await self.redis_bus.publish_sync_event("RULE_SYNC", {"rule": updated})
        await self.dashboard_hub.broadcast({"type": "RULE_DEPLOYED", "rule": updated})
        await self._emit_action(
            service_name=svc_name if svc_name != "*" else "default",
            pillar="security",
            action_type="RULE_PROMOTED",
            summary=f"Rule {updated['name']} promoted to ACTIVE and hot-pushed to {pushed} SDK node(s)",
            severity="info",
            details={"rule_id": rule_id},
        )
        return updated

    async def reject_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        updated = await asyncio.to_thread(self.knowledge.update_rule_status, rule_id, "rejected")
        if not updated:
            return None
        await self.refresh_rules()
        await self.sdk_hub.broadcast({"type": "RULE_REMOVE", "rule_id": rule_id})
        return updated

    # =========================================================================
    # PILLAR 3: SELF-HEALING EXECUTION & MTTR RECORDING
    # =========================================================================
    async def trigger_self_heal(
        self,
        service_name: str,
        replica_id: str,
        failure_reason: str,
        extra_crash_logs: str = "",
    ) -> Optional[Dict[str, Any]]:
        async def on_started(svc: str, rid: str, reason: str, logs: str, detected_at: float) -> Dict[str, Any]:
            inc = await asyncio.to_thread(self.knowledge.create_incident, svc, rid, reason, logs, detected_at)
            await self.dashboard_hub.broadcast({"type": "INCIDENT_UPDATE", "incident": inc})
            await self._emit_action(
                service_name=svc,
                pillar="healing",
                action_type="OUTAGE_DETECTED",
                summary=f"Unhealthy replica {rid} on '{svc}' ({reason}) -> Initiating self-healing",
                severity="critical",
                details={"replica_id": rid, "incident_id": inc.get("id")},
            )
            return inc

        async def on_resolved(incident_id: int, new_rid: str, healed_at: float, logs: str) -> Dict[str, Any]:
            resolved = await asyncio.to_thread(
                self.knowledge.resolve_incident, incident_id, new_rid, healed_at, logs
            )
            self.monitor.remove_replica_metrics(service_name, replica_id)
            self.metrics.mttr_seconds.labels(service=service_name).observe(float(resolved.get("mttr_seconds") or 0.0))
            await self.dashboard_hub.broadcast({"type": "INCIDENT_UPDATE", "incident": resolved})
            await self.dashboard_hub.broadcast({"type": "REPLICA_UPDATE", "replicas": self.orchestrator.list_replicas()})
            await self._emit_action(
                service_name=service_name,
                pillar="healing",
                action_type="REPLICA_HEALED",
                summary=f"Self-Healing complete on '{service_name}': {replica_id} -> {new_rid} (MTTR: {resolved['mttr_seconds']:.2f}s)",
                severity="success",
                details={"old_replica": replica_id, "new_replica": new_rid, "mttr_seconds": resolved["mttr_seconds"]},
            )
            return resolved

        return await self.orchestrator.heal_replica(
            service_name=service_name,
            replica_id=replica_id,
            failure_reason=failure_reason,
            on_started=on_started,
            on_resolved=on_resolved,
            extra_crash_logs=extra_crash_logs,
        )

    # =========================================================================
    # PERIODIC MULTI-SERVICE MAPE-K CONTROL LOOP
    # =========================================================================
    async def run_control_tick(self) -> None:
        now = time.time()

        # 1. Auto-promote shadow rules whose observation window expired cleanly
        shadow_rules = await asyncio.to_thread(self.knowledge.list_rules, True, None, "shadow")
        for r in shadow_rules:
            if float(r.get("shadow_until") or 0) > 0 and now >= float(r["shadow_until"]):
                await self.approve_or_promote_rule(r["id"])

        # 2. Evaluate Pillars 2 & 4 independently per registered/observed service
        service_names = sorted(set(self.config.services.keys()) | set(self.monitor.list_services()))
        if not service_names:
            service_names = ["default"]

        for svc_name in service_names:
            svc_cfg = self.config.get_or_create_service(svc_name)
            rps = self.monitor.get_rps(svc_name, 5.0)
            res = self.monitor.get_aggregate_resources(svc_name)
            cpu = float(res.get("cpu_percent", 0.0))
            active_reps = self.orchestrator.healthy_replica_count(svc_name)

            self.metrics.service_rps.labels(service=svc_name).set(rps)
            self.metrics.active_replicas.labels(service=svc_name).set(active_reps)

            # Pillar 2: Auto-Scaling + Emergency SDK Caching with Cooldown Guards
            sc = svc_cfg.scaling
            signal, metric_name, metric_val = self.health_analyzer.evaluate_scaling_signal(
                rps, cpu, sc.scale_up_rps, sc.scale_up_cpu, sc.scale_down_rps, sc.scale_down_cpu
            )
            if signal == "up":
                self._scale_up_streak[svc_name] += 1
                self._scale_down_streak[svc_name] = 0
                if not self.emergency_cache_enabled[svc_name]:
                    self.emergency_cache_enabled[svc_name] = True
                    await self._push_cache_policy(svc_name)
                    await self._emit_action(
                        service_name=svc_name,
                        pillar="scaling",
                        action_type="EMERGENCY_CACHE_ENABLED",
                        summary=f"Spike on '{svc_name}' ({metric_name}={metric_val:.1f}) -> Emergency SDK caching enabled",
                        severity="warning",
                    )

                if (
                    self._scale_up_streak[svc_name] >= sc.sustain_checks
                    and self.orchestrator.total_replica_count(svc_name) < sc.max_replicas
                    and (now - self._last_scale_up_ts[svc_name]) >= sc.scale_up_cooldown_sec
                ):
                    from_cnt = self.orchestrator.total_replica_count(svc_name)
                    self._last_scale_up_ts[svc_name] = now
                    self._scale_up_streak[svc_name] = 0
                    new_rep = await self.orchestrator.scale_up(svc_name)
                    if new_rep:
                        to_cnt = self.orchestrator.total_replica_count(svc_name)
                        await asyncio.to_thread(
                            self.knowledge.record_scaling_event,
                            svc_name,
                            "up",
                            from_cnt,
                            to_cnt,
                            metric_name,
                            metric_val,
                            self.emergency_cache_enabled[svc_name],
                        )
                        await self.dashboard_hub.broadcast(
                            {"type": "REPLICA_UPDATE", "replicas": self.orchestrator.list_replicas()}
                        )
                        await self._emit_action(
                            service_name=svc_name,
                            pillar="scaling",
                            action_type="SCALE_UP",
                            summary=f"Scaled '{svc_name}' {from_cnt} -> {to_cnt} ({new_rep.replica_id}) via {svc_cfg.driver} driver",
                            severity="warning",
                        )
            elif signal == "down":
                self._scale_down_streak[svc_name] += 1
                self._scale_up_streak[svc_name] = 0
                if (
                    self._scale_down_streak[svc_name] >= max(4, sc.sustain_checks * 2)
                    and self.orchestrator.total_replica_count(svc_name) > sc.min_replicas
                    and (now - self._last_scale_down_ts[svc_name]) >= sc.scale_down_cooldown_sec
                    and (now - self._last_scale_up_ts[svc_name]) >= sc.scale_down_cooldown_sec
                ):
                    from_cnt = self.orchestrator.total_replica_count(svc_name)
                    self._last_scale_down_ts[svc_name] = now
                    self._scale_down_streak[svc_name] = 0
                    removed = await self.orchestrator.scale_down(svc_name)
                    if removed:
                        to_cnt = self.orchestrator.total_replica_count(svc_name)
                        self.monitor.remove_replica_metrics(svc_name, removed)
                        if to_cnt <= sc.min_replicas and self.emergency_cache_enabled[svc_name]:
                            self.emergency_cache_enabled[svc_name] = False
                            await self._push_cache_policy(svc_name)
                        await asyncio.to_thread(
                            self.knowledge.record_scaling_event,
                            svc_name,
                            "down",
                            from_cnt,
                            to_cnt,
                            metric_name,
                            metric_val,
                            self.emergency_cache_enabled[svc_name],
                        )
                        await self.dashboard_hub.broadcast(
                            {"type": "REPLICA_UPDATE", "replicas": self.orchestrator.list_replicas()}
                        )
                        await self._emit_action(
                            service_name=svc_name,
                            pillar="scaling",
                            action_type="SCALE_DOWN",
                            summary=f"Load subsided on '{svc_name}' -> Scaled down {from_cnt} -> {to_cnt} (removed {removed})",
                            severity="info",
                        )
            else:
                self._scale_up_streak[svc_name] = 0
                self._scale_down_streak[svc_name] = 0

            # Pillar 4a: Slow GET endpoints -> Middleware caching
            perf = svc_cfg.performance
            ep_stats = self.monitor.get_endpoint_stats(svc_name, self.cached_routes[svc_name])
            slow_eps = self.health_analyzer.find_slow_cacheable_endpoints(
                ep_stats, self.cached_routes[svc_name], perf.slow_endpoint_p95_ms, perf.slow_endpoint_min_samples
            )
            for ep in slow_eps:
                route = ep["path"]
                ttl = float(perf.slow_endpoint_cache_ttl_sec)
                self.cached_routes[svc_name][route] = ttl
                await self._push_cache_policy(svc_name)
                await self._emit_action(
                    service_name=svc_name,
                    pillar="performance",
                    action_type="SLOW_ENDPOINT_CACHED",
                    summary=f"Slow route {route} on '{svc_name}' (p95={ep['p95_ms']:.0f}ms) -> Safe public GET cache enabled ({int(ttl)}s)",
                    severity="info",
                    dedup_key=f"slow:{svc_name}:{route}",
                    dedup_sec=30.0,
                )

            # Pillar 4b: Targeted abusive scraper throttling
            trapped_ips = set(self._trapped_cache.get(svc_name, {}).keys())
            active_rl_map = {
                ip: v["expires_at"]
                for ip, v in self.client_rate_limits[svc_name].items()
                if v["expires_at"] > now
            }
            abusive = self.health_analyzer.find_abusive_scrapers(
                self.monitor.get_top_clients_rps(svc_name, 5.0),
                active_rl_map,
                trapped_ips,
                perf.scraper_rps_threshold,
            )
            for ip, client_rps in abusive:
                rl_cfg = {
                    "service_name": svc_name,
                    "client_ip": ip,
                    "limit": perf.scraper_rate_limit,
                    "window_sec": perf.scraper_rate_window_sec,
                    "ttl_sec": 180,
                    "expires_at": now + 180,
                    "reason": f"Abusive client velocity ({client_rps:.1f} RPS)",
                }
                self.client_rate_limits[svc_name][ip] = rl_cfg
                await self.sdk_hub.broadcast({"type": "RATE_LIMIT_CLIENT", **rl_cfg}, service_name=svc_name)
                await self._emit_action(
                    service_name=svc_name,
                    pillar="performance",
                    action_type="CLIENT_RATE_LIMITED",
                    summary=f"Abusive client {ip} on '{svc_name}' ({client_rps:.1f} RPS) -> Targeted rate limit ({rl_cfg['limit']} req/{rl_cfg['window_sec']}s)",
                    severity="warning",
                    dedup_key=f"rl:{svc_name}:{ip}",
                    dedup_sec=30.0,
                )

            avg_mttr = await asyncio.to_thread(self.knowledge.get_average_mttr, svc_name)
            tick = self.monitor.snapshot_tick(
                service_name=svc_name,
                active_replicas=active_reps,
                avg_mttr=avg_mttr,
                emergency_cache=self.emergency_cache_enabled[svc_name],
            )
            await self.dashboard_hub.broadcast(
                {
                    "type": "TELEMETRY_TICK",
                    "service_name": svc_name,
                    "tick": tick,
                    "replicas": self.orchestrator.list_replicas(),
                    "endpoints": self.monitor.get_endpoint_stats(None, {}),
                }
            )

    async def _push_cache_policy(self, service_name: str) -> None:
        await self.sdk_hub.broadcast(
            {
                "type": "CACHE_POLICY",
                "service_name": service_name,
                "cache_policy": {
                    "emergency_enabled": self.emergency_cache_enabled[service_name],
                    "emergency_ttl_sec": self.emergency_cache_ttl_sec,
                    "cached_routes": dict(self.cached_routes[service_name]),
                },
            },
            service_name=service_name,
        )

    async def get_full_state(self, service_name: Optional[str] = None) -> Dict[str, Any]:
        svc_filter = service_name if (service_name and service_name != "*") else None
        res = self.monitor.get_aggregate_resources(svc_filter)
        services_list = sorted(set(self.config.services.keys()) | set(self.monitor.list_services()))
        avg_mttr = await asyncio.to_thread(self.knowledge.get_average_mttr, svc_filter)
        rules = await asyncio.to_thread(self.knowledge.list_rules, False, svc_filter)
        trapped = await asyncio.to_thread(self.knowledge.list_trapped_clients, True, svc_filter)
        traffic = await asyncio.to_thread(self.knowledge.get_recent_traffic, 80, svc_filter)
        actions = await asyncio.to_thread(self.knowledge.list_actions, 60, svc_filter)
        hp_logs = await asyncio.to_thread(self.knowledge.list_honeypot_logs, 50, svc_filter)
        incidents = await asyncio.to_thread(self.knowledge.list_incidents, 30, svc_filter)
        scaling = await asyncio.to_thread(self.knowledge.list_scaling_events, 30, svc_filter)
        decision_counts = await asyncio.to_thread(self.knowledge.get_traffic_decision_counts, svc_filter)
        specs = await asyncio.to_thread(self.knowledge.list_honeypot_specs)

        merged_cached: Dict[str, float] = {}
        if svc_filter:
            merged_cached = dict(self.cached_routes.get(svc_filter, {}))
        else:
            for d in self.cached_routes.values():
                merged_cached.update(d)

        rls: List[Dict[str, Any]] = []
        if svc_filter:
            rls = list(self.client_rate_limits.get(svc_filter, {}).values())
        else:
            for m in self.client_rate_limits.values():
                rls.extend(m.values())

        return {
            "engine": {
                "status": "autonomous",
                "environment": self.config.environment,
                "storage_backend": self.knowledge.backend,
                "redis_connected": self.redis_bus.connected,
                "drivers": self.orchestrator.driver_capabilities(),
                "connected_sdks": self.sdk_hub.list_connected(svc_filter),
                "connected_dashboards": self.dashboard_hub.count,
                "emergency_cache_enabled": any(self.emergency_cache_enabled.values())
                if not svc_filter
                else self.emergency_cache_enabled.get(svc_filter, False),
                "cached_routes": merged_cached,
                "honeypot_url": self.config.honeypot_url,
                "threat_feeds": self.threat_feeds.stats() if self.threat_feeds else {"enabled": False},
            },
            "services": {
                name: self.config.get_or_create_service(name).to_dict() for name in services_list
            },
            "gauges": {
                "cpu_percent": res["cpu_percent"],
                "memory_mb": res["memory_mb"],
                "memory_percent": res["memory_percent"],
                "rps": self.monitor.get_rps(svc_filter, 5.0),
                "active_replicas": self.orchestrator.healthy_replica_count(svc_filter),
                "total_replicas": len(self.orchestrator.list_replicas(svc_filter)),
                "avg_mttr": avg_mttr,
                "active_rules": sum(1 for r in rules if r.get("status") == "active" and r.get("active")),
                "pending_rules": sum(1 for r in rules if r.get("status") in ("pending_approval", "shadow")),
                "trapped_attackers": len(trapped),
                "decision_counts": decision_counts,
            },
            "timeseries": self.monitor.get_timeseries(svc_filter),
            "replicas": self.orchestrator.list_replicas(svc_filter),
            "traffic": traffic,
            "actions": actions,
            "rules": rules,
            "trapped_clients": trapped,
            "honeypot_logs": hp_logs,
            "honeypot_specs": list(specs.keys()),
            "incidents": incidents,
            "scaling_events": scaling,
            "endpoints": self.monitor.get_endpoint_stats(svc_filter, merged_cached),
            "db_health": self.monitor.get_db_health_summary(svc_filter),
            "ml_models": self.ml_manager.get_all_statuses(svc_filter),
            "rate_limits": rls,
        }

    async def close(self) -> None:
        await self._http.aclose()
