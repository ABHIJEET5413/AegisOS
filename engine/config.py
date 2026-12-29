from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

logger = logging.getLogger("aegis.config")


@dataclass
class ServiceScalingConfig:
    min_replicas: int = 1
    max_replicas: int = 6
    scale_up_rps: float = 80.0
    scale_up_cpu: float = 75.0
    scale_down_rps: float = 15.0
    scale_down_cpu: float = 25.0
    scale_up_cooldown_sec: float = 30.0
    scale_down_cooldown_sec: float = 90.0
    sustain_checks: int = 3


@dataclass
class ServiceSecurityConfig:
    ml_mode: str = "learning"  # learning | shadow | active
    min_baseline_samples: int = 200
    ml_anomaly_threshold: float = 0.65
    brute_force_max_failures: int = 5
    brute_force_window_sec: float = 60.0
    trap_ttl_sec: int = 900
    rule_governance: str = "shadow"  # auto_deploy | shadow | approval_required
    shadow_rule_duration_sec: float = 300.0
    default_action: str = "honeypot"  # honeypot | block
    # v5.0 Positive-Security Schema, BOLA/IDOR, GraphQL/gRPC & Runtime eBPF Remediation
    schema_mode: str = "monitor"  # off | monitor | enforce
    bola_enabled: bool = True
    bola_action: str = "rate_limit"  # monitor | rate_limit | block | honeypot
    graphql_max_depth: int = 8
    graphql_max_aliases: int = 12
    graphql_max_fields: int = 64
    graphql_max_batch: int = 10
    graphql_block_introspection: bool = False
    runtime_remediation_mode: str = "audit"  # audit | dry_run | autonomous
    runtime_remediation_cooldown_sec: float = 60.0
    runtime_max_remediations_per_hour: int = 5


@dataclass
class ServicePerformanceConfig:
    slow_endpoint_p95_ms: float = 250.0
    slow_endpoint_min_samples: int = 10
    slow_endpoint_cache_ttl_sec: int = 30
    scraper_rps_threshold: float = 25.0
    scraper_rate_limit: int = 10
    scraper_rate_window_sec: int = 10
    slow_db_query_ms: float = 150.0
    db_pool_saturation_pct: float = 85.0


@dataclass
class ServiceConfig:
    name: str
    driver: str = "passive"  # docker | kubernetes | webhook | passive
    mode: str = "autonomous"  # autonomous | monitor | shadow
    health_path: str = "/health"
    internal_port: int = 8000
    docker_image: str = ""
    docker_network: str = "aegis-net"
    kubernetes_namespace: str = "default"
    kubernetes_deployment: str = ""
    kubernetes_label_selector: str = ""
    webhook_url: str = ""
    webhook_secret: str = ""
    openapi_spec_url: str = ""
    host_match: List[str] = field(default_factory=list)
    path_prefix: str = ""
    memory_leak_threshold_mb: float = 1024.0
    health_fail_threshold: int = 3
    scaling: ServiceScalingConfig = field(default_factory=ServiceScalingConfig)
    security: ServiceSecurityConfig = field(default_factory=ServiceSecurityConfig)
    performance: ServicePerformanceConfig = field(default_factory=ServicePerformanceConfig)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "driver": self.driver,
            "mode": self.mode,
            "health_path": self.health_path,
            "internal_port": self.internal_port,
            "docker_image": self.docker_image,
            "docker_network": self.docker_network,
            "kubernetes_namespace": self.kubernetes_namespace,
            "kubernetes_deployment": self.kubernetes_deployment,
            "kubernetes_label_selector": self.kubernetes_label_selector,
            "webhook_url": self.webhook_url,
            "openapi_spec_url": self.openapi_spec_url,
            "host_match": list(self.host_match),
            "path_prefix": self.path_prefix,
            "memory_leak_threshold_mb": self.memory_leak_threshold_mb,
            "health_fail_threshold": self.health_fail_threshold,
            "scaling": {
                "min_replicas": self.scaling.min_replicas,
                "max_replicas": self.scaling.max_replicas,
                "scale_up_rps": self.scaling.scale_up_rps,
                "scale_up_cpu": self.scaling.scale_up_cpu,
                "scale_down_rps": self.scaling.scale_down_rps,
                "scale_down_cpu": self.scaling.scale_down_cpu,
                "scale_up_cooldown_sec": self.scaling.scale_up_cooldown_sec,
                "scale_down_cooldown_sec": self.scaling.scale_down_cooldown_sec,
                "sustain_checks": self.scaling.sustain_checks,
            },
            "security": {
                "ml_mode": self.security.ml_mode,
                "min_baseline_samples": self.security.min_baseline_samples,
                "ml_anomaly_threshold": self.security.ml_anomaly_threshold,
                "brute_force_max_failures": self.security.brute_force_max_failures,
                "brute_force_window_sec": self.security.brute_force_window_sec,
                "trap_ttl_sec": self.security.trap_ttl_sec,
                "rule_governance": self.security.rule_governance,
                "shadow_rule_duration_sec": self.security.shadow_rule_duration_sec,
                "default_action": self.security.default_action,
                "schema_mode": self.security.schema_mode,
                "bola_enabled": self.security.bola_enabled,
                "bola_action": self.security.bola_action,
                "graphql_max_depth": self.security.graphql_max_depth,
                "graphql_max_aliases": self.security.graphql_max_aliases,
                "graphql_max_fields": self.security.graphql_max_fields,
                "graphql_max_batch": self.security.graphql_max_batch,
                "graphql_block_introspection": self.security.graphql_block_introspection,
                "runtime_remediation_mode": self.security.runtime_remediation_mode,
                "runtime_remediation_cooldown_sec": self.security.runtime_remediation_cooldown_sec,
                "runtime_max_remediations_per_hour": self.security.runtime_max_remediations_per_hour,
            },
            "performance": {
                "slow_endpoint_p95_ms": self.performance.slow_endpoint_p95_ms,
                "slow_endpoint_min_samples": self.performance.slow_endpoint_min_samples,
                "slow_endpoint_cache_ttl_sec": self.performance.slow_endpoint_cache_ttl_sec,
                "scraper_rps_threshold": self.performance.scraper_rps_threshold,
                "scraper_rate_limit": self.performance.scraper_rate_limit,
                "scraper_rate_window_sec": self.performance.scraper_rate_window_sec,
                "slow_db_query_ms": self.performance.slow_db_query_ms,
                "db_pool_saturation_pct": self.performance.db_pool_saturation_pct,
            },
        }

    @classmethod
    def from_dict(cls, name: str, raw: Dict[str, Any]) -> "ServiceConfig":
        raw = raw or {}
        sc = raw.get("scaling") or {}
        sec = raw.get("security") or {}
        perf = raw.get("performance") or {}
        hp = raw.get("honeypot") or {}
        return cls(
            name=name,
            driver=str(raw.get("driver", "passive")).lower(),
            mode=str(raw.get("mode", "autonomous")).lower(),
            health_path=str(raw.get("health_path", "/health")),
            internal_port=int(raw.get("internal_port", 8000)),
            docker_image=str(raw.get("docker_image", "")),
            docker_network=str(raw.get("docker_network", "aegis-net")),
            kubernetes_namespace=str(raw.get("kubernetes_namespace", "default")),
            kubernetes_deployment=str(raw.get("kubernetes_deployment", name)),
            kubernetes_label_selector=str(raw.get("kubernetes_label_selector", f"app={name}")),
            webhook_url=str(raw.get("webhook_url", "")),
            webhook_secret=str(raw.get("webhook_secret", "")),
            openapi_spec_url=str(hp.get("openapi_spec_url", raw.get("openapi_spec_url", ""))),
            host_match=[str(h).strip().lower() for h in (raw.get("host_match") or []) if str(h).strip()],
            path_prefix=str(raw.get("path_prefix", "")).strip(),
            memory_leak_threshold_mb=float(raw.get("memory_leak_threshold_mb", 1024.0)),
            health_fail_threshold=int(raw.get("health_fail_threshold", 3)),
            scaling=ServiceScalingConfig(
                min_replicas=int(sc.get("min_replicas", 1)),
                max_replicas=int(sc.get("max_replicas", 6)),
                scale_up_rps=float(sc.get("scale_up_rps", 80.0)),
                scale_up_cpu=float(sc.get("scale_up_cpu", 75.0)),
                scale_down_rps=float(sc.get("scale_down_rps", 15.0)),
                scale_down_cpu=float(sc.get("scale_down_cpu", 25.0)),
                scale_up_cooldown_sec=float(sc.get("scale_up_cooldown_sec", 30.0)),
                scale_down_cooldown_sec=float(sc.get("scale_down_cooldown_sec", 90.0)),
                sustain_checks=int(sc.get("sustain_checks", 3)),
            ),
            security=ServiceSecurityConfig(
                ml_mode=str(sec.get("ml_mode", "learning")).lower(),
                min_baseline_samples=int(sec.get("min_baseline_samples", 200)),
                ml_anomaly_threshold=float(sec.get("ml_anomaly_threshold", 0.65)),
                brute_force_max_failures=int(sec.get("brute_force_max_failures", 5)),
                brute_force_window_sec=float(sec.get("brute_force_window_sec", 60.0)),
                trap_ttl_sec=int(sec.get("trap_ttl_sec", 900)),
                rule_governance=str(sec.get("rule_governance", "shadow")).lower(),
                shadow_rule_duration_sec=float(sec.get("shadow_rule_duration_sec", 300.0)),
                default_action=str(
                    sec.get("default_action", os.getenv("AEGIS_DEFAULT_RULE_ACTION", "honeypot"))
                ).lower(),
                schema_mode=str(sec.get("schema_mode", "monitor")).lower(),
                bola_enabled=bool(sec.get("bola_enabled", True)),
                bola_action=str(sec.get("bola_action", "rate_limit")).lower(),
                graphql_max_depth=int(sec.get("graphql_max_depth", 8)),
                graphql_max_aliases=int(sec.get("graphql_max_aliases", 12)),
                graphql_max_fields=int(sec.get("graphql_max_fields", 64)),
                graphql_max_batch=int(sec.get("graphql_max_batch", 10)),
                graphql_block_introspection=bool(sec.get("graphql_block_introspection", False)),
                runtime_remediation_mode=str(sec.get("runtime_remediation_mode", "audit")).lower(),
                runtime_remediation_cooldown_sec=float(sec.get("runtime_remediation_cooldown_sec", 60.0)),
                runtime_max_remediations_per_hour=int(sec.get("runtime_max_remediations_per_hour", 5)),
            ),
            performance=ServicePerformanceConfig(
                slow_endpoint_p95_ms=float(perf.get("slow_endpoint_p95_ms", 250.0)),
                slow_endpoint_min_samples=int(perf.get("slow_endpoint_min_samples", 10)),
                slow_endpoint_cache_ttl_sec=int(perf.get("slow_endpoint_cache_ttl_sec", 30)),
                scraper_rps_threshold=float(perf.get("scraper_rps_threshold", 25.0)),
                scraper_rate_limit=int(perf.get("scraper_rate_limit", 10)),
                scraper_rate_window_sec=int(perf.get("scraper_rate_window_sec", 10)),
                slow_db_query_ms=float(perf.get("slow_db_query_ms", 150.0)),
                db_pool_saturation_pct=float(perf.get("db_pool_saturation_pct", 85.0)),
            ),
        )


@dataclass
class AlertingConfig:
    min_severity: str = "warning"
    dedup_window_seconds: float = 60.0
    slack_webhook_url: str = ""
    discord_webhook_url: str = ""
    pagerduty_routing_key: str = ""
    generic_webhook_url: str = ""
    generic_webhook_secret: str = ""


@dataclass
class EngineConfig:
    environment: str = "production"  # production | development
    host: str = "0.0.0.0"
    port: int = 9000
    data_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent / "data")
    model_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent / "models")

    # Control-plane scoped keys (required in production!)
    sdk_api_key: str = ""
    admin_api_key: str = ""
    honeypot_api_key: str = ""
    gateway_control_token: str = ""
    jwt_secret: str = ""
    jwt_ttl_seconds: int = 28800

    # v7.0 Multi-Tenant RBAC & Opt-In OIDC/JWKS SSO (disabled by default, zero paid IdP required)
    rbac_keys: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    oidc_issuer: str = ""
    oidc_jwks_url: str = ""
    oidc_audience: str = ""
    oidc_role_claim: str = "role"
    oidc_services_claim: str = "allowed_services"

    # CORS & service mesh URLs
    cors_origins: List[str] = field(default_factory=lambda: ["http://localhost:3001"])
    honeypot_url: str = "http://honeypot:5000"
    gateway_control_url: str = "http://127.0.0.1:8081"

    # Storage & Retention
    database_url: str = ""  # Empty -> SQLite WAL; postgresql://... -> Postgres (pooled)
    pg_pool_min: int = 2
    pg_pool_max: int = 16
    pg_pool_timeout: float = 10.0
    retention_days: int = 30
    max_traffic_rows: int = 500_000
    prune_interval_seconds: int = 300

    # Optional Redis distributed state
    redis_url: str = ""
    redis_key_prefix: str = "aegis"

    # Open Threat-Intelligence CIDR/IP Feeds & Opt-In Federated Sharing (zero paid API keys)
    threat_feeds: List[str] = field(default_factory=list)
    peer_feeds: List[str] = field(default_factory=list)
    threat_feed_refresh_sec: float = 3600.0
    federated_export_enabled: bool = False
    federated_hmac_secret: str = ""
    readonly_demo: bool = False

    # Monitor & Orchestration global loop timings
    health_poll_interval_sec: float = 2.0
    control_loop_interval_sec: float = 1.5
    max_tracked_clients: int = 25_000
    client_idle_ttl_sec: float = 600.0

    # Observability & Alerting
    log_level: str = "INFO"
    json_logs: bool = True
    otel_endpoint: str = ""
    alerting: AlertingConfig = field(default_factory=AlertingConfig)

    # Multi-service registry (keyed by service_name)
    services: Dict[str, ServiceConfig] = field(default_factory=dict)

    def get_or_create_service(self, service_name: str) -> ServiceConfig:
        key = (service_name or "default").strip() or "default"
        if key not in self.services:
            default_act = os.getenv("AEGIS_DEFAULT_RULE_ACTION", "honeypot").lower()
            if default_act not in ("honeypot", "block"):
                default_act = "honeypot"
            self.services[key] = ServiceConfig(
                name=key,
                driver="passive",
                security=ServiceSecurityConfig(default_action=default_act),
            )
        return self.services[key]

    def validate_security(self) -> None:
        """Fail-closed in production if any control-plane key is unset; warn + generate in dev."""
        is_prod = self.environment.lower() == "production"
        missing = []
        if not self.sdk_api_key:
            missing.append("AEGIS_SDK_API_KEY")
        if not self.admin_api_key:
            missing.append("AEGIS_ADMIN_API_KEY")
        if not self.honeypot_api_key:
            missing.append("AEGIS_HONEYPOT_API_KEY")

        if missing and is_prod:
            raise RuntimeError(
                f"Fail-closed security error: missing required production credentials: {', '.join(missing)}. "
                "Set these environment variables or explicitly set AEGIS_ENV=development for local dev."
            )

        if missing and not is_prod:
            logger.warning(
                "AEGIS_ENV=%s: auto-generating ephemeral dev keys for %s. NEVER use ephemeral keys in production!",
                self.environment,
                ", ".join(missing),
            )
            if not self.sdk_api_key:
                self.sdk_api_key = f"dev_sdk_{secrets.token_hex(16)}"
            if not self.admin_api_key:
                self.admin_api_key = f"dev_adm_{secrets.token_hex(16)}"
            if not self.honeypot_api_key:
                self.honeypot_api_key = f"dev_hp_{secrets.token_hex(16)}"

        if not self.jwt_secret:
            self.jwt_secret = secrets.token_hex(32)


def _parse_cors_origins(raw: Any) -> List[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip() and str(x).strip() != "*"]
    if isinstance(raw, str):
        return [x.strip() for x in raw.split(",") if x.strip() and x.strip() != "*"]
    return ["http://localhost:3001"]


def _parse_str_list(raw: Any) -> List[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str):
        return [x.strip() for x in raw.split(",") if x.strip()]
    return []


def _parse_rbac_keys(raw_env: str, yaml_keys: Any) -> Dict[str, Dict[str, Any]]:
    import json as _json

    out: Dict[str, Dict[str, Any]] = {}
    if isinstance(yaml_keys, dict):
        for k, v in yaml_keys.items():
            if k and isinstance(v, dict):
                out[str(k)] = dict(v)
    if raw_env and raw_env.strip():
        try:
            parsed = _json.loads(raw_env)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if k and isinstance(v, dict):
                        out[str(k)] = dict(v)
        except Exception:
            pass
    for env_key, role_name in (
        ("AEGIS_VIEWER_API_KEY", "viewer"),
        ("AEGIS_SECOPS_API_KEY", "secops"),
        ("AEGIS_SRE_API_KEY", "sre"),
    ):
        val = os.getenv(env_key, "").strip()
        if val:
            out[val] = {
                "role": role_name,
                "subject": f"key-{role_name}",
                "allowed_services": _parse_str_list(os.getenv(f"{env_key}_SERVICES", "*")) or ["*"],
            }
    return out


def load_config(config_file: Optional[str] = None) -> EngineConfig:
    yaml_data: Dict[str, Any] = {}
    cfg_path_str = config_file or os.getenv("AEGIS_CONFIG_FILE", "")
    if cfg_path_str and Path(cfg_path_str).is_file():
        yaml_data = yaml.safe_load(Path(cfg_path_str).read_text(encoding="utf-8")) or {}

    sec_cfg = yaml_data.get("security") or {}
    st_cfg = yaml_data.get("storage") or {}
    rd_cfg = yaml_data.get("redis") or {}
    obs_cfg = yaml_data.get("observability") or {}
    al_cfg = yaml_data.get("alerting") or {}

    env = os.getenv("AEGIS_ENV", str(yaml_data.get("environment", "production"))).lower()
    cors_raw = os.getenv("CORS_ORIGINS") or sec_cfg.get("cors_origins") or ["http://localhost:3001"]

    services: Dict[str, ServiceConfig] = {}
    for svc_name, svc_raw in (yaml_data.get("services") or {}).items():
        services[str(svc_name)] = ServiceConfig.from_dict(str(svc_name), svc_raw)

    cfg = EngineConfig(
        environment=env,
        host=os.getenv("ENGINE_HOST", "0.0.0.0"),
        port=int(os.getenv("ENGINE_PORT", "9000")),
        data_dir=Path(os.getenv("AEGIS_DATA_DIR", str(Path(__file__).resolve().parent / "data"))),
        model_dir=Path(os.getenv("AEGIS_MODEL_DIR", str(Path(__file__).resolve().parent / "models"))),
        sdk_api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
        admin_api_key=os.getenv("AEGIS_ADMIN_API_KEY", ""),
        honeypot_api_key=os.getenv("AEGIS_HONEYPOT_API_KEY", ""),
        gateway_control_token=os.getenv("AEGIS_GATEWAY_CONTROL_TOKEN", ""),
        jwt_secret=os.getenv("AEGIS_JWT_SECRET", ""),
        jwt_ttl_seconds=int(os.getenv("AEGIS_JWT_TTL_SECONDS", str(sec_cfg.get("jwt_ttl_seconds", 28800)))),
        rbac_keys=_parse_rbac_keys(os.getenv("AEGIS_RBAC_KEYS", ""), sec_cfg.get("rbac_keys")),
        oidc_issuer=os.getenv("AEGIS_OIDC_ISSUER", str(sec_cfg.get("oidc_issuer", ""))).strip(),
        oidc_jwks_url=os.getenv("AEGIS_OIDC_JWKS_URL", str(sec_cfg.get("oidc_jwks_url", ""))).strip(),
        oidc_audience=os.getenv("AEGIS_OIDC_AUDIENCE", str(sec_cfg.get("oidc_audience", ""))).strip(),
        oidc_role_claim=os.getenv("AEGIS_OIDC_ROLE_CLAIM", str(sec_cfg.get("oidc_role_claim", "role"))).strip() or "role",
        oidc_services_claim=os.getenv(
            "AEGIS_OIDC_SERVICES_CLAIM", str(sec_cfg.get("oidc_services_claim", "allowed_services"))
        ).strip()
        or "allowed_services",
        cors_origins=_parse_cors_origins(cors_raw),
        honeypot_url=os.getenv("AEGIS_HONEYPOT_URL", "http://honeypot:5000").rstrip("/"),
        gateway_control_url=os.getenv("GATEWAY_CONTROL_URL", "http://127.0.0.1:8081").rstrip("/"),
        database_url=os.getenv("DATABASE_URL", str(st_cfg.get("database_url", ""))),
        pg_pool_min=int(os.getenv("PG_POOL_MIN", str(st_cfg.get("pg_pool_min", 2)))),
        pg_pool_max=int(os.getenv("PG_POOL_MAX", str(st_cfg.get("pg_pool_max", 16)))),
        pg_pool_timeout=float(os.getenv("PG_POOL_TIMEOUT", str(st_cfg.get("pg_pool_timeout", 10.0)))),
        retention_days=int(os.getenv("RETENTION_DAYS", str(st_cfg.get("retention_days", 30)))),
        max_traffic_rows=int(os.getenv("MAX_TRAFFIC_ROWS", str(st_cfg.get("max_traffic_rows", 500_000)))),
        prune_interval_seconds=int(os.getenv("PRUNE_INTERVAL_SECONDS", str(st_cfg.get("prune_interval_seconds", 300)))),
        redis_url=os.getenv("REDIS_URL", str(rd_cfg.get("url", ""))),
        redis_key_prefix=os.getenv("REDIS_KEY_PREFIX", str(rd_cfg.get("key_prefix", "aegis"))),
        threat_feeds=_parse_str_list(os.getenv("AEGIS_THREAT_FEEDS") or sec_cfg.get("threat_feeds") or []),
        peer_feeds=_parse_str_list(os.getenv("AEGIS_PEER_FEEDS") or sec_cfg.get("peer_feeds") or []),
        threat_feed_refresh_sec=float(
            os.getenv("AEGIS_THREAT_FEED_REFRESH_SEC", str(sec_cfg.get("threat_feed_refresh_sec", 3600.0)))
        ),
        federated_export_enabled=str(
            os.getenv("AEGIS_FEDERATED_EXPORT_ENABLED", str(sec_cfg.get("federated_export_enabled", "false")))
        ).lower()
        == "true",
        federated_hmac_secret=os.getenv("AEGIS_FEDERATED_HMAC_SECRET", str(sec_cfg.get("federated_hmac_secret", ""))),
        readonly_demo=str(os.getenv("AEGIS_READONLY_DEMO", "false")).lower() == "true",
        health_poll_interval_sec=float(os.getenv("HEALTH_POLL_INTERVAL_SEC", "2.0")),
        control_loop_interval_sec=float(os.getenv("CONTROL_LOOP_INTERVAL_SEC", "1.5")),
        max_tracked_clients=int(os.getenv("MAX_TRACKED_CLIENTS", "25000")),
        client_idle_ttl_sec=float(os.getenv("CLIENT_IDLE_TTL_SEC", "600.0")),
        log_level=os.getenv("LOG_LEVEL", str(obs_cfg.get("log_level", "INFO"))).upper(),
        json_logs=str(os.getenv("JSON_LOGS", str(obs_cfg.get("json_logs", "true")))).lower() == "true",
        otel_endpoint=os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", str(obs_cfg.get("otel_endpoint", ""))),
        alerting=AlertingConfig(
            min_severity=os.getenv("ALERT_MIN_SEVERITY", str(al_cfg.get("min_severity", "warning"))).lower(),
            dedup_window_seconds=float(os.getenv("ALERT_DEDUP_WINDOW_SEC", str(al_cfg.get("dedup_window_seconds", 60.0)))),
            slack_webhook_url=os.getenv("SLACK_WEBHOOK_URL", str(al_cfg.get("slack_webhook_url", ""))),
            discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", str(al_cfg.get("discord_webhook_url", ""))),
            pagerduty_routing_key=os.getenv("PAGERDUTY_ROUTING_KEY", str(al_cfg.get("pagerduty_routing_key", ""))),
            generic_webhook_url=os.getenv("ALERT_WEBHOOK_URL", str(al_cfg.get("generic_webhook_url", ""))),
            generic_webhook_secret=os.getenv("ALERT_WEBHOOK_SECRET", str(al_cfg.get("generic_webhook_secret", ""))),
        ),
        services=services,
    )

    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.model_dir.mkdir(parents=True, exist_ok=True)
    cfg.validate_security()
    return cfg
