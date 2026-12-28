from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AdminLoginRequest(BaseModel):
    api_key: str


class InspectRequest(BaseModel):
    client_ip: str = "127.0.0.1"
    session_id: str = ""
    method: str = "GET"
    path: str = "/"
    query_string: str = ""
    body_preview: str = ""
    user_agent: str = ""
    headers_preview: str = ""
    content_type: str = ""
    auth_header: str = ""
    header_count: int = 0
    content_length: int = 0
    replica_id: str = "unknown"
    service_name: str = "default"


class InspectResponse(BaseModel):
    decision: str  # ALLOW | HONEYPOT | BLOCKED | RATE_LIMITED
    threat_score: float = 0.0
    ml_score: float = 0.0
    ml_is_anomaly: bool = False
    ml_mode: str = "learning"
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    reason: str = ""
    honeypot_url: str = ""
    attack_type: str = ""


class TrafficEventIn(BaseModel):
    client_ip: str = "127.0.0.1"
    session_id: str = ""
    method: str = "GET"
    path: str = "/"
    query_string: str = ""
    body_preview: str = ""
    user_agent: str = ""
    headers_preview: str = ""
    content_type: str = ""
    auth_header: str = ""
    header_count: int = 0
    content_length: int = 0
    status_code: int = 200
    latency_ms: float = 0.0
    decision: str = "NORMAL"  # NORMAL | HONEYPOT | BLOCKED | RATE_LIMITED | CACHED
    reason: str = ""
    rule_id: Optional[str] = None
    threat_score: float = 0.0
    ml_score: float = 0.0
    response_shape: Optional[Dict[str, Any]] = None
    replica_id: str = "unknown"
    service_name: str = "default"
    timestamp: Optional[float] = None


class HostMetricsIn(BaseModel):
    replica_id: str = "unknown"
    hostname: str = ""
    pid: int = 0
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    heap_used_mb: float = 0.0
    memory_percent: float = 0.0
    active_requests: int = 0
    total_requests: int = 0
    error_requests: int = 0
    uptime_sec: float = 0.0
    timestamp: Optional[float] = None


class CrashReportIn(BaseModel):
    message: str = ""
    stack: str = ""
    timestamp: Optional[float] = None


class TelemetryBatchIn(BaseModel):
    service_name: str = "default"
    replica_id: str = "unknown"
    sdk: str = "node"
    events: List[TrafficEventIn] = Field(default_factory=list)
    host_metrics: Optional[HostMetricsIn] = None
    crash_report: Optional[CrashReportIn] = None


class DbQueryEventIn(BaseModel):
    db_type: str = "postgres"  # postgres | mysql | sqlite | other
    operation: str = "SELECT"
    query_fingerprint: str = ""
    duration_ms: float = 0.0
    error: str = ""
    pool_total: int = 0
    pool_active: int = 0
    pool_idle: int = 0
    pool_waiting: int = 0
    timestamp: Optional[float] = None


class DbTelemetryBatchIn(BaseModel):
    service_name: str = "default"
    replica_id: str = "unknown"
    queries: List[DbQueryEventIn] = Field(default_factory=list)


class RaspEventIn(BaseModel):
    sink_type: str = "sql"  # sql | process_spawn
    mode: str = "monitor"  # monitor | block
    blocked: bool = False
    anomaly_type: str = ""
    fingerprint: str = ""
    reason: str = ""
    severity: str = "high"
    timestamp: Optional[float] = None


class RaspBatchIn(BaseModel):
    service_name: str = "default"
    replica_id: str = "unknown"
    sdk: str = "node"
    events: List[RaspEventIn] = Field(default_factory=list)


class HoneypotEventIn(BaseModel):
    service_name: str = "default"
    client_ip: str = "127.0.0.1"
    session_id: str = ""
    method: str = "GET"
    path: str = "/"
    query_string: str = ""
    headers: Dict[str, Any] = Field(default_factory=dict)
    body: str = ""
    trap_reason: str = ""
    fake_response_summary: str = ""
    canary_token_issued: str = ""
    canary_exfiltration_detected: bool = False
    session_turn: int = 1
    session_timeline: List[Dict[str, Any]] = Field(default_factory=list)
    timestamp: Optional[float] = None


class RuleCreateIn(BaseModel):
    service_name: str = "*"  # '*' applies globally or specific service_name
    name: str
    pattern: str
    rule_type: str = "custom"
    action: str = "block"  # block | honeypot | rate_limit
    severity: str = "high"
    source: str = "manual"
    status: str = "active"  # active | shadow | pending_approval | pending_review


class ServicePolicyUpdateIn(BaseModel):
    driver: Optional[str] = None
    mode: Optional[str] = None
    health_path: Optional[str] = None
    internal_port: Optional[int] = None
    docker_image: Optional[str] = None
    docker_network: Optional[str] = None
    kubernetes_namespace: Optional[str] = None
    kubernetes_deployment: Optional[str] = None
    kubernetes_label_selector: Optional[str] = None
    webhook_url: Optional[str] = None
    webhook_secret: Optional[str] = None
    openapi_spec_url: Optional[str] = None
    host_match: Optional[List[str]] = None
    path_prefix: Optional[str] = None
    scaling: Optional[Dict[str, Any]] = None
    security: Optional[Dict[str, Any]] = None
    performance: Optional[Dict[str, Any]] = None


class HoneypotSpecUploadIn(BaseModel):
    spec: Dict[str, Any]
    mode: Optional[str] = None  # optional OpenAPI schema validation mode: off | monitor | enforce


class SchemaModeUpdateIn(BaseModel):
    mode: str  # off | monitor | enforce


class SandboxProbeIn(BaseModel):
    method: str = "GET"
    path: str = "/api/v1/items"
    query_string: str = ""
    body_preview: str = ""
    content_type: str = "application/json"
    service_name: str = "sandbox"
