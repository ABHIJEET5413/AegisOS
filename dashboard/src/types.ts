export interface TrafficEvent {
  id?: number;
  service_name: string;
  client_ip: string;
  session_id?: string;
  method: string;
  path: string;
  normalized_path?: string;
  query_string?: string;
  status_code: number;
  latency_ms: number;
  decision: 'NORMAL' | 'HONEYPOT' | 'BLOCKED' | 'RATE_LIMITED' | 'CACHED' | string;
  reason?: string;
  rule_id?: string;
  threat_score?: number;
  ml_score?: number;
  replica_id?: string;
  paranoia_level?: number;
  ja4?: string;
  ja4h?: string;
  timestamp: number;
}

export interface AutonomousAction {
  id: number;
  service_name: string;
  pillar: 'security' | 'scaling' | 'healing' | 'performance' | string;
  action_type: string;
  summary: string;
  severity: 'info' | 'warning' | 'critical' | 'success' | string;
  details?: Record<string, unknown>;
  timestamp: number;
}

export interface SecurityRule {
  id: string;
  service_name: string;
  rule_num?: number | null;
  name: string;
  pattern: string;
  literal_hint?: string;
  rule_type: string;
  action: string;
  severity: string;
  source: 'builtin' | 'adaptive_immunity' | 'llm_advisor' | 'manual' | string;
  status: 'active' | 'shadow' | 'pending_approval' | 'pending_review' | 'rejected' | string;
  hit_count: number;
  shadow_hits: number;
  shadow_until?: number;
  active: boolean;
  sample_payload?: string;
  created_at: number;
}

export interface TrappedClient {
  service_name: string;
  client_ip: string;
  reason: string;
  threat_score: number;
  attack_type: string;
  trapped_at: number;
  expires_at: number;
  hits: number;
  active: boolean;
}

export interface HoneypotLog {
  id: number;
  service_name: string;
  client_ip: string;
  method: string;
  path: string;
  query_string: string;
  body: string;
  trap_reason: string;
  fake_response_summary: string;
  canary_token_issued?: string;
  canary_exfiltration_detected?: boolean;
  extracted_rule_id: string;
  timestamp: number;
}

export interface SchemaViolation {
  id: number;
  service_name: string;
  client_ip: string;
  method: string;
  path: string;
  violation_type: string;
  field: string;
  detail: string;
  mode: string;
  blocked: boolean;
  timestamp: number;
}

export interface BolaAlert {
  id: number;
  service_name: string;
  actor_hash: string;
  client_ip: string;
  route_template: string;
  distinct_ids: number;
  sequential_steps: number;
  auth_error_ratio: number;
  risk_score: number;
  action_taken: string;
  reason: string;
  timestamp: number;
}

export interface RuntimeAlert {
  id: number;
  source: string;
  service_name: string;
  pod_or_container: string;
  rule_name: string;
  severity: string;
  summary: string;
  remediation_action: string;
  details?: Record<string, unknown>;
  timestamp: number;
}

export interface RaspEvent {
  id: number;
  service_name: string;
  sink_type: string;
  anomaly_type: string;
  mode: string;
  blocked: boolean;
  snippet: string;
  reason: string;
  timestamp: number;
}

export interface IncidentPostmortem {
  id: number;
  incident_id: number;
  service_name: string;
  provider: string;
  model: string;
  summary: string;
  root_cause: string;
  remediation_steps: string[];
  suggested_rule_id: string;
  timestamp: number;
}

export interface ReplicaInfo {
  service_name: string;
  replica_id: string;
  url: string;
  driver_type: string;
  container_id: string;
  port: number;
  status: 'healthy' | 'unhealthy' | 'healing' | 'starting' | 'draining' | string;
  consecutive_failures: number;
  uptime_sec: number;
  last_health_ms: number;
  memory_mb: number;
  cpu_percent: number;
}

export interface MttrIncident {
  id: number;
  service_name: string;
  replica_id: string;
  failure_reason: string;
  crash_logs: string;
  detected_at: number;
  healed_at: number;
  mttr_seconds: number;
  new_replica_id: string;
  status: 'healing' | 'healed' | string;
}

export interface ScalingEvent {
  id: number;
  service_name: string;
  direction: 'up' | 'down' | string;
  from_replicas: number;
  to_replicas: number;
  trigger_metric: string;
  trigger_value: number;
  emergency_cache_enabled: boolean;
  timestamp: number;
}

export interface EndpointMetric {
  service_name: string;
  endpoint: string;
  method: string;
  path: string;
  samples: number;
  avg_ms: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  cache_enabled: boolean;
  cache_ttl_sec: number;
}

export interface TelemetryTick {
  service_name: string;
  timestamp: number;
  rps: number;
  cpu_percent: number;
  memory_mb: number;
  memory_percent: number;
  active_replicas: number;
  avg_mttr: number;
  emergency_cache: boolean;
  total_requests: number;
  decisions?: Record<string, number>;
}

export interface RateLimitEntry {
  service_name: string;
  client_ip: string;
  limit: number;
  window_sec: number;
  reason: string;
  expires_at: number;
}

export interface ServicePolicy {
  name: string;
  driver: string;
  mode: string;
  health_path: string;
  internal_port: number;
  scaling: {
    min_replicas: number;
    max_replicas: number;
    scale_up_rps: number;
    scale_up_cpu: number;
    scale_down_rps: number;
    scale_down_cpu: number;
    scale_up_cooldown_sec: number;
    scale_down_cooldown_sec: number;
    sustain_checks: number;
  };
  security: {
    ml_mode: string;
    min_baseline_samples: number;
    ml_anomaly_threshold: number;
    brute_force_max_failures: number;
    rule_governance: string;
    shadow_rule_duration_sec: number;
    schema_mode?: string;
    runtime_remediation_mode?: string;
  };
  performance: {
    slow_endpoint_p95_ms: number;
    slow_endpoint_cache_ttl_sec: number;
    scraper_rps_threshold: number;
    slow_db_query_ms: number;
    db_pool_saturation_pct: number;
  };
}

export interface MlModelStatus {
  service_name: string;
  model_type?: string;
  mode: 'learning' | 'shadow' | 'active' | string;
  loaded: boolean;
  baseline_samples: number;
  min_baseline_samples: number;
  learning_progress_pct: number;
  training_samples?: number;
  total_inferences: number;
  anomalies_flagged: number;
  feature_names?: string[];
  num_features?: number;
}

export interface DbHealthSummary {
  total_queries: number;
  slow_query_count: number;
  error_count: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  pools: Array<{
    db_type: string;
    pool_total: number;
    pool_active: number;
    pool_idle: number;
    pool_waiting: number;
    saturation_pct: number;
  }>;
  recent_slow_queries: Array<{
    db_type: string;
    operation: string;
    query_fingerprint: string;
    duration_ms: number;
    error: string;
    timestamp: number;
  }>;
}

export interface LlmAdvisorStatus {
  provider: string;
  enabled: boolean;
  model: string;
}

export interface RegisteredSchemaSummary {
  service_name: string;
  mode: string;
  route_count: number;
}

export interface AuditLogEntry {
  id: number;
  timestamp: number;
  actor: string;
  role: string;
  action: string;
  resource: string;
  service_name: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditChainStatus {
  valid: boolean;
  checked_entries: number;
  first_tampered_id: number | null;
  head_hash: string;
  reason: string;
}

export interface AuthPrincipalInfo {
  subject: string;
  role: 'viewer' | 'secops' | 'sre' | 'admin' | string;
  allowed_services: string[];
  auth_method: string;
  oidc_enabled?: boolean;
}

export interface FullEngineState {
  engine: {
    status: string;
    environment: string;
    storage_backend: string;
    redis_connected: boolean;
    drivers: Record<string, boolean>;
    connected_sdks: Array<{ sdk: string; service_name: string; replica_id: string; mode: string }>;
    connected_dashboards: number;
    emergency_cache_enabled: boolean;
    cached_routes: Record<string, number>;
    honeypot_url: string;
    readonly_demo?: boolean;
    federated_export_enabled?: boolean;
    oidc_enabled?: boolean;
    rbac_roles?: string[];
    llm_advisor?: LlmAdvisorStatus;
    schemas?: Record<string, { mode: string; route_count: number }>;
  };
  services: Record<string, ServicePolicy>;
  gauges: {
    cpu_percent: number;
    memory_mb: number;
    memory_percent: number;
    rps: number;
    active_replicas: number;
    total_replicas: number;
    avg_mttr: number;
    active_rules: number;
    pending_rules: number;
    trapped_attackers: number;
    schema_violations_count?: number;
    bola_alerts_count?: number;
    runtime_alerts_count?: number;
    rasp_events_count?: number;
    decision_counts: Record<string, number>;
  };
  timeseries: TelemetryTick[];
  replicas: ReplicaInfo[];
  traffic: TrafficEvent[];
  actions: AutonomousAction[];
  rules: SecurityRule[];
  trapped_clients: TrappedClient[];
  honeypot_logs: HoneypotLog[];
  honeypot_specs: string[];
  schema_violations?: SchemaViolation[];
  bola_alerts?: BolaAlert[];
  runtime_alerts?: RuntimeAlert[];
  rasp_events?: RaspEvent[];
  postmortems?: IncidentPostmortem[];
  incidents: MttrIncident[];
  scaling_events: ScalingEvent[];
  endpoints: EndpointMetric[];
  db_health: DbHealthSummary;
  ml_models: Record<string, MlModelStatus>;
  rate_limits: RateLimitEntry[];
  audit_logs?: AuditLogEntry[];
  audit_chain?: AuditChainStatus;
}
