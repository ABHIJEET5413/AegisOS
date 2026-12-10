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
  source: 'builtin' | 'adaptive_immunity' | 'manual' | string;
  status: 'active' | 'shadow' | 'pending_approval' | 'rejected' | string;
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
  incidents: MttrIncident[];
  scaling_events: ScalingEvent[];
  endpoints: EndpointMetric[];
  db_health: DbHealthSummary;
  ml_models: Record<string, MlModelStatus>;
  rate_limits: RateLimitEntry[];
}
