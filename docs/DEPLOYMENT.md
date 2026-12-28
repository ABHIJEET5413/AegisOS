# AegisOS v4.0 Production Deployment Guide

## 1. Quick Credential & Config Bootstrap (`aegis` CLI)

AegisOS enforces **fail-closed authentication** in production mode (`AEGIS_ENV=production`). Use the built-in `aegis` CLI to generate cryptographically strong scoped credentials and a starter `aegis.yaml`, then verify configuration & ReDoS safety:

```bash
pip install -e .
aegis init --service billing-api --driver docker --port 8000
aegis doctor --config aegis.yaml --env-file .env
```

Or check a live deployment (verifying `/health` + unauthenticated `401` rejection across Engine and Gateway):
```bash
aegis doctor --config aegis.yaml --env-file .env --check-live
```

---

## 2. Docker Compose Deployment

### Core Stack (Embedded SQLite WAL)
Starts the Autonomous Engine (`:9000`), Dynamic Shadow Honeypot (internal `:5000`), Multi-Service Streaming Gateway (`:8080`, internal control `:8081`), and War Room Dashboard (`:3001`):

```bash
docker compose up -d --build
```

### High-Availability Profile (Pooled PostgreSQL + Redis)
Enable distributed rate limiting, shared trap synchronization across replicas/Engines, and `psycopg_pool.ConnectionPool` PostgreSQL persistence:

```bash
# In .env:
#   REDIS_URL=redis://redis:6379/0
#   DATABASE_URL=postgresql://aegis:<strong-password>@postgres:5432/aegisos
#   PG_POOL_MIN=2
#   PG_POOL_MAX=16
docker compose --profile ha up -d --build
```

### Multi-Service Gateway Routing (`host_match` & `path_prefix`)
Configure per-service host/path routing in `aegis.yaml` so one Gateway fronts an entire microservice fleet with independent scaling and pool-isolated retries:

```yaml
services:
  billing-api:
    driver: docker
    host_match: ["billing.example.com"]
    path_prefix: "/billing"
    internal_port: 4001
  orders-api:
    driver: docker
    path_prefix: "/orders"
    internal_port: 4002
```

### Zero-Code Edge Protection Mode (Protect Any Language Without SDK Edits)
Set `GATEWAY_INLINE_PROTECT=true` and `INITIAL_UPSTREAMS` in `.env` to protect any Java, Rust, PHP, Ruby, .NET, or legacy HTTP service directly at the Gateway edge (`:8080`) with zero application code changes:

```bash
# In .env:
#   GATEWAY_INLINE_PROTECT=true
#   INITIAL_UPSTREAMS=http://your-service:8000
docker compose up -d --build
```

### Standalone Single-Container Engine + War Room
```bash
docker build -f Dockerfile.standalone -t aegis-os/autonomous-engine:4.0.0 .
docker run -d \
  -p 9000:9000 -p 3001:3001 \
  -e AEGIS_ENV=production \
  -e AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
  -e AEGIS_ADMIN_API_KEY="$AEGIS_ADMIN_API_KEY" \
  -e AEGIS_HONEYPOT_API_KEY="$AEGIS_HONEYPOT_API_KEY" \
  -e CORS_ORIGINS="http://localhost:3001" \
  aegis-os/autonomous-engine:4.0.0
```

---

## 3. Kubernetes Deployment (Helm Chart or Hardened Kustomize)

### Option A: Official Helm Chart (`deploy/helm/aegis-os/`)

Supports both standalone PVC mode and stateless Redis + Pooled PostgreSQL HA mode, with `readOnlyRootFilesystem`, `PodDisruptionBudget`, `NetworkPolicy`, `HPA`, `Ingress`, RBAC, and Prometheus `ServiceMonitor`:

```bash
# Standalone with persistent volumes for /app/data and /app/models
helm upgrade --install aegis deploy/helm/aegis-os \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials

# Stateless Multi-Replica HA Mode (PostgreSQL + Redis + HPA + ServiceMonitor)
helm upgrade --install aegis deploy/helm/aegis-os \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials \
  --set storage.databaseUrl="postgresql://aegis:PASS@postgres:5432/aegis" \
  --set redis.url="redis://redis:6379/0" \
  --set engine.hpa.enabled=true \
  --set serviceMonitor.enabled=true
```

### Option B: Hardened Kustomize Manifests (`deploy/kubernetes/`)

Includes PVCs (`pvc.yaml`), `PodDisruptionBudget` (`pdb.yaml`), `NetworkPolicy` isolating Honeypot `:5000` and Gateway Control `:8081` (`networkpolicy.yaml`), `HPA` (`hpa.yaml`), and least-privilege RBAC (`rbac.yaml`):

```bash
kubectl apply -f deploy/kubernetes/namespace.yaml
kubectl create secret generic aegis-credentials \
  --namespace aegis-system \
  --from-literal=AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
  --from-literal=AEGIS_ADMIN_API_KEY="$AEGIS_ADMIN_API_KEY" \
  --from-literal=AEGIS_HONEYPOT_API_KEY="$AEGIS_HONEYPOT_API_KEY" \
  --from-literal=AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
  --from-literal=AEGIS_JWT_SECRET="$AEGIS_JWT_SECRET"

kubectl apply -k deploy/kubernetes/
```

Label protected workload Pods with `aegis.os/protected: "true"` so the default `NetworkPolicy` permits silent attacker rerouting into the isolated Shadow Honeypot.

---

## 4. Threat-Intelligence Feeds, Observability & Alerting

- **Open Threat-Intelligence CIDR/IP Feeds**: Set `AEGIS_THREAT_FEEDS` to a comma-separated list of local file paths or HTTP(S) plain-text feeds (e.g., FireHOL Level 1, Spamhaus DROP/EDROP, CrowdSec lists) and `AEGIS_THREAT_FEED_REFRESH_SEC=3600`. Feeds refresh atomically in the background and fail open on network errors.
- **Per-Service Enforcement Mode**: Set `AEGIS_DEFAULT_RULE_ACTION=honeypot` (default active deception) or `AEGIS_DEFAULT_RULE_ACTION=block` (strict per-request `403 Forbidden`, also used for external WAF benchmarking via `python benchmarks/run_gotestwaf.py`).
- **Prometheus Scraping**: Engine exposes `/metrics` on `:9000` (including `aegis_threat_feed_blocks_total` and optional Helm `ServiceMonitor`); SDKs expose `/_aegis/metrics`.
- **OpenTelemetry**: Set `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318/v1/traces`.
- **Alert Routing**: Set any combination of `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `PAGERDUTY_ROUTING_KEY`, or `ALERT_WEBHOOK_URL` + `ALERT_WEBHOOK_SECRET` (HMAC-SHA256 signed via `X-Aegis-Signature-256`).
