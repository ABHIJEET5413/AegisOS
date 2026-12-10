# AegisOS Production Deployment Guide

## 1. Prerequisites & Secret Generation

AegisOS enforces **fail-closed authentication** in production mode (`AEGIS_ENV=production`). Generate unique 32-byte random keys for every control-plane scope before deploying:

```bash
cp .env.example .env
# Generate strong random keys:
openssl rand -hex 32  # AEGIS_SDK_API_KEY
openssl rand -hex 32  # AEGIS_ADMIN_API_KEY
openssl rand -hex 32  # AEGIS_HONEYPOT_API_KEY
openssl rand -hex 32  # AEGIS_GATEWAY_CONTROL_TOKEN
openssl rand -hex 32  # AEGIS_JWT_SECRET
```

Set `CORS_ORIGINS` to your exact War Room UI origin(s) (e.g., `https://warroom.yourcompany.com`).

---

## 2. Docker Compose Deployment

### Core Stack (Embedded SQLite WAL)
Starts the Autonomous Engine (`:9000`), Dynamic Shadow Honeypot (internal `:5000`), Streaming Gateway (`:8080`, internal control `:8081`), and War Room Dashboard (`:3001`):

```bash
docker compose up -d --build
```

### High-Availability Profile (PostgreSQL + Redis)
Enable distributed rate limiting, shared trap synchronization across replicas/Engines, and PostgreSQL persistence:

```bash
# In .env:
#   REDIS_URL=redis://redis:6379/0
#   DATABASE_URL=postgresql://aegis:<strong-password>@postgres:5432/aegisos
docker compose --profile ha up -d --build
```

### Standalone Single-Container Engine + War Room
To run only the Autonomous Engine (`:9000`) and War Room UI (`:3001`) in a single non-root container:

```bash
docker build -f Dockerfile.standalone -t aegis-os/autonomous-engine:2.0.0 .
docker run -d \
  -p 9000:9000 -p 3001:3001 \
  -e AEGIS_ENV=production \
  -e AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
  -e AEGIS_ADMIN_API_KEY="$AEGIS_ADMIN_API_KEY" \
  -e AEGIS_HONEYPOT_API_KEY="$AEGIS_HONEYPOT_API_KEY" \
  -e CORS_ORIGINS="http://localhost:3001" \
  aegis-os/autonomous-engine:2.0.0
```

---

## 3. Kubernetes Deployment

Production Kustomize manifests with least-privilege RBAC (`deployments/scale`, `pods`, `pods/log`, `pods` delete) live in `deploy/kubernetes/`:

```bash
# 1. Create the namespace and production Secret (never commit real secrets!)
kubectl apply -f deploy/kubernetes/namespace.yaml
kubectl create secret generic aegis-credentials \
  --namespace aegis-system \
  --from-literal=AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
  --from-literal=AEGIS_ADMIN_API_KEY="$AEGIS_ADMIN_API_KEY" \
  --from-literal=AEGIS_HONEYPOT_API_KEY="$AEGIS_HONEYPOT_API_KEY" \
  --from-literal=AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
  --from-literal=AEGIS_JWT_SECRET="$AEGIS_JWT_SECRET"

# 2. Deploy Engine, Honeypot, Gateway, and War Room Dashboard
kubectl apply -k deploy/kubernetes/
```

Configure each managed service in `deploy/kubernetes/configmap.yaml` (`aegis.yaml`) with `driver: kubernetes`, `kubernetes_namespace`, `kubernetes_deployment`, and `kubernetes_label_selector`.

---

## 4. Observability & Alerting

- **Prometheus Scraping**: Engine exposes `/metrics` on `:9000` (pre-annotated in Kubernetes manifests); SDKs expose `/_aegis/metrics`.
- **OpenTelemetry**: Set `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318/v1/traces`.
- **Alert Routing**: Set any combination of `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `PAGERDUTY_ROUTING_KEY`, or `ALERT_WEBHOOK_URL` + `ALERT_WEBHOOK_SECRET` (signed with `X-Aegis-Signature-256`).
