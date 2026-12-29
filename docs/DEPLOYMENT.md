# AegisOS v7.0 Production Deployment Guide

## 1. Quick Credential & Config Bootstrap (`aegis` CLI)

AegisOS enforces **fail-closed authentication** in production mode (`AEGIS_ENV=production`). Generate cryptographically strong scoped credentials and validate your config:

```bash
pip install -e .
aegis init --service billing-api --driver docker --port 8000
aegis doctor --config aegis.yaml --env-file .env --check-live
```

---

## 2. Docker Compose Deployment

### Core Stack (Go Edge Gateway + Engine + Stateful Honeypot + War Room)
Starts the Autonomous Engine (`:9000`), Stateful Dynamic Shadow Honeypot (`:5000`), **Go Edge Gateway (`gateway-go`, `:8080` HTTP/1.1 + HTTP/2 `h2c` + TLS, internal control `:8081`)**, and War Room Dashboard (`:3001`):

```bash
docker compose up -d --build
```

To switch to the Node.js streaming gateway instead of `gateway-go`, set `AEGIS_GATEWAY_DOCKERFILE=gateway/Dockerfile`.

### High-Availability Profile (Pooled PostgreSQL 16 + Redis 7)
```bash
# In .env:
#   REDIS_URL=redis://redis:6379/0
#   DATABASE_URL=postgresql://aegis:<strong-password>@postgres:5432/aegisos
#   PG_POOL_MIN=2
#   PG_POOL_MAX=16
docker compose --profile ha up -d --build
```

### Envoy `ext_authz` Profile
```bash
docker compose --profile envoy up -d --build
```
See [deploy/envoy/README.md](../deploy/envoy/README.md) for configuring `envoy.filters.http.ext_authz` with `POST /api/v1/ext_authz`.

### Public Read-Only Live Sandbox (`deploy/sandbox/` — Docker Compose, Fly.io & Render)
Launch an isolated public sandbox with `AEGIS_READONLY_DEMO=true` (disables all destructive admin mutations while allowing visitors to inspect the War Room and trigger safe benign/attack probes):

```bash
# Local / VPS Docker Compose (full Go + Coraza CRS v4 stack)
docker compose -f deploy/sandbox/docker-compose.sandbox.yml up -d --build

# 1-Command Fly.io Deploy (deploy/sandbox/fly.toml)
fly launch --config deploy/sandbox/fly.toml --no-deploy
fly deploy --config deploy/sandbox/fly.toml

# 1-Click Render Blueprint: select deploy/sandbox/render.yaml in Render Dashboard
```

---

## 3. Kubernetes Deployment (Helm Chart v6.0, Proxy-WASM & eBPF Runtime Integration)

### Official Helm Chart (`deploy/helm/aegis-os/`)
Supports `gateway.implementation: go | node` with embedded Coraza CRS v4 (`gateway.crs.*`), opt-in UDP **HTTP/3 QUIC** (`gateway.http3Enabled=true`), `gateway.failMode: open | closed`, optional `envoyExtAuthz.enabled=true`, standalone PVC mode, and stateless Redis + Pooled PostgreSQL HA mode with `readOnlyRootFilesystem`, `PodDisruptionBudget`, `NetworkPolicy`, `HPA`, `Ingress`, RBAC, and Prometheus `ServiceMonitor`:

```bash
# Default Go Edge Gateway (Coraza CRS v4 PL1) + PVC persistence
helm upgrade --install aegis deploy/helm/aegis-os \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials \
  --set gateway.implementation=go \
  --set gateway.crs.enabled=true \
  --set gateway.crs.paranoiaLevel=1

# Stateless HA Mode + HTTP/3 QUIC + Envoy ext_authz + ServiceMonitor
helm upgrade --install aegis deploy/helm/aegis-os \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials \
  --set storage.databaseUrl="postgresql://aegis:PASS@postgres:5432/aegis" \
  --set redis.url="redis://redis:6379/0" \
  --set engine.hpa.enabled=true \
  --set gateway.http3Enabled=true \
  --set envoyExtAuthz.enabled=true \
  --set serviceMonitor.enabled=true
```

### eBPF Runtime Security Alert Bridge (Falco & Cilium Tetragon)
Forward kernel-level shell-spawn and credential-read alerts into AegisOS Pillar 3 (`POST /api/v1/runtime/alerts`, `audit | dry_run | autonomous`):
- **Falco Sidekick**: see [deploy/kubernetes/falco-sidekick-values.yaml](../deploy/kubernetes/falco-sidekick-values.yaml)
- **Cilium Tetragon**: apply [deploy/kubernetes/tetragon-tracingpolicy.yaml](../deploy/kubernetes/tetragon-tracingpolicy.yaml)

---

## 4. Opt-In Intelligence, Threat Feeds & Observability

- **Open Threat-Intelligence Feeds**: Set `AEGIS_THREAT_FEEDS` (FireHOL, Spamhaus DROP/EDROP, CrowdSec, local `.netset`) and optional HMAC-signed peer feeds (`AEGIS_PEER_FEEDS` + `AEGIS_FEDERATED_SECRET`).
- **Opt-In Federated Threat Export** (`AEGIS_FEDERATED_EXPORT_ENABLED=false` default): Enables authenticated `GET /api/v1/threat-intel/export?format=stix|compact` exporting only PII-scrubbed, honeypot-confirmed IPs and SHA-256 payload fingerprints.
- **Opt-In Local/Cloud LLM Post-Mortem Advisor** (`AEGIS_LLM_PROVIDER=none` default): Set `AEGIS_LLM_PROVIDER=ollama` (`AEGIS_OLLAMA_URL`, `AEGIS_OLLAMA_MODEL`) for 100% local zero-paid-API incident post-mortems and ReDoS-gated `pending_review` draft virtual patches, or `AEGIS_LLM_PROVIDER=gemini` with `GEMINI_API_KEY`.
- **Prometheus & OpenTelemetry**: Scrape Engine `/metrics` (`:9000`), Go Edge Gateway `/metrics` (`:8081`), and SDK `/_aegis/metrics`; set `OTEL_EXPORTER_OTLP_ENDPOINT` for OTLP traces and `SLACK_WEBHOOK_URL` / `DISCORD_WEBHOOK_URL` / `PAGERDUTY_ROUTING_KEY` / `ALERT_WEBHOOK_URL` for alerts.
