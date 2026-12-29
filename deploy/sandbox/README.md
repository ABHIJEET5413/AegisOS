# AegisOS v6.0 Public Live Sandbox Deployment

Launch a public-safe, read-only **AegisOS v6.0** sandbox in 60 seconds using **Docker Compose**, **Fly.io (`fly.toml`)**, or **Render (`render.yaml`)**.

The full Compose sandbox pairs:
- **Go Edge Gateway (`gateway-go`)** in Zero-Code Edge Protection mode (`GATEWAY_INLINE_PROTECT=true`) with embedded **Coraza WAF v3 + OWASP CRS v4 (PL1)** fronting a stateless HTTP echo service (`:8080`)
- **Autonomous Engine (`:9000`)** running with `AEGIS_READONLY_DEMO=true`
- **Stateful Shadow Honeypot (`:5000`)** isolating trapped probes with multi-turn decoy persistence
- **War Room Dashboard (`:3001`)** with one-click **Enter Public Read-Only Sandbox** login and safe interactive probe triggers

## Security Guarantees in Read-Only Sandbox Mode

When `AEGIS_READONLY_DEMO=true` is set on the Engine:
1. Public visitors can request a scoped read-only JWT (`POST /api/v1/auth/sandbox-token`) to inspect the live War Room dashboard and WebSocket telemetry feed.
2. All destructive administrative endpoints (`POST/DELETE /api/v1/rules`, `PUT /api/v1/services/*`, `POST /api/v1/clients/*/release`, `POST /api/v1/schemas/*`, `POST /api/v1/incidents/*/postmortem`) return `403 Forbidden`.
3. Visitors can safely send benign and malicious test probes either directly against the Go Edge Gateway (`http://localhost:8080`) or through the War Room's built-in `POST /api/v1/sandbox/probe` buttons.

---

## Option 1 — Local / Self-Hosted Docker Compose (Full Stack + Coraza CRS v4)

```bash
docker compose -f deploy/sandbox/docker-compose.sandbox.yml up -d --build
```

Then open:
- **War Room Dashboard:** `http://localhost:3001` (click **Enter Public Read-Only Sandbox**)
- **Protected Sandbox API:** `http://localhost:8080/api/items`

Try sending a benign request vs an attack payload:

```bash
# Benign request -> 200 OK (NORMAL)
curl "http://localhost:8080/api/items?q=hello"

# SQLi probe -> caught in-process by embedded Coraza CRS v4 / AegisOS Engine
curl "http://localhost:8080/api/items?q=' OR 1=1--"
```

---

## Option 2 — 1-Command Fly.io Cloud Deploy (`deploy/sandbox/fly.toml`)

Deploys the single-container `Dockerfile.standalone` (Engine `:9000` + War Room Dashboard `:3001`) with `AEGIS_READONLY_DEMO=true`, automatic HTTPS, and scale-to-zero idle billing:

```bash
# 1. Initialize Fly app from repository root (pick your unique app name if taken)
fly launch --config deploy/sandbox/fly.toml --no-deploy

# 2. Set cryptographically strong fail-closed credentials
fly secrets set \
  AEGIS_SDK_API_KEY="$(openssl rand -hex 24)" \
  AEGIS_ADMIN_API_KEY="$(openssl rand -hex 24)" \
  AEGIS_HONEYPOT_API_KEY="$(openssl rand -hex 24)" \
  AEGIS_JWT_SECRET="$(openssl rand -hex 32)"

# 3. Build & deploy live
fly deploy --config deploy/sandbox/fly.toml
```

---

## Option 3 — 1-Click Render Blueprint (`deploy/sandbox/render.yaml`)

1. Sign in to [Render](https://render.com) → **New +** → **Blueprint**.
2. Connect your fork (or `ABHIJEET5413/AegisOS`) and select `deploy/sandbox/render.yaml`.
3. Render automatically generates all four scoped credentials (`generateValue: true`), builds `Dockerfile.standalone`, probes `/health`, and exposes the read-only War Room sandbox over HTTPS.
