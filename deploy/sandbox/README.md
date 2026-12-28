# AegisOS Public Live Sandbox Deployment

This stack launches a public-safe, read-only **AegisOS v5.0** sandbox powered by:
- **Go Edge Gateway (`gateway-go`)** in Zero-Code Edge Protection mode (`GATEWAY_INLINE_PROTECT=true`) fronting a stateless HTTP echo service (`:8080`)
- **Autonomous Engine (`:9000`)** running with `AEGIS_READONLY_DEMO=true`
- **Stateful Shadow Honeypot (`:5000`)** isolating trapped probes
- **War Room Dashboard (`:3001`)** with one-click **Enter Public Read-Only Sandbox** login and safe interactive probe triggers

## Security Guarantees in Read-Only Sandbox Mode

When `AEGIS_READONLY_DEMO=true` is set on the Engine:
1. Public visitors can request a scoped read-only JWT (`POST /api/v1/auth/sandbox-token`) to inspect the live War Room dashboard and WebSocket telemetry feed.
2. All destructive administrative endpoints (`POST/DELETE /api/v1/rules`, `PUT /api/v1/services/*`, `POST /api/v1/clients/*/release`, `POST /api/v1/schemas/*`, `POST /api/v1/incidents/*/postmortem`) return `403 Forbidden`.
3. Visitors can safely send benign and malicious test probes either directly against the Go Edge Gateway (`http://localhost:8080`) or through the War Room's built-in `POST /api/v1/sandbox/probe` buttons.

## Quick Start

```bash
docker compose -f deploy/sandbox/docker-compose.sandbox.yml up -d --build
```

Then open:
- **War Room Dashboard:** `http://localhost:3001` (click **Enter Public Read-Only Sandbox**)
- **Protected Sandbox API:** `http://localhost:8080/api/items`

Try sending a benign request vs an attack payload to see live classification:

```bash
# Benign request -> 200 OK (NORMAL)
curl "http://localhost:8080/api/items?q=hello"

# SQLi probe -> silently trapped or blocked
curl "http://localhost:8080/api/items?q=' OR 1=1--"
```
