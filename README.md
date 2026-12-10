# AegisOS — Production Autonomous Cyber-Immune & Self-Healing Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Node SDK](https://img.shields.io/badge/SDK-Node.js%20%2F%20Express%20(CJS%2BESM%2BTS)-339933.svg)](sdk/node)
[![Python SDK](https://img.shields.io/badge/SDK-Python%20%2F%20FastAPI%20(ASGI)-3776AB.svg)](sdk/python)
[![Architecture](https://img.shields.io/badge/Architecture-MAPE--K%20Multi--Service-06b6d4.svg)](docs/ARCHITECTURE.md)

**AegisOS** is an open-source, application-agnostic, multi-service **Autonomous Cyber-Immune & Self-Healing Platform** built on a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane. Attach a thin middleware SDK (`aegis-sdk-node` or `aegis-sdk-python`) to any existing backend in **three lines of code** with **< 0.3 ms fast-path overhead** to enable autonomous OWASP & ML threat defense, dynamic OpenAPI Shadow Honeypot active deception, ReDoS-safe Adaptive Immunity with rule governance, auto-scaling, self-healing, safe HTTP caching, distributed rate limiting, and real database health telemetry.

---

## Architecture

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1 · WS · SSE| GW["Streaming Edge Gateway (:8080)<br/>Anti-Spoofing IP Resolution · Keep-Alive Pool"]
    GW --> SVC["Your Backend Services (1..N)<br/>Express / FastAPI + Thin Aegis SDK (<0.3ms)"]
    SVC <-->|Optional DB Health Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Dynamic OpenAPI Shadow Honeypot (:5000)<br/>Schema-Driven Watermarked Canaries"]

    SVC -->|Authenticated HTTPS/WS<br/>AEGIS_SDK_API_KEY| ENG["AegisOS Autonomous Engine (:9000)<br/>Monitor · Analyzer · Planner · Executor"]
    HP -->|Authenticated Forensics<br/>AEGIS_HONEYPOT_API_KEY| ENG
    ENG <-->|SQLite WAL or PostgreSQL| DB[("Knowledge Store")]
    ENG <-->|Optional Redis HA & Pub/Sub| Redis[("Redis")]
    ENG -->|Docker · Kubernetes · HMAC Webhook · Passive| Infra["Orchestrator Drivers"]
    ENG -->|Authenticated Control API<br/>AEGIS_GATEWAY_CONTROL_TOKEN| GW
    ENG -->|Slack · Discord · PagerDuty · Webhook| Alerts["Alert Dispatcher"]
    ENG -->|Prometheus /metrics · OTLP| Obs["Observability"]
    ENG <-->|Admin JWT + WS /ws/dashboard| UI["War Room Control Center (:3001)"]
```

---

## Key Capabilities

| Domain | Production Engineering Highlights |
|---|---|
| **Control-Plane Security** | Scoped constant-time API keys (`AEGIS_SDK_API_KEY`, `AEGIS_ADMIN_API_KEY` + HS256 JWT, `AEGIS_HONEYPOT_API_KEY`, `AEGIS_GATEWAY_CONTROL_TOKEN`), strict `CORS_ORIGINS` allowlist, fail-closed startup in `AEGIS_ENV=production`. |
| **Anti-IP-Spoofing** | Secure `trustProxy=false` default; right-to-left CIDR `X-Forwarded-For` resolution for explicit `trustedProxies`; edge stripping of untrusted `X-Aegis-Client-Ip`. |
| **Hybrid Detection & Per-Service ML** | Linear-time OWASP heuristics (SQLi, XSS, LFI, CmdI, SSRF, NoSQLi, SSTI) + vectorized off-loop per-service `IsolationForest` trained automatically from each service's real baseline traffic (`learning` → `shadow`/`active`). |
| **Dynamic OpenAPI Shadow Honeypot** | API-agnostic schema-driven canary synthesizer accepting any OpenAPI 3.x spec or passively learned response shapes; generates watermarked fake JWTs/emails/API keys and detects canary token exfiltration. |
| **ReDoS-Safe Adaptive Immunity** | Static + empirical ReDoS rejection, literal-hint O(n) pre-screening, 0% FP regression against each service's live normal traffic + benign edge cases (`O'Brien`, GraphQL, nested JSON, JWTs), and configurable `auto_deploy` / `shadow` / `approval_required` governance. |
| **Safe HTTP Caching & Streaming Bodies** | Never caches `Authorization`, `Cookie`, `Cache-Control: private/no-store`, `Set-Cookie`, or `Vary: *`; honors `Vary` & byte-accurate LRU budgets. Streams >1.5 MB uploads cleanly with bounded inspection windows (zero truncation). |
| **Multi-Service Orchestration** | Pluggable drivers (`DockerDriver`, `KubernetesDriver`, HMAC-signed `WebhookDriver`, `PassiveDriver`), cooldown-guarded auto-scaling, crash log capture, and MTTR tracking. |
| **HA State, Observability & DB Health** | SQLite WAL or PostgreSQL (`DATABASE_URL`) with automated retention pruning; optional Redis (`REDIS_URL`) distributed rate limits & HA Pub/Sub; Prometheus `/metrics`, JSON correlation logs, OTLP tracing, Slack/Discord/PagerDuty alerts, and SDK DB instrumentation hooks (`pg`, `mysql2`, `better-sqlite3`, `sqlalchemy`, `asyncpg`). |

---

## 3-Line SDK Integration

### Node.js / Express (`aegis-sdk-node` — CJS, ESM & TypeScript)

```javascript
const express = require('express');
const { aegisAutopilot } = require('aegis-sdk-node');

const app = express();
app.use(aegisAutopilot({
  engineUrl: process.env.AEGIS_ENGINE_URL || 'http://engine:9000',
  apiKey: process.env.AEGIS_SDK_API_KEY,
  serviceName: 'billing-api',
}));
```

### Python / FastAPI / Starlette (`aegis-sdk-python` — Pure ASGI)

```python
import os
from fastapi import FastAPI
from aegis_sdk import AegisMiddleware

app = FastAPI()
app.add_middleware(
    AegisMiddleware,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="orders-api",
)
```

See [docs/SDK_INTEGRATION.md](docs/SDK_INTEGRATION.md) for reverse-proxy CIDR trust configuration, Redis distributed rate limiting, OpenAPI spec registration, and database health instrumentation (`instrumentDb` / `instrument_sqlalchemy` / `instrument_asyncpg`).

---

## Quickstart Deployment

### Docker Compose (Core or High-Availability)

```bash
cp .env.example .env
# Populate strong random secrets in .env (e.g., `openssl rand -hex 32`)

# Start Engine (:9000), Shadow Honeypot (internal), Streaming Gateway (:8080), and War Room (:3001):
docker compose up -d --build

# Or start with optional Redis + PostgreSQL HA cluster profile:
docker compose --profile ha up -d --build
```

### Standalone Single-Container Engine + War Room

```bash
docker build -f Dockerfile.standalone -t aegis-os/autonomous-engine:2.0.0 .
docker run -d -p 9000:9000 -p 3001:3001 \
  -e AEGIS_ENV=production \
  -e AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
  -e AEGIS_ADMIN_API_KEY="$AEGIS_ADMIN_API_KEY" \
  -e AEGIS_HONEYPOT_API_KEY="$AEGIS_HONEYPOT_API_KEY" \
  -e CORS_ORIGINS="http://localhost:3001" \
  aegis-os/autonomous-engine:2.0.0
```

### Kubernetes (Kustomize + Least-Privilege RBAC)

```bash
kubectl apply -f deploy/kubernetes/namespace.yaml
# Create the `aegis-credentials` Secret (see docs/DEPLOYMENT.md), then apply:
kubectl apply -k deploy/kubernetes/
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [aegis.example.yaml](aegis.example.yaml) for full configuration reference.

---

## Empirical Benchmarks (Measured Live)

Full methodology and security regression verification live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Measured Result |
|---|---|
| **Node.js SDK Fast-Path Overhead** (300 reqs) | **+0.261 ms** mean / **+0.262 ms** p95 (`< 5 ms` target) |
| **Python ASGI SDK Fast-Path Overhead** (300 reqs) | **+0.144 ms** mean / **+0.118 ms** p50 (`< 5 ms` target) |
| **Non-Blocking Engine Telemetry Ingestion** (60 × 40 batches) | **2,160.1 events/sec** (concurrent `/health` p50: **30.75 ms**) |
| **Vectorized `IsolationForest` Inference** (480 events) | **33.35 ms total** (**0.0695 ms / event**) |
| **OWASP + Benign Edge-Case Detection (Hybrid)** | **99.79% Accuracy**, **100.0% Recall**, **99.45% Precision**, **0.33% FPR** |

---

## Repository Layout

```text
AegisOS/
├── sdk/
│   ├── node/               # aegis-sdk-node (CJS + ESM + TypeScript + DB hooks + tests)
│   └── python/             # aegis-sdk-python (PyPI pure ASGI + py.typed + DB hooks + tests)
├── engine/                 # Autonomous MAPE-K Engine (FastAPI + scikit-learn + Prometheus + OTel)
│   ├── security/           # Constant-time scoped API keys & HS256 JWT auth
│   ├── monitor/            # Multi-service route-normalized, memory-bounded telemetry collector
│   ├── analyzer/           # ReDoS-safe OWASP rules, vectorized per-service ML, Adaptive Immunity
│   ├── planner/            # Non-blocking 4-pillar multi-service MAPE-K coordinator
│   ├── executor/drivers/   # Docker, Kubernetes, HMAC Webhook, and Passive orchestrator drivers
│   ├── knowledge/          # Unified SQLite WAL / PostgreSQL store with retention pruning
│   ├── state/              # Optional Redis distributed rate-limits, traps, and HA Pub/Sub
│   ├── notifier/           # Slack, Discord, PagerDuty, and signed webhook alert dispatcher
│   └── observability/      # Prometheus metrics, JSON correlation logging, OTLP exporter
├── gateway/                # True streaming HTTP/1.1 & WebSocket reverse proxy (:8080 / :8081)
├── honeypot/               # Generic dynamic OpenAPI 3.x Shadow Honeypot + canary exfiltration detector
├── dashboard/              # Authenticated multi-service React + TypeScript + WebSocket War Room (:3001)
├── deploy/kubernetes/      # Production Kubernetes Kustomize manifests & RBAC
├── tests/                  # Full-stack end-to-end security & streaming regression tests
├── benchmarks/             # Empirical SDK latency, Engine concurrency & OWASP accuracy benchmark suite
├── docs/                   # ARCHITECTURE.md, SDK_INTEGRATION.md, DEPLOYMENT.md, SECURITY.md, BENCHMARKS.md
├── aegis.example.yaml      # Declarative multi-service production configuration template
├── docker-compose.yml      # Production Docker Compose (core + Redis/PostgreSQL HA profiles)
├── Dockerfile.standalone   # Single-container Engine (:9000) + War Room (:3001) build
└── LICENSE                 # MIT License
```

---

## Running Tests & Benchmarks

```bash
# Node.js SDK, Streaming Gateway, and Dynamic Honeypot test suites
(cd sdk/node && npm test)
(cd gateway && npm test)
(cd honeypot && npm test)

# Python SDK, Engine, and Full-Stack End-to-End Security Regression suites
pytest sdk/python/tests engine/tests tests -v

# War Room TypeScript check & production bundle build
(cd dashboard && npm run build)

# Empirical latency, concurrency, and OWASP + benign edge-case benchmarks
python benchmarks/run_benchmarks.py
```

---

## Documentation

- [Architecture & MAPE-K Design](docs/ARCHITECTURE.md)
- [SDK Integration Guide](docs/SDK_INTEGRATION.md)
- [Deployment Guide (Docker, HA & Kubernetes)](docs/DEPLOYMENT.md)
- [Security Hardening & Threat Model](docs/SECURITY.md)
- [Empirical Benchmark Report](docs/BENCHMARKS.md)

## License

Released under the [MIT License](LICENSE).
