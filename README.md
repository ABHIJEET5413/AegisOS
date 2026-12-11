# AegisOS v3.1 — Enterprise Autonomous Cyber-Immune & Self-Healing Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Version-3.1.0-cyan.svg)](CHANGELOG.md)
[![Node SDK](https://img.shields.io/badge/SDK-Node.js%20%2F%20Express%20(CJS%2BESM%2BTS)-339933.svg)](sdk/node)
[![Python SDK](https://img.shields.io/badge/SDK-Python%20(ASGI%20%2B%20WSGI)-3776AB.svg)](sdk/python)
[![Go SDK](https://img.shields.io/badge/SDK-Go%20net%2Fhttp%20(Zero--Dep)-00ADD8.svg)](sdk/go)
[![Helm Chart](https://img.shields.io/badge/Kubernetes-Helm%20Chart%20%2B%20Kustomize-326CE5.svg)](deploy/helm/aegis-os)

**AegisOS** is an open-source, application-agnostic, multi-service **Autonomous Cyber-Immune & Self-Healing Platform** built on a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane. Attach a thin middleware SDK (`aegis-sdk-node`, `aegis-sdk-python` ASGI/WSGI, or `aegis-sdk-go`) to any existing backend in **three lines of code** with **< 0.5 ms fast-path overhead** to enable multi-pass anti-evasion OWASP + lexical grammar + pure 18-feature unsupervised ML threat defense, open threat-intelligence CIDR feeds, dynamic OpenAPI Shadow Honeypot active deception, ReDoS-safe Adaptive Immunity with governance, multi-service auto-scaling, self-healing, safe HTTP caching, distributed rate limiting, and real database health telemetry.

---

## Architecture

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1 · WS · SSE| GW["Multi-Service Streaming Gateway (:8080)<br/>Host/Path Routing Pools · Anti-Spoofing · Keep-Alive"]
    GW --> SVC["Protected Services (1..N)<br/>Node / FastAPI / Flask / Django / Go (<0.5ms SDK)"]
    SVC <-->|Optional DB Health Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Dynamic OpenAPI Shadow Honeypot (:5000)<br/>Schema-Driven Watermarked Canaries"]

    SVC -->|Authenticated HTTPS/WS<br/>AEGIS_SDK_API_KEY| ENG["AegisOS Autonomous Engine (:9000)<br/>Canonicalizer · Tokenizer · 26 OWASP Rules · 18-Feature Pure ML · Threat Feeds"]
    HP -->|Authenticated Forensics<br/>AEGIS_HONEYPOT_API_KEY| ENG
    ENG <-->|SQLite WAL or Pooled PostgreSQL| DB[("Knowledge Store")]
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
| **Deep Anti-Evasion, Header Inspection & Threat Feeds** | Single-pass `PreparedRequest` canonicalizer (triple URL decode, HTML entities, `\uXXXX`/`\xXX`, NFKC, null bytes, `/*!50000UNION*/`, `UN/**/ION`, Log4j `${lower:...}`), O(n) `libinjection`-style SQLi & XSS tokenizer, **26 ReDoS-verified OWASP rules**, non-auth header/`User-Agent` inspection, plus open CIDR/IP threat-intel feeds (`AEGIS_THREAT_FEEDS`, FireHOL/Spamhaus/CrowdSec). |
| **18-Feature Pure Unsupervised ML (Compiled)** | App-agnostic per-service `IsolationForest` trained strictly on **18 signature-free statistical, structural, encoding, and behavioral features** (zero regex/tokenizer leakage), executed via bit-exact compiled tree traversal (`0.097 ms/event`) with optional `onnxruntime` acceleration and short-TTL burst verdict caching. |
| **Configurable 64–128 KB Streaming Inspection** | Parity across Node, Python (ASGI & WSGI), and Go (`wss://` TLS + `http.Flusher`/`http.Hijacker`) SDKs: inspectable text/JSON/XML/form/multipart payloads are peeked up to `maxInspectBytes` (default 64 KB, configurable up to **128 KB**) while 1.5 MB+ uploads stream SHA-256 byte-for-byte intact. |
| **Dynamic OpenAPI Shadow Honeypot** | API-agnostic schema-driven canary synthesizer accepting any OpenAPI 3.x spec or passively learned response shapes; tolerates malformed/truncated payloads, issues watermarked fake JWTs/emails/API keys, and detects canary exfiltration. |
| **Multi-Service Gateway & Pooled Postgres** | Per-service `host_match` & longest `path_prefix` routing pools with pool-isolated idempotent retries; `psycopg_pool.ConnectionPool` for parallel off-loop PostgreSQL execution and automatic DB reconnect recovery. |
| **Hardened K8s, Helm & CLI** | Official Helm chart (`deploy/helm/aegis-os/`) + Kustomize manifests with PVCs, `readOnlyRootFilesystem`, `PodDisruptionBudget`, `NetworkPolicy` isolation, `HPA`, `ServiceMonitor`, plus installable `aegis` CLI (`aegis init`, `aegis doctor`, `aegis benchmark`). |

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

### Python — FastAPI / Starlette (ASGI) & Flask / Django (WSGI)
```python
import os

# FastAPI / Starlette (ASGI)
from aegis_sdk import AegisMiddleware
app.add_middleware(AegisMiddleware, engine_url="http://engine:9000", api_key=os.environ["AEGIS_SDK_API_KEY"], service_name="orders-api")

# Flask / Django (WSGI)
from aegis_sdk import AegisWSGIMiddleware
app.wsgi_app = AegisWSGIMiddleware(app.wsgi_app, engine_url="http://engine:9000", api_key=os.environ["AEGIS_SDK_API_KEY"], service_name="flask-api")
```

### Go Standard `net/http` (`sdk/go` — Zero External Dependencies)
```go
mw, _ := aegis.New(aegis.Config{EngineURL: os.Getenv("AEGIS_ENGINE_URL"), APIKey: os.Getenv("AEGIS_SDK_API_KEY"), ServiceName: "payments-go"})
defer mw.Close()
http.ListenAndServe(":8080", mw.Handler(mux))
```

See [docs/SDK_INTEGRATION.md](docs/SDK_INTEGRATION.md) for proxy CIDR trust, Redis state, DB health hooks, and OpenAPI honeypot registration.

---

## Quickstart Deployment

### 1. Initialize Credentials & Verify Cluster Config (`aegis` CLI)
```bash
pip install -e .
aegis init --service billing-api --driver docker --port 8000
aegis doctor --config aegis.yaml --env-file .env
```

### 2. Docker Compose (Core or High-Availability)
```bash
# Core stack (Engine :9000, Shadow Honeypot, Multi-Service Gateway :8080, War Room :3001)
docker compose up -d --build

# HA stack with Redis + Pooled PostgreSQL
docker compose --profile ha up -d --build
```

### 3. Kubernetes (Helm Chart or Hardened Kustomize)
```bash
helm upgrade --install aegis deploy/helm/aegis-os \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for HA HPA, PVC sizing, NetworkPolicies, and Prometheus `ServiceMonitor` setup.

---

## Empirical Benchmarks (Measured Live on v3.1)

Full 4-layer honest breakdown, per-category OWASP evasion tables, and the **unmodified `wallarm/gotestwaf` v0.5.8 scorecard** live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Measured Result |
|---|---|
| **Node.js SDK Fast-Path Overhead** (300 warm reqs) | **+0.318 ms** mean / **+0.241 ms** p50 (1.5 MB upload SHA-256: PASS in 68.4 ms) |
| **Python ASGI SDK Fast-Path Overhead** (300 warm reqs) | **+0.0 ms** mean (1.5 MB upload SHA-256: PASS in 80.99 ms) |
| **Go `net/http` SDK Fast-Path** (`golang:1.22` `-bench=.`) | **0.129 ms/op** (`129,046 ns/op`, `1,606 B/op`, `28 allocs/op`) |
| **Concurrent Uncached `/api/v1/inspect`** (200 distinct reqs) | **614.8 req/sec** — p50: **15.22 ms**, p95: **51.34 ms** (strictly < 200 ms SDK timeout; burst cache: **736 req/sec**, p95: **40.33 ms**) |
| **Vectorized Telemetry Ingestion** (60 × 40 = 2,400 events) | **5,908.1 events/sec** (concurrent `/health` p95: **9.6 ms**) |
| **4-Layer Detection — OWASP Rules Only** (790 held-out reqs) | **93.67% Acc** · **85.29% Recall** · **0.0% FPR** |
| **4-Layer Detection — O(n) SQLi/XSS Tokenizer Only** | **74.68% Acc** · **41.18% Recall** · **0.0% FPR** |
| **4-Layer Detection — Pure 18-Feature ML Only (zero signatures)** | **74.56% Acc** · **41.18% Recall** · **99.29% Prec** · **0.22% FPR** |
| **4-Layer Detection — Full Hybrid (Rules + Tokenizer + Pure ML)** | **97.34% Acc** · **94.12% Recall** · **99.69% Prec** · **0.22% FPR** |
| **External `wallarm/gotestwaf` v0.5.8 (822 live probes)** | **97.87% True-Negative Passed** · **64.07% AppSec Avg** · **100% on 8–64 KB Padded SQLi/XSS** · 0 failed sockets (full unmodified table in `docs/BENCHMARKS.md`) |

---

## Repository Layout

```text
AegisOS/
├── sdk/
│   ├── node/               # aegis-sdk-node v3.1 (CJS + ESM + TypeScript + DB hooks + 128 KB window + tests)
│   ├── python/             # aegis-sdk-python v3.1 (Pure ASGI + PEP 3333 WSGI + py.typed + DB hooks + tests)
│   └── go/                 # aegis-sdk-go v3.1 (Zero-dependency Go net/http + wss:// TLS + Flusher/Hijacker + race tests)
├── engine/                 # Autonomous MAPE-K Engine (FastAPI + Compiled Pure ML + optional ONNX + Prometheus + OTel)
│   ├── security/           # Constant-time scoped API keys & HS256 JWT auth
│   ├── monitor/            # Multi-service route-normalized, memory-bounded telemetry collector
│   ├── analyzer/           # Single-pass canonicalizer, SQLi/XSS tokenizer, 26 ReDoS-safe OWASP rules, 18-feature Pure ML, Threat Feeds, Adaptive Immunity
│   ├── planner/            # Non-blocking 4-pillar multi-service MAPE-K coordinator
│   ├── executor/drivers/   # Docker, Kubernetes, HMAC Webhook, and Passive orchestrator drivers
│   ├── knowledge/          # Unified SQLite WAL & psycopg_pool PostgreSQL store with retention pruning
│   ├── state/              # Optional Redis distributed rate-limits, traps, and HA Pub/Sub
│   ├── notifier/           # Slack, Discord, PagerDuty, and signed webhook alert dispatcher
│   └── observability/      # Prometheus metrics, JSON correlation logging, OTLP exporter
├── gateway/                # Multi-service host/path streaming HTTP/1.1 & WebSocket reverse proxy (:8080 / :8081)
├── honeypot/               # Generic dynamic OpenAPI 3.x Shadow Honeypot + canary exfiltration detector
├── dashboard/              # Authenticated multi-service React + TypeScript + WebSocket War Room (:3001)
├── cli/                    # Installable `aegis` CLI (`aegis init`, `aegis doctor`, `aegis benchmark`)
├── deploy/
│   ├── helm/aegis-os/      # Production Helm chart (PVC, HA HPA, PDB, NetworkPolicy, Ingress, ServiceMonitor)
│   └── kubernetes/         # Hardened Kustomize manifests, PVCs, PDBs, NetworkPolicies & least-privilege RBAC
├── .github/workflows/      # Multi-language CI matrix, zero-stub gate, Helm lint & tagged release automation
├── tests/                  # Full-stack end-to-end security & streaming regression tests
├── benchmarks/             # Empirical SDK latency, Engine concurrency & 19-category adversarial evasion benchmarks
├── docs/                   # ARCHITECTURE.md, SDK_INTEGRATION.md, DEPLOYMENT.md, SECURITY.md, BENCHMARKS.md
├── SECURITY.md             # Vulnerability disclosure policy & security architecture
├── CONTRIBUTING.md         # Engineering standards & verification checklist
├── CHANGELOG.md            # Release history
└── LICENSE                 # MIT License
```

---

## Documentation

- [Architecture & MAPE-K Design](docs/ARCHITECTURE.md)
- [SDK Integration Guide (Node, Python ASGI/WSGI, Go)](docs/SDK_INTEGRATION.md)
- [Deployment Guide (CLI, Docker Compose, HA, Kubernetes & Helm)](docs/DEPLOYMENT.md)
- [Security Policy](SECURITY.md) & [Threat Model](docs/SECURITY.md)
- [Empirical Benchmark Report](docs/BENCHMARKS.md)
- [Contributing](CONTRIBUTING.md) & [Changelog](CHANGELOG.md)

## License

Released under the [MIT License](LICENSE).
