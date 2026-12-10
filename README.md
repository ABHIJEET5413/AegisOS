# AegisOS v3.0 — Enterprise Autonomous Cyber-Immune & Self-Healing Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Version-3.0.0%20Enterprise%20RC-cyan.svg)](CHANGELOG.md)
[![Node SDK](https://img.shields.io/badge/SDK-Node.js%20%2F%20Express%20(CJS%2BESM%2BTS)-339933.svg)](sdk/node)
[![Python SDK](https://img.shields.io/badge/SDK-Python%20(ASGI%20%2B%20WSGI)-3776AB.svg)](sdk/python)
[![Go SDK](https://img.shields.io/badge/SDK-Go%20net%2Fhttp%20(Zero--Dep)-00ADD8.svg)](sdk/go)
[![Helm Chart](https://img.shields.io/badge/Kubernetes-Helm%20Chart%20%2B%20Kustomize-326CE5.svg)](deploy/helm/aegis-os)

**AegisOS** is an open-source, application-agnostic, multi-service **Autonomous Cyber-Immune & Self-Healing Platform** built on a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane. Attach a thin middleware SDK (`aegis-sdk-node`, `aegis-sdk-python` ASGI/WSGI, or `aegis-sdk-go`) to any existing backend in **three lines of code** with **< 0.1 ms fast-path overhead** to enable multi-pass anti-evasion OWASP + lexical grammar + 22-feature ML threat defense, dynamic OpenAPI Shadow Honeypot active deception, ReDoS-safe Adaptive Immunity with governance, multi-service auto-scaling, self-healing, safe HTTP caching, distributed rate limiting, and real database health telemetry.

---

## Architecture

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1 · WS · SSE| GW["Multi-Service Streaming Gateway (:8080)<br/>Host/Path Routing Pools · Anti-Spoofing · Keep-Alive"]
    GW --> SVC["Protected Services (1..N)<br/>Node / FastAPI / Flask / Django / Go (<0.1ms SDK)"]
    SVC <-->|Optional DB Health Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Dynamic OpenAPI Shadow Honeypot (:5000)<br/>Schema-Driven Watermarked Canaries"]

    SVC -->|Authenticated HTTPS/WS<br/>AEGIS_SDK_API_KEY| ENG["AegisOS Autonomous Engine (:9000)<br/>Canonicalizer · Tokenizer · 26 OWASP Rules · 22-Feature ML"]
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
| **Deep Anti-Evasion & Lexical Grammar** | Multi-pass canonicalizer (triple URL decode, HTML entities, `\uXXXX`/`\xXX`, NFKC, null bytes, `/*!50000UNION*/`, `UN/**/ION`, Log4j `${lower:...}`), O(n) `libinjection`-style SQLi & XSS tokenizer, and **26 ReDoS-verified OWASP rules** (SQLi, XSS, XXE, Prototype Pollution, CRLF, IPv6/decimal/hex SSRF, Log4Shell, Spring4Shell, Deserialization, SSTI, NoSQLi, LFI/RFI, CmdI `$IFS`). |
| **22-Feature Per-Service ML + ONNX** | App-agnostic per-service `IsolationForest` trained automatically from each service's real normal traffic (`learning` → `shadow`/`active`), incorporating tokenizer scores, encoding depth, obfuscation delta, character transition entropy, per-route payload z-scores, and optional `onnxruntime` acceleration. |
| **Closed >64 KB Body-Padding Bypass** | Parity across Node, Python (ASGI & WSGI), and Go SDKs: inspectable text/JSON/XML/form/multipart payloads are always peeked up to `maxInspectBytes` (default 64 KB) even when `Content-Length > 64 KB`, while 1.5 MB+ uploads stream byte-for-byte intact. |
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

## Empirical Benchmarks (Measured Live on v3.0)

Full per-category OWASP evasion & hard benign breakdown lives in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Measured Result |
|---|---|
| **Node.js SDK Fast-Path Overhead** (300 reqs) | **+0.089 ms** mean / **+0.139 ms** p95 (1.5 MB upload SHA-256: PASS in 12.07 ms) |
| **Python ASGI SDK Fast-Path Overhead** (300 reqs) | **< 0.1 ms** mean (1.5 MB upload SHA-256: PASS in 47.88 ms) |
| **Non-Blocking Engine Telemetry Ingestion** (60 × 40 batches) | **1,351.8 events/sec** (concurrent `/health` p50: **22.88 ms**) |
| **OWASP CRS / GoTestWAF Adversarial Matrix — Standalone 22-Feature ML** (790 reqs) | **99.87% Accuracy**, **100.0% Recall**, **99.71% Precision**, **0.22% FPR** |
| **OWASP CRS / GoTestWAF Adversarial Matrix — Hybrid (Rules + Tokenizer + ML)** | **99.87% Accuracy**, **100.0% Recall**, **99.71% Precision**, **0.22% FPR** (0% FP on apostrophes, GraphQL, JWTs, SQL-word prose, Markdown) |

---

## Repository Layout

```text
AegisOS/
├── sdk/
│   ├── node/               # aegis-sdk-node v3.0 (CJS + ESM + TypeScript + DB hooks + tests)
│   ├── python/             # aegis-sdk-python v3.0 (Pure ASGI + PEP 3333 WSGI + py.typed + DB hooks + tests)
│   └── go/                 # aegis-sdk-go v3.0 (Zero-dependency Go net/http middleware + race tests)
├── engine/                 # Autonomous MAPE-K Engine (FastAPI + scikit-learn + optional ONNX + Prometheus + OTel)
│   ├── security/           # Constant-time scoped API keys & HS256 JWT auth
│   ├── monitor/            # Multi-service route-normalized, memory-bounded telemetry collector
│   ├── analyzer/           # Multi-pass canonicalizer, SQLi/XSS tokenizer, 26 ReDoS-safe OWASP rules, 22-feature ML, Adaptive Immunity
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
