<p align="center">
  <img src="docs/assets/aegis-banner.svg" alt="AegisOS v5.0 — Open-Source Autonomous Cyber-Immune, RASP & Self-Healing Platform" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-emerald.svg" alt="License: MIT" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-5.0.0-cyan.svg" alt="Version 5.0.0" /></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/GoTestWAF%20Full--Protocol-90.09%25%20(100%25%20TN)-22c55e.svg" alt="GoTestWAF 90.09%" /></a>
  <a href="gateway-go"><img src="https://img.shields.io/badge/Go%20Edge%20Gateway-3,249%20req%2Fs%20(h2c%2FgRPC)-00ADD8.svg" alt="Go Edge Gateway" /></a>
  <a href="sdk/node"><img src="https://img.shields.io/badge/npm-aegis--sdk--node-339933.svg" alt="Node.js SDK" /></a>
  <a href="sdk/python"><img src="https://img.shields.io/badge/PyPI-aegis--sdk--python-3776AB.svg" alt="Python SDK" /></a>
  <a href="sdk/java"><img src="https://img.shields.io/badge/Java%2017-Spring%20Boot%20SDK-ED8B00.svg" alt="Java SDK" /></a>
  <a href="deploy/helm/aegis-os"><img src="https://img.shields.io/badge/Helm-Artifact%20Hub%20Ready-326CE5.svg" alt="Helm Chart" /></a>
  <a href="https://abhijeet5413.github.io/AegisOS/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-0ea5e9.svg" alt="Documentation" /></a>
</p>

**AegisOS v5.0** is an open-source, application-agnostic, multi-service **Autonomous Cyber-Immune WAF, Code-Sink RASP, Stateful OpenAPI Shadow Honeypot & Self-Healing API Gateway** built on a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane. Protect **any** REST, GraphQL, or gRPC backend in **60 seconds** with our high-throughput **Go Edge Gateway (`gateway-go`)** or **Envoy `ext_authz`**, or attach a 3-line native SDK (**Node.js**, **Python ASGI/WSGI**, **Go `net/http`**, or **Java 17 / Spring Boot 3**) with **< 0.35 ms fast-path overhead** — unifying dual-window (`128 KB head + 16 KB tail`) streaming inspection, Positive-Security OpenAPI 3.x validation, BOLA/IDOR guards, native GraphQL/gRPC parsers, ReDoS-safe OWASP rules, an O(n) SQLi/XSS tokenizer, 22-feature pure unsupervised ML, Code-Sink RASP, Stateful Shadow Honeypot deception, eBPF Falco/Tetragon remediation, auto-scaling, and self-healing with **zero mandatory paid APIs**.

---

## Architecture

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1 · HTTP/2 h2c · gRPC · GraphQL · WS| GW["Go Edge Gateway (gateway-go :8080)<br/>Zero-Code Edge Mode · 128KB+16KB Peek · TLS/ACME"]
    Clients -.->|Optional Mesh Mode| Envoy["Envoy Proxy (ext_authz)"]
    GW --> SVC["Protected Services (1..N)<br/>Node · Python ASGI/WSGI · Go · Java/Spring · Any HTTP App"]
    SVC <-->|Code-Sink RASP + DB Health Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Stateful OpenAPI Shadow Honeypot (:5000)<br/>Per-Attacker CRUD Isolation & Canaries"]
    eBPF["eBPF Sensors<br/>Falco · Tetragon"] -->|POST /api/v1/runtime/alerts| ENG

    SVC -->|Authenticated HTTP/WS<br/>AEGIS_SDK_API_KEY| ENG["AegisOS Autonomous Engine (:9000)<br/>OpenAPI · BOLA · GraphQL/gRPC · OWASP Rules · Tokenizer · 22-Feature Pure ML"]
    Envoy -->|POST /api/v1/ext_authz| ENG
    HP -->|Authenticated Forensics<br/>AEGIS_HONEYPOT_API_KEY| ENG
    ENG <-->|SQLite WAL or Pooled PostgreSQL| DB[("Knowledge Store")]
    ENG <-->|Optional Redis HA & Pub/Sub| Redis[("Redis")]
    ENG -->|Docker · Kubernetes · HMAC Webhook · Passive| Infra["Orchestrator Drivers"]
    ENG -->|Authenticated Control API<br/>AEGIS_GATEWAY_CONTROL_TOKEN| GW
    ENG -->|Opt-In Local Ollama / Gemini| LLM["Post-Mortem & Draft Patch Advisor"]
    ENG <-->|Admin JWT + WS /ws/dashboard| UI["War Room Control Center (:3001)"]
```

---

## 60-Second Quickstart

### Option A — High-Performance Go Edge Gateway (Zero Code Changes — REST, GraphQL & gRPC)
```bash
GATEWAY_INLINE_PROTECT=true \
UPSTREAM_URL=http://your-app:8000 \
AEGIS_ENGINE_URL=http://engine:9000 \
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
AEGIS_HONEYPOT_URL=http://honeypot:5000 \
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
./aegis-gateway
```
*(Or deploy Envoy `ext_authz` via [deploy/envoy/envoy.yaml](deploy/envoy/envoy.yaml) or `docker compose --profile envoy up -d`.)*

### Option B — 3-Line Native Middleware SDKs (with Optional Code-Sink RASP)

#### Node.js / Express (`aegis-sdk-node` — CJS, ESM & TypeScript)
```javascript
const express = require('express');
const { aegisAutopilot, instrumentDb } = require('aegis-sdk-node');

const app = express();
const aegis = aegisAutopilot({ engineUrl: process.env.AEGIS_ENGINE_URL, apiKey: process.env.AEGIS_SDK_API_KEY, serviceName: 'billing-api' });
app.use(aegis);
// Optional SQL structure RASP guard + DB latency/pool health:
// const pool = instrumentDb(pgPool, { dbType: 'postgres', aegis: aegis.aegis, rasp: { sqlStructureGuard: true, mode: 'block' } });
```

#### Python — FastAPI / Starlette (ASGI) & Flask / Django (WSGI)
```python
from aegis_sdk import AegisMiddleware, AegisWSGIMiddleware, instrument_sqlalchemy
app.add_middleware(AegisMiddleware, engine_url="http://engine:9000", api_key=os.environ["AEGIS_SDK_API_KEY"], service_name="orders-api")
# Flask/Django WSGI: app.wsgi_app = AegisWSGIMiddleware(app.wsgi_app, ...)
```

#### Go Standard `net/http` (`sdk/go` — Zero External Dependencies)
```go
mw, _ := aegis.New(aegis.Config{EngineURL: os.Getenv("AEGIS_ENGINE_URL"), APIKey: os.Getenv("AEGIS_SDK_API_KEY"), ServiceName: "payments-go"})
defer mw.Close()
http.ListenAndServe(":8080", mw.Handler(mux))
```

#### Java 17 / Spring Boot 3 (`sdk/java` — Jakarta Servlet Filter & Auto-Configuration)
```yaml
# application.yml with io.aegisos:aegis-sdk-java:5.0.0
aegis:
  enabled: true
  engine-url: http://engine:9000
  api-key: ${AEGIS_SDK_API_KEY}
  service-name: billing-java
```

### Option C — Full Platform Deployment (CLI, Docker Compose, Sandbox, or Kubernetes Helm)
```bash
# 1. Bootstrap cryptographically random scoped credentials & validate config
pip install -e .
aegis init --service billing-api --driver docker --port 8000
aegis doctor --config aegis.yaml --env-file .env

# 2. Core stack (Go Edge Gateway :8080, Engine :9000, Stateful Honeypot, War Room :3001)
docker compose up -d --build

# 3. High-Availability stack (adds Redis 7 + Pooled PostgreSQL 16)
docker compose --profile ha up -d --build

# 4. Public Read-Only Live Sandbox (`AEGIS_READONLY_DEMO=true`)
docker compose -f deploy/sandbox/docker-compose.sandbox.yml up -d --build

# 5. Kubernetes Helm Chart (Go/Node Gateway, Envoy ext_authz, PVCs, PDB, NetworkPolicy, HPA)
helm upgrade --install aegis deploy/helm/aegis-os \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials \
  --set gateway.implementation=go
```

---

## Key v5.0 Production Capabilities

| Domain | Production Engineering Highlights |
|---|---|
| **Go Edge Gateway + Envoy `ext_authz` + 4 SDKs** | Zero-code **Go Edge Gateway (`gateway-go`)** with native HTTP/2 `h2c`, TLS hot-reload, opt-in ACME/Let's Encrypt auto-TLS, and **dual-window `128 KB head + 16 KB tail`** O(1)-RAM streaming peek; **Envoy `ext_authz`** (`/api/v1/ext_authz`); and native SDKs for **Node.js**, **Python (ASGI+WSGI)**, **Go**, and **Java 17 / Spring Boot 3**. |
| **Positive-Security OpenAPI, BOLA & GraphQL/gRPC** | Pre-compiled **OpenAPI 3.x request validator** (`off \| monitor \| enforce`, mass-assignment & undocumented-route guard), **BOLA/IDOR behavioral enumeration detector** (actor-keyed sequential/cardinality/probe-ratio tracking with Redis HA), linear-time **GraphQL AST guard** (depth, aliases, complexity, batch cap, introspection), **gRPC Protobuf UTF-8 wire scanner**, and **JSON-RPC 2.0** inspection. |
| **Code-Sink RASP & eBPF Runtime Bridge** | Opt-in driver-sink **SQL structural skeleton guard** & **subprocess spawn guard** (`sdk/node`, `sdk/python`) + **Falco & Cilium Tetragon** webhook bridge (`POST /api/v1/runtime/alerts`) wired into Pillar 3 `quarantine_or_replace` with cooldowns and `audit \| dry_run \| autonomous` safety gates. |
| **Stateful Multi-Turn Shadow Honeypot** | Isolated per-attacker CRUD collection store (bounded TTL LRU + optional Redis replication) persisting decoy `POST`/`PUT`/`PATCH`/`DELETE` mutations across turns with watermarked canary JWTs/credentials, exfiltration tracking, and multi-turn forensic timelines. |
| **22-Feature Pure ML, Opt-In LLM & Federated Intel** | 100% signature-free **22-feature pure unsupervised `IsolationForest`** (**`0.0305 ms/event`** compiled tree walker, 0 regexes); strictly opt-in local **Ollama** / **Gemini** post-mortem & ReDoS-gated `pending_review` draft patch advisor (`none` default); and strictly opt-in PII-scrubbed STIX 2.1 / HMAC-verified federated threat-intel sharing (`false` default). |
| **HA Storage, Orchestration & Read-Only Sandbox** | SQLite WAL or `psycopg_pool` PostgreSQL 16 + Redis 7 HA Pub/Sub; Docker, Kubernetes, HMAC Webhook & Passive drivers; Prometheus `/metrics`, OTLP traces, Slack/Discord/PagerDuty alerts, and authenticated War Room UI v5.0 with opt-in `AEGIS_READONLY_DEMO=true` sandbox mode. |

---

## Empirical Benchmarks (Measured Live on v5.0 — Zero Inflated Scores)

Full per-category tables, Go vs Node gateway comparison, 4-layer scientifically honest breakdown, and **both unmodified external scorecards** (`wallarm/gotestwaf` full-protocol + unseen OWASP CRS v4) live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Measured v5.0 Result | Gate |
|---|---|---|
| **External #1: `wallarm/gotestwaf` v0.5.8 (Full-Protocol REST + SOAP + GraphQL + gRPC)** | **90.09% Overall** · **90.00% API Sec (`graphql` 100%, `graphql-post` 100%, `grpc` 100%, `rest` 100%, `soap` 100%)** · **80.33% App TP (`100%` on all 8–128 KB padded RCE/SQLi/XSS, `75.00%` path-traversal)** · **100.00% True Negative (0/141 FP)** | **PASS** |
| **External #2 (Unseen): OWASP Core Rule Set v4 (`b8531dd`, 4,642 tests)** | **94.83% Precision** · **44.10% Recall (1,686/3,823)** · **60.20% F1** · **88.77% TNR (727/819)** *(unmodified, never used for rule tuning)* | Honest Unseen |
| **Go Edge Gateway vs Node Gateway** (2,000 reqs, c=32, Zero-Code Edge) | **Go: 3,249.2 req/s** (`p50: 8.59 ms`, `p95: 18.72 ms`; `-bench`: `0.084 ms/op`) vs **Node: 1,660.1 req/s** (`p50: 17.76 ms`) — **1.96× throughput** | **PASS** |
| **SDK Fast-Path Overhead** (Node / Python ASGI / Go `-bench`) | Node **+0.326 ms** · Python **+0.214 ms** · Go **0.112 ms/op** (`2,174 B/op`) · 1.5 MB SHA-256: **PASS** | **PASS** (< 0.5 ms) |
| **Concurrent Uncached `/api/v1/inspect`** (200 distinct reqs) | **809.3 req/sec** · **p50: 18.35 ms** · **p95: 21.00 ms** (9.5× under 200 ms timeout) | **PASS** (< 30 ms) |
| **Concurrent Burst `/api/v1/inspect`** (200 identical probes) | **1,350.0 req/sec** · **p50: 10.72 ms** · **p95: 15.17 ms** | **PASS** |
| **Vectorized Telemetry Ingestion** (60 × 40 = 2,400 events) | **6,241.2 events/sec** · concurrent `/health` **p95: 12.19 ms** | **PASS** (> 4,000/s) |
| **Compiled 22-Feature Pure ML Inference** (790 events) | **24.07 ms total** (**0.0305 ms / event**) · **100% Zero-Day Recall (30/30)** · **0.0% FPR** | **PASS** (< 0.1 ms) |
| **4-Layer Matrix (790 held-out reqs)** | Rules **85.29%** · Tokenizer **41.18%** · Pure ML **50.0%** (0% FPR) · Hybrid **100.0% Acc / 100.0% Rec / 0.0% FPR** | **PASS** |

---

## Repository Layout

```text
AegisOS/
├── gateway-go/             # High-performance Go Edge Gateway (HTTP/2 h2c, TLS/ACME, 128KB+16KB peek, Prometheus)
├── gateway/                # Node.js multi-service streaming HTTP/WS proxy + Zero-Code Edge Protection Mode
├── sdk/
│   ├── node/               # aegis-sdk-node v5.0 (CJS + ESM + TS + Code-Sink RASP + 128KB+16KB peek + tests)
│   ├── python/             # aegis-sdk-python v5.0 (Pure ASGI + PEP 3333 WSGI + Code-Sink RASP + tests)
│   ├── go/                 # aegis-sdk-go v5.0 (Zero-dep Go net/http + wss:// TLS + dual-window peek + race tests)
│   └── java/               # aegis-sdk-java v5.0 (Java 17 Jakarta Servlet Filter + Spring Boot 3 auto-config + JUnit 5)
├── engine/                 # Autonomous MAPE-K Engine (OpenAPI, BOLA, GraphQL/gRPC, OWASP rules, Tokenizer, Pure ML, eBPF, LLM, Fed)
├── honeypot/               # Stateful multi-turn OpenAPI 3.x Shadow Honeypot + per-attacker CRUD isolation + canaries
├── dashboard/              # Authenticated React + TypeScript War Room v5.0 (code-split, read-only sandbox support)
├── website/                # SEO-optimized pre-rendered docs & landing site (sitemap.xml, robots.txt, JSON-LD, OG cards)
├── cli/                    # Installable `aegis` CLI (`aegis init`, `aegis doctor`, `aegis benchmark`)
├── deploy/
│   ├── envoy/              # Envoy HTTP ext_authz integration config & guide
│   ├── sandbox/            # One-command Public Read-Only Live Sandbox (`AEGIS_READONLY_DEMO=true`)
│   ├── helm/aegis-os/      # Artifact Hub-ready Helm chart v5.0 (Go/Node gateway, Envoy ext_authz, PVCs, PDB, HPA)
│   └── kubernetes/         # Hardened Kustomize manifests, Falco Sidekick values & Cilium Tetragon TracingPolicy
├── tests/                  # Full-stack E2E security regressions + Live PostgreSQL 16 & Redis 7 HA test suite
├── benchmarks/             # Go vs Node gateway, SDK/Engine perf, full-protocol GoTestWAF & unseen OWASP CRS v4 runner
└── docs/                   # ARCHITECTURE, SDK_INTEGRATION, DEPLOYMENT, SECURITY, BENCHMARKS, DISCOVERABILITY_AND_LAUNCH
```

---

## Documentation & Community

- **Docs & Landing Site**: [abhijeet5413.github.io/AegisOS](https://abhijeet5413.github.io/AegisOS/) (source in [website/](website/))
- [Architecture & MAPE-K Design](docs/ARCHITECTURE.md)
- [Integration Guide (Go/Node Zero-Code Edge, Envoy `ext_authz`, Node, Python, Go & Java)](docs/SDK_INTEGRATION.md)
- [Deployment Guide (CLI, Docker Compose, Sandbox, eBPF Falco/Tetragon, Kubernetes & Helm)](docs/DEPLOYMENT.md)
- [Empirical Benchmark Report, GoTestWAF Full-Protocol & Unseen OWASP CRS v4 Scorecards](docs/BENCHMARKS.md)
- [Discoverability, Registry Publishing & Launch Playbook](docs/DISCOVERABILITY_AND_LAUNCH.md)
- [Security Policy](SECURITY.md) · [Threat Model](docs/SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

## License

Released under the [MIT License](LICENSE).
