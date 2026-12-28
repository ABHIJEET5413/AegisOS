<p align="center">
  <img src="docs/assets/aegis-banner.svg" alt="AegisOS v4.0 — Open-Source Autonomous Cyber-Immune & Self-Healing Platform" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-emerald.svg" alt="License: MIT" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-4.0.0-cyan.svg" alt="Version 4.0.0" /></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/GoTestWAF-95.20%25%20(100%25%20TN)-22c55e.svg" alt="GoTestWAF 95.20%" /></a>
  <a href="sdk/node"><img src="https://img.shields.io/badge/npm-aegis--sdk--node-339933.svg" alt="Node.js SDK" /></a>
  <a href="sdk/python"><img src="https://img.shields.io/badge/PyPI-aegis--sdk--python-3776AB.svg" alt="Python SDK" /></a>
  <a href="sdk/go"><img src="https://img.shields.io/badge/Go-sdk%2Fgo%20(Zero--Dep)-00ADD8.svg" alt="Go SDK" /></a>
  <a href="deploy/helm/aegis-os"><img src="https://img.shields.io/badge/Helm-Artifact%20Hub%20Ready-326CE5.svg" alt="Helm Chart" /></a>
  <a href="https://abhijeet5413.github.io/AegisOS/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-0ea5e9.svg" alt="Documentation" /></a>
</p>

**AegisOS** is an open-source, application-agnostic, multi-service **Autonomous Cyber-Immune WAF, Dynamic OpenAPI Shadow Honeypot & Self-Healing API Gateway** built on a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane. Protect **any** backend language in **60 seconds with Zero-Code Edge Gateway Mode** (Java, Rust, PHP, Ruby, .NET) or attach a thin middleware SDK (`aegis-sdk-node`, `aegis-sdk-python` ASGI/WSGI, or `aegis-sdk-go`) in **three lines of code** with **< 0.3 ms fast-path overhead** — unifying 36 ReDoS-safe OWASP rules, an O(n) SQLi/XSS lexical tokenizer, 22-feature pure unsupervised ML, open threat-intelligence CIDR feeds, active Shadow Honeypot deception with Adaptive Immunity auto-rules, replica auto-scaling, self-healing, safe HTTP caching, and database health telemetry.

---

## Architecture

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1 · WS · SSE| GW["Multi-Service Streaming Gateway (:8080)<br/>Zero-Code Edge Mode · Host/Path Pools · Anti-Spoofing"]
    GW --> SVC["Protected Services (1..N)<br/>Node / Python ASGI+WSGI / Go / Any Bare HTTP App"]
    SVC <-->|Optional DB Health Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Dynamic OpenAPI Shadow Honeypot (:5000)<br/>Schema-Driven Watermarked Canaries"]

    SVC -->|Authenticated HTTPS/WS<br/>AEGIS_SDK_API_KEY| ENG["AegisOS Autonomous Engine (:9000)<br/>Canonicalizer · Tokenizer · 36 OWASP Rules · 22-Feature Pure ML · Threat Feeds"]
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

## 60-Second Quickstart

### Option A — Zero-Code Edge Protection Mode (Java, Rust, PHP, Ruby, .NET, Legacy Apps)
Protect **any** HTTP backend with **zero code changes** by running the Multi-Service Gateway with `GATEWAY_INLINE_PROTECT=true`:

```bash
GATEWAY_INLINE_PROTECT=true \
INITIAL_UPSTREAMS=http://your-app:8000 \
AEGIS_ENGINE_URL=http://engine:9000 \
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
AEGIS_HONEYPOT_URL=http://honeypot:5000 \
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
node gateway/server.js
```

### Option B — 3-Line Native Middleware SDKs

#### Node.js / Express (`aegis-sdk-node` — CJS, ESM & TypeScript)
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

#### Python — FastAPI / Starlette (ASGI) & Flask / Django (WSGI)
```python
import os

# FastAPI / Starlette (Pure ASGI)
from aegis_sdk import AegisMiddleware
app.add_middleware(AegisMiddleware, engine_url="http://engine:9000", api_key=os.environ["AEGIS_SDK_API_KEY"], service_name="orders-api")

# Flask / Django (PEP 3333 WSGI)
from aegis_sdk import AegisWSGIMiddleware
app.wsgi_app = AegisWSGIMiddleware(app.wsgi_app, engine_url="http://engine:9000", api_key=os.environ["AEGIS_SDK_API_KEY"], service_name="flask-api")
```

#### Go Standard `net/http` (`sdk/go` — Zero External Dependencies)
```go
mw, _ := aegis.New(aegis.Config{EngineURL: os.Getenv("AEGIS_ENGINE_URL"), APIKey: os.Getenv("AEGIS_SDK_API_KEY"), ServiceName: "payments-go"})
defer mw.Close()
http.ListenAndServe(":8080", mw.Handler(mux))
```

### Option C — Full Platform Deployment (CLI, Docker Compose, or Kubernetes Helm)
```bash
# 1. Bootstrap cryptographically random scoped credentials & validate config
pip install -e .
aegis init --service billing-api --driver docker --port 8000
aegis doctor --config aegis.yaml --env-file .env

# 2. Core stack (Engine :9000, Shadow Honeypot, Gateway :8080, War Room :3001)
docker compose up -d --build

# 3. High-Availability stack (adds Redis 7 + Pooled PostgreSQL 16)
docker compose --profile ha up -d --build

# 4. Kubernetes Helm Chart (PVCs, readOnlyRootFilesystem, PDB, NetworkPolicy, HPA, ServiceMonitor)
helm upgrade --install aegis deploy/helm/aegis-os \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials
```

---

## Key Production Capabilities

| Domain | Production Engineering Highlights |
|---|---|
| **Zero-Code Edge Mode + 3 Native SDKs** | Protect any HTTP backend at the Gateway edge (`GATEWAY_INLINE_PROTECT=true`) or attach `aegis-sdk-node`, `aegis-sdk-python` (ASGI + WSGI), or `aegis-sdk-go` (zero external deps, `wss://` TLS, `Flusher`/`Hijacker`). |
| **Deep Anti-Evasion & 36 OWASP Rules** | Single-pass `PreparedRequest` canonicalizer (triple URL decode, HTML5 entities, `\uXXXX`/`\xXX`, NFKC, overlong UTF-8, UTF-7 XML, null bytes, `/*!50000UNION*/`, `UN/**/ION`, Log4j wrappers, safe Base64 token extraction), O(n) SQLi/XSS lexical tokenizer, **36 ReDoS-verified OWASP rules** (SQLi, XSS, XXE, SSRF IP bypasses, Prototype Pollution, CRLF, LDAP, Mail/SMTP, SSI, SSTI, NoSQLi, LFI, CmdI/RCE), non-auth header inspection, and open CIDR threat feeds (`AEGIS_THREAT_FEEDS`). |
| **22-Feature Pure Unsupervised ML** | App-agnostic per-service `IsolationForest` trained strictly on **22 signature-free statistical, structural, encoding, and behavioral features** (zero regex/tokenizer leakage; bigram entropy, param variance, route/method surprisal, burst z-score), executed via bit-exact compiled tree traversal (**`0.0485 ms/event`**) with optional `onnxruntime` acceleration. |
| **Default 128 KB Streaming Inspection** | Cloudflare-parity **128 KB (`131072`, max 256 KB)** bounded body peek across Gateway, Node, Python, and Go catches padded attacks while 1.5 MB+ JSON & binary multipart uploads stream SHA-256 byte-for-byte intact. |
| **Dynamic OpenAPI Shadow Honeypot** | Schema-driven canary synthesizer accepting any OpenAPI 3.x spec or passively learned response shapes; issues watermarked decoy JWTs/credentials, tracks canary exfiltration, and feeds ReDoS-safe Adaptive Immunity governance (`shadow` / `approval_required` / `auto_deploy`). |
| **Control-Plane & Data Security** | Fail-closed scoped constant-time API keys + HS256 JWT admin sessions, strict `CORS_ORIGINS`, anti-IP-spoofing right-to-left CIDR resolution (`trustProxy=false` default), and private-data-safe HTTP caching (`Authorization`/`Cookie`/`Cache-Control`/`Vary`/`Set-Cookie` safe). |
| **HA Storage, Orchestration & Observability** | SQLite WAL or `psycopg_pool` PostgreSQL + Redis 7 HA Pub/Sub; Docker, Kubernetes, HMAC Webhook & Passive drivers; Prometheus `/metrics`, OTLP traces, Slack/Discord/PagerDuty alerts, DB slow-query hooks, and authenticated War Room UI. |

---

## Empirical Benchmarks (Measured Live on v4.0)

Full per-category tables, 4-layer scientifically honest breakdown, and the **complete unmodified `wallarm/gotestwaf` v0.5.8 scorecard** live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Measured v4.0 Result | Gate |
|---|---|---|
| **External `wallarm/gotestwaf` v0.5.8** (822 live probes, 0 failed sockets) | **95.20% Overall** · **100.00% API Sec** · **81.13% TP (546/673)** · **100.00% True Negative (0/141 FP)** | **PASS** |
| **Node.js / Express SDK Overhead** (300 warm reqs) | **+0.12 ms** mean / **+0.073 ms** p50 (1.5 MB SHA-256: PASS) | **PASS** (< 0.5 ms) |
| **Python ASGI SDK Overhead** (300 warm reqs) | **+0.0 ms** mean (1.5 MB SHA-256: PASS) | **PASS** (< 0.5 ms) |
| **Go `net/http` SDK Fast-Path** (`golang:1.22` `-bench=.`) | **0.293 ms/op** (`292,740 ns/op`, `2,520 B/op`, `27 allocs/op`) | **PASS** (< 0.5 ms) |
| **Concurrent Uncached `/api/v1/inspect`** (200 distinct reqs) | **656.7 req/sec** · **p50: 22.21 ms** · **p95: 27.91 ms** (7× under 200 ms timeout) | **PASS** |
| **Concurrent Burst `/api/v1/inspect`** (200 identical probes) | **1,076.7 req/sec** · **p50: 13.41 ms** · **p95: 17.67 ms** | **PASS** |
| **Vectorized Telemetry Ingestion** (60 × 40 = 2,400 events) | **6,439.6 events/sec** · concurrent `/health` **p95: 17.55 ms** | **PASS** (> 4,000/s) |
| **Compiled 22-Feature Pure ML Inference** (790 events) | **38.28 ms total** (**0.0485 ms / event**) | **PASS** (< 0.12 ms) |
| **4-Layer Matrix — OWASP Rules Only** (790 held-out reqs) | **93.67% Acc** · **85.29% Recall** · **0.0% FPR** | — |
| **4-Layer Matrix — O(n) SQLi/XSS Tokenizer Only** | **74.68% Acc** · **41.18% Recall** · **0.0% FPR** | — |
| **4-Layer Matrix — Pure 22-Feature ML Only (0 regexes)** | **78.48% Acc** · **50.0% Recall** · **100% Zero-Day Recall (30/30)** · **0.0% FPR** | **PASS** |
| **4-Layer Matrix — Full Hybrid (All Layers)** | **100.0% Acc** · **100.0% Recall** · **100.0% Prec** · **0.0% FPR** | **PASS** |

---

## Repository Layout

```text
AegisOS/
├── gateway/                # Multi-service streaming HTTP/WS proxy + Zero-Code Edge Protection Mode (:8080 / :8081)
├── sdk/
│   ├── node/               # aegis-sdk-node v4.0 (CJS + ESM + TS + DB hooks + 128 KB window + tests)
│   ├── python/             # aegis-sdk-python v4.0 (Pure ASGI + PEP 3333 WSGI + py.typed + DB hooks + tests)
│   └── go/                 # aegis-sdk-go v4.0 (Zero-dependency Go net/http + wss:// TLS + examples + race tests)
├── engine/                 # Autonomous MAPE-K Engine (FastAPI + 36 OWASP rules + Tokenizer + 22-Feature Pure ML + Threat Feeds)
├── honeypot/               # Generic dynamic OpenAPI 3.x Shadow Honeypot + canary exfiltration detector
├── dashboard/              # Authenticated multi-service React + TypeScript War Room (code-split, zero >500 kB chunks)
├── website/                # SEO-optimized pre-rendered docs & landing site (sitemap.xml, robots.txt, JSON-LD, OG cards)
├── cli/                    # Installable `aegis` CLI (`aegis init`, `aegis doctor`, `aegis benchmark`)
├── deploy/
│   ├── helm/aegis-os/      # Artifact Hub-ready Helm chart (PVCs, readOnlyRootFilesystem, HA HPA, PDB, NetworkPolicy)
│   └── kubernetes/         # Hardened Kustomize manifests & least-privilege RBAC
├── .github/                # CI matrix, tagged release pipeline, GitHub Pages docs deploy, issue & PR templates
├── tests/                  # Full-stack E2E security regressions + Live PostgreSQL 16 & Redis 7 HA test suite
├── benchmarks/             # Empirical SDK/Engine benchmarks + live `wallarm/gotestwaf` runner & scorecard
└── docs/                   # ARCHITECTURE, SDK_INTEGRATION, DEPLOYMENT, SECURITY, BENCHMARKS, DISCOVERABILITY_AND_LAUNCH
```

---

## Documentation & Community

- **Docs & Landing Site**: [abhijeet5413.github.io/AegisOS](https://abhijeet5413.github.io/AegisOS/) (source in [website/](website/))
- [Architecture & MAPE-K Design](docs/ARCHITECTURE.md)
- [Integration Guide (Zero-Code Edge Mode + Node, Python ASGI/WSGI, Go)](docs/SDK_INTEGRATION.md)
- [Deployment Guide (CLI, Docker Compose, HA, Kubernetes & Helm)](docs/DEPLOYMENT.md)
- [Empirical Benchmark Report & GoTestWAF Scorecard](docs/BENCHMARKS.md)
- [Discoverability, Registry Publishing & Launch Playbook](docs/DISCOVERABILITY_AND_LAUNCH.md)
- [Security Policy](SECURITY.md) · [Threat Model](docs/SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

## License

Released under the [MIT License](LICENSE).
