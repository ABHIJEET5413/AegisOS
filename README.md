<p align="center">
  <img src="docs/assets/aegis-banner.svg" alt="AegisOS v7.0 — Autonomous Cyber-Immune WAF, In-Process Go ML, Auto-RASP & Self-Healing Platform" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-emerald.svg" alt="License: MIT" /></a>
  <a href="https://github.com/ABHIJEET5413/AegisOS/releases/tag/v7.0.0"><img src="https://img.shields.io/badge/Release-v7.0.0-cyan.svg" alt="Release v7.0.0" /></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/GoTestWAF%20Full--Protocol-96.18%25%20(100%25%20API%20%C2%B7%20100%25%20TN)-22c55e.svg" alt="GoTestWAF 96.18%" /></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/Unseen%20OWASP%20CRS%20v4-Adaptive%2060.1%25%20Rec%20%C2%B7%2073.9%25%20F1-10b981.svg" alt="Unseen OWASP CRS v4" /></a>
  <a href="https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/gateway-go"><img src="https://img.shields.io/badge/Go%20Edge%20L1%2BL2-2,428%20req%2Fs%20(5.6%C2%B5s%20ML)-00ADD8.svg" alt="Go Edge Gateway In-Process L1+L2" /></a>
  <a href="deploy/wasm"><img src="https://img.shields.io/badge/TinyGo%20Proxy--WASM-148%20KB%20(Envoy%20V8%20Verified)-654FF0.svg" alt="TinyGo Proxy-WASM 148 KB" /></a>
  <a href="https://abhijeet5413.github.io/AegisOS/playground/"><img src="https://img.shields.io/badge/Interactive%20Playground-$0%20In--Browser-f59e0b.svg" alt="$0 Interactive Playground" /></a>
  <a href="https://www.npmjs.com/package/aegis-sdk-node"><img src="https://img.shields.io/badge/npm-aegis--sdk--node%20v7.0.0-339933.svg" alt="npm: aegis-sdk-node" /></a>
  <a href="https://pypi.org/project/aegis-sdk-python/"><img src="https://img.shields.io/badge/PyPI-aegis--sdk--python%20v7.0.0-3776AB.svg" alt="PyPI: aegis-sdk-python" /></a>
  <a href="https://pypi.org/project/aegis-os-cli/"><img src="https://img.shields.io/badge/PyPI-aegis--os--cli%20v7.0.0-2563eb.svg" alt="PyPI: aegis-os-cli" /></a>
  <a href="https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/sdk/go"><img src="https://img.shields.io/badge/Go%20Reference-pkg.go.dev-00ADD8.svg" alt="Go Reference on pkg.go.dev" /></a>
  <a href="sdk/java"><img src="https://img.shields.io/badge/Java%2017-Maven%20Central%20%2B%20-javaagent-ED8B00.svg" alt="Java SDK + -javaagent" /></a>
  <a href="https://artifacthub.io/packages/search?ts_query_web=aegis-os"><img src="https://img.shields.io/badge/Artifact%20Hub-aegis--os%20Helm%20v7.0-326CE5.svg" alt="Artifact Hub Helm Chart" /></a>
  <a href="https://github.com/ABHIJEET5413?tab=packages&repo_name=AegisOS"><img src="https://img.shields.io/badge/GHCR-7%20Signed%20Images-1f2937.svg" alt="GHCR Signed Images" /></a>
  <a href="https://abhijeet5413.github.io/AegisOS/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-0ea5e9.svg" alt="Documentation" /></a>
</p>

**AegisOS v7.0** is a **100% open-source (MIT), $0 self-hosted**, application-agnostic **Autonomous Cyber-Immune WAF, In-Process Go ML/API Guard, Zero-Code Auto-RASP, Stateful Shadow Honeypot & Self-Healing Platform** built on a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** architecture. Protect **any** REST, GraphQL, or gRPC backend in **60 seconds** with our native **Go Edge Gateway (`gateway-go`)** executing **both Layer 1 (Adaptive Per-Session Coraza WAF v3 + OWASP CRS v4 `PL1 → PL2/PL3` + JA4/JA4H TLS/HTTP fingerprinting)** and **Layer 2 (22-feature pure unsupervised Go `IsolationForest` at `5.6 µs/req` with `4.44e-16` Python parity + Positive-Security OpenAPI 3.x + BOLA/IDOR)** completely in-process with **zero Python hop**, our **147.9 KB zero-regex TinyGo Proxy-WASM filter** (verified live inside `envoyproxy/envoy:v1.31-latest`), **Envoy `ext_authz`**, **zero-code Auto-RASP agents** (`NODE_OPTIONS`, `aegis-run`, `-javaagent`), or 3-line native SDKs (**Node.js**, **Python ASGI/WSGI**, **Go `net/http`**, **Java 17 / Spring Boot 3**) — backed by **4-role multi-tenant RBAC, zero-dependency OIDC/JWKS SSO, SHA-256 hash-chained audit logs**, and a **$0 in-browser Interactive Playground** ([docs](https://abhijeet5413.github.io/AegisOS/) · [try it live](https://abhijeet5413.github.io/AegisOS/playground/)).

---

## Architecture

```mermaid
flowchart LR
    Clients["External Clients / LBs"] -->|TLS JA4 · HTTP/1.1 · HTTP/2 h2c · HTTP/3 QUIC · gRPC · GraphQL · WS| GW["Go Edge Gateway (gateway-go :8080)<br/>In-Process L1: Adaptive Coraza PL1→PL2/3 + JA4/JA4H<br/>In-Process L2: Go 22-Feat Pure ML (5.6µs) + OpenAPI + BOLA"]
    Clients -.->|Mesh Mode| Envoy["Envoy / Istio / APISIX<br/>148 KB TinyGo Proxy-WASM or ext_authz"]
    GW --> SVC["Protected Services (1..N)<br/>Node · Python ASGI/WSGI · Go · Java 17/Spring · Any HTTP App"]
    SVC <-->|"Zero-Code Auto-RASP · NODE_OPTIONS / aegis-run / -javaagent<br/>Learned SQL AST Baseline + Process Guard"| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Stateful OpenAPI Shadow Honeypot (:5000)<br/>Per-Attacker CRUD Isolation & Canaries"]
    eBPF["eBPF Sensors<br/>Falco · Tetragon"] -->|POST /api/v1/runtime/alerts| ENG

    GW <-->|"WS /ws/sdk · ML_MODEL_SYNC · SCHEMA_SYNC · RULE_DEPLOY<br/>Async Telemetry Stream"| ENG["AegisOS Autonomous Engine (:9000)<br/>ML Training · Adaptive Immunity · OIDC/RBAC · Hash-Chained Audit"]
    SVC -->|Authenticated HTTP/WS<br/>AEGIS_SDK_API_KEY| ENG
    Envoy -->|POST /api/v1/ext_authz| ENG
    HP -->|Authenticated Forensics<br/>AEGIS_HONEYPOT_API_KEY| ENG
    ENG <-->|SQLite WAL or Pooled PostgreSQL 16| DB[("Knowledge Store + Audit Chain")]
    ENG <-->|Optional Redis 7 HA & Pub/Sub| Redis[("Redis")]
    ENG -->|Docker · Kubernetes · HMAC Webhook · Passive| Infra["Orchestrator Drivers"]
    ENG -->|Authenticated Control API<br/>AEGIS_GATEWAY_CONTROL_TOKEN| GW
    ENG -->|Opt-In Local Ollama / Gemini| LLM["Post-Mortem & Draft Patch Advisor"]
    ENG <-->|4-Role RBAC / OIDC JWT + WS| UI["War Room Control Center (:3001)"]
```

---

## Published Packages & Registries

AegisOS v7.0.0 is built for zero-friction adoption across official registries — 100% open-source (MIT) with **$0 hosting & zero mandatory paid APIs**:

| Component | Registry | Install / Pull Command |
|---|---|---|
| **$0 Interactive Browser Playground** | [GitHub Pages](https://abhijeet5413.github.io/AegisOS/playground/) | Live in-browser WAF, SQL AST RASP, GraphQL & OpenAPI simulator |
| **AegisOS CLI (`aegis`)** | [PyPI (`aegis-os-cli`)](https://pypi.org/project/aegis-os-cli/) | `pip install aegis-os-cli` |
| **Node.js / Express SDK + Auto-RASP** | [npm (`aegis-sdk-node`)](https://www.npmjs.com/package/aegis-sdk-node) | `npm install aegis-sdk-node` · `NODE_OPTIONS="--require aegis-sdk-node/register"` |
| **Python ASGI/WSGI SDK + `aegis-run`** | [PyPI (`aegis-sdk-python`)](https://pypi.org/project/aegis-sdk-python/) | `pip install aegis-sdk-python` · `aegis-run python app.py` |
| **Go `net/http` SDK** | [pkg.go.dev (`sdk/go`)](https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/sdk/go) | `go get github.com/ABHIJEET5413/AegisOS/sdk/go` |
| **Go Edge Gateway (In-Process L1+L2)** | [pkg.go.dev (`gateway-go`)](https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/gateway-go) | `go get github.com/ABHIJEET5413/AegisOS/gateway-go` |
| **Java 17 / Spring Boot 3 + `-javaagent`** | [Maven Central Ready (`sdk/java`)](sdk/java) | `io.github.abhijeet5413:aegis-sdk-java:7.0.0` |
| **Kubernetes Helm Chart** | [Artifact Hub (Verified)](https://artifacthub.io/packages/search?ts_query_web=aegis-os) · GHCR OCI | `helm upgrade --install aegis oci://ghcr.io/abhijeet5413/charts/aegis-os --version 7.0.0` |
| **Signed Multi-Arch Containers** | [GHCR (`amd64` + `arm64`)](https://github.com/ABHIJEET5413?tab=packages&repo_name=AegisOS) | `docker pull ghcr.io/abhijeet5413/aegis-gateway-go:7.0.0` *(+ `engine`, `gateway`, `honeypot`, `dashboard`, `standalone`, `wasm` — Cosign signed + SPDX SBOMs)* |

---

## 60-Second Quickstart

### Option A — In-Process Go Edge Gateway (Adaptive Coraza PL1→PL2/3 + Go ML/OpenAPI/BOLA + JA4, Zero Code Changes)
```bash
GATEWAY_INLINE_PROTECT=true \
AEGIS_CRS_ENABLED=true \
AEGIS_CRS_ADAPTIVE_PL=true \
AEGIS_CRS_PARANOIA_LEVEL=1 \
AEGIS_FAIL_MODE=open \
UPSTREAM_URL=http://your-app:8000 \
AEGIS_ENGINE_URL=http://engine:9000 \
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
AEGIS_HONEYPOT_URL=http://honeypot:5000 \
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
./aegis-gateway
```
*(Or run the signed container `ghcr.io/abhijeet5413/aegis-gateway-go:7.0.0`, drop the **147.9 KB TinyGo Proxy-WASM filter** [`deploy/wasm/`](deploy/wasm/) directly into Envoy/Istio/APISIX/Traefik, or enable **Envoy `ext_authz`** via [`deploy/envoy/envoy.yaml`](deploy/envoy/envoy.yaml).)*

### Option B — Zero-Code Auto-RASP Agents (Attach Without Editing App Source!)
```bash
# Node.js — auto-wraps pg, mysql2, better-sqlite3 & child_process with Learned SQL AST RASP:
AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block NODE_OPTIONS="--require aegis-sdk-node/register" node app.js

# Python — auto-wraps sqlalchemy, asyncpg & subprocess.Popen:
AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block aegis-run uvicorn app:app --port 8000

# Java 17 / Spring Boot 3 — zero-code -javaagent + automatic Spring DataSource BeanPostProcessor:
java -javaagent:aegis-sdk-java-7.0.0.jar=mode=block,astLearning=true -jar billing-service.jar
```

### Option C — 3-Line Native Middleware SDKs (Node, Python, Go & Java)

#### Node.js / Express (`npm install aegis-sdk-node` — CJS, ESM & TypeScript)
```javascript
const express = require('express');
const { aegisAutopilot, instrumentDb } = require('aegis-sdk-node');

const app = express();
const aegis = aegisAutopilot({ engineUrl: process.env.AEGIS_ENGINE_URL, apiKey: process.env.AEGIS_SDK_API_KEY, serviceName: 'billing-api', failMode: 'open' });
app.use(aegis);
```

#### Python — FastAPI / Starlette (ASGI) & Flask / Django (WSGI) (`pip install aegis-sdk-python`)
```python
from aegis_sdk import AegisMiddleware, AegisWSGIMiddleware
app.add_middleware(AegisMiddleware, engine_url="http://engine:9000", api_key=os.environ["AEGIS_SDK_API_KEY"], service_name="orders-api", fail_mode="open")
# Flask/Django WSGI: app.wsgi_app = AegisWSGIMiddleware(app.wsgi_app, ...)
```

#### Go Standard `net/http` (`go get github.com/ABHIJEET5413/AegisOS/sdk/go` — Zero External Dependencies)
```go
mw, _ := aegis.New(aegis.Config{EngineURL: os.Getenv("AEGIS_ENGINE_URL"), APIKey: os.Getenv("AEGIS_SDK_API_KEY"), ServiceName: "payments-go", FailMode: "open"})
defer mw.Close()
http.ListenAndServe(":8080", mw.Handler(mux))
```

#### Java 17 / Spring Boot 3 (`io.github.abhijeet5413:aegis-sdk-java:7.0.0`)
```yaml
aegis:
  enabled: true
  engine-url: http://engine:9000
  api-key: ${AEGIS_SDK_API_KEY}
  service-name: billing-java
  fail-mode: open
  rasp:
    sql-enabled: true
    mode: block
```

### Option D — AegisOS CLI (`aegis-os-cli`), Docker Compose & Kubernetes Helm

```bash
# 1. Install the AegisOS CLI from PyPI
pip install aegis-os-cli

# 2. Bootstrap cryptographically random scoped credentials (.env) & multi-service aegis.yaml
aegis init --service billing-api --driver docker --port 8000

# 3. Validate config schema, key isolation/entropy, CORS hygiene, custom rule ReDoS safety & live health
aegis doctor --config aegis.yaml --env-file .env --check-live

# 4. Launch Core Stack or High-Availability Stack (adds Redis 7 + Pooled PostgreSQL 16)
docker compose up -d --build
docker compose --profile ha up -d --build

# 5. Or deploy to Kubernetes directly from GHCR OCI / Artifact Hub
helm upgrade --install aegis oci://ghcr.io/abhijeet5413/charts/aegis-os --version 7.0.0 \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials \
  --set gateway.implementation=go \
  --set gateway.crs.enabled=true
```

---

## Key v7.0 Production Capabilities

| Domain | Production Engineering Highlights |
|---|---|
| **In-Process Go Layer-2 Engine (`gateway-go`)** | Executes **22-feature pure unsupervised `IsolationForest` ML** (`5.6 µs/req`, `0 B/op` tree walk, `4.44e-16` numerical parity with Python), **Positive-Security OpenAPI 3.x request validation**, and **BOLA/IDOR enumeration detection** natively inside Go with **zero Python HTTP round-trip**, synced live via `ML_MODEL_SYNC` & `SCHEMA_SYNC` over `/ws/sdk` and Redis HA. |
| **Adaptive Coraza CRS v4 (`PL1 → PL2/PL3`) & JA4/JA4H** | Clean sessions always evaluate strictly at **PL1** (`100.00%` True Negative on GoTestWAF); suspicious sessions automatically escalate to **PL2/PL3** via bounded LRU TTL tracking, lifting unseen OWASP CRS v4 recall from `46.66%` to **`60.08%`** (`73.86%` F1). Non-destructive `JA4Listener` computes GREASE-filtered **JA4** TLS ClientHello + **JA4H** HTTP fingerprints with allow/deny/bot scoring. |
| **Zero-Code Auto-RASP Agents (Node, Python, Java)** | Attach Learned SQL AST Baseline RASP + process-spawn guards without changing app code: `NODE_OPTIONS="--require aegis-sdk-node/register"` (`pg`, `mysql2`, `better-sqlite3`, `child_process`), `aegis-run` (`sqlalchemy`, `asyncpg`, `subprocess.Popen`), and `-javaagent` + Spring `DataSource` `BeanPostProcessor` (`io.github.abhijeet5413:aegis-sdk-java:7.0.0`, Maven Central ready). |
| **147.9 KB TinyGo Proxy-WASM & HTTP/3 QUIC** | Zero-regex O(n) TinyGo WASI filter (`151,450 bytes` — 15× smaller than v6.0) **verified live inside `envoyproxy/envoy:v1.31-latest`** (`tests/test_envoy_wasm_live.py` PASS); opt-in UDP **HTTP/3 QUIC** + `Alt-Svc: h3` in `gateway-go`; deterministic `failMode` (`open` + local fallback or `closed` `503`) across all 6 data planes. |
| **Enterprise Multi-Tenant RBAC, OIDC SSO & Audit Chain** | 4-role RBAC (`viewer \| secops \| sre \| admin` + `allowed_services` tenant isolation), pure-stdlib RFC 8017 **RS256/RS384/RS512 OIDC/JWKS** verification, tamper-evident **SHA-256 hash-chained `audit_logs`** (`/api/v1/audit/logs`, `/api/v1/audit/verify`), and War Room UI v7.0 (`AuditPanel`, OIDC login, PL2/PL3 + JA4 live badges). |
| **Stateful Honeypot, eBPF Bridge & $0 Browser Playground** | Per-attacker CRUD **Stateful Shadow Honeypot** with canary exfiltration tracking; **Falco & Cilium Tetragon** eBPF remediation bridge; opt-in local **Ollama/Gemini** advisor & STIX 2.1 federated intel; **SPDX SBOMs + Cosign + Build Provenance**; and a **$0 client-side Interactive Security Playground** on GitHub Pages. |

---

## Empirical Benchmarks (Measured Live on v7.0 — Zero Inflated Scores)

Full per-category tables, 3-mode unseen OWASP CRS v4 breakdown, Go v7.0 Full Stack vs Fast-Path vs Node gateway, 4-layer scientifically honest matrix, and unmodified external scorecards live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Measured v7.0 Result | Gate |
|---|---|---|
| **External #1: `wallarm/gotestwaf` v0.5.8 (Full-Protocol REST + SOAP + GraphQL + gRPC + `non-crud`)** | **96.18% Overall** · **100.00% API Sec (`20/20`)** · **84.72% App TP (`580/681 = 85.17%`; `100%` on 8–128 KB padded)** · **100.00% True Negative (`0/141` FP, `0/822` failed, `4.17s`)** | **PASS** |
| **External #2 (Unseen, 3-Mode): OWASP CRS v4 (`b8531dd`, 4,642 tests)** | **Adaptive PL1→PL2/3:** **95.83% Prec · 60.08% Rec (`2,297/3,823`, 3.49× Engine-only) · 73.86% F1 · 87.79% TNR** (RCE `22.95%→51.28%`, SQLi `29.43%→48.76%`, Generic `74.90%`, PHP `75.58%`, Java `69.46%` 100% TNR) · **Static PL1:** `46.66%` Rec (`62.52%` F1) · **Engine-Only:** `17.19%` Rec (`29.00%` F1) | Honest Unseen |
| **Go Edge v7.0 (Full Stack vs Fast-Path) vs Node Gateway** (2,000 reqs, c=32) | **Go v7.0 Full Stack (Adaptive Coraza + Go ML/OpenAPI/BOLA + JA4): 2,428.4 req/s** (`p50: 12.22 ms`, `p95: 18.97 ms`, **1.61× Node**) · **Go Fast-Path (CRS OFF): 2,792.2 req/s** (`p50: 11.28 ms`, **1.86× Node**, `-bench`: `0.067 ms/op`) · **Node: 1,503.7 req/s** | **PASS** |
| **In-Process Go 22-Feature Pure ML (`gateway-go/internal/ml`)** | **0.0056 ms / req** (`5,590 ns/op`, `934 B/op`) · tree walk **0.00225 ms** (**`0 B/op`, `0 allocs/op`**) · Python parity **`max_diff = 4.44e-16`** | **PASS** (< 0.05 ms) |
| **TinyGo Proxy-WASM (`deploy/wasm/`)** | **`151,450 bytes` (`147.9 KB`)** zero-regex WASI · **Live `envoyproxy/envoy:v1.31-latest` E2E PASS** · `proxytest` `3/3 PASS` | **PASS** (< 450 KB) |
| **SDK Fast-Path Overhead** (Node / Python ASGI / Go `-bench`) | Node **+0.078 ms** · Python **+0.046 ms** · Go **0.238 ms/op** (`2,238 B/op`) · 1.5 MB SHA-256: **PASS** | **PASS** (< 0.5 ms) |
| **Concurrent Uncached `/api/v1/inspect`** (200 distinct reqs) | **565.1 req/sec** · **p50: 25.90 ms** · **p95: 39.79 ms** (5× under 200 ms timeout) | **PASS** (< 100 ms) |
| **Concurrent Burst `/api/v1/inspect`** (200 identical probes) | **1,239.4 req/sec** · **p50: 11.68 ms** · **p95: 15.09 ms** | **PASS** |
| **Vectorized Telemetry Ingestion** (60 × 40 = 2,400 events) | **8,692.9 events/sec** · concurrent `/health` **p95: 23.84 ms** | **PASS** (> 4,000/s) |
| **4-Layer Matrix (790 held-out reqs)** | Rules **85.29%** · Tokenizer **41.18%** · Pure 22-Feat ML **47.06%** (**100% zero-day `30/30`**, `0.0%` FPR) · Hybrid **100.0% Acc / 100.0% Rec / 0.0% FPR** | **PASS** |

---

## Repository Layout

```text
AegisOS/
├── gateway-go/             # Go Edge Gateway v7.0 (Adaptive Coraza PL1→3, Go 22-feat ML, Go OpenAPI/BOLA, JA4/JA4H, H2/H3 QUIC, 13/13 tested pkgs)
├── gateway/                # Node.js multi-service streaming HTTP/WS proxy + Zero-Code Edge Protection Mode + failMode
├── sdk/
│   ├── node/               # aegis-sdk-node v7.0 (CJS + ESM + TS + Zero-Code --require Auto-RASP + Learned SQL AST RASP + tests)
│   ├── python/             # aegis-sdk-python v7.0 (ASGI + WSGI + `aegis-run` Auto-RASP + Learned SQL AST RASP + tests)
│   ├── go/                 # aegis-sdk-go v7.0 (Zero-dep Go net/http + wss:// TLS + failMode + dual-window peek + race tests)
│   └── java/               # io.github.abhijeet5413:aegis-sdk-java v7.0 (Maven Central ready + `-javaagent` + Spring Boot 3 auto-RASP + JUnit 5)
├── engine/                 # Autonomous MAPE-K Engine v7.0 (ML snapshot export, OpenAPI/BOLA, OIDC/RBAC, SHA-256 audit chain, eBPF, LLM, Fed)
├── honeypot/               # Stateful multi-turn OpenAPI 3.x Shadow Honeypot + per-attacker CRUD isolation + canaries
├── dashboard/              # React + TypeScript War Room v7.0 (OIDC/RBAC badges, Audit Chain verifier, Adaptive PL/JA4 tags, code-split)
├── website/                # SEO docs & landing site + $0 In-Browser Interactive Security Playground (`/playground/`)
├── cli/                    # Installable `aegis` CLI (`aegis init`, `aegis doctor`, `aegis benchmark`)
├── deploy/
│   ├── wasm/               # 147.9 KB zero-regex TinyGo Proxy-WASM WASI filter (`aegis_filter.wasm`) verified live in Envoy V8
│   ├── envoy/              # Envoy HTTP ext_authz integration config & guide
│   ├── sandbox/            # Self-hosted read-only sandbox compose/manifests
│   ├── helm/aegis-os/      # Verified Artifact Hub Helm chart v7.0 (In-Process Go L1+L2, Adaptive PL, HTTP/3, PVCs, PDB, HPA)
│   └── kubernetes/         # Hardened Kustomize manifests, Falco Sidekick values & Cilium Tetragon TracingPolicy
├── tests/                  # E2E security regressions + Live PostgreSQL 16 & Redis 7 HA + Live Envoy TinyGo WASM E2E test suite
├── benchmarks/             # Go v7.0 Full Stack vs Node, SDK/Engine perf, full-protocol GoTestWAF & 3-mode unseen OWASP CRS v4 runner
└── docs/                   # ARCHITECTURE, SDK_INTEGRATION, DEPLOYMENT, SECURITY, BENCHMARKS, DISCOVERABILITY_AND_LAUNCH
```

---

## Documentation & Community

- **Interactive Playground ($0 In-Browser)**: [abhijeet5413.github.io/AegisOS/playground/](https://abhijeet5413.github.io/AegisOS/playground/)
- **Docs & Landing Site**: [abhijeet5413.github.io/AegisOS](https://abhijeet5413.github.io/AegisOS/) (source in [website/](website/))
- [Architecture & MAPE-K Design](docs/ARCHITECTURE.md)
- [Integration Guide (In-Process Go Edge, 148 KB TinyGo Proxy-WASM, Auto-RASP, Node, Python, Go & Java)](docs/SDK_INTEGRATION.md)
- [Deployment Guide (CLI, Docker Compose, eBPF Falco/Tetragon, Kubernetes & Helm)](docs/DEPLOYMENT.md)
- [Empirical Benchmark Report, GoTestWAF Full-Protocol & 3-Mode Unseen OWASP CRS v4 Scorecards](docs/BENCHMARKS.md)
- [Discoverability, Supply-Chain Release & Launch Playbook](docs/DISCOVERABILITY_AND_LAUNCH.md)
- [Security Policy](SECURITY.md) · [Threat Model & RBAC/OIDC/Audit](docs/SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

## License

Released under the [MIT License](LICENSE).
