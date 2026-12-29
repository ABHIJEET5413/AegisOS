<p align="center">
  <img src="docs/assets/aegis-banner.svg" alt="AegisOS v6.0 — Open-Source Autonomous Cyber-Immune WAF, Coraza CRS v4, RASP & Self-Healing Platform" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-emerald.svg" alt="License: MIT" /></a>
  <a href="https://github.com/ABHIJEET5413/AegisOS/releases/tag/v6.0.0"><img src="https://img.shields.io/badge/Release-v6.0.0-cyan.svg" alt="Release v6.0.0" /></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/GoTestWAF%20Full--Protocol-96.22%25%20(100%25%20API%20%C2%B7%20100%25%20TN)-22c55e.svg" alt="GoTestWAF 96.22%" /></a>
  <a href="https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/gateway-go"><img src="https://img.shields.io/badge/Go%20Edge%20%2B%20Coraza%20CRS%20v4-2,588%20req%2Fs%20(H2%2FH3)-00ADD8.svg" alt="Go Edge Gateway + Coraza CRS v4" /></a>
  <a href="deploy/wasm"><img src="https://img.shields.io/badge/Proxy--WASM-WASI%20Edge%20Filter-654FF0.svg" alt="Proxy-WASM Filter" /></a>
  <a href="https://www.npmjs.com/package/aegis-sdk-node"><img src="https://img.shields.io/badge/npm-aegis--sdk--node%20v6.0.0-339933.svg" alt="npm: aegis-sdk-node" /></a>
  <a href="https://pypi.org/project/aegis-sdk-python/"><img src="https://img.shields.io/badge/PyPI-aegis--sdk--python%20v6.0.0-3776AB.svg" alt="PyPI: aegis-sdk-python" /></a>
  <a href="https://pypi.org/project/aegis-os-cli/"><img src="https://img.shields.io/badge/PyPI-aegis--os--cli%20v6.0.0-2563eb.svg" alt="PyPI: aegis-os-cli" /></a>
  <a href="https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/sdk/go"><img src="https://img.shields.io/badge/Go%20Reference-pkg.go.dev-00ADD8.svg" alt="Go Reference on pkg.go.dev" /></a>
  <a href="sdk/java"><img src="https://img.shields.io/badge/Java%2017-Spring%20Boot%20SDK-ED8B00.svg" alt="Java SDK" /></a>
  <a href="https://artifacthub.io/packages/search?ts_query_web=aegis-os"><img src="https://img.shields.io/badge/Artifact%20Hub-aegis--os%20Helm-326CE5.svg" alt="Artifact Hub Helm Chart" /></a>
  <a href="https://github.com/ABHIJEET5413?tab=packages&repo_name=AegisOS"><img src="https://img.shields.io/badge/GHCR-7%20Signed%20Images-1f2937.svg" alt="GHCR Signed Images" /></a>
  <a href="https://abhijeet5413.github.io/AegisOS/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-0ea5e9.svg" alt="Documentation" /></a>
</p>

**AegisOS v6.0** is an open-source, application-agnostic, multi-service **Autonomous Cyber-Immune WAF (Embedded Coraza v3 + Official OWASP CRS v4), Learned SQL AST RASP, Stateful OpenAPI Shadow Honeypot & Self-Healing API Gateway** built on a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane. Protect **any** REST, GraphQL, or gRPC backend in **60 seconds** with our high-throughput **Go Edge Gateway (`gateway-go` with in-process Coraza CRS v4, HTTP/2 `h2c`, opt-in HTTP/3 QUIC, and Two-Tier Hybrid Consensus)**, our native **Proxy-WASM (`deploy/wasm`)** filter for Envoy/Istio/APISIX/Traefik, **Envoy `ext_authz`**, or a 3-line native SDK (**Node.js**, **Python ASGI/WSGI**, **Go `net/http`**, or **Java 17 / Spring Boot 3**) with **< 0.30 ms fast-path overhead** — unifying dual-window (`128 KB head + 16 KB tail`) O(1)-RAM streaming inspection, deterministic `failMode` (`open` + local high-confidence fallback or `closed` 503), Positive-Security OpenAPI 3.x validation, BOLA/IDOR guards, native GraphQL/gRPC parsers, Learned SQL AST Baseline RASP, 22-feature pure unsupervised ML, Stateful Shadow Honeypot deception, eBPF Falco/Tetragon remediation, auto-scaling, and self-healing with **zero mandatory paid APIs**.

---

## Architecture

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1 · HTTP/2 h2c · HTTP/3 QUIC · gRPC · GraphQL · WS| GW["Go Edge Gateway (gateway-go :8080)<br/>Embedded Coraza WAF v3 + OWASP CRS v4 PL1 · 128KB+16KB Peek · TLS/ACME"]
    Clients -.->|Optional Mesh Mode| Envoy["Envoy / Istio / APISIX<br/>Proxy-WASM Filter or ext_authz"]
    GW --> SVC["Protected Services (1..N)<br/>Node · Python ASGI/WSGI · Go · Java/Spring · Any HTTP App"]
    SVC <-->|Learned SQL AST RASP + DB Health Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Stateful OpenAPI Shadow Honeypot (:5000)<br/>Per-Attacker CRUD Isolation & Canaries"]
    eBPF["eBPF Sensors<br/>Falco · Tetragon"] -->|POST /api/v1/runtime/alerts| ENG

    GW -->|Borderline CRS & Layer 2 Escalation| ENG["AegisOS Autonomous Engine (:9000)<br/>OpenAPI · BOLA · GraphQL/gRPC · OWASP Rules · Tokenizer · 22-Feature Pure ML"]
    SVC -->|Authenticated HTTP/WS<br/>AEGIS_SDK_API_KEY| ENG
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

## Published Packages & Registries

AegisOS v6.0.0 is published across official language, container, and Kubernetes registries — 100% open-source (MIT) with zero paid APIs required:

| Component | Registry | Install / Pull Command |
|---|---|---|
| **AegisOS CLI (`aegis`)** | [PyPI (`aegis-os-cli`)](https://pypi.org/project/aegis-os-cli/) | `pip install aegis-os-cli` |
| **Node.js / Express SDK** | [npm (`aegis-sdk-node`)](https://www.npmjs.com/package/aegis-sdk-node) | `npm install aegis-sdk-node` |
| **Python ASGI & WSGI SDK** | [PyPI (`aegis-sdk-python`)](https://pypi.org/project/aegis-sdk-python/) | `pip install aegis-sdk-python` |
| **Go `net/http` SDK** | [pkg.go.dev (`sdk/go`)](https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/sdk/go) | `go get github.com/ABHIJEET5413/AegisOS/sdk/go` |
| **Go Edge Gateway (Coraza CRS v4)** | [pkg.go.dev (`gateway-go`)](https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/gateway-go) | `go get github.com/ABHIJEET5413/AegisOS/gateway-go` |
| **Java 17 / Spring Boot 3 SDK** | [Source / Maven (`sdk/java`)](sdk/java) | `io.aegisos:aegis-sdk-java:6.0.0` |
| **Kubernetes Helm Chart** | [Artifact Hub](https://artifacthub.io/packages/search?ts_query_web=aegis-os) · GHCR OCI | `helm upgrade --install aegis oci://ghcr.io/abhijeet5413/charts/aegis-os --version 6.0.0` |
| **Signed Multi-Arch Containers** | [GHCR (`amd64` + `arm64`)](https://github.com/ABHIJEET5413?tab=packages&repo_name=AegisOS) | `docker pull ghcr.io/abhijeet5413/aegis-gateway-go:6.0.0` *(plus `engine`, `gateway`, `honeypot`, `dashboard`, `standalone`, `wasm` — Cosign signed + SPDX SBOMs)* |

---

## 60-Second Quickstart

### Option A — High-Performance Go Edge Gateway with Embedded Coraza OWASP CRS v4 (Zero Code Changes)
```bash
GATEWAY_INLINE_PROTECT=true \
AEGIS_CRS_ENABLED=true \
AEGIS_CRS_PARANOIA_LEVEL=1 \
AEGIS_FAIL_MODE=open \
UPSTREAM_URL=http://your-app:8000 \
AEGIS_ENGINE_URL=http://engine:9000 \
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
AEGIS_HONEYPOT_URL=http://honeypot:5000 \
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
./aegis-gateway
```
*(Or run directly via the signed container `ghcr.io/abhijeet5413/aegis-gateway-go:6.0.0`, inside Envoy/Istio/APISIX/Traefik via the **Proxy-WASM filter** in [deploy/wasm/](deploy/wasm/) / `ghcr.io/abhijeet5413/aegis-wasm:6.0.0`, or **Envoy `ext_authz`** via [deploy/envoy/envoy.yaml](deploy/envoy/envoy.yaml) / `docker compose --profile envoy up -d`.)*

### Option B — 3-Line Native Middleware SDKs (with Learned SQL AST RASP & Deterministic `failMode`)

#### Node.js / Express (`npm install aegis-sdk-node` — CJS, ESM & TypeScript)
```javascript
const express = require('express');
const { aegisAutopilot, instrumentDb } = require('aegis-sdk-node');

const app = express();
const aegis = aegisAutopilot({ engineUrl: process.env.AEGIS_ENGINE_URL, apiKey: process.env.AEGIS_SDK_API_KEY, serviceName: 'billing-api', failMode: 'open' });
app.use(aegis);
// Optional Learned SQL AST Baseline RASP + DB latency/pool health:
// const pool = instrumentDb(pgPool, { dbType: 'postgres', aegis: aegis.aegis, rasp: { sqlStructureGuard: true, astLearning: true, mode: 'block' } });
```

#### Python — FastAPI / Starlette (ASGI) & Flask / Django (WSGI) (`pip install aegis-sdk-python`)
```python
from aegis_sdk import AegisMiddleware, AegisWSGIMiddleware, instrument_sqlalchemy
app.add_middleware(AegisMiddleware, engine_url="http://engine:9000", api_key=os.environ["AEGIS_SDK_API_KEY"], service_name="orders-api", fail_mode="open")
# Flask/Django WSGI: app.wsgi_app = AegisWSGIMiddleware(app.wsgi_app, ...)
```

#### Go Standard `net/http` (`go get github.com/ABHIJEET5413/AegisOS/sdk/go` — Zero External Dependencies)
```go
mw, _ := aegis.New(aegis.Config{EngineURL: os.Getenv("AEGIS_ENGINE_URL"), APIKey: os.Getenv("AEGIS_SDK_API_KEY"), ServiceName: "payments-go", FailMode: "open"})
defer mw.Close()
http.ListenAndServe(":8080", mw.Handler(mux))
```

#### Java 17 / Spring Boot 3 (`sdk/java` — Jakarta Servlet Filter, Auto-Config & JDBC/Process RASP)
```yaml
# application.yml with io.aegisos:aegis-sdk-java:6.0.0
aegis:
  enabled: true
  engine-url: http://engine:9000
  api-key: ${AEGIS_SDK_API_KEY}
  service-name: billing-java
  fail-mode: open
```

### Option C — AegisOS CLI (`aegis-os-cli`), Docker Compose, 1-Click Sandbox & Kubernetes Helm

Install the standalone CLI from PyPI (`pip install aegis-os-cli`) to bootstrap production credentials, validate deployments, and run empirical benchmarks:

```bash
# 1. Install the AegisOS CLI from PyPI (or `pip install -e .` from source)
pip install aegis-os-cli

# 2. Bootstrap cryptographically random scoped credentials (.env) & starter multi-service aegis.yaml
aegis init --service billing-api --driver docker --port 8000

# 3. Validate YAML schema, distinct key isolation/entropy, CORS hygiene, custom rule ReDoS safety & live endpoints
aegis doctor --config aegis.yaml --env-file .env
aegis doctor --config aegis.yaml --env-file .env --check-live --json

# 4. Run the full empirical performance & security benchmark suite
aegis benchmark
```

**CLI Command Reference (`aegis --help`):**
- `aegis init [--dir .] [--service api] [--driver docker|kubernetes|webhook|passive] [--port 8000] [--force]` — Generates `.env` (chmod `0600`) with distinct high-entropy scoped keys (`AEGIS_SDK_API_KEY`, `AEGIS_ADMIN_API_KEY`, `AEGIS_HONEYPOT_API_KEY`, `AEGIS_GATEWAY_CONTROL_TOKEN`, `AEGIS_JWT_SECRET`) plus a production `aegis.yaml`.
- `aegis doctor [--config aegis.yaml] [--env-file .env] [--check-live] [--json]` — Verifies all 4 scoped credentials, rejects wildcard `*` CORS, validates service scaling/governance configs, runs linear-time ReDoS safety checks on custom regex rules, and (`--check-live`) probes Engine health/auth enforcement, Gateway control plane, Honeypot, Redis, and PostgreSQL.
- `aegis benchmark` — Executes `benchmarks/run_benchmarks.py` for end-to-end throughput, latency, ML, and 4-layer detection verification.

**Full Platform Deployment:**
```bash
# Core stack (Go Edge Gateway + Coraza CRS v4 :8080, Engine :9000, Stateful Honeypot, War Room :3001)
docker compose up -d --build

# High-Availability stack (adds Redis 7 + Pooled PostgreSQL 16)
docker compose --profile ha up -d --build

# Public Read-Only Live Sandbox (Docker Compose, Fly.io fly.toml, or Render Blueprint render.yaml)
docker compose -f deploy/sandbox/docker-compose.sandbox.yml up -d --build

# Kubernetes Helm Chart directly from GHCR OCI / Artifact Hub
helm upgrade --install aegis oci://ghcr.io/abhijeet5413/charts/aegis-os --version 6.0.0 \
  --namespace aegis-system --create-namespace \
  --set credentials.existingSecret=aegis-credentials \
  --set gateway.implementation=go \
  --set gateway.crs.enabled=true
```

---

## Key v6.0 Production Capabilities

| Domain | Production Engineering Highlights |
|---|---|
| **Embedded Coraza WAF v3 + OWASP CRS v4 (`gateway-go`)** | Zero-disk-dependency `coraza-waf/v3` + embedded `coraza-coreruleset/v4` (`PL1` default, configurable `1..4`, `block \| honeypot \| monitor`, cross-platform `slashFS` for Windows/Linux/macOS) with O(1)-RAM bounded streaming cap (`<= 160 KB ProcessPartial`), RFC HTTP method hygiene (`AEGIS_ALLOWED_METHODS`), and **Two-Tier Coraza-to-Engine Hybrid Consensus** blocking corroborated/unambiguous attacks in sub-ms Go while escalating single-rule prose-ambiguous hits to AegisOS Engine for **0% FP** (`100.00%` True Negative on GoTestWAF). |
| **HTTP/3 (QUIC), Native `proxy-wasm` & Deterministic `failMode`** | Opt-in UDP **HTTP/3 QUIC** (`AEGIS_HTTP3_ENABLED=true`, `Alt-Svc: h3` advertisement) in `gateway-go`; compilable **Proxy-WASM WASI filter** (`deploy/wasm/`) for Envoy, Istio, APISIX & Traefik; and deterministic **`failMode` (`open` + local high-confidence fallback or `closed` 503)** across all 6 data planes (Go Gateway, Node Gateway, Node/Python/Go/Java SDKs). |
| **Learned SQL AST Baseline RASP & Full Java SDK Parity** | Linear-time **SQL AST structural skeleton allowlisting** (`extractSqlAstShape` / `SqlAstBaseline`) across Node, Python & Java SDKs detecting novel zero-day `sql_ast_drift` mutations with **0% FP** on parameterized ORM/JDBC queries; full Java 17 SDK parity (`headers_preview`, `failMode`, `SqlRaspGuard` JDBC `Connection` proxy, `ProcessRaspGuard`). |
| **Positive-Security OpenAPI, BOLA & GraphQL/gRPC** | Pre-compiled **OpenAPI 3.x request validator** (`off \| monitor \| enforce`), **BOLA/IDOR behavioral enumeration detector** (with Redis HA), linear-time **GraphQL AST guard**, **gRPC Protobuf UTF-8 wire scanner**, and **JSON-RPC 2.0** inspection. |
| **Stateful Honeypot, eBPF Bridge & 22-Feature Pure ML** | Per-attacker isolated CRUD **Stateful Shadow Honeypot** with canary exfiltration tracking; **Falco & Cilium Tetragon** eBPF alert bridge into Pillar 3; **22-feature 100% signature-free `IsolationForest`** (`0.0234 ms/event`, 0 regexes); strictly opt-in local **Ollama/Gemini** post-mortem advisor & STIX 2.1 federated threat sharing. |
| **Supply-Chain Provenance, HA Storage & 1-Click Sandboxes** | **SPDX SBOMs** (`anchore/sbom-action`), **Cosign keyless image signing**, and **GitHub Build Provenance Attestations** in `release.yml`; SQLite WAL or `psycopg_pool` PostgreSQL 16 + Redis 7 HA; 1-command **Fly.io** (`fly.toml`) & **Render** (`render.yaml`) live sandboxes; and War Room UI v6.0 surfacing Coraza CRS v4 & SQL AST RASP telemetry. |

---

## Empirical Benchmarks (Measured Live on v6.0 — Zero Inflated Scores)

Full per-category tables, Coraza ON vs OFF vs Node gateway comparison, 4-layer scientifically honest breakdown, and **both unmodified external scorecards** (`wallarm/gotestwaf` full-protocol + fixed dual-mode unseen OWASP CRS v4) live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Measured v6.0 Result | Gate |
|---|---|---|
| **External #1: `wallarm/gotestwaf` v0.5.8 (Full-Protocol REST + SOAP + GraphQL + gRPC + `non-crud`)** | **96.22% Overall** · **100.00% API Sec (`20/20` across GraphQL, gRPC, `non-crud`, REST, SOAP)** · **84.87% App TP (`581/681 = 85.32%` total TP; `100%` on all 8–128 KB padded RCE/SQLi/XSS)** · **100.00% True Negative (0/141 FP, 0/822 failed, 5.90s)** | **PASS** |
| **External #2 (Unseen, Fixed Harness): OWASP CRS v4 (`b8531dd`, 4,642 tests)** | **Full Edge (`gateway-go` + Coraza PL1 + Engine):** **94.71% Prec · 47.76% Recall (1,826/3,823) · 63.50% F1** (PHP **74.4%**, Java **66.9%**, XSS **61.2%**, Generic **54.3%**) vs **Engine-Only (no Coraza):** **92.80% Prec · 17.19% Recall (657/3,823) · 29.00% F1** *(2.78× recall jump)* | Honest Unseen |
| **Go Edge Gateway (Coraza ON vs OFF) vs Node Gateway** (2,000 reqs, c=32) | **Go + Coraza CRS v4 PL1: 2,588.3 req/s** (`p50: 11.50 ms`, `p95: 19.26 ms` — **1.53× Node**) · **Go Fast-Path (CRS OFF): 3,711.1 req/s** (`p50: 7.78 ms`, `2.19× Node`, `-bench`: `0.091 ms/op`) · **Node: 1,691.7 req/s** (`p50: 16.86 ms`) | **PASS** |
| **SDK Fast-Path Overhead** (Node / Python ASGI / Go `-bench`) | Node **+0.251 ms** · Python **+0.015 ms** · Go **0.142 ms/op** (`2,044 B/op`) · 1.5 MB SHA-256: **PASS** | **PASS** (< 0.5 ms) |
| **Concurrent Uncached `/api/v1/inspect`** (200 distinct reqs) | **647.1 req/sec** · **p50: 22.50 ms** · **p95: 30.25 ms** (6.6× under 200 ms timeout) | **PASS** (< 100 ms) |
| **Concurrent Burst `/api/v1/inspect`** (200 identical probes) | **1,181.4 req/sec** · **p50: 12.66 ms** · **p95: 16.14 ms** | **PASS** |
| **Vectorized Telemetry Ingestion** (60 × 40 = 2,400 events) | **5,219.4 events/sec** · concurrent `/health` **p95: 15.22 ms** | **PASS** (> 4,000/s) |
| **Compiled 22-Feature Pure ML Inference** (790 events) | **18.52 ms total** (**0.0234 ms / event**) · **100% Zero-Day Recall (30/30)** · **0.0% FPR** | **PASS** (< 0.12 ms) |
| **4-Layer Matrix (790 held-out reqs)** | Rules **85.29%** · Tokenizer **41.18%** · Pure ML **50.0%** (0% FPR) · Hybrid **100.0% Acc / 100.0% Rec / 0.0% FPR** | **PASS** |

---

## Repository Layout

```text
AegisOS/
├── gateway-go/             # Go Edge Gateway (Coraza WAF v3 + OWASP CRS v4 PL1, HTTP/2 h2c, HTTP/3 QUIC, 128KB+16KB peek, 9/9 tested packages)
├── gateway/                # Node.js multi-service streaming HTTP/WS proxy + Zero-Code Edge Protection Mode + failMode
├── sdk/
│   ├── node/               # aegis-sdk-node v6.0 (CJS + ESM + TS + Learned SQL AST RASP + failMode + 128KB+16KB peek + tests)
│   ├── python/             # aegis-sdk-python v6.0 (Pure ASGI + PEP 3333 WSGI + Learned SQL AST RASP + failMode + tests)
│   ├── go/                 # aegis-sdk-go v6.0 (Zero-dep Go net/http + wss:// TLS + failMode + dual-window peek + race tests)
│   └── java/               # aegis-sdk-java v6.0 (Java 17 Jakarta Servlet Filter + Spring Boot 3 + JDBC/Process RASP + JUnit 5)
├── engine/                 # Autonomous MAPE-K Engine (OpenAPI, BOLA, GraphQL/gRPC, OWASP rules, Tokenizer, Pure ML, eBPF, LLM, Fed)
├── honeypot/               # Stateful multi-turn OpenAPI 3.x Shadow Honeypot + per-attacker CRUD isolation + canaries
├── dashboard/              # Authenticated React + TypeScript War Room v6.0 (Coraza CRS v4 & SQL AST RASP UI, code-split)
├── website/                # SEO-optimized pre-rendered docs & landing site (sitemap.xml, robots.txt, JSON-LD, OG cards)
├── cli/                    # Installable `aegis` CLI (`aegis init`, `aegis doctor`, `aegis benchmark`)
├── deploy/
│   ├── wasm/               # Native Proxy-WASM WASI filter (`aegis_filter.wasm`) for Envoy, Istio, APISIX & Traefik
│   ├── envoy/              # Envoy HTTP ext_authz integration config & guide
│   ├── sandbox/            # 1-Click Public Read-Only Live Sandboxes (Docker Compose, Fly.io fly.toml, Render render.yaml)
│   ├── helm/aegis-os/      # Artifact Hub-ready Helm chart v6.0 (Coraza Go Edge, HTTP/3 QUIC, Envoy ext_authz, PVCs, PDB, HPA)
│   └── kubernetes/         # Hardened Kustomize manifests, Falco Sidekick values & Cilium Tetragon TracingPolicy
├── tests/                  # Full-stack E2E security regressions + Live PostgreSQL 16 & Redis 7 HA test suite
├── benchmarks/             # Coraza Go vs Node gateway, SDK/Engine perf, full-protocol GoTestWAF & dual-mode unseen OWASP CRS v4 runner
└── docs/                   # ARCHITECTURE, SDK_INTEGRATION, DEPLOYMENT, SECURITY, BENCHMARKS, DISCOVERABILITY_AND_LAUNCH
```

---

## Documentation & Community

- **Docs & Landing Site**: [abhijeet5413.github.io/AegisOS](https://abhijeet5413.github.io/AegisOS/) (source in [website/](website/))
- [Architecture & MAPE-K Design](docs/ARCHITECTURE.md)
- [Integration Guide (Coraza Go Edge, Proxy-WASM, Envoy `ext_authz`, Node, Python, Go & Java)](docs/SDK_INTEGRATION.md)
- [Deployment Guide (CLI, Docker Compose, Fly.io/Render Sandbox, eBPF Falco/Tetragon, Kubernetes & Helm)](docs/DEPLOYMENT.md)
- [Empirical Benchmark Report, GoTestWAF Full-Protocol & Unseen OWASP CRS v4 Scorecards](docs/BENCHMARKS.md)
- [Discoverability, Supply-Chain Release & Launch Playbook](docs/DISCOVERABILITY_AND_LAUNCH.md)
- [Security Policy](SECURITY.md) · [Threat Model](docs/SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

## License

Released under the [MIT License](LICENSE).
