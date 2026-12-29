# AegisOS v7.0 — Production Architecture & Engineering Specification

## 1. Platform Overview

**AegisOS v7.0** is an application-agnostic, multi-service **Autonomous Cyber-Immune WAF (In-Process Adaptive Coraza v3 + Official OWASP CRS v4), In-Process Go Layer-2 Engine (22-Feature Pure ML + OpenAPI 3.x + BOLA/IDOR + JA4/JA4H), Zero-Code Auto-RASP & Self-Healing Platform** engineered around a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane — running 100% locally with **$0 mandatory cloud/API cost**:
- **Zero-Code Go Edge Gateway (`gateway-go`)** executing BOTH **Layer 1** (Adaptive Per-Session Coraza WAF v3 + OWASP CRS v4 `PL1 → PL2/PL3`, RFC HTTP method hygiene, **JA4 TLS ClientHello + JA4H HTTP fingerprinting**) AND **Layer 2** (**In-Process Go 22-Feature Pure `IsolationForest` synced via `ML_MODEL_SYNC` with `< 1e-15` Python parity**, **Positive-Security OpenAPI 3.x validator via `SCHEMA_SYNC`**, and **BOLA/IDOR enumeration guard**) locally in Go with zero Python HTTP round-trips, alongside native HTTP/2 (`h2c` & TLS), opt-in **HTTP/3 (QUIC)**, TLS cert hot-reload, ACME auto-TLS, deterministic `failMode`, and O(1)-RAM dual-window (`128 KB head + 16 KB tail`) streaming inspection,
- **Compact TinyGo Proxy-WASM Edge Filter (`deploy/wasm/aegis_filter.wasm`, `148 KB`, zero-regex)** verified live inside `envoyproxy/envoy:v1.31-latest` V8 Wasm for Envoy, Istio, APISIX, and Traefik,
- **Envoy `ext_authz` Adapter (`POST /api/v1/ext_authz`)** inside existing Envoy / Istio / Contour meshes,
- **Zero-Code Auto-Instrumentation RASP Agents & 3-Line SDKs** (`aegis-sdk-node` + `--require aegis-sdk-node/register`, `aegis-sdk-python` + `aegis-run`, `aegis-sdk-go`, and `io.github.abhijeet5413:aegis-sdk-java` + `-javaagent` + Spring `DataSource` `BeanPostProcessor`), and
- **Enterprise Control Plane**: 4-role multi-tenant RBAC (`viewer | secops | sre | admin`), zero-dependency RFC 8017 RS256 OIDC/JWKS SSO, and cryptographically SHA-256 hash-chained tamper-evident audit logs (`GET /api/v1/audit/verify`).

---

## 2. System Topology

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1 · HTTP/2 h2c · gRPC · GraphQL · WS| GW["Go Edge Gateway (gateway-go :8080)<br/>Zero-Code Edge Mode · Dual-Window 128KB+16KB Peek · TLS/ACME"]
    Clients -.->|Optional Mesh Mode| Envoy["Envoy Proxy (ext_authz)"]
    GW --> SVC["Protected Services (1..N)<br/>Node · Python ASGI/WSGI · Go · Java/Spring · Any HTTP App"]
    SVC <-->|Code-Sink RASP + DB Health Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Stateful OpenAPI Shadow Honeypot (:5000)<br/>Per-Attacker CRUD Isolation & Canary Tracking"]
    eBPF["eBPF Runtime Sensors<br/>Falco · Cilium Tetragon"] -->|POST /api/v1/runtime/alerts| ENG

    SVC -->|Authenticated HTTP/WS<br/>AEGIS_SDK_API_KEY| ENG["AegisOS Autonomous Engine (:9000)<br/>Canonicalizer · OpenAPI Validator · BOLA · GraphQL/gRPC · OWASP Rules · Tokenizer · 22-Feature Pure ML"]
    Envoy -->|POST /api/v1/ext_authz| ENG
    HP -->|Authenticated Forensics<br/>AEGIS_HONEYPOT_API_KEY| ENG
    ENG <-->|SQLite WAL or Pooled PostgreSQL| DB[("Knowledge Store")]
    ENG <-->|Optional Distributed State & Pub/Sub| Redis[("Redis")]
    ENG -->|Docker · Kubernetes · HMAC Webhook · Passive| Infra["Orchestrator Drivers"]
    ENG -->|Authenticated Control API<br/>AEGIS_GATEWAY_CONTROL_TOKEN| GW
    ENG -->|Opt-In Local Ollama / Gemini| LLM["Post-Mortem & Draft Patch Advisor (none default)"]
    ENG -->|Opt-In STIX 2.1 / HMAC Peer Feeds| Fed["Federated Threat-Intel Exchange"]
    ENG -->|Slack · Discord · PagerDuty · Webhook| Alerts["Alert Dispatcher"]
    ENG -->|Prometheus /metrics · OTLP| Obs["Observability Stack"]
    ENG <-->|Admin JWT + WS /ws/dashboard| UI["War Room Control Center (:3001)"]
```

---

## 3. Control-Plane & Transport Security Model

Every Engine and Gateway control endpoint enforces scoped authentication with constant-time digest validation (`hmac.compare_digest` / `crypto.timingSafeEqual` / `subtle.ConstantTimeCompare`):

| Scope | Credential / Header | Authorized Surface |
|---|---|---|
| **SDK, Gateway, Envoy & eBPF Data Plane** | `X-Aegis-SDK-Key` (`AEGIS_SDK_API_KEY`) or WS `?api_key=` / header | `POST /api/v1/inspect`, `ALL /api/v1/ext_authz`, `POST /api/v1/telemetry`, `POST /api/v1/db/telemetry`, `POST /api/v1/rasp/events`, `POST /api/v1/runtime/alerts`, `GET /api/v1/sdk/policy`, `WS /ws/sdk` |
| **Shadow Honeypot Forensics** | `X-Aegis-Honeypot-Key` (`AEGIS_HONEYPOT_API_KEY`) | `POST /api/v1/honeypot/events`, `POST /api/v1/honeypot/canary-hit` |
| **Admin & War Room Control** | `Authorization: Bearer <JWT>` (exchanged via `POST /api/v1/auth/login` using `AEGIS_ADMIN_API_KEY`) or `X-Aegis-Admin-Key` | `GET /api/v1/state`, `CRUD /api/v1/rules`, `POST /api/v1/rules/{id}/approve\|reject`, `CRUD /api/v1/services`, `POST /api/v1/schemas/{service}`, `PUT /api/v1/schemas/{service}/mode`, `GET /api/v1/bola/alerts`, `GET /api/v1/runtime/alerts`, `GET /api/v1/rasp/events`, `POST /api/v1/incidents/{id}/postmortem\|suggest-rule`, `GET /api/v1/threat-intel/export`, `POST /api/v1/ml/{service}/retrain`, `WS /ws/dashboard` |
| **Read-Only Sandbox Mode (Opt-In)** | `POST /api/v1/auth/sandbox-token` (only when `AEGIS_READONLY_DEMO=true`) | Read-only War Room telemetry & safe `POST /api/v1/sandbox/probe`; all mutating admin endpoints return `403 Forbidden` |
| **Gateway Upstream Control** | `X-Aegis-Gateway-Token` (`AEGIS_GATEWAY_CONTROL_TOKEN`) | `GET/POST /upstreams` on Gateway control port (`:8081`, bound to `127.0.0.1` by default) |

- **Fail-Closed Production Startup**: When `AEGIS_ENV=production`, Engine and Gateway startup abort immediately if any required key is unset.
- **Strict CORS**: Driven strictly by `CORS_ORIGINS` allowlist; wildcard `*` origins with credentials are disallowed.

---

## 4. Deep Request Inspection, Protocol Parsers & Streaming Safety

### Dual-Window Streaming Peek (`128 KB Head + 16 KB Tail`, O(1) RAM)
- Implemented across **Go Edge Gateway (`gateway-go`)**, **Node Gateway (`gateway/`)**, and all four SDKs (**Node**, **Python ASGI/WSGI**, **Go**, **Java**).
- Payloads `<= 144 KB` are inspected completely before forwarding; multi-MB payloads stream with O(1) RAM (`128 KB` head buffer + `16 KB` circular `TailRingBuffer`), catching trailing padded payloads while forwarding `1.5 MB+` benign JSON & multipart binary uploads SHA-256 byte-for-byte intact.

### Positive-Security OpenAPI 3.x Validator & API Security Guards
- **OpenAPI 3.x Validator (`engine/analyzer/schema_validator.py`)**: Reuses specs uploaded via `POST /api/v1/schemas/{service}` (`off | monitor | enforce`) to detect undocumented shadow endpoints, disallowed HTTP methods, invalid param types/formats/enums, missing required JSON fields, and mass-assignment injections (`additionalProperties: false` / privilege escalation fields).
- **BOLA / IDOR Behavioral Guard (`engine/analyzer/bola_detector.py`)**: Bounded sliding-window tracker keyed by `(service, actor_identity_hash, normalized_route_template)` with optional Redis HA backing, detecting high distinct object-ID cardinality, sequential numeric/UUID sweeps, and high 401/403/404 probe ratios.
- **Native GraphQL, gRPC & JSON-RPC Parsers (`engine/analyzer/protocol_parsers.py`)**:
  - Linear-time GraphQL lexical/AST analyzer enforcing `max_depth`, `max_aliases`, `max_selection_fields`, `max_batch_size`, and optional `block_introspection` while extracting arguments/variables into `PreparedRequest`.
  - Non-destructive gRPC / gRPC-Web 5-byte LPM frame validator and wire-type-2 Protobuf UTF-8 string extractor preserving upstream binary frames intact.
  - JSON-RPC 2.0 `method` and `params` inspection.

### Single-Pass `PreparedRequest` + 22-Feature Pure Unsupervised ML
- Every inspected request is canonicalized once (`engine/analyzer/canonicalizer.py`: multi-pass URL decode, IIS `%uXXXX`, overlong UTF-8, Unicode path confusables, Tomcat `..;/`, backslash folding, dot-segment resolution, HTML5 entities, UTF-7, SQL comments, safe Base64 extraction) and shared across Layer 1 (ReDoS-verified OWASP rules + O(n) SQLi/XSS lexical tokenizer) and Layer 2 (**22-feature 100% signature-free `IsolationForest`** executed via bit-exact compiled tree traversal with optional `onnxruntime`).

---

## 5. Defense in Depth: Code-Sink RASP, Stateful Honeypot, eBPF Bridge & Opt-In Advisors

- **Learned SQL AST Baseline RASP (`sdk/node/src/dbHealth.js`, `sdk/python/aegis_sdk/db_health.py`, `sdk/java/.../SqlRaspGuard.java`)**: Opt-in driver-sink SQL lexical AST structural skeleton allowlist (`astLearning: true`, catches novel zero-day `sql_ast_drift` structural mutations with 0% FP on parameterized ORM/JDBC queries) plus process-execution sink guard (`guardProcessSpawn` / `guard_subprocess` / `ProcessRaspGuard`) reporting verified anomalies to `POST /api/v1/rasp/events`.
- **Stateful Multi-Turn Shadow Honeypot (`honeypot/sessionStore.js`, `honeypot/synthesizer.js`)**: Maintains isolated per-attacker CRUD collection state in a bounded TTL LRU store (with optional `REDIS_URL` replication), persists attacker `POST`/`PUT`/`PATCH`/`DELETE` mutations across turns, issues watermarked decoy JWTs/canaries, tracks canary exfiltration, and emits enriched multi-turn timelines to the Engine.
- **eBPF Runtime Security Bridge (`POST /api/v1/runtime/alerts`)**: Ingests Falco webhook JSON, Cilium Tetragon `process_exec`/`process_kprobe`, and generic runtime compromise alerts into Pillar 3 (`quarantine_or_replace`) with strict cooldown, hourly cap, and per-service `audit | dry_run | autonomous` safety modes.
- **Opt-In LLM Post-Mortem & Virtual-Patch Advisor (`engine/analyzer/llm_advisor.py`)**: Disabled by default (`AEGIS_LLM_PROVIDER=none`). Supports local `ollama` (zero paid APIs) or opt-in `gemini`; draft patches are strictly ReDoS-verified and stored as `pending_review` (never auto-activated).
- **Opt-In Federated Threat-Intel Sharing (`engine/analyzer/threat_feeds.py`)**: Disabled by default (`AEGIS_FEDERATED_EXPORT_ENABLED=false`). Publishes PII-scrubbed STIX 2.1 or compact JSON indicators (`GET /api/v1/threat-intel/export`) and subscribes to HMAC-verified peer feeds (`AEGIS_PEER_FEEDS`) alongside public CIDR blocklists (`AEGIS_THREAT_FEEDS`).
