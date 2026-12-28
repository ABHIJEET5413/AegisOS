# AegisOS v4.0 — Production Architecture & Engineering Specification

## 1. Platform Overview

**AegisOS** is an application-agnostic, multi-service **Autonomous Cyber-Immune & Self-Healing Platform** engineered around a closed-loop **MAPE-K (Monitor, Analyze, Plan, Execute, Knowledge)** control plane. Engineering teams can either deploy **Zero-Code Edge Protection Mode** (`GATEWAY_INLINE_PROTECT=true`) in front of *any* HTTP backend language (Java, Rust, PHP, Ruby, .NET, monoliths) or attach a lightweight middleware SDK (`aegis-sdk-node` for Node.js/Express, `aegis-sdk-python` for Python ASGI/WSGI, or `aegis-sdk-go` for Go `net/http`) in three lines of code, enabling autonomous security defense, active deception, auto-scaling, self-healing, and performance/database health management across heterogeneous fleets.

---

## 2. System Topology

```mermaid
flowchart LR
    Clients["External Clients / Load Balancers"] -->|HTTP/1.1, WS, SSE| GW["Streaming Edge Gateway (:8080)<br/>Zero-Code Edge Mode · Host/Path Pools · Anti-Spoofing"]
    GW -->|Upstream Keep-Alive Pool| SVC["Protected Backend Services (1..N)<br/>Node / Python ASGI+WSGI / Go / Any HTTP App"]
    SVC <-->|DB Instrumentation Hooks| AppDB[("Service Databases<br/>Postgres / MySQL / SQLite")]
    SVC -.->|Silent Proxy for Trapped Clients| HP["Dynamic OpenAPI Shadow Honeypot (:5000)<br/>Schema-Driven Canary Synthesis"]

    SVC -->|Authenticated HTTPS/WS<br/>AEGIS_SDK_API_KEY| ENG["AegisOS Autonomous Engine (:9000)<br/>Canonicalizer · 36 OWASP Rules · Tokenizer · 22-Feature Pure ML"]
    HP -->|Authenticated Forensic Stream<br/>AEGIS_HONEYPOT_API_KEY| ENG
    ENG <-->|SQLite WAL or Pooled PostgreSQL| DB[("Knowledge Store")]
    ENG <-->|Optional Distributed State & Pub/Sub| Redis[("Redis")]
    ENG -->|Docker / K8s / HMAC Webhook / Passive| Infra["Orchestrator Drivers"]
    ENG -->|Authenticated Control API<br/>AEGIS_GATEWAY_CONTROL_TOKEN| GW
    ENG -->|Slack / Discord / PagerDuty / Webhook| Alerts["Alert Dispatcher"]
    ENG -->|Prometheus /metrics + OTLP| Obs["Observability Stack"]
    ENG <-->|JWT Admin Auth + WS /ws/dashboard| UI["War Room Control Center (:3001)"]
```

---

## 3. Control-Plane & Transport Security Model

Every Engine and Gateway control endpoint enforces scoped authentication with constant-time digest validation (`hmac.compare_digest` / `crypto.timingSafeEqual`):

| Scope | Credential / Header | Authorized Surface |
|---|---|---|
| **SDK Data & Control Plane** | `X-Aegis-SDK-Key` (`AEGIS_SDK_API_KEY`) or WS `?api_key=` / header | `POST /api/v1/inspect`, `POST /api/v1/telemetry`, `POST /api/v1/db/telemetry`, `GET /api/v1/sdk/policy`, `WS /ws/sdk` |
| **Shadow Honeypot Forensics** | `X-Aegis-Honeypot-Key` (`AEGIS_HONEYPOT_API_KEY`) | `POST /api/v1/honeypot/events`, `POST /api/v1/honeypot/canary-hit` |
| **Admin & War Room Control** | `Authorization: Bearer <JWT>` (exchanged via `POST /api/v1/auth/login` using `AEGIS_ADMIN_API_KEY`) or `X-Aegis-Admin-Key` | `GET /api/v1/state`, `CRUD /api/v1/rules`, `POST /api/v1/rules/{id}/approve\|reject`, `CRUD /api/v1/services`, `POST /api/v1/ml/{service}/retrain`, `POST /api/v1/honeypot/specs/{service}`, `WS /ws/dashboard` |
| **Gateway Upstream Control** | `X-Aegis-Gateway-Token` (`AEGIS_GATEWAY_CONTROL_TOKEN`) | `GET/POST /upstreams` on Gateway control port (`:8081`, bound to `127.0.0.1` by default) |

- **Fail-Closed Production Startup**: When `AEGIS_ENV=production`, Engine startup aborts immediately if any required key is unset. In explicit `AEGIS_ENV=development` mode, cryptographically random ephemeral keys are generated and logged with a startup warning.
- **Strict CORS**: Driven strictly by `CORS_ORIGINS` allowlist; wildcard `*` origins with credentials are disallowed.

---

## 4. Anti-IP-Spoofing & Edge Trust Boundaries

- Both SDKs default to `trustProxy = false`. When deployed behind a reverse proxy or ingress controller, operators specify explicit CIDR/IP allowlists via `trustedProxies` (e.g., `["127.0.0.1/32", "10.0.0.0/8"]`).
- Client IP extraction inspects the peer socket address first; only if the socket peer belongs to `trustedProxies` does it parse `X-Forwarded-For` from **right-to-left**, stopping at the first untrusted hop.
- The Gateway strips any untrusted client-supplied `X-Aegis-Client-Ip` header at ingress before setting the verified client address.

---

## 5. Safe HTTP Caching & Streaming Body Guarantees

### Safe Caching Contract (Zero Cross-User Data Leakage)
- Requests containing `Authorization`, `Cookie`, or `Proxy-Authorization` are never cached unless explicitly marked public by policy.
- Request and response `Cache-Control` directives (`no-store`, `no-cache`, `private`, `max-age`) are strictly honored; responses setting `Set-Cookie` or `Vary: *` are never cached.
- Response `Vary` headers (e.g., `Accept-Encoding`, `Accept-Language`) are folded into cache keys.
- Memory is bounded by both `maxEntryBytes` and total `maxMemoryBytes` with byte-accurate LRU eviction.

### Streaming-Safe Body Inspection (128 KB Deep Inspection & Multi-MB Uploads)
- **Python ASGI & WSGI SDKs**: Read downstream chunks incrementally, copying only up to `max_inspect_bytes` (default **128 KB / `131072`**, configurable up to 256 KB) into an inspection window while forwarding every chunk unmodified to FastAPI/Starlette/Flask/Django (zero truncation on > 1.5 MB uploads).
- **Node.js & Go SDKs + Zero-Code Gateway**: Use non-destructive bounded stream peeking (`req.unshift` / `io.MultiReader`) so padded 100 KB+ attacks are always caught while multi-MB benign JSON and binary multipart uploads stream byte-for-byte intact.
- **Streaming Gateway**: Uses native Node `http.request` piping with keep-alive connection pooling (`http.Agent`), per-service `host_match` & longest `path_prefix` routing pools, optional `GATEWAY_INLINE_PROTECT=true` Zero-Code Edge Mode, enforced `MAX_BODY_BYTES` (`413 Payload Too Large`), full `upgrade` proxying for WebSockets/SSE, and safe upstream retries exclusively for idempotent methods (`GET`, `HEAD`, `OPTIONS`) prior to sending response headers.

---

## 6. Per-Service Pure Unsupervised ML & ReDoS-Safe Adaptive Immunity

### Application-Agnostic 22-Feature Pure Unsupervised ML (`IsolationForest`)
- Every protected `service_name` operates independently with its own feature baseline and persisted `IsolationForest + StandardScaler` model trained strictly on **22 purely statistical, structural, encoding, and behavioral features** (ZERO regexes, ZERO attack keywords, ZERO tokenizer scores — strictly isolated from Layer 1).
- New services initialize in `learning` mode, capturing real normal traffic feature vectors (route template depth/length, unigram & bigram Shannon entropy, parameter value length variance, per-route payload size z-score, route/method surprisal, encoding layers decoded, obfuscation delta, client RPM & burst z-score, error ratio).
- Once `min_baseline_samples` is reached, the Engine trains and percentile-calibrates the service model off the event loop (`asyncio.to_thread`) and compiles a bit-exact lock-free tree walker (`_CompiledIsolationForest`, with optional `onnxruntime` acceleration) before transitioning to `active` (or `shadow`) scoring.
- Telemetry batches combine vectorized Cython batch scoring + DB persistence in a single off-loop thread hop, eliminating event-loop stalls under concurrent load.

### ReDoS-Safe Adaptive Immunity with Governance
- Candidate rules extracted from Shadow Honeypot captures pass three mandatory gates:
  1. **ReDoS Static Analyzer**: Rejects nested quantifiers, backreferences, unbounded lookbehinds, and excessive pattern complexity; enforces linear-time matching with literal pre-screen tokens.
  2. **Live Benign Corpus Regression Gate**: Validated with 0% false positives against the service's rolling ring buffer of recent real `NORMAL` traffic **plus** a built-in benign edge-case corpus (apostrophes like `O'Brien`, GraphQL queries, nested JSON, JWTs, URLs).
  3. **Governance Lifecycle**: Configurable per service as `auto_deploy`, `shadow` (observes live matches for `shadow_rule_duration_sec` before promotion), or `approval_required` (admin approves/rejects in War Room).

---

## 7. Multi-Service Data Layer & Pluggable Orchestration

- **Bounded TelemetryMonitor**: Normalizes dynamic route segments (`/users/42` -> `/users/{id}`, UUIDs -> `{uuid}`, hex hashes -> `{hash}`) and periodically evicts idle per-IP tracking entries to guarantee constant memory bounds.
- **Dual Storage Backends**: Embedded **SQLite WAL** (zero-ops default) and **PostgreSQL** (`DATABASE_URL`) behind a unified async-offloaded `KnowledgeStore` with automated retention pruning (`RETENTION_DAYS`, `MAX_TRAFFIC_ROWS`) and WAL checkpointing.
- **Optional Redis Distributed State (`REDIS_URL`)**: Consistent sliding-window rate limiting across replicas, shared trapped-client registry, optional shared response cache, and Pub/Sub sync across HA Engine instances, with automatic circuit-breaker fallback to local memory.
- **Orchestrator Drivers (`engine/executor/drivers/`)**:
  - `DockerDriver`: Manages containers labeled `aegis.service=<name>`.
  - `KubernetesDriver`: Scales Deployments, monitors Pod phases/OOMKills, collects Pod logs, and evicts unhealthy Pods via the official Kubernetes Python client.
  - `WebhookDriver`: Dispatches HMAC-SHA256 signed lifecycle webhooks for ECS, Nomad, or VM autoscaling groups.
  - `PassiveDriver`: Pure security, caching, rate-limiting, DB health, and observability without modifying compute infrastructure.
- **Dynamic OpenAPI Shadow Honeypot**: Loads any service's OpenAPI 3.x specification and/or passively learned response shapes to synthesize schema-valid, watermarked canary payloads (canary tokens, decoy JWTs, decoy emails/IDs) and detects downstream canary token exfiltration/reuse.
- **Observability & DB Health**: Prometheus `/metrics` on Engine and SDKs, structured JSON logging with `X-Request-ID`, optional OTLP tracing, Slack/Discord/PagerDuty/Webhook alerting, and lightweight SDK DB hooks (`pg`, `mysql2`, `better-sqlite3`, `sqlalchemy`, `asyncpg`) feeding slow-query and connection-pool telemetry into Pillar 4.
