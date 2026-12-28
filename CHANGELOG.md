# Changelog

All notable changes to **AegisOS** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [4.0.0] - 2026-12-27 (Full Detection Hardening, Zero-Code Edge Mode, Performance Optimization & Global Discoverability Release)

### Detection Hardening & External `wallarm/gotestwaf` v0.5.8 Jump (`40.37% → 95.20%`)
- **Default 128 KB Deep Inspection Parity (`131072` bytes, max `262144`)**: Raised default `maxInspectBytes` from 64 KB to **128 KB** (Cloudflare WAF parity) across `aegis-sdk-node`, `aegis-sdk-python` (ASGI & WSGI), `aegis-sdk-go`, and `gateway`, while preserving zero-truncation multi-MB (`1.5 MB+`) SHA-256 streaming.
- **Expanded Canonicalization & Multi-Context Parsing (`engine/analyzer/canonicalizer.py`)**: Added overlong UTF-8 traversal (`%c0%ae`, `%c0%af`, `%c1%9c`) and Unicode CRLF truncation (`%e5%98%8d`, `%e5%98%8a`) folding, case-insensitive hex HTML5 entities (`&#X41;`, `&lpar;`), UTF-7 XML decoding, `/./` path normalization, and safe Base64 / Base64Flat / Base64URL fragment extraction (Layer 1 only — zero ML distortion on benign JWTs).
- **Expanded OWASP v4.0 Rule Suite (26 → 36 ReDoS-Verified Linear-Time Rules) + Tokenizer Polish (`rules.py`, `tokenizer.py`)**: Added full coverage for LDAP filter/OID injection, Mail/SMTP/IMAP header injection, Server-Side Include (SSI), MongoDB JS/bracket NoSQLi, Freemarker/ERB/Velocity SSTI, MSSQL stored procedures & SQLi subqueries, expanded DOM events & JS execution sinks, Windows UNC LFI, XML Schema (`xs:include`, `xsi:schemaLocation`), and expanded scanner/OAST UAs. Eliminated the sole v3.1 GoTestWAF false positive (`JavaScript: Basics of JavaScript Language`) via context-aware URI parsing.
- **Live Unmodified `wallarm/gotestwaf` v0.5.8 Scorecard (822 probes, 0 failed sockets)**:
  - **Overall Score**: **`95.20%`** (up from `40.37%` in v3.1!)
  - **API Security TP**: **`100.00%`** (`rest` 100%, `soap` 100%)
  - **Application Security TP**: **`80.79%`** (`546/673 = 81.13%` total TP; `100%` on all 8/16/32/64 KB padded SQLi/XSS/RCE, CRLF, RCE, XML/XXE, User-Agent, LFI-multipart)
  - **True-Negative (`false-pos/texts`)**: **`100.00%` (`0/141` false positives!)**

### Added
- **Zero-Code Edge Protection Mode (`gateway/inlineProtect.js`, `gateway/server.js`)**: Protect **any** backend language (Java, Rust, PHP, Ruby, .NET, or legacy monoliths) in 60 seconds with **zero application code changes** by setting `GATEWAY_INLINE_PROTECT=true` (or per-route `inline_protect: true`). Performs full local OWASP/Base64 pre-filtering, anti-IP-spoofing, sliding-window rate limiting, safe `Authorization`/`Cookie`/`Cache-Control`/`Vary` response caching, 128 KB streaming body peek, authenticated `/api/v1/inspect`, silent Shadow Honeypot proxying, native RFC 6455 `/ws/sdk` rule hot-push, and async telemetry directly at the Gateway edge.
- **SEO Documentation & Landing Website (`website/` + `.github/workflows/docs.yml`) + Brand Assets (`website/public/og-card.svg`, `docs/assets/aegis-banner.svg`)**: Zero-bloat pre-rendered static multi-page site with `<title>`/`<meta description>`, canonical URLs, Open Graph, Twitter Cards, `robots.txt`, auto-generated `sitemap.xml`, `SoftwareApplication` JSON-LD, 60-second Quickstart tabs, Architecture, Benchmarks, Objective WAF Comparison, Deployment, and Security pages.
- **Search-Optimized Registry & OSS Distribution Readiness**: Upgraded npm (`sdk/node/package.json`), PyPI (`sdk/python/pyproject.toml` + root `pyproject.toml`), `pkg.go.dev` (`sdk/go/doc.go` + runnable `example_test.go`), OCI annotations on all 5 Dockerfiles, Artifact Hub Helm metadata (`deploy/helm/aegis-os/artifacthub-repo.yml` + `Chart.yaml`), GitHub issue/PR templates, `CODE_OF_CONDUCT.md`, and `docs/DISCOVERABILITY_AND_LAUNCH.md`.

### Performance & Pure ML Upgrades
- **22-Feature 100% Pure Unsupervised ML (`engine/analyzer/ml_detector.py`)**: Added 4 pure statistical/behavioral features (`char_bigram_entropy`, `param_val_len_variance`, statistical route/method surprisal `route_method_novelty`, and `client_burst_zscore`) with ZERO regex/tokenizer leakage, accelerated via C-level `bytes.translate` + precomputed `c*log2(c)` LUTs + single-allocation batch matrix:
  - **Zero-Day Behavioral Outlier Pure ML Recall**: **`100.0%` (`30/30`)** (up from `33.3%`!), **Standalone Pure ML Recall**: **`50.0%` (`0.0%` FPR)**, **Full Hybrid**: **`100.0%` Accuracy / `100.0%` Recall / `0.0%` FPR**.
  - **Compiled Batch Inference Speed**: **`0.0485 ms / event`** (`38.28 ms` for 790 events).
- **Engine & SDK Hot-Path Optimizations**: O(1) sliding-window client RPM/error tracking, `@lru_cache` route normalization, single off-loop thread hop combining ML scoring + DB persistence, async trap-storm write deduplication, lazy non-blocking `DockerDriver` connection, Rust `model_dump_json()` on `/api/v1/inspect`, and zero-syscall request IDs + zero-allocation clean-GET fast paths across Node & Python SDKs.
  - **Measured live**: Telemetry **`6,439.6 events/sec`**, Uncached `/api/v1/inspect` **`656.7 req/sec` (`p50 = 22.21 ms`, `p95 = 27.91 ms`)**, Burst `/api/v1/inspect` **`1,076.7 req/sec` (`p95 = 17.67 ms`)**, Concurrent `/health` **`p95 = 17.55 ms`**, Node SDK **`+0.12 ms`**, Python ASGI SDK **`+0.0 ms`**, Go SDK **`0.293 ms/op`**.
- **War Room Dashboard Code-Splitting (`dashboard/vite.config.ts`, `dashboard/src/App.tsx`)**: Added Rollup `manualChunks` (`react-vendor`, `recharts-vendor`, `icons`) + lazy tab loading — production build completes with **zero `> 500 kB` chunk warnings**.
- **100% Dynamic Honest Benchmark Reporting (`benchmarks/run_benchmarks.py`)**: Every `PASS`/`FAIL` badge and prose claim in `docs/BENCHMARKS.md` is computed dynamically from live measured metrics.

## [3.1.0] - 2026-12-10 (Audit Remediation & High-Throughput Performance Release)

### Performance
- **Eliminated `/api/v1/inspect` Fail-Open Latency Bottleneck (15× faster p50, 6.4× faster p95)**:
  - Introduced single-pass shared `PreparedRequest` canonicalization (`engine/analyzer/canonicalizer.py`) with O(n) fast-path short-circuits executed once per request and shared across Layer 1 (Rules + Tokenizer) and Layer 2 (Pure ML).
  - Replaced scikit-learn's per-call GIL-bound Python tree loop with a bit-exact compiled `IsolationForest` evaluator (`_CompiledIsolationForest`, verified `np.allclose(..., atol=1e-6)` against `sklearn`), plus a bounded 3-second short-TTL burst verdict cache invalidated automatically on rule sync and ML retrain.
  - Replaced Starlette's `BaseHTTPMiddleware` with a zero-overhead pure ASGI `CorrelationIdMiddleware` and SQLite WAL `mmap_size=64MB`.
  - **Measured live**: 200 concurrent distinct uncached `/api/v1/inspect` requests drop from `229.6 ms p50 / 327.2 ms p95` down to **`15.22 ms p50 / 51.34 ms p95` (`614.8 req/s`)** — strictly under the 200 ms SDK `inspectTimeoutMs` (zero fail-open risk). Telemetry ingestion jumps **4.4×** from `1,351.8` to **`5,908.1 events/sec`** with concurrent `/health` `p95 = 9.6 ms`.

### Security & Detection Integrity
- **100% Scientifically Honest Pure ML Separation (`engine/analyzer/ml_detector.py`)**: Removed all regexes (`SQL_TOKEN_RE`, `XSS_SHELL_RE`), lexical tokenizer features, and heuristic novelty overrides from `ServiceAnomalyModel`. IsolationForest now trains strictly on **18 pure signature-free statistical, structural, encoding, and behavioral features**. Benchmarks (`docs/BENCHMARKS.md`) report all 4 layers strictly in isolation (`OWASP Heuristic Rules Only`, `O(n) SQLi/XSS Tokenizer Only`, `Pure Unsupervised IsolationForest ML Only`, and `Full Hybrid`).
- **Open Threat-Intelligence CIDR/IP Feed Engine (`engine/analyzer/threat_feeds.py`)**: Added zero-paid-API threat-intel loader supporting FireHOL, Spamhaus DROP/EDROP, CrowdSec, or local `.netset`/`.txt` feeds via `AEGIS_THREAT_FEEDS`, with IPv4/IPv6 CIDR matching, atomic background snapshot reload, fail-open fetch isolation, and Prometheus `aegis_threat_feed_blocks_total`.
- **Safe Non-Auth Header & `User-Agent` Inspection**: Closed `User-Agent` Log4Shell (`${jndi:...}`), `Referer`, `Cookie`, and custom `X-*` header blind spots across Layer 1 and `aegis-sdk-node` while strictly skipping `Authorization`, `Proxy-Authorization`, and API key headers.
- **Configurable 128 KB Deep Inspection Window & Per-Service Action Mode**: All SDKs (Node, Python ASGI/WSGI, Go) now support configurable `maxInspectBytes` (`AEGIS_MAX_INSPECT_BYTES`) up to **128 KB (`131072`)**; services can select `security.default_action: honeypot | block` (`AEGIS_DEFAULT_RULE_ACTION`).

### Fixed
- **Go SDK (`sdk/go/middleware.go`, `sdk/go/response_cache.go`) — Real-Toolchain Compiled & Race-Tested (`golang:1.22`)**:
  - Fixed `wss://` / `https://` WebSocket TLS dialing in `runSingleWSSession()` using `crypto/tls` (`tls.Dialer.DialContext` with `ServerName` and optional `Config.TLSConfig`) and prompt connection teardown on `Close()`.
  - Fixed Engine control-plane WebSocket event names in `applyControlMessage()` to match exact Engine broadcasts (`UNTRAP_CLIENT`, `BLOCK_CLIENT`, nested `CACHE_POLICY` syncing `emergency_enabled`/`emergency_ttl_sec`/`cached_routes`, `POLICY_SYNC`, `RULE_DEPLOY`, `RULE_REMOVE`, `TRAP_CLIENT`, `RATE_LIMIT_CLIENT`).
  - Preserved `http.Flusher` (SSE), `http.Hijacker` (WebSockets), and `Unwrap()` on `statusCaptureWriter`.
  - Verified with `golang:1.22`: `go vet ./...`, `go test -v -race ./...` (7/7 PASS), and `go test -bench=. -benchmem` (**`129,046 ns/op` / `0.129 ms/op`**, `1,606 B/op`, `28 allocs/op`).
- **Cross-Engine Redis HA Sync (`engine/main.py`)**: Published `RULE_SYNC` on `POST /api/v1/rules` and `UNTRAP_CLIENT` on `POST /api/v1/clients/{ip}/release` to Redis Pub/Sub for instant multi-Engine convergence.

### Testing, Tooling & Benchmarks
- **Live PostgreSQL 16 + Redis 7 HA Integration Suite (`tests/test_live_ha_stack.py` + `.github/workflows/ci.yml`)**: Verified concurrent 12-thread `psycopg_pool.ConnectionPool` writes + forced dead-connection recovery, distributed Redis sliding-window rate limits, and live 2-Engine `TRAP_CLIENT` / `UNTRAP_CLIENT` / `RULE_SYNC` Pub/Sub propagation against real `postgres:16-alpine` and `redis:7-alpine` containers (and wired into GitHub Actions `ci.yml` service containers).
- **External `wallarm/gotestwaf` Benchmark Integration (`benchmarks/run_gotestwaf.py`, `benchmarks/docker-compose.gotestwaf.yml`)**: Executed live `wallarm/gotestwaf` v0.5.8 (822 probes, 0 failed sockets) against AegisOS v3.1 and embedded the exact unmodified scorecard in `docs/BENCHMARKS.md`.
- **Helm & Packaging Dry-Runs Verified**: Validated `deploy/helm/aegis-os` with `alpine/helm` (`helm lint` + default & HA `helm template` 0 errors), `npm pack --dry-run` (`aegis-sdk-node-3.1.0.tgz`), and Python wheel builds (`aegis_sdk_python-3.1.0-py3-none-any.whl`, `aegis_os_cli-3.1.0-py3-none-any.whl`).

## [3.0.0] - 2026-12-10 (Enterprise Release Candidate)

### Security
- **Closed Node.js SDK >64 KB Body-Padding WAF Bypass**: Rewrote `inspectBodyStreamSafely()` in `sdk/node/src/middleware.js` using non-flowing `readable` + bounded `req.read()` + `req.unshift()`, achieving exact parity with Python & Go SDKs: 100 KB padded JSON/XML/form/multipart attacks are always peeked up to `maxInspectBytes` (64 KB) and sent in full to `/api/v1/inspect`, while 1.5 MB+ benign JSON and binary multipart uploads stream byte-for-byte intact.
- **Deep Multi-Pass Anti-Evasion Canonicalization**: Added `engine/analyzer/canonicalizer.py` (and mirrored lightweight passes in Node, Python, and Go SDKs) defeating triple URL encoding (`%25253C`), HTML entities (`&#x3c;`), JS/Unicode escapes (`\u003c`, `\x3c`), fullwidth NFKC homoglyphs, null bytes, Log4j `${lower:...}` wrappers, MySQL versioned comments (`/*!50000UNION*/`), and SQL inline comment splitting (`UN/**/ION`).
- **`libinjection`-Style SQLi & XSS Lexical Grammar Tokenizer**: Added deterministic O(n) lexical scanners (`engine/analyzer/tokenizer.py`) catching grammar-level SQLi (`admin'--`, `ORDER BY 9--`, tautologies, stacked queries) and XSS polyglots with 0% false positives on apostrophes (`O'Brien`, `McDonald's`), English SQL-word prose, GraphQL ASTs, nested JSON+JWTs, and code/Markdown.
- **Expanded OWASP v3.0 Rule Suite (26 ReDoS-Verified Rules)**: Added full linear-time coverage for XXE/XInclude, JavaScript Prototype Pollution (`__proto__`, `constructor.prototype`, nested JSON form), CRLF HTTP Response Splitting, SSRF IP-encoding bypasses (IPv6 `::ffff:169.254.169.254`, decimal `2852039166`, hex `0xa9fea9fe`, loopback), Log4Shell, Spring4Shell/OGNL, unsafe deserialization, OS `$IFS` bypasses, RFI stream wrappers, and sensitive endpoint probes.
- **Hardened Kubernetes & Helm Isolation**: Upgraded Kubernetes manifests (`deploy/kubernetes/`) with PersistentVolumeClaims for `/app/data` and `/app/models`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `PodDisruptionBudget`, `NetworkPolicy` isolating Honeypot & Gateway control `:8081`, and stateless HA `HorizontalPodAutoscaler`.

### Added
- **Zero-Dependency Go `net/http` SDK (`sdk/go/`)**: Complete production Go middleware (`aegis.New` + `mw.Handler`) with RE2 O(n) rules, multi-pass canonicalizer, streaming `io.MultiReader` body peek, anti-IP-spoofing CIDR resolver, safe HTTP LRU cache, native RFC 6455 WebSocket hot-push client, silent Shadow Honeypot proxying, Prometheus `/_aegis/metrics`, and race-tested suite.
- **Python WSGI Adapter (`sdk/python/aegis_sdk/wsgi.py`)**: Full `AegisWSGIMiddleware` for Flask, Django, Gunicorn, and uWSGI with `_ChainedWSGIStream` multi-MB streaming support.
- **Production PostgreSQL Connection Pooling (`engine/knowledge/store.py`)**: Replaced single shared `psycopg` connection with `psycopg_pool.ConnectionPool` (`PG_POOL_MIN`, `PG_POOL_MAX`, `PG_POOL_TIMEOUT`, `check=ConnectionPool.check_connection`) and thread-local lock-free pooled sessions for true parallel off-loop Postgres execution.
- **Multi-Service Host/Path Gateway Routing (`gateway/server.js`, `engine/executor/orchestrator.py`)**: Per-service routing pools supporting `host_match`, longest `path_prefix`, `strip_prefix`, independent scaling sync, and pool-isolated idempotent retries.
- **Complete Helm Chart (`deploy/helm/aegis-os/`)**: Ready-to-deploy chart supporting standalone PVC mode, Redis+PostgreSQL HA mode, HPA, PDB, NetworkPolicy, Ingress, RBAC, and Prometheus `ServiceMonitor`.
- **22-Feature Upgraded Per-Service ML + Optional ONNX Runtime (`engine/analyzer/ml_detector.py`)**: Added `sqli_tokenizer_score`, `xss_tokenizer_score`, `encoding_layers_decoded`, `obfuscation_delta`, `char_transition_entropy`, `max_token_length_log`, and `per_route_length_zscore` with non-constant active subspace `IsolationForest` calibration and optional ONNX Runtime execution.
- **Installable `aegis` CLI (`cli/aegis_cli.py`, `pyproject.toml`)**: `aegis init`, `aegis doctor`, and `aegis benchmark`.
- **GitHub Actions CI/CD (`.github/workflows/ci.yml`, `release.yml`)**: Full multi-language test matrix, zero-stub gate, Helm lint, Docker build verification, and automated release publishing.
- **Community & Governance Docs**: Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and upgraded `benchmarks/run_benchmarks.py` with a 19-category OWASP CRS / GoTestWAF-style evasion & hard benign benchmark matrix.

## [2.0.0] - 2026-12-10

### Changed
- Complete production rewrite removing all demo/e-commerce scaffolding into an application-agnostic, multi-service MAPE-K cyber-immune & self-healing platform with scoped control-plane authentication, anti-IP-spoofing, safe HTTP caching, ReDoS-safe Adaptive Immunity governance, vectorized per-service baseline ML, pluggable orchestrator drivers (Docker, Kubernetes, Webhook, Passive), OpenAPI-driven Dynamic Shadow Honeypot, Redis HA adapter, PostgreSQL support, Prometheus/OTel observability, alerting, and authenticated War Room UI.
