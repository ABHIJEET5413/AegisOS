# Changelog

All notable changes to **AegisOS** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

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
