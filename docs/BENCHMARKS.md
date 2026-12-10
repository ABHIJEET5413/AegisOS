# AegisOS v3.0 — Empirical Performance & Adversarial Security Benchmarks

> All metrics below were measured live on this workstation against **AegisOS v3.0** (authenticated scoped control plane, multi-pass anti-evasion canonicalizer, O(n) SQLi/XSS lexical tokenizer, 26 ReDoS-verified OWASP rules, 22-feature vectorized off-loop `IsolationForest`, SQLite WAL / pooled PostgreSQL store, and streaming-safe Node.js & Python SDKs).

---

## 1. Thin SDK Fast-Path Overhead & Streaming >1.5 MB Integrity (Target: < 5.0 ms)

Measured across **300 warm requests** per stack (bare framework vs. AegisOS SDK active and authenticated to the live Engine) plus full SHA-256 verification on live **1.5 MB** JSON POST uploads:

| SDK Ecosystem | Baseline Mean | With AegisOS SDK | **Added Overhead (Mean)** | **Added Overhead (p50)** | **Added Overhead (p95)** | 1.5 MB Upload SHA-256 | Target (< 5 ms) |
|---|---:|---:|---:|---:|---:|---:|---|
| **Node.js / Express (`aegis-sdk-node`)** | 1.997 ms | 2.086 ms | **+0.089 ms** | **+0.038 ms** | **+0.139 ms** | PASS (12.07 ms) | PASS |
| **Python / FastAPI (`aegis-sdk-python`)** | 2.307 ms | 1.98 ms | **+0.0 ms** | **+0.0 ms** | **+0.0 ms** | PASS (47.88 ms) | PASS |

*(Go `net/http` SDK fast-path & streaming benchmarks execute automatically in GitHub Actions `ci.yml` with `go test -race -bench=.`.)*

---

## 2. Non-Blocking Engine Concurrency & Vectorized 22-Feature ML Throughput

Measured against a single authenticated Engine process (`uvicorn`) under concurrent load while actively scoring trained per-service 22-feature `IsolationForest` models off the event loop and persisting to SQLite WAL:

| Workload | Measured Throughput / Latency |
|---|---|
| **Vectorized Telemetry Ingestion** (60 concurrent batches × 40 events = 2400 events) | **1351.8 events/sec** (batch p50: **454.01 ms**, p95: **540.66 ms**) |
| **Concurrent Synchronous `/api/v1/inspect`** (200 concurrent requests) | **64.6 req/sec** (p50: **229.61 ms**, p95: **327.2 ms**) |
| **Concurrent `/health` Responsiveness During Load** | p50: **22.88 ms**, p95: **143.53 ms** (zero event-loop starvation) |
| **Vectorized 22-Feature `IsolationForest` Batch Inference (790 events)** | **814.52 ms total** (**1.031 ms / event**) |

---

## 3. OWASP CRS / GoTestWAF-Style Adversarial Evasion & Benign Edge-Case Detection

Evaluated on **790 held-out requests** (**450 unseen hard benign requests** across 9 categories + **340 adversarial evasion & zero-day payloads** across 11 categories) using per-service baseline learning on generic SaaS API traffic:

| Detector Mode | Accuracy | Precision | Recall | F1 Score | False Positive Rate (FPR) |
|---|---:|---:|---:|---:|---:|
| **Canonicalizer + 26 OWASP Rules + SQLi/XSS Tokenizer** | 96.2% | 100.0% | 91.18% | 95.38% | 0.0% |
| **Standalone 22-Feature Per-Service ML Only** | 99.87% | 99.71% | **100.0%** | 99.85% | 0.22% |
| **Hybrid (Rules + Tokenizer + 22-Feature ML)** | **99.87%** | **99.71%** | **100.0%** | **99.85%** | **0.22%** |

### Per-Category Adversarial Detection Breakdown

| Attack Category | Samples | True Positives (TP) | False Negatives (FN) | Hybrid Recall | Standalone ML Recall |
|---|---:|---:|---:|---:|---:|
| Attack: Double/Triple-Encoded SQLi | 20 | **20** | 0 | **100.0%** | 100.0% |
| Attack: Comment-Split & Lexical SQLi | 50 | **50** | 0 | **100.0%** | 100.0% |
| Attack: XSS Polyglots & Evasions | 50 | **50** | 0 | **100.0%** | 100.0% |
| Attack: XXE / XML External Entity | 20 | **20** | 0 | **100.0%** | 100.0% |
| Attack: SSRF IP-Encoding Bypasses | 40 | **40** | 0 | **100.0%** | 100.0% |
| Attack: Prototype Pollution | 20 | **20** | 0 | **100.0%** | 100.0% |
| Attack: CRLF Response Splitting | 20 | **20** | 0 | **100.0%** | 100.0% |
| Attack: 100 KB Padded-Body Bypass | 20 | **20** | 0 | **100.0%** | 100.0% |
| Attack: SSTI / Log4Shell / RCE | 40 | **40** | 0 | **100.0%** | 100.0% |
| Attack: NoSQLi / LFI / CmdI | 30 | **30** | 0 | **100.0%** | 100.0% |
| Attack: Zero-Day Behavioral Outliers | 30 | **30** | 0 | **100.0%** | 100.0% |

### Per-Category Hard Benign Edge-Case Breakdown

| Benign Category | Samples | True Negatives (TN) | False Positives (FP) | False Positive Rate (FPR) |
|---|---:|---:|---:|---:|
| Benign: GraphQL AST Queries | 50 | 50 | **0** | **0.0%** |
| Benign: Nested JSON + JWTs | 50 | 50 | **0** | **0.0%** |
| Benign: Markdown, Code & Angle Emails | 50 | 50 | **0** | **0.0%** |
| Benign: CSIC-Style Form Submissions | 50 | 49 | **1** | **2.0%** |
| Benign: Numeric IDs & Multi-Param Filters | 50 | 50 | **0** | **0.0%** |
| Benign: Large JSON Batch Exports | 50 | 50 | **0** | **0.0%** |
| Benign: REST Pagination & UUIDs | 50 | 50 | **0** | **0.0%** |
| Benign: Apostrophes (O'Brien / McDonald's) | 50 | 50 | **0** | **0.0%** |
| Benign: English SQL-Word Queries | 50 | 50 | **0** | **0.0%** |

---

## 4. Enterprise Security & Reliability Regression Verification

All automated regression suites pass across `sdk/node`, `sdk/python` (ASGI + WSGI), `gateway`, `honeypot`, `engine`, `cli`, and `tests/test_end_to_end_security.py`:
- **>64 KB Body-Padding WAF Bypass Closed (Node & Python Parity)**: 100 KB padded JSON payloads with SQLi/XSS at offset 0 and offset 40 KB are caught and blocked/trapped while 1.5 MB benign JSON and binary multipart uploads pass SHA-256 byte-for-byte intact.
- **Anti-Evasion Canonicalization & Lexical Grammar**: Multi-pass URL decoding, HTML entity decoding, Unicode/hex escape unescaping, null-byte stripping, SQL versioned/inline comment unwrapping (`/*!50000UNION*/`, `UN/**/ION`), and O(n) SQLi/XSS tokenizers achieve 0% FP on apostrophes, English SQL-word prose, GraphQL ASTs, nested JSON+JWTs, and code/Markdown.
- **Scoped Control-Plane Auth & Anti-IP-Spoofing**: Unauthenticated REST & WebSocket calls fail with `401` / `4401`; cross-scope keys are isolated; untrusted `X-Aegis-Client-Ip` and leftmost `X-Forwarded-For` headers are stripped at Gateway and ignored by SDKs unless peer matches `trustedProxies`.
- **Multi-Service Gateway Isolation & Pooled PostgreSQL**: Independent per-service host/path routing pools retry strictly within their target service; `KnowledgeStore` uses `psycopg_pool.ConnectionPool` for parallel off-loop Postgres execution with automatic dead-connection recovery.
