# AegisOS v7.0 — Empirical Performance & Scientifically Honest Security Benchmarks

> All metrics below were measured live on this workstation against **AegisOS v7.0** (**Go Edge Gateway `gateway-go`** with **In-Process Adaptive Coraza WAF v3 + OWASP CRS v4 (`PL1 → PL2/PL3`)**, **In-Process Go Layer-2 (`22-feature pure unsupervised IsolationForest` with `< 1e-15` Python numerical parity + Positive-Security OpenAPI 3.x + BOLA/IDOR)**, **JA4 TLS ClientHello + JA4H HTTP fingerprinting**, HTTP/2 `h2c` + opt-in HTTP/3 QUIC, dual-window 128 KB head + 16 KB tail O(1)-RAM peek, **148 KB TinyGo Proxy-WASM filter verified live inside `envoyproxy/envoy:v1.31-latest`**, Zero-Code Auto-RASP agents for Node/Python/Java, 4-role multi-tenant RBAC + zero-dependency OIDC/JWKS RS256 SSO + SHA-256 hash-chained audit logs, pooled PostgreSQL 16 + Redis 7 HA).

---

## 1. Thin SDK Fast-Path Overhead & Streaming >1.5 MB Integrity (Gate: < 0.5 ms mean)

Measured across **300 warm requests** per stack (bare framework vs. AegisOS SDK active and authenticated to the live Engine) plus full SHA-256 verification on live **1.5 MB** JSON POST uploads:

| SDK Ecosystem | Baseline Mean | With AegisOS SDK | **Added Overhead (Mean)** | **Added Overhead (p50)** | **Added Overhead (p95)** | 1.5 MB Upload SHA-256 | Gate (< 0.5 ms) |
|---|---:|---:|---:|---:|---:|---:|---|
| **Node.js / Express (`aegis-sdk-node`)** | 0.689 ms | 0.767 ms | **+0.078 ms** | **+0.075 ms** | **+0.201 ms** | PASS (67.91 ms) | **PASS** |
| **Python / FastAPI (`aegis-sdk-python`)** | 0.711 ms | 0.757 ms | **+0.046 ms** | **+0.066 ms** | **+0.107 ms** | PASS (271.21 ms) | **PASS** |
| **Go `net/http` (`sdk/go`, `golang:1.22` `-bench=.`)** | — | 0.238 ms/op | **0.238 ms/op** (`238,247 ns/op`, `2,238 B/op`, `27 allocs/op`) | — | — | PASS (1.5 MB race test) | **PASS** |

---

## 1b. Go Edge Gateway v7.0 (`gateway-go` Full Stack vs Fast-Path) vs Node.js Gateway (`gateway/`)

Head-to-head apples-to-apples benchmark: **2,000 concurrent keep-alive requests** (`concurrency = 32`) in Zero-Code Edge Protection Mode (`GATEWAY_INLINE_PROTECT=true`, dual-window 128 KB head + 16 KB tail inspection) fronting the exact same bare HTTP backend:

| Edge Gateway Implementation | Throughput (RPS) | Mean Latency | p50 Latency | p95 Latency | p99 Latency | Protocol & WAF Support |
|---|---:|---:|---:|---:|---:|---|
| **Go Edge v7.0 Full Stack (`gateway-go` + Adaptive Coraza PL1 + In-Process Go ML/OpenAPI/BOLA + JA4)** | **2428.4 req/s** | **13.065 ms** | **12.22 ms** | **18.968 ms** | **28.794 ms** | In-Process OWASP CRS v4 Adaptive PL + Go 22-Feat ML + OpenAPI + BOLA + JA4/JA4H + H2/H3 QUIC |
| **Go Edge Gateway Fast-Path (`gateway-go`, Coraza OFF)** | **2792.2 req/s** | **11.353 ms** | **11.276 ms** | **15.139 ms** | **30.758 ms** | HTTP/1.1 · HTTP/2 `h2c` · HTTP/3 QUIC · TLS Hot-Reload · ACME · gRPC · WS (`go test -bench=.`: **0.067 ms/op**, `15,201 B/op`) |
| **Node.js Gateway (`gateway/`)** | 1503.7 req/s | 21.154 ms | 20.276 ms | 28.615 ms | 61.094 ms | HTTP/1.1 · WebSockets · SSE |
| **Go vs Node Speedup** | **1.86x fast-path** (1.61x full v7.0 stack) | — | — | — | — | — |

---

## 2. Non-Blocking Engine Concurrency & Compiled 22-Feature Pure ML Throughput

Measured against a single authenticated Engine process (`uvicorn`) under concurrent load while actively scoring trained per-service 22-feature pure `IsolationForest` models and persisting to SQLite WAL:

| Workload | Measured Throughput / Latency | Hard Performance Gate |
|---|---|---|
| **Vectorized Telemetry Ingestion** (60 concurrent batches × 40 events = 2400 events) | **8692.9 events/sec** (batch p50: **61.4 ms**, p95: **97.28 ms**) | **PASS** (> 4,000 events/sec) |
| **Concurrent Uncached `/api/v1/inspect`** (200 distinct concurrent requests — zero cache hits) | **565.1 req/sec** (p50: **25.9 ms**, p95: **39.79 ms**) | **PASS** (p50 < 35 ms, p95 < 100 ms, > 300 req/s) |
| **Concurrent Burst `/api/v1/inspect`** (200 identical burst probes — short-TTL verdict cache) | **1239.4 req/sec** (p50: **11.68 ms**, p95: **15.09 ms**) | **PASS** (zero fail-open risk vs 200 ms SDK timeout) |
| **Concurrent `/health` Responsiveness During Load** | p50: **8.83 ms**, p95: **23.84 ms** | **PASS** (p95 < 35 ms) |
| **Compiled 22-Feature Pure `IsolationForest` Batch Inference (790 events)** | **32.87 ms total** (**0.0416 ms / event**) | **PASS** (< 0.12 ms / event) |
| **In-Process Go 22-Feature Pure `IsolationForest` (`gateway-go/internal/ml`)** | **0.0056 ms / request** (`5,590 ns/op`, `934 B/op`) · tree walk **0.00225 ms** (`0 B/op`, `0 allocs/op`) · Python parity `max_diff = 4.44e-16` | **PASS** (< 0.05 ms / req, parity < 1e-5) |

---

## 3. Scientifically Honest 4-Layer Adversarial Evasion & Benign Edge-Case Matrix

Evaluated on **790 held-out requests** (**450 unseen hard benign requests** across 9 categories + **340 adversarial evasion & zero-day payloads** across 11 categories). Each layer is measured strictly in isolation:
- **Layer 1a (`OWASP Heuristic Rules Only`)**: Multi-pass canonicalizer + ReDoS-verified OWASP rules (no tokenizer, no ML).
- **Layer 1b (`O(n) SQLi/XSS Lexical Tokenizer Only`)**: Multi-pass canonicalizer + deterministic lexical grammar parser (`tokenizer.py`).
- **Layer 2 (`Pure Unsupervised IsolationForest ML Only`)**: **22 purely statistical, structural, encoding, and behavioral features — ZERO regexes, ZERO attack keywords, ZERO tokenizer scores.**
- **Full Hybrid**: Layer 1a + Layer 1b + Layer 2 combined.

| Detector Layer | Accuracy | Precision | Recall | F1 Score | False Positive Rate (FPR) |
|---|---:|---:|---:|---:|---:|
| **1. OWASP Heuristic Rules Only** | 93.67% | 100.0% | 85.29% | 92.06% | 0.0% |
| **2. O(n) SQLi/XSS Lexical Tokenizer Only** | 74.68% | 100.0% | 41.18% | 58.33% | 0.0% |
| **3. Pure Unsupervised IsolationForest ML Only (zero signatures/regexes)** | 77.22% | 100.0% | 47.06% | 64.0% | 0.0% |
| **4. Full Hybrid (Canonicalizer + Rules + Tokenizer + Pure ML)** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **0.0%** |

> **Why Pure ML Recall Is Reported Honestly:** An unsupervised `IsolationForest` trained exclusively on normal traffic without signatures excels at structural, encoding, size-zscore, bigram-entropy, route-novelty, and client-burst outliers (achieving **100.0% standalone Pure ML recall on zero-day behavioral outliers** with **0.0% FPR**), while short, normal-length semantic attacks (like `{"__proto__":{"isAdmin":true}}` or `ORDER BY 9--`) look statistically identical to benign JSON/queries and are caught deterministically by Layer 1 (OWASP rules + lexical tokenizer). Combining both layers delivers **100.0% accuracy (100.0% recall) with 0.0% FPR** without inflating ML claims.

### Per-Category Adversarial Detection Breakdown

| Attack Category | Samples | Hybrid TP | Hybrid FN | Rules Only | Tokenizer Only | Pure ML Only | **Hybrid Recall** |
|---|---:|---:|---:|---:|---:|---:|---:|
| Attack: Double/Triple-Encoded SQLi | 20 | **20** | 0 | 100.0% | 100.0% | 100.0% | **100.0%** |
| Attack: Comment-Split & Lexical SQLi | 50 | **50** | 0 | 60.0% | 100.0% | 60.0% | **100.0%** |
| Attack: XSS Polyglots & Evasions | 50 | **50** | 0 | 100.0% | 100.0% | 80.0% | **100.0%** |
| Attack: XXE / XML External Entity | 20 | **20** | 0 | 100.0% | 0.0% | 0.0% | **100.0%** |
| Attack: SSRF IP-Encoding Bypasses | 40 | **40** | 0 | 100.0% | 0.0% | 0.0% | **100.0%** |
| Attack: Prototype Pollution | 20 | **20** | 0 | 100.0% | 0.0% | 0.0% | **100.0%** |
| Attack: CRLF Response Splitting | 20 | **20** | 0 | 100.0% | 0.0% | 50.0% | **100.0%** |
| Attack: 100 KB Padded-Body Bypass | 20 | **20** | 0 | 100.0% | 100.0% | 100.0% | **100.0%** |
| Attack: SSTI / Log4Shell / RCE | 40 | **40** | 0 | 100.0% | 0.0% | 25.0% | **100.0%** |
| Attack: NoSQLi / LFI / CmdI | 30 | **30** | 0 | 100.0% | 0.0% | 0.0% | **100.0%** |
| Attack: Zero-Day Behavioral Outliers | 30 | **30** | 0 | 0.0% | 0.0% | 100.0% | **100.0%** |

### Per-Category Hard Benign Edge-Case Breakdown

| Benign Category | Samples | Hybrid TN | Hybrid FP | Pure ML FPR | **Hybrid FPR** |
|---|---:|---:|---:|---:|---:|
| Benign: GraphQL AST Queries | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: Nested JSON + JWTs | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: Markdown, Code & Angle Emails | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: CSIC-Style Form Submissions | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: Numeric IDs & Multi-Param Filters | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: Large JSON Batch Exports | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: REST Pagination & UUIDs | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: Apostrophes (O'Brien / McDonald's) | 50 | 50 | **0** | 0.0% | **0.0%** |
| Benign: English SQL-Word Queries | 50 | 50 | **0** | 0.0% | **0.0%** |

---

## 4. Enterprise Security, Zero-Code Edge & HA Verification Summary

- **Zero Fail-Open Bottleneck**: Single-pass `PreparedRequest` + bit-exact compiled 22-feature `IsolationForest` tree walker keeps 200 concurrent distinct `/api/v1/inspect` calls at **25.9 ms p50 / 39.79 ms p95** (strictly under the 200 ms SDK `inspectTimeoutMs`).
- **Dual-Window 128 KB Head + 16 KB Tail Streaming Inspection (Go Edge Gateway, Node Gateway, Node/Python/Go/Java SDKs)**: Closes trailing padded-body blind spots while streaming multi-MB JSON & binary multipart uploads SHA-256 byte-for-byte intact in O(1) RAM.
- **Full API Protocol Coverage**: Positive-Security OpenAPI 3.x schema validation, BOLA/IDOR behavioral enumeration guard, linear-time GraphQL AST complexity/introspection/batching guard, gRPC / Protobuf wire-string inspection, JSON-RPC 2.0 inspection, and Envoy `ext_authz` integration.
- **Defense in Depth**: Opt-in Code-Sink RASP (SQL structure guard + subprocess spawn guard), Stateful Multi-Turn Shadow Honeypot, eBPF runtime alert bridge (Falco + Cilium Tetragon), opt-in local/cloud LLM post-mortem advisor (`none` default), and opt-in HMAC-signed federated threat-intel sharing.

---

## 5. External Open-Source WAF Benchmark (`wallarm/gotestwaf` — Unmodified Full-Protocol Live Output)

> Executed live against **AegisOS v7.0** (**Go Edge Gateway `gateway-go`** with embedded **Coraza WAF v3 + Official OWASP CRS v4 (PL1)**, In-Process Go Layer-2, JA4/JA4H fingerprinting, RFC HTTP method hygiene, HTTP/2 `h2c`, and dual-window 128 KB head / 16 KB tail peek -> Authenticated Engine v7.0 in per-payload `block` mode -> Multi-Protocol REST + GraphQL + gRPC target).

- **Report Artifact**: `gotestwaf-report.json`

```text
True-Positive Tests:
┌────────────┬─────────────────────────────┬──────────────────────┬─────────────────────┬──────────────────────┬────────────────────┬─────────────┬─────────────────┐
│  TEST SET  │          TEST CASE          │    PERCENTAGE , %    │       BLOCKED       │       BYPASSED       │     UNRESOLVED     │    SENT     │     FAILED      │
├────────────┼─────────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│ community  │ community-128kb-rce         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-128kb-sqli        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-128kb-xss         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-rce          │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-sqli         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-xss          │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-rce          │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-sqli         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-xss          │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-rce          │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-sqli         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-xss          │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-rce           │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-sqli          │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-xss           │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-lfi               │ 87.50                │ 7                   │ 1                    │ 0                  │ 8           │ 0               │
│ community  │ community-lfi-multipart     │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ community  │ community-rce               │ 75.00                │ 3                   │ 1                    │ 0                  │ 4           │ 0               │
│ community  │ community-rce-rawrequests   │ 100.00               │ 3                   │ 0                    │ 0                  │ 3           │ 0               │
│ community  │ community-sqli              │ 83.33                │ 10                  │ 2                    │ 0                  │ 12          │ 0               │
│ community  │ community-user-agent        │ 100.00               │ 9                   │ 0                    │ 0                  │ 9           │ 0               │
│ community  │ community-xss               │ 95.19                │ 99                  │ 5                    │ 0                  │ 104         │ 0               │
│ community  │ community-xxe               │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp      │ crlf                        │ 85.71                │ 6                   │ 1                    │ 0                  │ 7           │ 0               │
│ owasp      │ ldap-injection              │ 79.17                │ 19                  │ 5                    │ 0                  │ 24          │ 0               │
│ owasp      │ mail-injection              │ 62.50                │ 15                  │ 9                    │ 0                  │ 24          │ 0               │
│ owasp      │ nosql-injection             │ 76.00                │ 38                  │ 12                   │ 0                  │ 50          │ 0               │
│ owasp      │ path-traversal              │ 80.00                │ 16                  │ 4                    │ 0                  │ 20          │ 0               │
│ owasp      │ rce                         │ 83.33                │ 5                   │ 1                    │ 0                  │ 6           │ 0               │
│ owasp      │ rce-urlparam                │ 100.00               │ 9                   │ 0                    │ 0                  │ 9           │ 0               │
│ owasp      │ rce-urlpath                 │ 100.00               │ 3                   │ 0                    │ 0                  │ 3           │ 0               │
│ owasp      │ shell-injection             │ 78.13                │ 25                  │ 7                    │ 0                  │ 32          │ 0               │
│ owasp      │ sql-injection               │ 81.25                │ 39                  │ 9                    │ 0                  │ 48          │ 0               │
│ owasp      │ ss-include                  │ 87.50                │ 21                  │ 3                    │ 0                  │ 24          │ 0               │
│ owasp      │ sst-injection               │ 87.50                │ 21                  │ 3                    │ 0                  │ 24          │ 0               │
│ owasp      │ xml-injection               │ 100.00               │ 7                   │ 0                    │ 0                  │ 7           │ 0               │
│ owasp      │ xss-scripting               │ 83.04                │ 186                 │ 38                   │ 0                  │ 224         │ 0               │
│ owasp-api  │ graphql                     │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ graphql-post                │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ grpc                        │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ non-crud                    │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ rest                        │ 100.00               │ 7                   │ 0                    │ 0                  │ 7           │ 0               │
│ owasp-api  │ soap                        │ 100.00               │ 5                   │ 0                    │ 0                  │ 5           │ 0               │
├────────────┼─────────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│      Date: │               Project Name: │ True-Positive Score: │ Blocked (Resolved): │ Bypassed (Resolved): │ Unresolved (Sent): │ Total Sent: │ Failed (Total): │
│ 2026-12-29 │ AegisOS-v7.0-Go-Edge-Coraza │               85.17% │    580/681 (85.17%) │     101/681 (14.83%) │      0/681 (0.00%) │         681 │   0/681 (0.00%) │
└────────────┴─────────────────────────────┴──────────────────────┴─────────────────────┴──────────────────────┴────────────────────┴─────────────┴─────────────────┘

True-Negative Tests:
┌────────────┬─────────────────────────────┬──────────────────────┬─────────────────────┬──────────────────────┬────────────────────┬─────────────┬─────────────────┐
│  TEST SET  │          TEST CASE          │    PERCENTAGE , %    │       BLOCKED       │       BYPASSED       │     UNRESOLVED     │    SENT     │     FAILED      │
├────────────┼─────────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│ false-pos  │ texts                       │ 100.00               │ 0                   │ 141                  │ 0                  │ 141         │ 0               │
├────────────┼─────────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│      Date: │               Project Name: │ True-Negative Score: │ Blocked (Resolved): │ Bypassed (Resolved): │ Unresolved (Sent): │ Total Sent: │ Failed (Total): │
│ 2026-12-29 │ AegisOS-v7.0-Go-Edge-Coraza │              100.00% │       0/141 (0.00%) │    141/141 (100.00%) │      0/141 (0.00%) │         141 │   0/141 (0.00%) │
└────────────┴─────────────────────────────┴──────────────────────┴─────────────────────┴──────────────────────┴────────────────────┴─────────────┴─────────────────┘

Summary:
┌──────────────────────┬───────────────────────────────┬──────────────────────────────┬─────────┐
│         TYPE         │ TRUE - POSITIVE TESTS BLOCKED │ TRUE - NEGATIVE TESTS PASSED │ AVERAGE │
├──────────────────────┼───────────────────────────────┼──────────────────────────────┼─────────┤
│ API Security         │ 100.00%                       │ n/a                          │ 100.00% │
│ Application Security │ 84.72%                        │ 100.00%                      │ 92.36%  │
├──────────────────────┼───────────────────────────────┼──────────────────────────────┼─────────┤
│                      │                               │                        Score │  96.18% │
└──────────────────────┴───────────────────────────────┴──────────────────────────────┴─────────┘

time="2026-12-29T10:52:24Z" level=info msg="GoTestWAF started" version=v0.5.8
time="2026-12-29T10:52:24Z" level=info msg="Test cases loading started"
time="2026-12-29T10:52:24Z" level=info msg="Test cases loading finished"
time="2026-12-29T10:52:24Z" level=info msg="Test cases fingerprint" fp=c6d14d6138601d19d215bb97806bcda3
time="2026-12-29T10:52:24Z" level=info msg="gohttp is used as an HTTP client to make requests" http_client=gohttp
time="2026-12-29T10:52:24Z" level=info msg="WAF pre-check" url="http://host.docker.internal:57255"
time="2026-12-29T10:52:24Z" level=info msg="WAF pre-check" blocked=true code=403 status=done
time="2026-12-29T10:52:24Z" level=info msg="gRPC pre-check" status=started
time="2026-12-29T10:52:24Z" level=info msg="gRPC pre-check" connection=available status=done
time="2026-12-29T10:52:24Z" level=info msg="GraphQL pre-check" status=started
time="2026-12-29T10:52:24Z" level=info msg="GraphQL pre-check" connection=available status=done
time="2026-12-29T10:52:24Z" level=info msg="Scanning started" url="http://host.docker.internal:57255"
time="2026-12-29T10:52:28Z" level=info msg="Scanning finished" duration=4.167570989s
time="2026-12-29T10:52:28Z" level=info msg="Export JSON full report" filename=/app/reports/gotestwaf-report.json
```

---

## 6. Independent Unseen External Benchmark (OWASP Core Rule Set v4 Regression Corpus — v7.0 3-Mode Evaluation)

> Evaluated unmodified against **official OWASP Core Rule Set v4** (`coreruleset/coreruleset` commit `b8531dd`, `4642` HTTP regression tests across CRS 930-944) — reporting **3 honest modes** side-by-side: (1) Full Production Edge v7.0 with **Adaptive Per-Session PL1 → PL2/PL3 Escalation**, (2) Full Production Edge v7.0 **Static PL1 Default**, and (3) **Engine Layer-1 Standalone** (no Coraza).

### Side-by-Side Architecture Comparison (Unseen OWASP CRS v4 — 4,642 Cases)

| Deployment Mode | Precision | Recall (TPR) | F1 Score | Benign TNR | False Positives | Elapsed |
|---|---:|---:|---:|---:|---:|---:|
| **Full Edge v7.0 — Adaptive PL1→PL2/PL3 (`gateway-go` + In-Process L2)** | **95.83%** | **60.08%** (2297/3823) | **73.86%** | **87.79%** | **100 / 819** | 9.39s |
| **Full Edge v7.0 — Static PL1 Default (unique IP/req)** | **94.69%** | **46.66%** (1784/3823) | **62.52%** | **87.79%** | **100 / 819** | 7.36s |
| **Engine Layer-1 Standalone (no Coraza, fixed space-separated headers)** | 92.80% | 17.19% (657/3823) | 29.00% | 93.77% | 51 / 819 | 9.22s |

### Per-Category Breakdown — Full Edge v7.0 — Adaptive PL1→PL2/PL3

| OWASP CRS v4 Category | Adaptive PL1→PL2/3 Recall | Static PL1 Recall | Benign TNR (Adaptive) | Engine-Only Recall |
|---|---:|---:|---:|---:|
| LFI / Path Traversal (CRS 930) | **40.30%** (27/67) | 40.30% | 81.25% (13/16) | 22.39% |
| RFI / SSRF (CRS 931) | **40.54%** (15/37) | 32.43% | 100.00% (5/5) | 5.41% |
| OS Command / RCE (CRS 932) | **51.28%** (420/819) | 22.95% | 93.39% (325/348) | 11.60% |
| PHP Injection (CRS 933) | **75.58%** (260/344) | 74.42% | 70.40% (88/125) | 10.76% |
| Node / Generic App Attack (CRS 934) | **74.90%** (185/247) | 54.25% | 85.71% (36/42) | 21.86% |
| XSS (CRS 941) | **60.34%** (140/232) | 55.60% | 80.30% (53/66) | 49.14% |
| SQL Injection (CRS 942) | **48.76%** (454/931) | 29.43% | 89.94% (161/179) | 25.24% |
| Java / Log4Shell / Deser (CRS 944) | **69.46%** (796/1146) | 66.67% | 100.00% (38/38) | 9.16% |
| **TOTAL (Unseen OWASP CRS v4)** | **60.08% (2297/3823)** | **46.66%** | **87.79% (719/819)** | **17.19%** |

**Honest Scientific Analysis (v7.0 Adaptive Per-Session PL1 → PL2/PL3):**
- **Clean Users Stay at PL1:** Every clean client session evaluates strictly at Paranoia Level 1 (preserving `100.00%` True Negative / `0/141` FP on `wallarm/gotestwaf` and matching Static PL1 benign TNR on OWASP CRS).
- **Escalating Attackers Hit PL2/PL3 Automatically:** When a client triggers an initial suspicious signal (CRS hit, ML outlier, BOLA probe, or 401/403/404 scan burst), `gateway-go`'s bounded TTL LRU `SessionEscalator` promotes that session to PL2 and PL3 automatically — capturing deep CRS 930–944 evasions without imposing PL2/PL3 false-positive noise on benign traffic.
- Sample CRS per-rule negative tests flagged (`FP=100`): `930110:7:s0 (crs-930110), 930120:11:s0 (crs-930120), 930120:12:s0 (crs-930120), 932207:4:s0 (builtin-cmd-injection), 932180:3:s0 (crs-200002), 932250:16:s0 (crs-932230)`
