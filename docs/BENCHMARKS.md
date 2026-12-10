# AegisOS v2.0 — Empirical Performance & Security Benchmarks

> All metrics below were measured live on this workstation against the production AegisOS v2.0 Engine (authenticated scoped API keys, vectorized off-loop ML, SQLite WAL), hardened Node.js & Python SDKs, and OWASP + benign edge-case corpora (apostrophes like `O'Brien`, GraphQL, rich JSON, UUIDs, JWTs).

---

## 1. Thin SDK Fast-Path Overhead (Target: < 5.0 ms)

Measured across **300 warm requests** per stack (bare framework vs. AegisOS SDK active and authenticated to the live Engine).

| SDK Ecosystem | Baseline Mean | With AegisOS SDK | **Added Overhead (Mean)** | **Added Overhead (p50)** | **Added Overhead (p95)** | Target (< 5 ms) |
|---|---:|---:|---:|---:|---:|---|
| **Node.js / Express (`aegis-sdk-node`)** | 2.245 ms | 2.506 ms | **+0.261 ms** | **+0.242 ms** | **+0.262 ms** | PASS |
| **Python / FastAPI (`aegis-sdk-python`)** | 2.184 ms | 2.328 ms | **+0.144 ms** | **+0.118 ms** | **+0.0 ms** | PASS |

---

## 2. Non-Blocking Engine Concurrency & Vectorized ML Throughput

Measured against a single authenticated Engine process (`uvicorn`) under concurrent load while actively scoring trained per-service `IsolationForest` models off the event loop and writing to SQLite WAL:

| Workload | Measured Throughput / Latency |
|---|---|
| **Vectorized Telemetry Ingestion** (60 concurrent batches × 40 events = 2400 events) | **2160.1 events/sec** (batch p50: **251.31 ms**, p95: **405.61 ms**) |
| **Concurrent Synchronous `/api/v1/inspect`** (200 concurrent requests) | **109.1 req/sec** (p50: **90.59 ms**, p95: **296.87 ms**) |
| **Concurrent `/health` Responsiveness During Load** | p50: **30.75 ms**, p95: **75.34 ms** (zero event-loop starvation) |
| **Vectorized `IsolationForest` Batch Inference (480 events)** | **33.35 ms total** (**0.0695 ms / event**) |

---

## 3. OWASP Top 10 + Benign Edge-Case Detection Metrics

Evaluated on **480 held-out requests** (300 unseen benign REST/GraphQL/JSON/apostrophe requests including `O'Brien`, `McDonald's`, UUIDs + 180 OWASP SQLi, XSS, LFI, Command Injection, SSRF, NoSQLi, SSTI, and obfuscated zero-day behavioral outliers) using per-service baseline learning (zero synthetic e-commerce hardcoding):

| Detector Mode | Accuracy | Precision | Recall | F1 Score | False Positive Rate (FPR) |
|---|---:|---:|---:|---:|---:|
| **ReDoS-Safe Heuristic Rules Only** | 92.5% | 100.0% | 80.0% | 88.89% | 0.0% |
| **Per-Service Baseline `IsolationForest` ML Only** | 69.79% | 97.3% | 20.0% | 33.18% | 0.33% |
| **Hybrid (Rules + Per-Service `IsolationForest`)** | **99.79%** | **99.45%** | **100.0%** | **99.72%** | **0.33%** |

---

## 4. Production Security & Streaming Regression Verification

All automated regression tests passed across `sdk/node`, `sdk/python`, `gateway`, `honeypot`, `engine`, and `tests/test_end_to_end_security.py`:
- **Scoped Control-Plane Auth**: Unauthenticated REST & WebSocket calls rejected with `401` / WS `4401`; cross-scope keys isolated; production startup fails closed when keys are missing.
- **Anti-IP-Spoofing**: Client-injected `X-Aegis-Client-Ip` and leftmost `X-Forwarded-For` hops stripped at Gateway and ignored by SDKs unless peer matches `trustedProxies`.
- **Safe HTTP Caching**: Requests with `Authorization`/`Cookie` and responses with `Set-Cookie`/`Cache-Control: private`/`no-store`/`Vary: *` are never cached or leaked across users; byte-accurate LRU enforced.
- **Streaming Large Uploads (> 1.5 MB)**: Verified 100% byte-for-byte integrity across Node SDK, Python ASGI SDK, and Streaming Gateway (zero 64 KB truncation); payloads exceeding `MAX_BODY_BYTES` cleanly rejected with `413 Payload Too Large`.
- **ReDoS Prevention & Governance**: Catastrophic backtracking patterns (`(a+)+$`, `(\w+\s?)+`, backreferences) rejected with `400`; auto-extracted rules validated at 0% FP on live normal traffic + benign edge cases and governed via `shadow` / `approval_required` / `auto_deploy`.
