# AegisOS v7.0 Integration Guide (In-Process Go Edge, TinyGo Proxy-WASM, Auto-RASP, Node, Python, Go & Java SDKs)

Protect **any** web application, REST API, GraphQL server, or gRPC microservice in 60 seconds using the **Go Edge Gateway (`gateway-go` with In-Process Adaptive Coraza CRS v4 `PL1 → PL2/PL3`, Go 22-Feature Pure ML, OpenAPI 3.x, BOLA/IDOR, JA4/JA4H & HTTP/3 QUIC)**, our **148 KB TinyGo Proxy-WASM filter (`deploy/wasm`)**, **Envoy `ext_authz`**, **Zero-Code Auto-RASP agents** (`--require`, `aegis-run`, `-javaagent`), or a 3-line native SDK (**Node.js**, **Python ASGI/WSGI**, **Go `net/http`**, or **Java 17 / Spring Boot 3**).

---

## 0. Zero-Code Edge Protection Mode (ANY Backend Language — Zero Code Changes)

### Option A — High-Performance Go Edge Gateway (`gateway-go` — Adaptive Coraza CRS v4, In-Process Go Layer-2 ML/OpenAPI/BOLA, JA4/JA4H, HTTP/2 `h2c`, HTTP/3 QUIC, TLS/ACME)
```bash
GATEWAY_INLINE_PROTECT=true \
AEGIS_CRS_ENABLED=true \
AEGIS_CRS_PARANOIA_LEVEL=1 \
AEGIS_CRS_ADAPTIVE_PL=true \
AEGIS_CRS_ESCALATION_TTL_SEC=300 \
AEGIS_CRS_ANOMALY_THRESHOLD=5 \
AEGIS_CRS_ACTION=block \
AEGIS_IN_PROCESS_L2=true \
AEGIS_BOLA_ENABLED=true \
AEGIS_FAIL_MODE=open \
AEGIS_ALLOWED_METHODS="GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS" \
UPSTREAM_URL=http://your-backend:8000 \
AEGIS_ENGINE_URL=http://engine:9000 \
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
AEGIS_HONEYPOT_URL=http://honeypot:5000 \
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
./aegis-gateway
```
Multi-service routing is configured via `AEGIS_ROUTES` (inline JSON/YAML or file path) or `POST :8081/upstreams`. Every protected route gets **Adaptive In-Process Coraza WAF v3 + OWASP CRS v4 (`PL1 → PL2/PL3`)**, **zero-hop In-Process Go Layer-2 (22-feature pure `IsolationForest` synced via `ML_MODEL_SYNC`, Positive-Security OpenAPI 3.x via `SCHEMA_SYNC`, and BOLA/IDOR)**, **JA4 TLS ClientHello + JA4H HTTP fingerprinting**, dual-window **`128 KB head + 16 KB tail`** O(1)-RAM streaming inspection, deterministic `failMode` (`open` + local high-confidence fallback or `closed` 503), anti-IP-spoofing, sliding-window rate limiting, safe HTTP caching, silent Shadow Honeypot proxying, optional UDP HTTP/3 (`AEGIS_HTTP3_ENABLED=true`), and `/metrics`.

### Option B — Compact TinyGo `proxy-wasm` Filter (`deploy/wasm/` — 148 KB WASI, Verified Live in Envoy V8)
Build (`tinygo build -scheduler=none -target=wasi -opt=z -no-debug`) or pull `aegis_filter.wasm` (`148 KB`, zero-regex linear-time scanning) and attach it directly to your Envoy/Istio/APISIX/Traefik HTTP filter chain. See [deploy/wasm/README.md](../deploy/wasm/README.md) and [deploy/wasm/envoy-wasm.yaml](../deploy/wasm/envoy-wasm.yaml).

### Option C — Envoy `ext_authz` Integration (`deploy/envoy/`)
Wire Envoy's `envoy.filters.http.ext_authz` HTTP filter to `http://engine:9000/api/v1/ext_authz` with `X-Aegis-SDK-Key` header. See [deploy/envoy/README.md](../deploy/envoy/README.md) and [deploy/envoy/envoy.yaml](../deploy/envoy/envoy.yaml) for the ready-to-run configuration.

### Option D — Node.js Streaming Gateway (`gateway/server.js`)
```bash
GATEWAY_INLINE_PROTECT=true \
INITIAL_UPSTREAMS=http://your-backend:8000 \
AEGIS_ENGINE_URL=http://engine:9000 \
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
AEGIS_HONEYPOT_URL=http://honeypot:5000 \
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
node gateway/server.js
```

---

## 1. Node.js / Express (`aegis-sdk-node` — CJS, ESM, TypeScript & Opt-In Code-Sink RASP)

### Minimal 3-Line Setup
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

### Production Configuration + Code-Sink RASP (`sqlStructureGuard` & `guardProcessSpawn`)
```javascript
import express from 'express';
import { Pool } from 'pg';
import { aegisAutopilot, instrumentDb, guardProcessSpawn } from 'aegis-sdk-node';

const app = express();
const aegis = aegisAutopilot({
  engineUrl: process.env.AEGIS_ENGINE_URL,
  apiKey: process.env.AEGIS_SDK_API_KEY,
  serviceName: 'billing-api',
  mode: 'autonomous',
  trustProxy: true,
  trustedProxies: ['127.0.0.1/32', '10.0.0.0/8', '172.16.0.0/12'],
  maxInspectBytes: 131072, // 128 KB head + 16 KB tail streaming peek
  redisUrl: process.env.REDIS_URL,
});
app.use(aegis);
app.use(express.json({ limit: '10mb' }));

// Pillar 4 DB Health + Opt-In SQL Structure RASP Guard (zero FP on parameterized queries)
const dbPool = instrumentDb(new Pool({ connectionString: process.env.DATABASE_URL }), {
  dbType: 'postgres',
  aegis: aegis.aegis,
  rasp: { sqlStructureGuard: true, mode: 'block' }, // or 'monitor'
});

// Opt-In Process Execution Sink Guard
guardProcessSpawn('convert', ['input.png', 'output.webp'], {
  aegis: aegis.aegis,
  mode: 'block',
  allowedBinaries: ['convert', 'ffmpeg'],
});
```

---

## 2. Python — FastAPI / Starlette (ASGI), Flask / Django (WSGI) & Opt-In Code-Sink RASP

### FastAPI / Starlette (Pure ASGI)
```python
import os
from fastapi import FastAPI
from aegis_sdk import AegisMiddleware, instrument_sqlalchemy, guard_subprocess

app = FastAPI()
app.add_middleware(
    AegisMiddleware,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="orders-api",
    max_inspect_bytes=131072,
)

# Opt-In DB Health + SQL Structure RASP Guard (SQLAlchemy & asyncpg)
engine = instrument_sqlalchemy(
    create_engine(os.environ["DATABASE_URL"]),
    db_type="postgres",
    rasp_sql_guard=True,
    rasp_mode="block",
)

# Opt-In Subprocess Sink Guard
guard_subprocess(["ffmpeg", "-i", "in.mp4", "out.mp4"], mode="block", allowed_binaries=["ffmpeg"])
```

### Flask / Django (PEP 3333 WSGI)
```python
from aegis_sdk import AegisWSGIMiddleware

app.wsgi_app = AegisWSGIMiddleware(
    app.wsgi_app,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="flask-billing",
)
```

---

## 3. Go Standard `net/http` (`sdk/go` — Zero External Dependencies)

```go
mw, err := aegis.New(aegis.Config{
	EngineURL:       os.Getenv("AEGIS_ENGINE_URL"), // Supports http:// and https:// (wss:// TLS)
	APIKey:          os.Getenv("AEGIS_SDK_API_KEY"),
	ServiceName:     "payments-go",
	MaxInspectBytes: 131072,
})
if err != nil {
	panic(err)
}
defer mw.Close()
http.ListenAndServe(":8080", mw.Handler(mux))
```

---

## 4. Enterprise Java / Spring Boot 3 (`sdk/java` — Jakarta Servlet Filter, Auto-Config & Zero-Code `-javaagent`)

Add `io.github.abhijeet5413:aegis-sdk-java:7.0.0` (`sdk/java/pom.xml`, Maven Central ready, Java 17+, zero heavy dependencies) and enable via Spring Boot `application.yml` (including automatic `DataSource` `BeanPostProcessor` SQL AST RASP wrapping!):

```yaml
aegis:
  enabled: true
  engine-url: http://engine:9000
  honeypot-url: http://honeypot:5000
  api-key: ${AEGIS_SDK_API_KEY}
  service-name: billing-java
  mode: autonomous
  fail-mode: open
  max-inspect-bytes: 131072
  tail-inspect-bytes: 16384
  rasp:
    sql-enabled: true
    mode: block
```

Or launch ANY JVM app with the zero-code `-javaagent` bootstrap:
```bash
java -javaagent:aegis-sdk-java-7.0.0.jar="mode=block,astLearning=true" -jar app.jar
```

---

## 5. Zero-Code Auto-Instrumentation RASP Agents (Node, Python & Java)

Attach Learned SQL AST Baseline RASP + process-execution sink protection to existing apps with **zero application code changes**:

```bash
# Node.js (auto-hooks pg, mysql2, better-sqlite3 & child_process)
AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block NODE_OPTIONS="--require aegis-sdk-node/register" node app.js

# Python (auto-hooks sqlalchemy, asyncpg & subprocess.Popen via aegis-run)
AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block aegis-run uvicorn app:app --host 0.0.0.0 --port 8000

# Java 17+ (-javaagent + Spring Boot DataSource BeanPostProcessor)
java -javaagent:aegis-sdk-java-7.0.0.jar="mode=block,astLearning=true" -jar app.jar
```

See [sdk/java/README.md](../sdk/java/README.md) for full details.
