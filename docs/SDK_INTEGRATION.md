# AegisOS v4.0 Integration Guide (Zero-Code Edge Mode + Node, Python & Go SDKs)

Protect **any** web application or API in 60 seconds with **Zero-Code Edge Gateway Mode** (Java, Rust, PHP, Ruby, .NET, or legacy monoliths — zero code edits) or attach a thin native middleware SDK (**Node.js**, **Python ASGI/WSGI**, or **Go `net/http`**) in three lines of code.

---

## 0. Zero-Code Edge Protection Mode (ANY Backend Language — Zero Code Changes)

Enable `GATEWAY_INLINE_PROTECT=true` on the Multi-Service Streaming Gateway (`:8080`) to perform fast-path local OWASP/Base64 pre-filtering, anti-IP-spoofing, sliding-window rate limiting, safe HTTP caching (`Authorization`/`Cookie`/`Cache-Control`/`Vary`), 128 KB streaming body peek (multi-MB uploads intact), authenticated `/api/v1/inspect`, silent Shadow Honeypot proxying, WebSocket `/ws/sdk` rule hot-push, and async telemetry directly at the Gateway edge:

```bash
GATEWAY_INLINE_PROTECT=true \
INITIAL_UPSTREAMS=http://your-backend:8000 \
AEGIS_ENGINE_URL=http://engine:9000 \
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \
AEGIS_HONEYPOT_URL=http://honeypot:5000 \
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \
node gateway/server.js
```

You can also toggle `inline_protect: true` per service route via `POST :8081/upstreams`.

---

## 1. Node.js / Express (`aegis-sdk-node` — CJS, ESM & TypeScript)

### Minimal 3-Line Setup

```javascript
const express = require('express');
const { aegisAutopilot } = require('aegis-sdk-node');

const app = express();
app.use(
  aegisAutopilot({
    engineUrl: process.env.AEGIS_ENGINE_URL || 'http://engine:9000',
    apiKey: process.env.AEGIS_SDK_API_KEY,
    serviceName: 'billing-api',
  })
);
```

### Production Configuration (Behind Reverse Proxy + Redis + DB Health Hooks)

```javascript
import express from 'express';
import { Pool } from 'pg';
import { aegisAutopilot, instrumentDb } from 'aegis-sdk-node';

const app = express();

const aegis = aegisAutopilot({
  engineUrl: process.env.AEGIS_ENGINE_URL,
  apiKey: process.env.AEGIS_SDK_API_KEY,
  serviceName: 'billing-api',
  mode: 'autonomous',
  // Anti-IP-spoofing: ONLY trust X-Forwarded-For from your ingress / load balancer CIDRs
  trustProxy: true,
  trustedProxies: ['127.0.0.1/32', '10.0.0.0/8', '172.16.0.0/12'],
  // Streaming bounded peek window (default 128 KB / 131072, configurable up to 256 KB / 262144):
  // inspects padded attacks while streaming >1.5 MB uploads byte-for-byte intact
  maxInspectBytes: 131072,
  // Safe response cache memory bounds
  maxCacheEntryBytes: 256 * 1024,
  maxCacheMemoryBytes: 32 * 1024 * 1024,
  // Optional Redis for consistent multi-replica rate limiting & shared traps
  redisUrl: process.env.REDIS_URL,
});

app.use(aegis);
app.use(express.json({ limit: '10mb' }));

// Optional Pillar 4 Database Health Instrumentation (supports pg, mysql2, better-sqlite3, node:sqlite)
const dbPool = instrumentDb(new Pool({ connectionString: process.env.DATABASE_URL }), {
  dbType: 'postgres',
  aegis: aegis.aegis,
});
```

---

## 2. Python — FastAPI / Starlette (Pure ASGI) & Flask / Django (WSGI)

### FastAPI / Starlette (`AegisMiddleware` — Pure ASGI)

```python
import os
from fastapi import FastAPI
from aegis_sdk import AegisMiddleware

app = FastAPI()
app.add_middleware(
    AegisMiddleware,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="orders-api",
)
```

### Flask / Django (`AegisWSGIMiddleware` — PEP 3333 WSGI)

```python
import os
from flask import Flask
from aegis_sdk import AegisWSGIMiddleware

app = Flask(__name__)
app.wsgi_app = AegisWSGIMiddleware(
    app.wsgi_app,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="flask-billing",
)
```

For Django (`wsgi.py`):
```python
import os
from django.core.wsgi import get_wsgi_application
from aegis_sdk import AegisWSGIMiddleware

application = AegisWSGIMiddleware(
    get_wsgi_application(),
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="django-core",
)
```

### Production Python Configuration + SQLAlchemy / asyncpg DB Instrumentation

```python
import os
from fastapi import FastAPI
from sqlalchemy import create_engine
from aegis_sdk import AegisMiddleware, instrument_sqlalchemy

app = FastAPI()
app.add_middleware(
    AegisMiddleware,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="orders-api",
    mode="autonomous",
    trust_proxy=True,
    trusted_proxies=["127.0.0.1/32", "10.0.0.0/8"],
    max_inspect_bytes=131072,  # Configurable up to 128 KB (or set AEGIS_MAX_INSPECT_BYTES)
    redis_url=os.getenv("REDIS_URL", ""),
)

engine = instrument_sqlalchemy(create_engine(os.environ["DATABASE_URL"]), db_type="postgres")
```

---

## 3. Go Standard `net/http` (`sdk/go` — Zero External Dependencies)

Works seamlessly with standard `http.ServeMux`, `chi`, `gorilla/mux`, and `gin`.

```go
package main

import (
	"net/http"
	"os"

	aegis "github.com/ABHIJEET5413/AegisOS/sdk/go"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mw, err := aegis.New(aegis.Config{
		EngineURL:       os.Getenv("AEGIS_ENGINE_URL"), // Supports http://, https:// (TLS wss:// control plane)
		APIKey:          os.Getenv("AEGIS_SDK_API_KEY"),
		ServiceName:     "payments-go",
		TrustProxy:      true,
		TrustedProxies:  []string{"127.0.0.1/32", "10.0.0.0/8"},
		MaxInspectBytes: 131072, // Configurable up to 128 KB (Cloudflare parity)
	})
	if err != nil {
		panic(err)
	}
	defer mw.Close()

	// ResponseWriter preserves http.Flusher (SSE) and http.Hijacker (WebSocket upgrades)
	_ = http.ListenAndServe(":8080", mw.Handler(mux))
}
```

---

## 4. Built-In SDK Endpoints

Every SDK (Node, Python ASGI/WSGI, and Go) exposes:
- `GET /_aegis/status` — Live SDK connectivity, active rules count, cache memory usage, and process telemetry.
- `GET /_aegis/metrics` — Prometheus exposition format (`aegis_sdk_requests_total`, `aegis_sdk_cache_hits_total`, `aegis_sdk_cache_memory_bytes`, `aegis_sdk_rate_limited_total`, `aegis_sdk_rule_hits_total`, `aegis_sdk_memory_rss_bytes`).

---

## 5. Registering Your Service's OpenAPI Spec for Active Deception

Upload your OpenAPI 3.x specification so the Dynamic Shadow Honeypot synthesizes schema-valid, watermarked canary payloads matching your exact endpoints:

```bash
curl -X POST http://localhost:9000/api/v1/honeypot/specs/billing-api \
  -H "X-Aegis-Admin-Key: $AEGIS_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"spec\": $(cat openapi.json)}"
```
