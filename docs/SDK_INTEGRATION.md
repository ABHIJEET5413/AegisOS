# AegisOS SDK Integration Guide

Attach AegisOS autonomous defense, active Shadow Honeypot deception, safe HTTP caching, distributed rate limiting, and database health telemetry to any Node.js or Python HTTP backend in three lines of code.

---

## 1. Node.js / Express (`aegis-sdk-node`)

Supports CommonJS (`require`), ES Modules (`import`), and TypeScript out of the box.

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
  // Bounded inspection window (64 KB); larger uploads (>1 MB, multipart) stream intact
  maxInspectBytes: 65536,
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

## 2. Python / FastAPI / Starlette (`aegis-sdk-python`)

Implemented as a pure ASGI middleware (zero `BaseHTTPMiddleware` buffering overhead, streaming-safe for multi-MB uploads).

### Minimal 3-Line Setup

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

### Production Configuration + SQLAlchemy / asyncpg DB Instrumentation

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
    max_inspect_bytes=65536,
    redis_url=os.getenv("REDIS_URL", ""),
)

engine = instrument_sqlalchemy(create_engine(os.environ["DATABASE_URL"]), db_type="postgres")
```

---

## 3. Built-In SDK Endpoints

Both SDKs expose lightweight internal observability endpoints:
- `GET /_aegis/status` — Live SDK WebSocket/Redis connectivity, active rules count, cache memory usage, and process CPU/RAM.
- `GET /_aegis/metrics` — Prometheus exposition format (`aegis_sdk_requests_total`, `aegis_sdk_cache_hits_total`, `aegis_sdk_cache_memory_bytes`, `aegis_sdk_rate_limited_total`, `aegis_sdk_rule_hits_total`, `aegis_sdk_memory_rss_bytes`).

---

## 4. Registering Your Service's OpenAPI Spec for Active Deception

Upload your OpenAPI 3.x specification so the Shadow Honeypot synthesizes schema-valid, watermarked canary payloads matching your exact endpoints:

```bash
curl -X POST http://localhost:9000/api/v1/honeypot/specs/billing-api \
  -H "X-Aegis-Admin-Key: $AEGIS_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"spec\": $(cat openapi.json)}"
```
