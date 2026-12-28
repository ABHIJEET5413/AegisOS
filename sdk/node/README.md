# aegis-sdk-node

Production middleware SDK for **Node.js / Express** (CJS, ESM & TypeScript) connecting your API to the open-source **[AegisOS](https://github.com/ABHIJEET5413/AegisOS)** Autonomous Cyber-Immune & Self-Healing Platform.

- **< 0.4 ms fast-path overhead** on clean traffic
- **128 KB streaming body inspection** (configurable up to 256 KB) while streaming multi-MB uploads byte-for-byte intact
- **Anti-IP-spoofing** (`trustProxy: false` default, right-to-left CIDR `trustedProxies`)
- **Safe HTTP response caching** (never leaks `Authorization`, `Cookie`, `Set-Cookie`, `private`, or `Vary: *`)
- **Silent Shadow Honeypot proxying** & real-time WebSocket rule hot-push
- **Database health hooks** for `pg`, `mysql2`, `better-sqlite3`, and `node:sqlite`

## 3-Line Quickstart

```bash
npm install aegis-sdk-node
```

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

## ESM + Production Proxy + DB Health Hooks

```javascript
import express from 'express';
import { Pool } from 'pg';
import { aegisAutopilot, instrumentDb } from 'aegis-sdk-node';

const app = express();
const aegis = aegisAutopilot({
  engineUrl: process.env.AEGIS_ENGINE_URL,
  apiKey: process.env.AEGIS_SDK_API_KEY,
  serviceName: 'billing-api',
  trustProxy: true,
  trustedProxies: ['127.0.0.1/32', '10.0.0.0/8'],
  maxInspectBytes: 131072,
  redisUrl: process.env.REDIS_URL,
});

app.use(aegis);
app.use(express.json({ limit: '10mb' }));

const dbPool = instrumentDb(new Pool({ connectionString: process.env.DATABASE_URL }), {
  dbType: 'postgres',
  aegis: aegis.aegis,
});
```

Full docs & benchmarks: [abhijeet5413.github.io/AegisOS](https://abhijeet5413.github.io/AegisOS/) · [GitHub](https://github.com/ABHIJEET5413/AegisOS).
