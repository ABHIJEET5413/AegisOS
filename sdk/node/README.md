# aegis-sdk-node

Production-ready Node.js / Express middleware SDK for **AegisOS** (CommonJS + ESM + TypeScript definitions).

## Installation

```bash
npm install aegis-sdk-node
```

## 3-Line Quickstart

```js
const express = require('express');
const { aegisAutopilot } = require('aegis-sdk-node');

const app = express();
app.use(aegisAutopilot({
  engineUrl: process.env.AEGIS_ENGINE_URL || 'http://engine:9000',
  apiKey: process.env.AEGIS_SDK_API_KEY,
  serviceName: 'billing-api',
}));
```

### ESM & Optional Database Health Instrumentation

```js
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
});
app.use(aegis);

const pool = instrumentDb(new Pool(), { dbType: 'postgres', aegis: aegis.aegis });
```
