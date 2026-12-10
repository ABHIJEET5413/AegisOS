'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { createHoneypotApp } = require('../server');

test('Dynamic Shadow Honeypot: synthesizes schema-valid OpenAPI canary payloads, enforces key auth, and detects canary exfiltration', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-hp-'));
  const app = createHoneypotApp({
    environment: 'production',
    apiKey: 'hp-secret-key-42',
    dataDir: tmpDir,
    disableEngineReporting: true,
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = server.address().port;

  try {
    // 1. Unauthenticated spec upload rejected with 401
    const unauth = await fetch(`http://127.0.0.1:${port}/_honeypot/specs/billing`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paths: {} }),
    });
    assert.equal(unauth.status, 401);

    // 2. Upload generic OpenAPI 3.x spec for `billing` service
    const openApiSpec = {
      openapi: '3.0.3',
      paths: {
        '/api/v1/customers/{id}': {
          get: {
            responses: {
              '200': {
                content: {
                  'application/json': {
                    schema: { $ref: '#/components/schemas/Customer' },
                  },
                },
              },
            },
          },
        },
      },
      components: {
        schemas: {
          Customer: {
            type: 'object',
            properties: {
              id: { type: 'string', format: 'uuid' },
              email: { type: 'string', format: 'email' },
              api_key: { type: 'string' },
              active: { type: 'boolean' },
            },
          },
        },
      },
    };

    const up = await fetch(`http://127.0.0.1:${port}/_honeypot/specs/billing`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Aegis-Honeypot-Key': 'hp-secret-key-42' },
      body: JSON.stringify({ spec: openApiSpec }),
    });
    assert.equal(up.status, 200);
    assert.equal((await up.json()).route_count, 1);

    // 3. Trapped attacker hits /api/v1/customers/99 -> receives schema-valid watermarked canary JSON!
    const decoyResp = await fetch(`http://127.0.0.1:${port}/api/v1/customers/99`, {
      headers: { 'X-Aegis-Service-Name': 'billing', 'X-Aegis-Client-Ip': '198.51.100.8' },
    });
    assert.equal(decoyResp.status, 200);
    const customer = await decoyResp.json();
    assert.ok(customer.email.endsWith('@decoy.invalid'));
    assert.ok(customer.api_key.startsWith('aegis_canary_billing_'));
    assert.equal(customer.active, true);

    // 4. Attacker later attempts to reuse that exfiltrated canary API key -> detected!
    const reuse = await fetch(`http://127.0.0.1:${port}/api/v1/admin/export`, {
      headers: {
        'X-Aegis-Service-Name': 'billing',
        'X-Aegis-Client-Ip': '198.51.100.9',
        'X-API-Key': customer.api_key,
      },
    });
    assert.equal(reuse.status, 200);

    const captures = await (
      await fetch(`http://127.0.0.1:${port}/_honeypot/captures`, {
        headers: { 'X-Aegis-Honeypot-Key': 'hp-secret-key-42' },
      })
    ).json();
    assert.equal(captures.count, 2);
    assert.equal(captures.captures[0].canary_exfiltration, 1);
  } finally {
    app.locals.db.close();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
