'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createGateway } = require('../server');

test('Gateway: enforces control-plane token auth, strips spoofed client IP, streams >1.5MB, enforces 413, and safely retries GET', async () => {
  // Start healthy upstream server
  let lastSeenHeaders = {};
  const upstream = http.createServer((req, res) => {
    lastSeenHeaders = { ...req.headers };
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const buf = Buffer.concat(chunks);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ receivedBytes: buf.length, clientIp: req.headers['x-aegis-client-ip'] }));
    });
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upPort = upstream.address().port;

  const gw = createGateway({
    environment: 'production',
    proxyPort: 0,
    controlPort: 0,
    controlHost: '127.0.0.1',
    controlToken: 'gw-secret-token-999',
    maxBodyBytes: 2 * 1024 * 1024,
    healthIntervalMs: 0,
    initialUpstreams: ['http://127.0.0.1:19991', `http://127.0.0.1:${upPort}`],
  });
  const { proxyPort, controlPort } = await gw.start();

  try {
    // 1. Control plane MUST reject unauthenticated calls with 401
    const unauth = await fetch(`http://127.0.0.1:${controlPort}/upstreams`);
    assert.equal(unauth.status, 401);

    const authOk = await fetch(`http://127.0.0.1:${controlPort}/upstreams`, {
      headers: { 'X-Aegis-Gateway-Token': 'gw-secret-token-999' },
    });
    assert.equal(authOk.status, 200);

    // 2. Idempotent GET retries across dead upstream (19991) to healthy upstream AND strips spoofed X-Aegis-Client-Ip!
    const rGet = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/test`, {
      headers: { 'X-Aegis-Client-Ip': '8.8.8.8', 'X-Forwarded-For': '9.9.9.9' },
    });
    assert.equal(rGet.status, 200);
    const dGet = await rGet.json();
    assert.equal(dGet.clientIp, '127.0.0.1'); // Spoofed 8.8.8.8 / 9.9.9.9 stripped!
    assert.equal(lastSeenHeaders['x-aegis-client-ip'], '127.0.0.1');

    // Update upstreams to only healthy upstream for streaming POST tests
    const upd = await fetch(`http://127.0.0.1:${controlPort}/upstreams`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Aegis-Gateway-Token': 'gw-secret-token-999' },
      body: JSON.stringify({ upstreams: [{ id: 'up-ok', url: `http://127.0.0.1:${upPort}` }] }),
    });
    assert.equal(upd.status, 200);

    // 3. True streaming >1.5MB POST upload arrives intact
    const payload = Buffer.alloc(1_500_000, 0x61);
    const rPost = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/upload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: payload,
    });
    assert.equal(rPost.status, 200);
    assert.equal((await rPost.json()).receivedBytes, 1_500_000);

    // 4. Payload exceeding MAX_BODY_BYTES (2MB) rejected with 413
    const tooBig = Buffer.alloc(2_200_000, 0x62);
    const r413 = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/upload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: tooBig,
    });
    assert.equal(r413.status, 413);
  } finally {
    await gw.stop();
    upstream.close();
  }
});
