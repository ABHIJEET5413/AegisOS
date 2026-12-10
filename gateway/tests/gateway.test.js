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

test('Gateway: multi-service host_match & path_prefix routing isolates pools and retries strictly within target service', async () => {
  const makeBackend = (name) =>
    http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ backend: name, path: req.url, serviceHeader: req.headers['x-aegis-service'] }));
    });

  const billingSrv = makeBackend('billing-api');
  const ordersSrv = makeBackend('orders-api');
  const defaultSrv = makeBackend('default-api');
  await Promise.all([
    new Promise((r) => billingSrv.listen(0, '127.0.0.1', r)),
    new Promise((r) => ordersSrv.listen(0, '127.0.0.1', r)),
    new Promise((r) => defaultSrv.listen(0, '127.0.0.1', r)),
  ]);

  const gw = createGateway({
    environment: 'production',
    proxyPort: 0,
    controlPort: 0,
    controlHost: '127.0.0.1',
    controlToken: 'gw-multi-tok',
    healthIntervalMs: 0,
  });
  const { proxyPort, controlPort } = await gw.start();

  try {
    const postPool = (payload) =>
      fetch(`http://127.0.0.1:${controlPort}/upstreams`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Aegis-Gateway-Token': 'gw-multi-tok' },
        body: JSON.stringify(payload),
      });

    // Register 3 independent service pools
    assert.equal(
      (
        await postPool({
          service: 'billing-api',
          host_match: ['billing.internal'],
          path_prefix: '/billing',
          upstreams: [
            { id: 'billing-dead', url: 'http://127.0.0.1:19992' },
            { id: 'billing-1', url: `http://127.0.0.1:${billingSrv.address().port}` },
          ],
        })
      ).status,
      200
    );
    assert.equal(
      (
        await postPool({
          service: 'orders-api',
          path_prefix: '/orders',
          upstreams: [{ id: 'orders-1', url: `http://127.0.0.1:${ordersSrv.address().port}` }],
        })
      ).status,
      200
    );
    assert.equal(
      (
        await postPool({
          service: 'default',
          upstreams: [{ id: 'default-1', url: `http://127.0.0.1:${defaultSrv.address().port}` }],
        })
      ).status,
      200
    );

    // 1. Path prefix + host_match routes to billing-api (and retries past dead billing replica!)
    const rBilling = await fetch(`http://127.0.0.1:${proxyPort}/billing/invoices/42`, {
      headers: { 'X-Forwarded-Host': 'billing.internal' },
    });
    assert.equal(rBilling.status, 200);
    assert.equal(rBilling.headers.get('x-aegis-service'), 'billing-api');
    const bData = await rBilling.json();
    assert.equal(bData.backend, 'billing-api');
    assert.equal(bData.path, '/billing/invoices/42');

    // 2. /orders/* routes strictly to orders-api
    const rOrders = await fetch(`http://127.0.0.1:${proxyPort}/orders/99`);
    assert.equal(rOrders.status, 200);
    assert.equal((await rOrders.json()).backend, 'orders-api');

    // 3. Unmatched path falls back to default pool
    const rDefault = await fetch(`http://127.0.0.1:${proxyPort}/public/status`);
    assert.equal(rDefault.status, 200);
    assert.equal((await rDefault.json()).backend, 'default-api');

    // 4. Updating orders-api with a dead replica fails with 502 and NEVER leaks traffic to billing-api or default-api!
    await postPool({
      service: 'orders-api',
      path_prefix: '/orders',
      upstreams: [{ id: 'orders-dead', url: 'http://127.0.0.1:19993' }],
    });
    const rOrdersFail = await fetch(`http://127.0.0.1:${proxyPort}/orders/100`);
    assert.equal(rOrdersFail.status, 502);
    // Meanwhile billing-api pool stays 100% unaffected!
    const rBillingStillOk = await fetch(`http://127.0.0.1:${proxyPort}/billing/invoices/43`, {
      headers: { 'X-Forwarded-Host': 'billing.internal' },
    });
    assert.equal(rBillingStillOk.status, 200);
    assert.equal((await rBillingStillOk.json()).backend, 'billing-api');
  } finally {
    await gw.stop();
    billingSrv.close();
    ordersSrv.close();
    defaultSrv.close();
  }
});
