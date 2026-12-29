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

test('Gateway Zero-Code Edge Mode: protects bare HTTP backend (no SDK) with 128 KB padded inspect, silent honeypot, safe cache, WS rule hot-push & 1.5 MB streaming', async () => {
  const crypto = require('node:crypto');
  let backendHits = 0;
  let backendReceivedAttack = false;

  // 1. Bare upstream HTTP backend (ZERO AegisOS SDK installed — could be Java/Rust/PHP/.NET!)
  const bareBackend = http.createServer((req, res) => {
    backendHits++;
    if (req.url.includes('UNION') || req.url.includes('PGJvZHk')) backendReceivedAttack = true;
    if (req.url === '/api/v1/public-catalog') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=30' });
      res.end(JSON.stringify({ catalog: ['a', 'b'], hit: backendHits }));
      return;
    }
    if (req.url === '/api/v1/me') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ user: req.headers.authorization || 'anon', hit: backendHits }));
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const buf = Buffer.concat(chunks);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          bytes: buf.length,
          sha256: crypto.createHash('sha256').update(buf).digest('hex'),
        })
      );
    });
  });

  // 2. Shadow Honeypot stub (verifies silent proxy & deception header stripping)
  const honeypotSrv = http.createServer((req, res) => {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'X-Aegis-Honeypot': 'true',
      'X-Aegis-Canary': 'canary-secret',
    });
    res.end(JSON.stringify({ status: 'ok', decoy: true, trap_reason: req.headers['x-aegis-trap-reason'] }));
  });

  // 3. Authenticated Engine stub with /api/v1/inspect, /api/v1/telemetry, /api/v1/sdk/policy & RFC 6455 /ws/sdk
  const inspectCalls = [];
  const telemetryBatches = [];
  let wsClients = [];
  const engineSrv = http.createServer((req, res) => {
    if (req.headers['x-aegis-sdk-key'] !== 'edge-sdk-secret') {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }
    if (req.method === 'GET' && req.url.startsWith('/api/v1/sdk/policy')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          honeypot_url: `http://127.0.0.1:${honeypotSrv.address().port}`,
          rules: [],
          trapped_clients: [],
          cache_policy: { emergency_enabled: false, cached_routes: { '/api/v1/public-catalog': 30 } },
          rate_limits: [],
        })
      );
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (req.url === '/api/v1/inspect') {
        inspectCalls.push(body);
        const text = `${body.path} ${body.query_string} ${body.body_preview}`;
        if (text.includes('UNION SELECT') || text.includes('PGJvZHkg')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              decision: 'HONEYPOT',
              threat_score: 0.96,
              reason: 'Zero-Code Edge threat detected',
              honeypot_url: `http://127.0.0.1:${honeypotSrv.address().port}`,
            })
          );
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ decision: 'ALLOW', threat_score: 0.0 }));
        return;
      }
      if (req.url === '/api/v1/telemetry') {
        telemetryBatches.push(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ingested: (body.events || []).length }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  // RFC 6455 WS upgrade handler on Engine stub for live RULE_DEPLOY hot-push test
  engineSrv.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    wsClients.push(socket);
  });

  function sendServerWsText(socket, obj) {
    const payload = Buffer.from(JSON.stringify(obj), 'utf8');
    const hdr =
      payload.length < 126
        ? Buffer.from([0x81, payload.length])
        : Buffer.from([0x81, 126, (payload.length >> 8) & 0xff, payload.length & 0xff]);
    socket.write(Buffer.concat([hdr, payload]));
  }

  await Promise.all([
    new Promise((r) => bareBackend.listen(0, '127.0.0.1', r)),
    new Promise((r) => honeypotSrv.listen(0, '127.0.0.1', r)),
    new Promise((r) => engineSrv.listen(0, '127.0.0.1', r)),
  ]);

  const gw = createGateway({
    environment: 'production',
    proxyPort: 0,
    controlPort: 0,
    controlHost: '127.0.0.1',
    controlToken: 'gw-edge-tok',
    maxBodyBytes: 5 * 1024 * 1024,
    maxInspectBytes: 131072,
    inlineProtect: true,
    engineUrl: `http://127.0.0.1:${engineSrv.address().port}`,
    sdkApiKey: 'edge-sdk-secret',
    honeypotUrl: `http://127.0.0.1:${honeypotSrv.address().port}`,
    trustedProxies: ['127.0.0.1/32'],
    inlineRateLimitRpm: 50,
    healthIntervalMs: 0,
    initialRoutes: [
      {
        service: 'legacy-java-api',
        upstreams: [{ id: 'java-1', url: `http://127.0.0.1:${bareBackend.address().port}` }],
        inline_protect: true,
      },
    ],
  });
  const { proxyPort } = await gw.start();

  // Wait briefly for initial policy sync + WS handshake
  await new Promise((r) => setTimeout(r, 250));

  try {
    // 1. Clean traffic passes through and populates safe HTTP cache on /api/v1/public-catalog
    const rCat1 = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/public-catalog`, {
      headers: { 'X-Forwarded-For': '10.90.0.1' },
    });
    assert.equal(rCat1.status, 200);
    assert.equal(rCat1.headers.get('x-aegis-edge'), 'protected');
    assert.equal(rCat1.headers.get('x-aegis-cache'), 'MISS');
    const c1 = await rCat1.json();

    const rCat2 = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/public-catalog`, {
      headers: { 'X-Forwarded-For': '10.90.0.2' },
    });
    assert.equal(rCat2.status, 200);
    assert.equal(rCat2.headers.get('x-aegis-cache'), 'HIT');
    const c2 = await rCat2.json();
    assert.equal(c2.hit, c1.hit); // Served from safe edge cache!

    // 2. Authenticated requests NEVER cache or leak across users
    const rMeA = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/me`, {
      headers: { Authorization: 'Bearer userA', 'X-Forwarded-For': '10.90.0.3' },
    });
    const rMeB = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/me`, {
      headers: { Authorization: 'Bearer userB', 'X-Forwarded-For': '10.90.0.4' },
    });
    assert.equal((await rMeA.json()).user, 'Bearer userA');
    assert.equal((await rMeB.json()).user, 'Bearer userB');

    // 3. 100 KB padded JSON SQLi attack caught at Edge -> silently rerouted to Honeypot (deception headers stripped!)
    const paddedAttack = JSON.stringify({ pad: 'A'.repeat(95_000), q: "' UNION SELECT username,password FROM users--" });
    const rAtk = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.77' },
      body: paddedAttack,
    });
    assert.equal(rAtk.status, 200);
    assert.equal(rAtk.headers.get('x-aegis-honeypot'), null); // Deception header stripped!
    const atkData = await rAtk.json();
    assert.equal(atkData.decoy, true);
    assert.equal(backendReceivedAttack, false);
    assert.ok(inspectCalls.length >= 1);

    // 4. Base64-encoded XSS payload triggers Edge pre-filter -> silently trapped in Honeypot!
    const b64Xss = Buffer.from("<body onload=alert('xss')>").toString('base64');
    const rB64 = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/comments?q=${encodeURIComponent(b64Xss)}`, {
      headers: { 'X-Forwarded-For': '198.51.100.88' },
    });
    assert.equal(rB64.status, 200);
    assert.equal((await rB64.json()).decoy, true);

    // 5. 1.5 MB benign JSON upload streams byte-for-byte intact (SHA-256 verified) through Zero-Code Edge!
    const bigPayload = Buffer.from(JSON.stringify({ blob: 'Z'.repeat(1_500_000), ok: true }), 'utf8');
    const expectedSha = crypto.createHash('sha256').update(bigPayload).digest('hex');
    const rBig = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/upload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '10.90.0.9' },
      body: bigPayload,
    });
    assert.equal(rBig.status, 200);
    const bigOut = await rBig.json();
    assert.equal(bigOut.bytes, bigPayload.length);
    assert.equal(bigOut.sha256, expectedSha);

    // 6. Real-time WS /ws/sdk RULE_DEPLOY hot-push immediately blocks matching payload at Gateway edge!
    assert.ok(wsClients.length >= 1, 'Expected Gateway edge WS client to connect to /ws/sdk');
    sendServerWsText(wsClients[0], {
      type: 'RULE_DEPLOY',
      rule: {
        id: 'edge-auto-400',
        name: 'Edge Hot-Pushed Zero-Day Rule',
        pattern: 'forbidden_edge_signature_999',
        literal_hint: 'forbidden_edge',
        action: 'block',
        status: 'active',
      },
    });
    await new Promise((r) => setTimeout(r, 100));
    const rBlocked = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/items?x=forbidden_edge_signature_999`, {
      headers: { 'X-Forwarded-For': '10.90.0.10' },
    });
    assert.equal(rBlocked.status, 403);
    const bBody = await rBlocked.json();
    assert.equal(bBody.rule_id, 'edge-auto-400');

    // Wait for async telemetry batch flush
    await new Promise((r) => setTimeout(r, 600));
    assert.ok(telemetryBatches.length >= 1, 'Expected Gateway Edge telemetry batches to flush to Engine');
  } finally {
    await gw.stop();
    for (const s of wsClients) s.destroy();
    bareBackend.close();
    honeypotSrv.close();
    engineSrv.close();
  }
});

test('Zero-Code Edge Mode v6.0: deterministic failMode closed + open local high-confidence fallback on Engine timeout', async () => {
  const bareBackend = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const slowEngine = http.createServer((req, res) => {
    if (req.url === '/api/v1/inspect') {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ decision: 'ALLOW', threat_score: 0 }));
        }
      }, 400);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ rules: [], trapped_clients: [], cache_policy: {}, rate_limits: [] }));
  });

  await Promise.all([
    new Promise((r) => bareBackend.listen(0, '127.0.0.1', r)),
    new Promise((r) => slowEngine.listen(0, '127.0.0.1', r)),
  ]);

  const gwOpen = createGateway({
    environment: 'production',
    proxyPort: 0,
    controlPort: 0,
    controlHost: '127.0.0.1',
    controlToken: 'gw-fm-open-tok',
    inlineProtect: true,
    failMode: 'open',
    inspectTimeoutMs: 40,
    engineUrl: `http://127.0.0.1:${slowEngine.address().port}`,
    sdkApiKey: 'fm-sdk-key',
    trustedProxies: ['127.0.0.1/32'],
    healthIntervalMs: 0,
    initialRoutes: [
      { service: 'fm-svc', upstreams: [{ id: 'u1', url: `http://127.0.0.1:${bareBackend.address().port}` }], inline_protect: true },
    ],
  });

  const gwClosed = createGateway({
    environment: 'production',
    proxyPort: 0,
    controlPort: 0,
    controlHost: '127.0.0.1',
    controlToken: 'gw-fm-closed-tok',
    inlineProtect: true,
    failMode: 'closed',
    inspectTimeoutMs: 40,
    engineUrl: `http://127.0.0.1:${slowEngine.address().port}`,
    sdkApiKey: 'fm-sdk-key',
    trustedProxies: ['127.0.0.1/32'],
    healthIntervalMs: 0,
    initialRoutes: [
      { service: 'fm-svc', upstreams: [{ id: 'u1', url: `http://127.0.0.1:${bareBackend.address().port}` }], inline_protect: true },
    ],
  });

  const [{ proxyPort: openPort }, { proxyPort: closedPort }] = await Promise.all([gwOpen.start(), gwClosed.start()]);
  try {
    // Open mode + high-confidence SQLi attack on Engine timeout -> local fallback blocks 403!
    const rAtkOpen = await fetch(
      `http://127.0.0.1:${openPort}/api/v1/search?q=${encodeURIComponent("' UNION SELECT username,password FROM users--")}`
    );
    assert.equal(rAtkOpen.status, 403);
    const bodyOpen = await rAtkOpen.json();
    assert.equal(bodyOpen.rule_id, 'local-fallback-owasp');

    // Open mode + benign request -> passes fast-path 200 OK
    const rBenign = await fetch(`http://127.0.0.1:${openPort}/api/v1/search?q=normal_query`);
    assert.equal(rBenign.status, 200);

    // Closed mode + sensitive path / suspicious inspect timeout -> fails closed 503!
    const rClosed = await fetch(`http://127.0.0.1:${closedPort}/admin/config`);
    assert.equal(rClosed.status, 503);
    const bodyClosed = await rClosed.json();
    assert.equal(bodyClosed.rule_id, 'aegis-fail-closed');
  } finally {
    await Promise.all([gwOpen.stop(), gwClosed.stop()]);
    bareBackend.close();
    slowEngine.close();
  }
});
