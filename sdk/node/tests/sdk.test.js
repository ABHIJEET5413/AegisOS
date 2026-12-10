'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {
  RuleCache,
  ResponseCache,
  RateLimiter,
  aegisAutopilot,
  resolveClientIp,
  instrumentDb,
  fingerprintSql,
} = require('../index');

test('Anti-IP-Spoofing: rejects spoofed X-Forwarded-For & X-Aegis-Client-Ip by default and walks right-to-left for trusted proxies', () => {
  // Default trustProxy=false ignores all forwarded headers!
  assert.equal(
    resolveClientIp('203.0.113.50', {
      'x-forwarded-for': '10.0.0.1',
      'x-aegis-client-ip': '192.168.1.9',
    }),
    '203.0.113.50'
  );

  // Even with trustProxy=true, untrusted peer cannot spoof headers!
  assert.equal(
    resolveClientIp(
      '198.51.100.77',
      { 'x-forwarded-for': '1.2.3.4', 'x-aegis-client-ip': '5.6.7.8' },
      { trustProxy: true, trustedProxies: ['10.0.0.0/8', '127.0.0.1/32'] }
    ),
    '198.51.100.77'
  );

  // Trusted proxy peer: walks right-to-left and stops at first untrusted hop (ignores attacker's prepended fake IP!)
  assert.equal(
    resolveClientIp(
      '10.0.0.5',
      { 'x-forwarded-for': '9.9.9.9, 198.51.100.22, 10.0.0.2' },
      { trustProxy: true, trustedProxies: ['10.0.0.0/8'] }
    ),
    '198.51.100.22'
  );
});

test('Safe HTTP ResponseCache: never leaks authenticated/cookie/private/Set-Cookie responses and enforces byte budget + Vary', () => {
  const cache = new ResponseCache({ maxEntryBytes: 1024, maxMemoryBytes: 500 });
  cache.setRouteCaching('/api/v1/catalog', 30, true);

  // Requests with Authorization or Cookie are NEVER cached
  assert.equal(cache.getTtlForRequest('GET', '/api/v1/catalog', { authorization: 'Bearer tok1' }), 0);
  assert.equal(cache.getTtlForRequest('GET', '/api/v1/catalog', { cookie: 'sid=abc' }), 0);
  assert.equal(cache.getTtlForRequest('GET', '/api/v1/catalog', { 'cache-control': 'no-store' }), 0);
  assert.equal(cache.getTtlForRequest('GET', '/api/v1/catalog', {}), 30000);

  // Responses with Set-Cookie or Cache-Control: private are NEVER cached
  assert.equal(
    cache.set('GET', '/api/v1/catalog', {
      status: 200,
      headers: { 'content-type': 'application/json', 'set-cookie': 'sid=123' },
      body: '{"ok":true}',
      ttlMs: 30000,
    }),
    false
  );
  assert.equal(
    cache.set('GET', '/api/v1/catalog', {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': 'private, max-age=60' },
      body: '{"user":"alice"}',
      ttlMs: 30000,
    }),
    false
  );

  // Vary header isolates entries cleanly
  assert.equal(
    cache.set('GET', '/api/v1/catalog', {
      status: 200,
      headers: { 'content-type': 'application/json', vary: 'Accept-Language' },
      body: '{"lang":"en"}',
      ttlMs: 30000,
      reqHeaders: { 'accept-language': 'en-US' },
    }),
    true
  );
  assert.equal(cache.get('GET', '/api/v1/catalog', { 'accept-language': 'fr-FR' }), null);
  assert.equal(cache.get('GET', '/api/v1/catalog', { 'accept-language': 'en-US' }).body.toString(), '{"lang":"en"}');

  // Byte budget LRU eviction (maxMemoryBytes = 500)
  cache.set('GET', '/a', { status: 200, headers: {}, body: 'x'.repeat(300), ttlMs: 30000 });
  cache.set('GET', '/b', { status: 200, headers: {}, body: 'y'.repeat(300), ttlMs: 30000 });
  assert.ok(cache.currentMemoryBytes <= 500);
  assert.equal(cache.get('GET', '/a', {}), null);
  assert.ok(cache.get('GET', '/b', {}));
});

test('RuleCache: benign edge cases pass fast-path while OWASP threats and hot-pushed rules trigger', () => {
  const rc = new RuleCache();
  // Benign apostrophe & GraphQL should NOT trigger deep inspect
  assert.equal(
    rc.needsDeepInspect({ path: '/api/v1/users', queryString: "search=O'Brien", bodyText: '', clientIp: '10.0.1.1' }),
    false
  );
  assert.equal(
    rc.needsDeepInspect({
      path: '/graphql',
      queryString: '',
      bodyText: '{"query":"query { user(id: 1) { id name } }"}',
      clientIp: '10.0.1.1',
    }),
    false
  );
  // Real SQLi triggers deep inspect
  assert.equal(
    rc.needsDeepInspect({ path: '/api/v1/items', queryString: "q=' OR 1=1 --", bodyText: '', clientIp: '10.0.1.2' }),
    true
  );
  // Active hot-pushed rule matches via literal hint
  rc.upsertRule({
    id: 'auto-1',
    name: 'Auto-rule #1',
    pattern: 'union\\s+select',
    literal_hint: 'union',
    action: 'block',
    status: 'active',
  });
  assert.ok(rc.matchRules('/api/v1/items?q=1 UNION SELECT password FROM users'));
});

test('Streaming >1.5MB POST upload passes intact through Node SDK without truncation', async () => {
  const mw = aegisAutopilot({
    engineUrl: 'http://127.0.0.1:19999',
    mode: 'autonomous',
    serviceName: 'upload-service',
    disableBackgroundSync: true,
    maxInspectBytes: 65536,
  });

  const server = http.createServer((req, res) => {
    res.status = (c) => {
      res.statusCode = c;
      return res;
    };
    res.json = (obj) => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(obj));
    };
    res.send = (b) => res.end(b);

    mw(req, res, () => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const buf = Buffer.concat(chunks);
        res.status(200).json({ receivedBytes: buf.length, tail: buf.subarray(-32).toString('utf8') });
      });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    const bigPayload = JSON.stringify({ data: 'A'.repeat(1_500_000), marker: 'END_OF_1_5MB_OK' });
    const resp = await fetch(`http://127.0.0.1:${port}/api/v1/upload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: bigPayload,
    });
    assert.equal(resp.status, 200);
    const out = await resp.json();
    assert.equal(out.receivedBytes, Buffer.byteLength(bigPayload));
    assert.ok(out.tail.includes('END_OF_1_5MB_OK'));

    // Also verify Prometheus /_aegis/metrics endpoint
    const prom = await fetch(`http://127.0.0.1:${port}/_aegis/metrics`);
    assert.equal(prom.status, 200);
    const promText = await prom.text();
    assert.ok(promText.includes('aegis_sdk_requests_total'));
  } finally {
    await mw.aegis.shutdown();
    server.close();
  }
});

test('DB Health Hook: scrubs SQL literals into safe fingerprints and reports pool stats', async () => {
  assert.equal(
    fingerprintSql("SELECT * FROM users WHERE email = 'alice@example.com' AND age > 25"),
    "SELECT * FROM users WHERE email = '?' AND age > ?"
  );

  const recorded = [];
  const fakePgPool = {
    totalCount: 10,
    idleCount: 2,
    waitingCount: 1,
    async query(sql) {
      return { rows: [{ ok: sql.length }] };
    },
  };
  instrumentDb(fakePgPool, { dbType: 'postgres', onReport: (ev) => recorded.push(ev) });
  await fakePgPool.query("SELECT id FROM accounts WHERE tenant_id = 42 AND status = 'active'");

  assert.equal(recorded.length, 1);
  assert.equal(recorded[0].db_type, 'postgres');
  assert.equal(recorded[0].operation, 'SELECT');
  assert.equal(recorded[0].query_fingerprint, "SELECT id FROM accounts WHERE tenant_id = ? AND status = '?'");
  assert.equal(recorded[0].pool_total, 10);
  assert.equal(recorded[0].pool_active, 8);
  assert.equal(recorded[0].pool_waiting, 1);
});
