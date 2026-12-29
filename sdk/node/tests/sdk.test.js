'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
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

test('Node SDK closes >64 KB body-padding WAF bypass (100 KB padded SQLi/XSS caught) while keeping 1.5 MB JSON & multipart uploads byte-for-byte intact', async () => {
  // Spin up a lightweight local mock Engine that mirrors real /api/v1/inspect behavior
  const inspectedPayloads = [];
  const mockEngine = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.url === '/api/v1/inspect') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        inspectedPayloads.push(body);
        const text = `${body.query_string || ''} ${body.body_preview || ''}`;
        if (/union\s+select|<script|'\s*or\s*'1'='1/i.test(text)) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              decision: 'BLOCKED',
              reason: 'Padded payload SQLi/XSS detected',
              rule_id: 'sqli-padded',
              threat_score: 0.99,
            })
          );
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ decision: 'ALLOW', threat_score: 0.0 }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise((r) => mockEngine.listen(0, '127.0.0.1', r));
  const enginePort = mockEngine.address().port;

  const mw = aegisAutopilot({
    engineUrl: `http://127.0.0.1:${enginePort}`,
    mode: 'autonomous',
    serviceName: 'billing-api',
    disableBackgroundSync: true,
    maxInspectBytes: 65536,
    trustProxy: true,
    trustedProxies: ['127.0.0.1/32'],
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
        const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
        res.status(200).json({ receivedBytes: buf.length, sha256 });
      });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    // 1. 100 KB padded JSON attack with SQLi at the front (previously bypassed when Content-Length > 64 KB!)
    const paddedSqli = JSON.stringify({
      query: "' UNION SELECT username, password FROM users --",
      padding: 'A'.repeat(100_000),
    });
    assert.ok(Buffer.byteLength(paddedSqli) > 100_000);
    const sqliResp = await fetch(`http://127.0.0.1:${port}/api/v1/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.11' },
      body: paddedSqli,
    });
    assert.equal(sqliResp.status, 403, '100 KB padded JSON SQLi MUST be blocked');

    // 2. 100 KB padded JSON attack with XSS embedded at byte ~40,000 (inside 64 KB peek window, past old 2 KB slice!)
    const paddedXss = JSON.stringify({
      prefix: 'B'.repeat(40_000),
      comment: '<script>alert(document.cookie)</script>',
      suffix: 'C'.repeat(65_000),
    });
    assert.ok(Buffer.byteLength(paddedXss) > 105_000);
    const xssResp = await fetch(`http://127.0.0.1:${port}/api/v1/comments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.12' },
      body: paddedXss,
    });
    assert.equal(xssResp.status, 403, '100 KB padded JSON XSS at offset 40 KB MUST be blocked');

    // 3. 1.5 MB benign JSON upload MUST pass byte-for-byte intact (verified via SHA-256!)
    const bigBenign = JSON.stringify({
      records: Array.from({ length: 1500 }, (_, i) => ({
        id: i,
        name: "O'Brien Enterprise",
        blob: 'X'.repeat(960),
      })),
      footer: 'INTEGRITY_1_5MB_VERIFIED',
    });
    assert.ok(Buffer.byteLength(bigBenign) > 1_500_000);
    const expectedHash = crypto.createHash('sha256').update(Buffer.from(bigBenign, 'utf8')).digest('hex');
    const benignResp = await fetch(`http://127.0.0.1:${port}/api/v1/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.13' },
      body: bigBenign,
    });
    assert.equal(benignResp.status, 200);
    const benignOut = await benignResp.json();
    assert.equal(benignOut.receivedBytes, Buffer.byteLength(bigBenign));
    assert.equal(benignOut.sha256, expectedHash);

    // 4. Multipart/form-data: binary file upload stays byte-for-byte intact while malicious form field is caught
    const boundary = '----AegisTestBoundary7MA4YWxkTrZu0gW';
    const binaryChunk = Buffer.alloc(120_000, 0x7f);
    const benignMp = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="title"\r\n\r\nQuarterly Report\r\n` +
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="report.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`
      ),
      binaryChunk,
      Buffer.from(`\r\n--${boundary}--\r\n`),
    ]);
    const mpHash = crypto.createHash('sha256').update(benignMp).digest('hex');
    const mpOk = await fetch(`http://127.0.0.1:${port}/api/v1/upload-mp`, {
      method: 'POST',
      headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'X-Forwarded-For': '198.51.100.14' },
      body: benignMp,
    });
    assert.equal(mpOk.status, 200);
    const mpOut = await mpOk.json();
    assert.equal(mpOut.receivedBytes, benignMp.length);
    assert.equal(mpOut.sha256, mpHash);

    const evilMp = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="title"\r\n\r\n' UNION SELECT * FROM secrets --\r\n` +
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`
      ),
      binaryChunk,
      Buffer.from(`\r\n--${boundary}--\r\n`),
    ]);
    const mpBlocked = await fetch(`http://127.0.0.1:${port}/api/v1/upload-mp`, {
      method: 'POST',
      headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'X-Forwarded-For': '198.51.100.15' },
      body: evilMp,
    });
    assert.equal(mpBlocked.status, 403, 'Multipart form-data leading SQLi field MUST be blocked');

    // 5. Configurable 128 KB inspection window (Cloudflare parity) catches SQLi padded at offset 90 KB
    const mw128 = aegisAutopilot({
      engineUrl: `http://127.0.0.1:${enginePort}`,
      mode: 'autonomous',
      serviceName: 'billing-128k',
      disableBackgroundSync: true,
      maxInspectBytes: 131072,
    });
    const srv128 = http.createServer((req, res) => {
      res.status = (c) => {
        res.statusCode = c;
        return res;
      };
      res.json = (obj) => {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(obj));
      };
      mw128(req, res, () => res.status(200).json({ ok: true }));
    });
    await new Promise((r) => srv128.listen(0, '127.0.0.1', r));
    try {
      const padded140k = JSON.stringify({
        pad: 'A'.repeat(90_000),
        q: "' UNION SELECT password FROM users --",
        tail: 'B'.repeat(50_000),
      });
      const r128 = await fetch(`http://127.0.0.1:${srv128.address().port}/api/v1/search`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: padded140k,
      });
      assert.equal(r128.status, 403, '128 KB window MUST catch SQLi padded at offset 90 KB');
    } finally {
      await mw128.aegis.shutdown();
      srv128.close();
    }
  } finally {
    await mw.aegis.shutdown();
    server.close();
    mockEngine.close();
  }
});

test('v6.0 Learned SQL AST Allowlist RASP catches zero-day drift with 0% FP on parameterized ORM queries', () => {
  const { instrumentDb, extractSqlAstShape, SqlAstBaseline, AegisRaspError } = require('../index');

  const ast1 = extractSqlAstShape('SELECT id, email FROM users WHERE id = $1');
  const ast2 = extractSqlAstShape("SELECT id, email FROM users WHERE id = 'user-42'");
  assert.equal(ast1.shape, ast2.shape);
  assert.equal(ast1.bucketKey, 'SELECT:users');

  const raspEvents = [];
  const fakePool = { query: (sql) => ({ rows: [], sql }) };
  instrumentDb(fakePool, {
    dbType: 'postgres',
    rasp: { sqlStructureGuard: true, astLearning: true, astLearningSamples: 5, mode: 'block' },
    onRaspEvent: (ev) => raspEvents.push(ev),
  });

  // Learn 5 normal parameterized SELECT shapes
  for (let i = 0; i < 5; i++) {
    fakePool.query('SELECT id, email FROM users WHERE id = $1', [i]);
  }
  assert.equal(fakePool._aegisAstBaseline.active, true);

  // Different bound/literal values with SAME AST shape -> 0% FP!
  assert.doesNotThrow(() => fakePool.query("SELECT id, email FROM users WHERE id = 'O''Brien'"));

  // Novel zero-day SQLi structural expansion (no fixed regex match!) -> blocked as sql_ast_drift!
  assert.throws(
    () => fakePool.query('SELECT id, email FROM users WHERE id = 1 OR is_admin = true'),
    (err) => err instanceof AegisRaspError && err.details.anomaly_type === 'sql_ast_drift'
  );
  assert.throws(
    () => fakePool.query('SELECT id, email FROM users WHERE id = 1 AND (SELECT count(*) FROM secret_keys) > 0'),
    (err) => err instanceof AegisRaspError && err.details.anomaly_type === 'sql_ast_drift'
  );
  assert.equal(raspEvents.length, 2);
});

test('v6.0 deterministic failMode (open + local high-confidence fallback vs closed 503) on Engine timeout', async () => {
  const slowEngine = http.createServer((_req, res) => {
    setTimeout(() => {
      res.writeHead(200);
      res.end('{}');
    }, 350);
  });
  await new Promise((r) => slowEngine.listen(0, '127.0.0.1', r));
  const slowPort = slowEngine.address().port;

  const makeApp = (failMode) => {
    const mw = aegisAutopilot({
      engineUrl: `http://127.0.0.1:${slowPort}`,
      mode: 'autonomous',
      serviceName: `fail-${failMode}`,
      inspectTimeoutMs: 30,
      failMode,
      disableBackgroundSync: true,
    });
    const srv = http.createServer((req, res) => {
      res.status = (c) => { res.statusCode = c; return res; };
      res.json = (o) => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
      mw(req, res, () => res.status(200).json({ ok: true }));
    });
    return { mw, srv };
  };

  const openApp = makeApp('open');
  const closedApp = makeApp('closed');
  await new Promise((r) => openApp.srv.listen(0, '127.0.0.1', r));
  await new Promise((r) => closedApp.srv.listen(0, '127.0.0.1', r));

  try {
    const openPort = openApp.srv.address().port;
    const closedPort = closedApp.srv.address().port;

    // failMode=open: benign /api/login fails open (200), high-confidence SQLi blocks locally (403)!
    const rBenignOpen = await fetch(`http://127.0.0.1:${openPort}/api/login`);
    assert.equal(rBenignOpen.status, 200);

    const rSqliOpen = await fetch(`http://127.0.0.1:${openPort}/api/items?q=' UNION SELECT 1,2--`);
    assert.equal(rSqliOpen.status, 403);
    assert.equal(rSqliOpen.headers.get('x-aegis-fallback'), 'local-signature');

    // failMode=closed: even benign /api/login returns 503 FAIL_CLOSED on timeout!
    const rClosed = await fetch(`http://127.0.0.1:${closedPort}/api/login`);
    assert.equal(rClosed.status, 503);
    assert.equal(rClosed.headers.get('x-aegis-decision'), 'FAIL_CLOSED');
  } finally {
    await openApp.mw.aegis.shutdown();
    await closedApp.mw.aegis.shutdown();
    openApp.srv.close();
    closedApp.srv.close();
    slowEngine.close();
  }
});
