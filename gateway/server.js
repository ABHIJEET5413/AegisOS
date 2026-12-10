'use strict';

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const crypto = require('node:crypto');

const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function constantTimeEquals(a, b) {
  if (!a || !b) return false;
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function normalizeIp(raw) {
  if (!raw) return '127.0.0.1';
  let ip = String(raw).trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  const pct = ip.indexOf('%');
  if (pct > 0) ip = ip.slice(0, pct);
  return ip;
}

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val;
}

function ipInList(ip, list) {
  if (!list || list.length === 0) return false;
  const clean = normalizeIp(ip);
  for (const entryRaw of list) {
    const entry = String(entryRaw || '').trim();
    if (!entry) continue;
    if (!entry.includes('/')) {
      if (clean === normalizeIp(entry)) return true;
      continue;
    }
    const [netRaw, pfxRaw] = entry.split('/');
    const netIp = normalizeIp(netRaw);
    const pfx = Number(pfxRaw);
    if (net.isIPv4(clean) && net.isIPv4(netIp) && Number.isInteger(pfx) && pfx >= 0 && pfx <= 32) {
      const mask = pfx === 0 ? 0 : (~0 << (32 - pfx)) >>> 0;
      if ((ipv4ToInt(clean) & mask) === (ipv4ToInt(netIp) & mask)) return true;
    } else if (net.isIPv6(clean) && net.isIPv6(netIp) && pfx === 128 && clean === netIp) {
      return true;
    }
  }
  return false;
}

function resolveEdgeClientIp(req, trustedProxies) {
  const peerIp = normalizeIp(req.socket && req.socket.remoteAddress);
  if (!trustedProxies || trustedProxies.length === 0 || !ipInList(peerIp, trustedProxies)) {
    return peerIp;
  }
  const xff = req.headers['x-forwarded-for'];
  if (xff) {
    const hops = String(xff)
      .split(',')
      .map((s) => normalizeIp(s))
      .filter((s) => net.isIP(s) !== 0);
    for (let i = hops.length - 1; i >= 0; i--) {
      if (!ipInList(hops[i], trustedProxies)) return hops[i];
    }
    if (hops.length > 0) return hops[0];
  }
  return peerIp;
}

function createGateway(options = {}) {
  const env = (options.environment || process.env.AEGIS_ENV || 'production').toLowerCase();
  const proxyPort = Number(options.proxyPort ?? process.env.GATEWAY_PORT ?? 8080);
  const proxyHost = options.proxyHost || process.env.GATEWAY_HOST || '0.0.0.0';
  const controlPort = Number(options.controlPort ?? process.env.GATEWAY_CONTROL_PORT ?? 8081);
  const controlHost = options.controlHost || process.env.GATEWAY_CONTROL_HOST || '127.0.0.1';
  let controlToken = options.controlToken ?? process.env.AEGIS_GATEWAY_CONTROL_TOKEN ?? '';
  const maxBodyBytes = Number(options.maxBodyBytes ?? process.env.MAX_BODY_BYTES ?? 10 * 1024 * 1024);
  const healthCheckPath = options.healthCheckPath || process.env.GATEWAY_HEALTH_PATH || '/health';
  const healthIntervalMs = Number(options.healthIntervalMs ?? process.env.GATEWAY_HEALTH_INTERVAL_MS ?? 5000);
  const trustedProxies = Array.isArray(options.trustedProxies)
    ? options.trustedProxies
    : String(process.env.TRUSTED_PROXIES || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

  if (!controlToken) {
    if (env === 'production') {
      throw new Error(
        'Fail-closed security error: AEGIS_GATEWAY_CONTROL_TOKEN is required in production mode.'
      );
    }
    controlToken = `dev_gw_${crypto.randomBytes(16).toString('hex')}`;
    console.warn(`[gateway] WARNING: dev mode auto-generated control token: ${controlToken}`);
  }

  const initialList = Array.isArray(options.initialUpstreams)
    ? options.initialUpstreams
    : String(process.env.INITIAL_UPSTREAMS || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

  /** @type {Array<{ id: string, url: string, service: string, healthy: boolean, failures: number }>} */
  let upstreams = initialList.map((url, idx) => ({
    id: `upstream-${idx + 1}`,
    url: url.replace(/\/$/, ''),
    service: 'default',
    healthy: true,
    failures: 0,
  }));
  let rrIndex = 0;
  let draining = false;

  const httpAgent = new http.Agent({ keepAlive: true, maxSockets: 256, keepAliveMsecs: 15000 });
  const httpsAgent = new https.Agent({ keepAlive: true, maxSockets: 256, keepAliveMsecs: 15000 });

  function pickUpstream(excludeSet = new Set()) {
    const healthy = upstreams.filter((u) => u.healthy && !excludeSet.has(u.url));
    if (healthy.length === 0) return null;
    const chosen = healthy[rrIndex % healthy.length];
    rrIndex = (rrIndex + 1) % 1_000_000;
    return chosen;
  }

  function proxyHttpRequest(req, res, tried = new Set()) {
    if (draining) {
      res.writeHead(503, { 'Content-Type': 'application/json', Connection: 'close' });
      res.end(JSON.stringify({ error: 'Service Unavailable', message: 'Gateway draining' }));
      return;
    }

    const declaredLen = Number(req.headers['content-length'] || 0);
    if (declaredLen > maxBodyBytes) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Payload Too Large', max_bytes: maxBodyBytes }));
      return;
    }

    const upstream = pickUpstream(tried);
    if (!upstream) {
      if (!res.headersSent) {
        res.writeHead(503, { 'Content-Type': 'application/json', 'X-Aegis-Gateway': 'no-healthy-upstreams' });
        res.end(JSON.stringify({ error: 'Service Unavailable', message: 'No healthy upstream backends available' }));
      }
      return;
    }

    let target;
    try {
      target = new URL(req.url || '/', upstream.url);
    } catch {
      tried.add(upstream.url);
      return proxyHttpRequest(req, res, tried);
    }

    const clientIp = resolveEdgeClientIp(req, trustedProxies);
    const reqId = req.headers['x-request-id'] || crypto.randomBytes(8).toString('hex');

    // Strip any untrusted client-supplied X-Aegis-Client-Ip at edge!
    const fwdHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lk = k.toLowerCase();
      if (lk === 'x-aegis-client-ip' || lk === 'host') continue;
      fwdHeaders[k] = v;
    }
    fwdHeaders.host = target.host;
    fwdHeaders['x-forwarded-for'] = clientIp;
    fwdHeaders['x-aegis-client-ip'] = clientIp;
    fwdHeaders['x-request-id'] = String(reqId);
    fwdHeaders['x-aegis-gateway-upstream'] = upstream.id;

    const isHttps = target.protocol === 'https:';
    const client = isHttps ? https : http;
    const isIdempotent = IDEMPOTENT_METHODS.has((req.method || 'GET').toUpperCase());

    let responseStarted = false;
    let bodyBytesSeen = 0;

    const proxyReq = client.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: `${target.pathname}${target.search}`,
        method: req.method,
        headers: fwdHeaders,
        agent: isHttps ? httpsAgent : httpAgent,
        timeout: 30000,
      },
      (proxyRes) => {
        responseStarted = true;
        upstream.failures = 0;
        const outHeaders = { ...proxyRes.headers };
        if (!outHeaders['x-aegis-replica']) outHeaders['x-aegis-replica'] = upstream.id;
        outHeaders['x-request-id'] = String(reqId);
        if (!res.headersSent) {
          res.writeHead(proxyRes.statusCode || 200, outHeaders);
        }
        // True zero-copy streaming pipe (supports SSE & multi-GB downloads seamlessly!)
        proxyRes.pipe(res);
      }
    );

    proxyReq.on('timeout', () => {
      proxyReq.destroy(new Error('Upstream timeout'));
    });

    proxyReq.on('error', () => {
      upstream.failures++;
      if (upstream.failures >= 3) upstream.healthy = false;
      tried.add(upstream.url);
      // Safe retry ONLY for idempotent methods BEFORE any bytes/headers have been sent!
      if (isIdempotent && !responseStarted && !res.headersSent && tried.size < upstreams.length) {
        proxyHttpRequest(req, res, tried);
        return;
      }
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json', 'X-Aegis-Gateway': 'upstream-error' });
        res.end(JSON.stringify({ error: 'Bad Gateway', message: 'Upstream connection failed' }));
      } else {
        res.end();
      }
    });

    // Enforce streaming MAX_BODY_BYTES without buffering body in RAM
    if (req.readableEnded || (isIdempotent && !req.headers['content-length'] && !req.headers['transfer-encoding'])) {
      if (!proxyReq.destroyed) proxyReq.end();
    } else {
      req.on('data', (chunk) => {
        bodyBytesSeen += chunk.length;
        if (bodyBytesSeen > maxBodyBytes) {
          req.pause();
          proxyReq.destroy();
          if (!res.headersSent) {
            res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' });
            res.end(JSON.stringify({ error: 'Payload Too Large', max_bytes: maxBodyBytes }));
          }
          return;
        }
        if (!proxyReq.write(chunk)) {
          req.pause();
          proxyReq.once('drain', () => req.resume());
        }
      });

      req.on('end', () => {
        if (!proxyReq.destroyed) proxyReq.end();
      });

      req.on('aborted', () => {
        proxyReq.destroy();
      });
    }
  }

  // Public Streaming HTTP + WebSocket Proxy Server
  const proxyServer = http.createServer((req, res) => {
    proxyHttpRequest(req, res);
  });

  // Full WebSocket / HTTP Upgrade tunneling to healthy upstream
  proxyServer.on('upgrade', (req, clientSocket, head) => {
    const upstream = pickUpstream();
    if (!upstream) {
      clientSocket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
      clientSocket.destroy();
      return;
    }
    let target;
    try {
      target = new URL(req.url || '/', upstream.url);
    } catch {
      clientSocket.destroy();
      return;
    }
    const clientIp = resolveEdgeClientIp(req, trustedProxies);
    const upSocket = net.connect(Number(target.port || 80), target.hostname, () => {
      const headerLines = [`${req.method} ${target.pathname}${target.search} HTTP/1.1`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const k = req.rawHeaders[i];
        const v = req.rawHeaders[i + 1];
        if (k.toLowerCase() === 'x-aegis-client-ip') continue;
        headerLines.push(`${k}: ${v}`);
      }
      headerLines.push(`X-Forwarded-For: ${clientIp}`);
      headerLines.push(`X-Aegis-Client-Ip: ${clientIp}`);
      headerLines.push('', '');
      upSocket.write(headerLines.join('\r\n'));
      if (head && head.length > 0) upSocket.write(head);
      clientSocket.pipe(upSocket).pipe(clientSocket);
    });
    upSocket.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => upSocket.destroy());
  });

  // Authenticated Control Plane API (bound to internal/loopback interface by default!)
  const controlServer = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: draining ? 'draining' : 'healthy',
          upstreams_total: upstreams.length,
          upstreams_healthy: upstreams.filter((u) => u.healthy).length,
        })
      );
      return;
    }

    const providedToken = String(req.headers['x-aegis-gateway-token'] || '');
    if (!constantTimeEquals(providedToken, controlToken)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized', message: 'Valid X-Aegis-Gateway-Token required' }));
      return;
    }

    if (req.method === 'GET' && req.url === '/upstreams') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ upstreams }));
      return;
    }

    if (req.method === 'POST' && req.url === '/upstreams') {
      const chunks = [];
      let total = 0;
      req.on('data', (c) => {
        total += c.length;
        if (total <= 256 * 1024) chunks.push(c);
      });
      req.on('end', () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (!Array.isArray(body.upstreams)) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'upstreams array required' }));
            return;
          }
          upstreams = body.upstreams.map((u, idx) => ({
            id: String(u.id || `upstream-${idx + 1}`),
            url: String(u.url).replace(/\/$/, ''),
            service: String(u.service || body.service || 'default'),
            healthy: u.healthy !== false,
            failures: 0,
          }));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ updated: true, count: upstreams.length, upstreams }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  // Active background health prober for passive-failed upstreams
  let healthTimer = null;
  function startHealthChecks() {
    if (healthIntervalMs <= 0) return;
    healthTimer = setInterval(() => {
      for (const u of upstreams) {
        if (u.healthy) continue;
        try {
          const target = new URL(healthCheckPath, u.url);
          const client = target.protocol === 'https:' ? https : http;
          const r = client.get(target, { timeout: 1500 }, (resp) => {
            resp.resume();
            if (resp.statusCode && resp.statusCode >= 200 && resp.statusCode < 400) {
              u.healthy = true;
              u.failures = 0;
            }
          });
          r.on('error', () => {});
          r.on('timeout', () => r.destroy());
        } catch {
          // Ignore invalid URL
        }
      }
    }, healthIntervalMs);
    if (healthTimer.unref) healthTimer.unref();
  }

  async function start() {
    startHealthChecks();
    await new Promise((resolve) => proxyServer.listen(proxyPort, proxyHost, resolve));
    await new Promise((resolve) => controlServer.listen(controlPort, controlHost, resolve));
    return {
      proxyPort: proxyServer.address().port,
      controlPort: controlServer.address().port,
      controlToken,
    };
  }

  async function stop() {
    draining = true;
    if (healthTimer) clearInterval(healthTimer);
    httpAgent.destroy();
    httpsAgent.destroy();
    await Promise.all([
      new Promise((r) => proxyServer.close(r)),
      new Promise((r) => controlServer.close(r)),
    ]);
  }

  return { proxyServer, controlServer, start, stop, getUpstreams: () => upstreams };
}

if (require.main === module) {
  const gw = createGateway();
  gw.start().then(({ proxyPort, controlPort }) => {
    console.log(`[gateway] Streaming proxy listening on :${proxyPort}`);
    console.log(`[gateway] Authenticated control API listening on ${process.env.GATEWAY_CONTROL_HOST || '127.0.0.1'}:${controlPort}`);
  });
  const shutdown = () => gw.stop().then(() => process.exit(0));
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = { createGateway, resolveEdgeClientIp, constantTimeEquals };
