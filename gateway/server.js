'use strict';

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const crypto = require('node:crypto');
const { EdgeServiceProtector } = require('./inlineProtect');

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

function normalizeHost(rawHost) {
  if (!rawHost) return '';
  const s = String(rawHost).trim().toLowerCase();
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    return end > 0 ? s.slice(0, end + 1) : s;
  }
  const colon = s.indexOf(':');
  return colon > 0 ? s.slice(0, colon) : s;
}

function normalizePathPrefix(prefix) {
  if (!prefix) return '';
  let p = String(prefix).trim();
  if (!p) return '';
  if (!p.startsWith('/')) p = '/' + p;
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  return p;
}

function pathMatchesPrefix(pathname, prefix) {
  if (!prefix || prefix === '/') return true;
  if (pathname === prefix) return true;
  return pathname.startsWith(prefix + '/');
}

function hostMatchesList(reqHost, hostList) {
  if (!hostList || hostList.length === 0) return false;
  for (const h of hostList) {
    const pat = normalizeHost(h);
    if (!pat) continue;
    if (pat === reqHost) return true;
    if (pat.startsWith('*.') && reqHost.endsWith(pat.slice(1)) && reqHost.length > pat.length - 1) {
      return true;
    }
  }
  return false;
}

function createGateway(options = {}) {
  const env = (options.environment || process.env.AEGIS_ENV || 'production').toLowerCase();
  const proxyPort = Number(options.proxyPort ?? process.env.GATEWAY_PORT ?? 8080);
  const proxyHost = options.proxyHost || process.env.GATEWAY_HOST || '0.0.0.0';
  const controlPort = Number(options.controlPort ?? process.env.GATEWAY_CONTROL_PORT ?? 8081);
  const controlHost = options.controlHost || process.env.GATEWAY_CONTROL_HOST || '127.0.0.1';
  let controlToken = options.controlToken ?? process.env.AEGIS_GATEWAY_CONTROL_TOKEN ?? '';
  const maxBodyBytes = Number(options.maxBodyBytes ?? process.env.MAX_BODY_BYTES ?? 10 * 1024 * 1024);
  const maxInspectBytes = Number(
    options.maxInspectBytes ?? process.env.GATEWAY_MAX_INSPECT_BYTES ?? process.env.AEGIS_MAX_INSPECT_BYTES ?? 131072
  );
  const inlineProtectDefault =
    options.inlineProtect !== undefined
      ? Boolean(options.inlineProtect)
      : String(process.env.GATEWAY_INLINE_PROTECT || '').toLowerCase() === 'true';
  const engineUrl = (options.engineUrl || process.env.AEGIS_ENGINE_URL || 'http://engine:9000').replace(/\/$/, '');
  const sdkApiKey = options.sdkApiKey || process.env.AEGIS_SDK_API_KEY || '';
  const honeypotUrl = (options.honeypotUrl || process.env.AEGIS_HONEYPOT_URL || 'http://honeypot:5000').replace(/\/$/, '');
  const inlineMode = options.inlineMode || process.env.AEGIS_MODE || 'autonomous';
  const inlineInspectTimeoutMs = Number(options.inlineInspectTimeoutMs ?? process.env.GATEWAY_INSPECT_TIMEOUT_MS ?? 200);
  const inlineFailMode = String(options.failMode ?? process.env.AEGIS_FAIL_MODE ?? 'open').toLowerCase() === 'closed' ? 'closed' : 'open';
  const inlineRateLimitRpm = Number(options.inlineRateLimitRpm ?? process.env.GATEWAY_DEFAULT_RATE_LIMIT_RPM ?? 600);
  const disableInlineBackgroundSync = Boolean(options.disableInlineBackgroundSync);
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

  /**
   * Per-service routing pools keyed by `service` name.
   * Each pool supports independent `hostMatch[]`, `pathPrefix`, `stripPrefix`, `inlineProtect`, round-robin index, and upstreams.
   */
  const servicePools = new Map();
  /** @type {Map<string, EdgeServiceProtector>} */
  const edgeProtectors = new Map();

  function getOrCreateProtector(serviceName) {
    let p = edgeProtectors.get(serviceName);
    if (!p) {
      p = new EdgeServiceProtector({
        serviceName,
        engineUrl,
        apiKey: sdkApiKey,
        honeypotUrl,
        mode: inlineMode,
        maxInspectBytes,
        inspectTimeoutMs: inlineInspectTimeoutMs,
        failMode: inlineFailMode,
        defaultRateLimitRpm: inlineRateLimitRpm,
        disableBackgroundSync: disableInlineBackgroundSync,
      });
      edgeProtectors.set(serviceName, p);
    }
    return p;
  }

  function upsertServicePool({ service = 'default', hostMatch, pathPrefix, stripPrefix, inlineProtect, upstreams }) {
    const svcKey = String(service || 'default').trim() || 'default';
    const existing = servicePools.get(svcKey);
    const parsedHosts =
      hostMatch !== undefined
        ? (Array.isArray(hostMatch) ? hostMatch : [hostMatch]).map(normalizeHost).filter(Boolean)
        : existing
        ? existing.hostMatch
        : [];
    const parsedPrefix =
      pathPrefix !== undefined
        ? normalizePathPrefix(pathPrefix)
        : existing
        ? existing.pathPrefix
        : '';
    const parsedStrip =
      stripPrefix !== undefined ? Boolean(stripPrefix) : existing ? existing.stripPrefix : false;
    const parsedInline =
      inlineProtect !== undefined
        ? Boolean(inlineProtect)
        : existing
        ? existing.inlineProtect
        : inlineProtectDefault;

    const normalizedUpstreams = (upstreams || []).map((u, idx) => ({
      id: String(u.id || `${svcKey}-${idx + 1}`),
      url: String(typeof u === 'string' ? u : u.url).replace(/\/$/, ''),
      service: svcKey,
      healthy: typeof u === 'string' ? true : u.healthy !== false,
      failures: 0,
    }));

    servicePools.set(svcKey, {
      service: svcKey,
      hostMatch: parsedHosts,
      pathPrefix: parsedPrefix,
      stripPrefix: parsedStrip,
      inlineProtect: parsedInline,
      upstreams: normalizedUpstreams,
      rrIndex: existing ? existing.rrIndex : 0,
    });
    if (parsedInline) {
      getOrCreateProtector(svcKey);
    }
    return servicePools.get(svcKey);
  }

  const initialList = Array.isArray(options.initialUpstreams)
    ? options.initialUpstreams
    : String(process.env.INITIAL_UPSTREAMS || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

  if (initialList.length > 0) {
    upsertServicePool({ service: 'default', upstreams: initialList });
  }

  if (Array.isArray(options.initialRoutes)) {
    for (const r of options.initialRoutes) {
      upsertServicePool({
        service: r.service || 'default',
        hostMatch: r.host_match ?? r.hostMatch,
        pathPrefix: r.path_prefix ?? r.pathPrefix,
        stripPrefix: r.strip_prefix ?? r.stripPrefix,
        inlineProtect: r.inline_protect ?? r.inlineProtect,
        upstreams: r.upstreams || [],
      });
    }
  }

  let draining = false;
  const httpAgent = new http.Agent({ keepAlive: true, maxSockets: 256, keepAliveMsecs: 15000 });
  const httpsAgent = new https.Agent({ keepAlive: true, maxSockets: 256, keepAliveMsecs: 15000 });

  function getAllUpstreamsFlat() {
    const all = [];
    for (const pool of servicePools.values()) {
      for (const u of pool.upstreams) all.push(u);
    }
    return all;
  }

  function serializeRoutes() {
    const out = {};
    for (const [svc, pool] of servicePools.entries()) {
      out[svc] = {
        service: pool.service,
        host_match: pool.hostMatch,
        path_prefix: pool.pathPrefix,
        strip_prefix: pool.stripPrefix,
        inline_protect: pool.inlineProtect,
        upstreams: pool.upstreams,
      };
    }
    return out;
  }

  /**
   * Resolves the highest-specificity service pool for an incoming HTTP/WS request:
   *   1. Exact host_match + longest path_prefix
   *   2. Exact host_match (no path_prefix restriction)
   *   3. Longest path_prefix (no host_match restriction)
   *   4. Fallback 'default' pool (or sole registered pool when only 1 exists)
   */
  function resolveServicePool(req) {
    const reqHost = normalizeHost(req.headers['x-forwarded-host'] || req.headers.host || '');
    const rawUrl = req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;

    let bestPool = null;
    let bestScore = -1;

    for (const pool of servicePools.values()) {
      if (!pool.upstreams || pool.upstreams.length === 0) continue;
      const hasHosts = pool.hostMatch.length > 0;
      const hasPrefix = pool.pathPrefix.length > 0;

      const hostOk = hasHosts && hostMatchesList(reqHost, pool.hostMatch);
      const prefixOk = hasPrefix && pathMatchesPrefix(pathname, pool.pathPrefix);

      if (hasHosts && !hostOk) continue;
      if (hasPrefix && !prefixOk) continue;

      let score = 0;
      if (hostOk && prefixOk) {
        score = 3000 + pool.pathPrefix.length;
      } else if (prefixOk) {
        score = 2000 + pool.pathPrefix.length;
      } else if (hostOk) {
        score = 1500;
      } else if (pool.service === 'default') {
        score = 100;
      } else if (servicePools.size === 1) {
        score = 50;
      } else {
        continue;
      }

      if (score > bestScore) {
        bestScore = score;
        bestPool = pool;
      }
    }

    return bestPool;
  }

  function pickUpstreamFromPool(pool, excludeSet = new Set()) {
    if (!pool) return null;
    const healthy = pool.upstreams.filter((u) => u.healthy && !excludeSet.has(u.url));
    if (healthy.length === 0) return null;
    const chosen = healthy[pool.rrIndex % healthy.length];
    pool.rrIndex = (pool.rrIndex + 1) % 1_000_000;
    return chosen;
  }

  function rewriteRequestUrl(reqUrl, pool) {
    if (!pool || !pool.stripPrefix || !pool.pathPrefix || pool.pathPrefix === '/') {
      return reqUrl || '/';
    }
    const raw = reqUrl || '/';
    const qIdx = raw.indexOf('?');
    const pathname = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
    const search = qIdx >= 0 ? raw.slice(qIdx) : '';
    if (pathname === pool.pathPrefix) return '/' + search;
    if (pathname.startsWith(pool.pathPrefix + '/')) {
      return pathname.slice(pool.pathPrefix.length) + search;
    }
    return raw;
  }

  async function proxyHttpRequest(req, res, tried = new Set(), fixedPool = null, edgeCtx = null) {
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

    const pool = fixedPool || resolveServicePool(req);
    const upstream = pickUpstreamFromPool(pool, tried);
    if (!pool || !upstream) {
      if (!res.headersSent) {
        res.writeHead(503, { 'Content-Type': 'application/json', 'X-Aegis-Gateway': 'no-healthy-upstreams' });
        res.end(JSON.stringify({ error: 'Service Unavailable', message: 'No healthy upstream backends available' }));
      }
      return;
    }

    const effectivePath = rewriteRequestUrl(req.url || '/', pool);
    const clientIp = resolveEdgeClientIp(req, trustedProxies);

    // Zero-Code Edge Protection Mode (executes once per request before upstream proxying)
    let activeEdge = edgeCtx;
    if (!activeEdge && pool.inlineProtect) {
      const protector = getOrCreateProtector(pool.service);
      const outcome = await protector.evaluateEdgeRequest(req, res, { clientIp, effectiveUrl: effectivePath });
      if (outcome.handled) return;
      activeEdge = { protector, ...outcome };
    }

    let target;
    try {
      target = new URL(effectivePath, upstream.url);
    } catch {
      tried.add(upstream.url);
      return proxyHttpRequest(req, res, tried, pool, activeEdge);
    }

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
    fwdHeaders['x-aegis-service'] = pool.service;
    fwdHeaders['x-aegis-gateway-upstream'] = upstream.id;

    const isHttps = target.protocol === 'https:';
    const client = isHttps ? https : http;
    const isIdempotent = IDEMPOTENT_METHODS.has((req.method || 'GET').toUpperCase());

    let responseStarted = false;
    let bodyBytesSeen = 0;
    let tailCheckPromise = null;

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
      async (proxyRes) => {
        responseStarted = true;
        upstream.failures = 0;
        if (tailCheckPromise) {
          const tailVerdict = await tailCheckPromise;
          if (tailVerdict && !res.headersSent) {
            proxyRes.resume();
            res.writeHead(403, { 'Content-Type': 'application/json', 'X-Aegis-Decision': 'BLOCKED', 'X-Aegis-Edge': 'protected' });
            res.end(
              JSON.stringify({
                error: 'Forbidden',
                message: 'Trailing payload blocked by AegisOS Dual-Window Inspection',
                rule_id: tailVerdict.rule_id || null,
              })
            );
            if (activeEdge && activeEdge.recordDone) activeEdge.recordDone(403);
            return;
          }
        }
        const statusCode = proxyRes.statusCode || 200;
        const outHeaders = { ...proxyRes.headers };
        if (!outHeaders['x-aegis-replica']) outHeaders['x-aegis-replica'] = upstream.id;
        outHeaders['x-aegis-service'] = pool.service;
        outHeaders['x-request-id'] = String(reqId);
        if (activeEdge) outHeaders['x-aegis-edge'] = 'protected';

        const shouldCache = Boolean(activeEdge && activeEdge.cacheTtlMs > 0 && statusCode >= 200 && statusCode < 300);
        if (shouldCache) {
          const maxEntry = activeEdge.protector.responseCache.maxEntryBytes;
          const capChunks = [];
          let capBytes = 0;
          let overflow = false;
          if (!res.headersSent) {
            outHeaders['x-aegis-cache'] = 'MISS';
            res.writeHead(statusCode, outHeaders);
          }
          proxyRes.on('data', (chunk) => {
            if (!overflow) {
              if (capBytes + chunk.length <= maxEntry) {
                capChunks.push(chunk);
                capBytes += chunk.length;
              } else {
                overflow = true;
                capChunks.length = 0;
              }
            }
            res.write(chunk);
          });
          proxyRes.on('end', () => {
            res.end();
            if (!overflow) {
              activeEdge.protector.responseCache.set(activeEdge.cacheMethod, activeEdge.cacheUrl, {
                status: statusCode,
                headers: proxyRes.headers,
                body: Buffer.concat(capChunks),
                ttlMs: activeEdge.cacheTtlMs,
                reqHeaders: req.headers,
              });
            }
            if (activeEdge.recordDone) activeEdge.recordDone(statusCode);
          });
          return;
        }

        if (!res.headersSent) {
          res.writeHead(statusCode, outHeaders);
        }
        // True zero-copy streaming pipe (supports SSE & multi-GB downloads seamlessly!)
        proxyRes.pipe(res);
        if (activeEdge && activeEdge.recordDone) {
          proxyRes.on('end', () => activeEdge.recordDone(statusCode));
        }
      }
    );

    proxyReq.on('timeout', () => {
      proxyReq.destroy(new Error('Upstream timeout'));
    });

    proxyReq.on('error', () => {
      upstream.failures++;
      if (upstream.failures >= 3) upstream.healthy = false;
      tried.add(upstream.url);
      // Safe retry ONLY for idempotent methods WITHIN THE SAME SERVICE POOL BEFORE any bytes/headers sent!
      if (isIdempotent && !responseStarted && !res.headersSent && tried.size < pool.upstreams.length) {
        proxyHttpRequest(req, res, tried, pool, activeEdge);
        return;
      }
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json', 'X-Aegis-Gateway': 'upstream-error' });
        res.end(JSON.stringify({ error: 'Bad Gateway', message: 'Upstream connection failed' }));
      } else {
        res.end();
      }
      if (activeEdge && activeEdge.recordDone) activeEdge.recordDone(502);
    });

    // If Zero-Code Edge peek completely consumed a small body, write it directly; otherwise stream!
    if (activeEdge && activeEdge.streamConsumed) {
      if (activeEdge.peekedBytes && activeEdge.peekedBytes.length > 0 && !proxyReq.destroyed) {
        proxyReq.write(activeEdge.peekedBytes);
      }
      if (!proxyReq.destroyed) proxyReq.end();
    } else if (req.readableEnded || (isIdempotent && !req.headers['content-length'] && !req.headers['transfer-encoding'])) {
      if (!proxyReq.destroyed) proxyReq.end();
    } else {
      req.on('data', (chunk) => {
        bodyBytesSeen += chunk.length;
        if (activeEdge && activeEdge.tailRing) {
          activeEdge.tailRing.write(chunk);
        }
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
        if (activeEdge && activeEdge.tailRing && activeEdge.inspectStreamingTail) {
          tailCheckPromise = activeEdge.inspectStreamingTail(activeEdge.tailRing.toBuffer(), bodyBytesSeen).catch(() => null);
        }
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

  // Full WebSocket / HTTP Upgrade tunneling routed to matching service pool
  proxyServer.on('upgrade', (req, clientSocket, head) => {
    const pool = resolveServicePool(req);
    const upstream = pickUpstreamFromPool(pool);
    if (!pool || !upstream) {
      clientSocket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
      clientSocket.destroy();
      return;
    }
    const effectivePath = rewriteRequestUrl(req.url || '/', pool);
    let target;
    try {
      target = new URL(effectivePath, upstream.url);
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
      headerLines.push(`X-Aegis-Service: ${pool.service}`);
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
    const reqPath = (req.url || '/').split('?')[0];

    if (req.method === 'GET' && reqPath === '/health') {
      const all = getAllUpstreamsFlat();
      const edgeStats = {};
      for (const [svc, p] of edgeProtectors.entries()) edgeStats[svc] = p.getStats();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: draining ? 'draining' : 'healthy',
          services: servicePools.size,
          inline_protect_default: inlineProtectDefault,
          edge_protectors: edgeStats,
          upstreams_total: all.length,
          upstreams_healthy: all.filter((u) => u.healthy).length,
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

    if (req.method === 'GET' && (reqPath === '/upstreams' || reqPath === '/routes')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ upstreams: getAllUpstreamsFlat(), routes: serializeRoutes() }));
      return;
    }

    if (req.method === 'DELETE' && reqPath.startsWith('/upstreams/')) {
      const svc = decodeURIComponent(reqPath.slice('/upstreams/'.length));
      const deleted = servicePools.delete(svc);
      res.writeHead(deleted ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ deleted, service: svc }));
      return;
    }

    if (req.method === 'POST' && (reqPath === '/upstreams' || reqPath === '/routes')) {
      const chunks = [];
      let total = 0;
      req.on('data', (c) => {
        total += c.length;
        if (total <= 256 * 1024) chunks.push(c);
      });
      req.on('end', () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (Array.isArray(body.routes)) {
            for (const r of body.routes) {
              if (!Array.isArray(r.upstreams)) continue;
              upsertServicePool({
                service: r.service || 'default',
                hostMatch: r.host_match ?? r.hostMatch,
                pathPrefix: r.path_prefix ?? r.pathPrefix,
                stripPrefix: r.strip_prefix ?? r.stripPrefix,
                inlineProtect: r.inline_protect ?? r.inlineProtect,
                upstreams: r.upstreams,
              });
            }
          } else if (Array.isArray(body.upstreams)) {
            const svc = String(body.service || (body.upstreams[0] && body.upstreams[0].service) || 'default');
            upsertServicePool({
              service: svc,
              hostMatch: body.host_match ?? body.hostMatch,
              pathPrefix: body.path_prefix ?? body.pathPrefix,
              stripPrefix: body.strip_prefix ?? body.stripPrefix,
              inlineProtect: body.inline_protect ?? body.inlineProtect,
              upstreams: body.upstreams,
            });
          } else {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'upstreams or routes array required' }));
            return;
          }
          const all = getAllUpstreamsFlat();
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              updated: true,
              count: all.length,
              upstreams: all,
              routes: serializeRoutes(),
            })
          );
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

  // Active background health prober for passive-failed upstreams across all service pools
  let healthTimer = null;
  function startHealthChecks() {
    if (healthIntervalMs <= 0) return;
    healthTimer = setInterval(() => {
      for (const pool of servicePools.values()) {
        for (const u of pool.upstreams) {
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
    for (const p of edgeProtectors.values()) {
      await p.stop();
    }
    httpAgent.destroy();
    httpsAgent.destroy();
    await Promise.all([
      new Promise((r) => proxyServer.close(r)),
      new Promise((r) => controlServer.close(r)),
    ]);
  }

  return {
    proxyServer,
    controlServer,
    start,
    stop,
    getUpstreams: getAllUpstreamsFlat,
    getRoutes: serializeRoutes,
    getEdgeProtector: (svc = 'default') => edgeProtectors.get(svc) || null,
  };
}

if (require.main === module) {
  const gw = createGateway();
  gw.start().then(({ proxyPort, controlPort }) => {
    console.log(`[gateway] Multi-service streaming proxy listening on :${proxyPort}`);
    console.log(
      `[gateway] Authenticated control API listening on ${process.env.GATEWAY_CONTROL_HOST || '127.0.0.1'}:${controlPort}`
    );
  });
  const shutdown = () => gw.stop().then(() => process.exit(0));
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = { createGateway, resolveEdgeClientIp, constantTimeEquals };
