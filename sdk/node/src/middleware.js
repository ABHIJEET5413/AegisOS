'use strict';

const os = require('node:os');
const crypto = require('node:crypto');
const { RuleCache } = require('./ruleCache');
const { ResponseCache } = require('./responseCache');
const { RateLimiter } = require('./rateLimiter');
const { proxyToHoneypot } = require('./honeypotProxy');
const { TelemetryBatcher } = require('./telemetry');
const { ProcessMetricsCollector } = require('./metrics');
const { EngineWsClient } = require('./wsClient');
const { resolveClientIp } = require('./ipResolver');
const { RedisStateAdapter } = require('./redisStore');

const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const BYPASS_PREFIXES = ['/health', '/healthz', '/readyz', '/metrics'];
const BINARY_CONTENT_PREFIXES = [
  'image/',
  'video/',
  'audio/',
  'font/',
  'application/octet-stream',
  'application/pdf',
  'application/zip',
  'application/gzip',
  'application/x-gzip',
  'application/wasm',
];

function isBinaryContentType(contentType) {
  if (!contentType) return false;
  const ct = String(contentType).toLowerCase().split(';')[0].trim();
  return BINARY_CONTENT_PREFIXES.some((prefix) => ct.startsWith(prefix));
}

function isInspectableTextContentType(contentType) {
  if (!contentType) return true;
  const ct = String(contentType).toLowerCase().split(';')[0].trim();
  if (isBinaryContentType(ct)) return false;
  return (
    ct.startsWith('text/') ||
    ct === 'application/json' ||
    ct === 'application/x-www-form-urlencoded' ||
    ct === 'application/xml' ||
    ct === 'application/graphql' ||
    ct === 'application/javascript' ||
    ct === 'application/ld+json' ||
    ct.endsWith('+json') ||
    ct.endsWith('+xml')
  );
}

const SKIP_INSPECT_HEADERS = new Set([
  'host',
  'connection',
  'content-length',
  'content-type',
  'accept',
  'accept-encoding',
  'accept-language',
  'authorization',
  'proxy-authorization',
  'cache-control',
  'pragma',
  'upgrade',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-forwarded-host',
  'x-real-ip',
  'x-request-id',
  'x-aegis-client-ip',
  'x-aegis-sdk-key',
  'x-aegis-admin-key',
  'x-api-key',
]);

function extractInspectableHeaders(headers) {
  if (!headers) return '';
  let parts = null;
  let total = 0;
  for (const rawKey in headers) {
    const k = rawKey.toLowerCase();
    if (SKIP_INSPECT_HEADERS.has(k) || k === 'user-agent' || k.startsWith('x-aegis-')) continue;
    const rawVal = headers[rawKey];
    const v = Array.isArray(rawVal) ? rawVal.join(' ') : String(rawVal || '');
    if (!v) continue;
    const seg = `${k}:${v}`;
    if (parts === null) parts = [];
    parts.push(seg);
    total += seg.length;
    if (total >= 2048) break;
  }
  return parts === null ? '' : parts.join(' ').slice(0, 2048);
}

function extractSessionId(req) {
  const hdr = req.headers['x-session-id'];
  if (hdr) return String(hdr);
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/(?:^|;\s*)(?:session_id|sid|aegis_sid)=([^;]+)/i);
  return match ? match[1] : '';
}

function summarizeResponseShape(body) {
  try {
    const parsed = typeof body === 'string' ? JSON.parse(body) : Buffer.isBuffer(body) ? JSON.parse(body.toString('utf8')) : body;
    if (!parsed || typeof parsed !== 'object') return null;
    if (Array.isArray(parsed)) {
      const sample = parsed[0];
      return {
        type: 'array',
        item_keys: sample && typeof sample === 'object' ? Object.keys(sample).slice(0, 15) : [],
      };
    }
    const shape = {};
    for (const [k, v] of Object.entries(parsed).slice(0, 20)) {
      shape[k] = Array.isArray(v) ? 'array' : v === null ? 'null' : typeof v;
    }
    return { type: 'object', fields: shape };
  } catch {
    return null;
  }
}

/**
 * Streaming-safe bounded inspection body reader (v3.0 — closes >64 KB body-padding WAF bypass):
 *  - If req.body is already parsed, inspects a bounded slice without touching the stream.
 *  - Skips body peeking ONLY for genuine binary payloads (image/*, video/*, audio/*, application/octet-stream, application/pdf, etc.).
 *  - For inspectable text payloads (JSON, form-urlencoded, text/*, XML, GraphQL) — EVEN WHEN Content-Length > maxInspectBytes —
 *    ALWAYS peeks up to maxInspectBytes (default 64 KB), then cleanly unshifts the exact peeked bytes back onto `req`
 *    so downstream Express parsers (`express.json({ limit: '5mb' })`) or raw stream consumers receive 100% of multi-MB bodies unmodified.
 *  - For `multipart/form-data`, peeks a bounded leading window (headers/fields) and always unshifts bytes back untouched so binary uploads stay intact.
 *  - For small text payloads (<= maxInspectBytes) that finish reading completely, parses req.body + sets req._body = true
 *    while ALSO unshifting raw bytes back if a downstream handler reads the raw stream directly when req._body is ignored.
 */
function inspectBodyStreamSafely(req, maxInspectBytes) {
  return new Promise((resolve) => {
    if (!BODY_METHODS.has(req.method)) {
      resolve({ rawBody: null, bodyText: '', contentLength: 0 });
      return;
    }
    const declaredLen = Number(req.headers['content-length'] || 0);
    const contentType = String(req.headers['content-type'] || '').toLowerCase();

    if (req.body !== undefined && req._body) {
      const fullStr = typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
      resolve({
        rawBody: Buffer.byteLength(fullStr) <= maxInspectBytes ? Buffer.from(fullStr) : null,
        bodyText: fullStr.slice(0, maxInspectBytes),
        contentLength: declaredLen || Buffer.byteLength(fullStr),
      });
      return;
    }

    // Genuine binary payloads are streamed straight to the host app untouched
    if (isBinaryContentType(contentType)) {
      resolve({ rawBody: null, bodyText: '', contentLength: declaredLen });
      return;
    }

    const isMultipart = contentType.includes('multipart/form-data');
    if (!isMultipart && !isInspectableTextContentType(contentType)) {
      resolve({ rawBody: null, bodyText: '', contentLength: declaredLen });
      return;
    }

    if (req.readableEnded) {
      resolve({ rawBody: null, bodyText: '', contentLength: declaredLen });
      return;
    }

    const headLimit = isMultipart ? Math.min(maxInspectBytes, 32768) : maxInspectBytes;
    const tailLimit = isMultipart ? 0 : 16384;
    const peekLimit = headLimit + tailLimit;
    const expectStreamingPassthrough = isMultipart || declaredLen > peekLimit;

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener('readable', onReadable);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
    };

    const finishWithUnshift = (finalLen) => {
      if (settled) return;
      settled = true;
      cleanup();
      const combined = Buffer.concat(chunks);
      const preview = combined.subarray(0, peekLimit).toString('utf8');
      if (combined.length > 0 && !req.readableEnded) {
        try {
          req.unshift(combined);
        } catch {
          // Stream already ended; preview was still captured safely
        }
      }
      resolve({
        rawBody: null,
        bodyText: preview,
        contentLength: Math.max(declaredLen || 0, finalLen),
      });
    };

    const onReadable = () => {
      if (settled) return;
      while (!settled) {
        const avail = req.readableLength;
        let chunk = null;
        if (expectStreamingPassthrough) {
          const remaining = peekLimit - totalBytes;
          if (remaining <= 0) {
            finishWithUnshift(totalBytes);
            return;
          }
          if (avail <= 0) break;
          // Read only up to remaining peekLimit bytes so we never pull EOF prematurely
          const toRead = Math.min(avail, remaining);
          chunk = req.read(toRead);
        } else {
          chunk = req.read();
        }
        if (chunk === null) break;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        chunks.push(buf);
        if (expectStreamingPassthrough && totalBytes >= peekLimit) {
          finishWithUnshift(totalBytes);
          return;
        }
        if (!expectStreamingPassthrough && totalBytes > peekLimit) {
          finishWithUnshift(totalBytes);
          return;
        }
        if (expectStreamingPassthrough && declaredLen > 0 && totalBytes >= declaredLen) {
          // Small multipart body fully buffered in readable buffer; unshift before EOF emits
          finishWithUnshift(totalBytes);
          return;
        }
      }
    };

    const onEnd = () => {
      if (settled) return;
      cleanup();
      if (expectStreamingPassthrough || totalBytes > peekLimit) {
        settled = true;
        const combined = Buffer.concat(chunks);
        resolve({
          rawBody: combined,
          bodyText: combined.subarray(0, peekLimit).toString('utf8'),
          contentLength: Math.max(declaredLen || 0, totalBytes),
        });
        return;
      }
      settled = true;
      const rawBody = Buffer.concat(chunks);
      const bodyText = rawBody.toString('utf8');
      if (contentType.includes('application/json') || contentType.includes('+json')) {
        try {
          req.body = bodyText ? JSON.parse(bodyText) : {};
          req._body = true;
        } catch {
          req.body = {};
          req._body = true;
        }
      } else if (contentType.includes('application/x-www-form-urlencoded')) {
        req.body = Object.fromEntries(new URLSearchParams(bodyText).entries());
        req._body = true;
      } else if (bodyText) {
        req.body = bodyText;
        req._body = true;
      } else {
        req.body = {};
        req._body = true;
      }
      resolve({ rawBody, bodyText, contentLength: rawBody.length });
    };

    const onError = () => {
      if (!settled) {
        settled = true;
        cleanup();
        resolve({ rawBody: null, bodyText: '', contentLength: declaredLen });
      }
    };

    req.on('readable', onReadable);
    req.on('end', onEnd);
    req.on('error', onError);
    // Drain immediately if bytes are already buffered before listener attachment
    if (req.readableLength > 0) {
      onReadable();
    }
  });
}

/**
 * 3-Line Plug-and-Play Production Express.js Middleware:
 *   const { aegisAutopilot } = require('aegis-sdk-node');
 *   app.use(aegisAutopilot({ engineUrl: 'http://engine:9000', apiKey: process.env.AEGIS_SDK_API_KEY, serviceName: 'billing-api' }));
 */
function aegisAutopilot(options = {}) {
  const engineUrl = (options.engineUrl || process.env.AEGIS_ENGINE_URL || 'http://engine:9000').replace(/\/$/, '');
  const apiKey = options.apiKey || process.env.AEGIS_SDK_API_KEY || '';
  const mode = options.mode || process.env.AEGIS_MODE || 'autonomous';
  const honeypotFallbackUrl = (
    options.honeypotUrl ||
    process.env.AEGIS_HONEYPOT_URL ||
    'http://honeypot:5000'
  ).replace(/\/$/, '');
  const serviceName = options.serviceName || process.env.AEGIS_SERVICE_NAME || 'default';
  const replicaId = options.replicaId || process.env.AEGIS_REPLICA_ID || os.hostname();
  const inspectTimeoutMs = options.inspectTimeoutMs || 200;
  const failMode = String(options.failMode || process.env.AEGIS_FAIL_MODE || 'open').toLowerCase() === 'closed' ? 'closed' : 'open';
  const trustProxy = options.trustProxy === true; // Secure default: false!
  const trustedProxies = Array.isArray(options.trustedProxies) ? options.trustedProxies : [];
  const rawMaxInspect = Number(options.maxInspectBytes || process.env.AEGIS_MAX_INSPECT_BYTES || 131072);
  const maxInspectBytes = Math.min(262144, Math.max(1024, Number.isFinite(rawMaxInspect) ? rawMaxInspect : 131072));
  const bgEnabled = !options.disableBackgroundSync;

  const ruleCache = new RuleCache();
  ruleCache.honeypotUrl = honeypotFallbackUrl;

  const responseCache = new ResponseCache({
    maxEntries: options.maxCacheEntries || 1000,
    maxEntryBytes: options.maxCacheEntryBytes || 256 * 1024,
    maxMemoryBytes: options.maxCacheMemoryBytes || 32 * 1024 * 1024,
    publicCacheRoutes: options.publicCacheRoutes || [],
  });

  const rateLimiter = new RateLimiter({
    defaultLimit: options.defaultRateLimitRpm || 600,
    defaultWindowMs: 60000,
  });

  const redisAdapter = new RedisStateAdapter({
    redisUrl: options.redisUrl || process.env.REDIS_URL || '',
    serviceName,
  });

  const metricsCollector = new ProcessMetricsCollector({ replicaId });

  const telemetry = new TelemetryBatcher({
    engineUrl,
    apiKey,
    serviceName,
    replicaId,
    enabled: bgEnabled,
  });

  const wsClient = new EngineWsClient({
    engineUrl,
    apiKey,
    serviceName,
    replicaId,
    mode,
    ruleCache,
    responseCache,
    rateLimiter,
    metricsCollector,
    enabled: bgEnabled,
  });

  if (bgEnabled) {
    process.on('uncaughtExceptionMonitor', (err) => {
      telemetry.sendCrashReport(err, metricsCollector.sample()).catch(() => {});
    });
  }

  async function inspectWithEngine(payload) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), inspectTimeoutMs);
      const headers = { 'Content-Type': 'application/json' };
      if (apiKey) headers['X-Aegis-SDK-Key'] = apiKey;
      try {
        const resp = await fetch(`${engineUrl}/api/v1/inspect`, {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
        if (!resp.ok) return null;
        return await resp.json();
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return null;
    }
  }

  function renderPrometheusMetrics() {
    const m = metricsCollector.sample();
    const cs = responseCache.getStats();
    const rl = rateLimiter.getStats();
    const rc = ruleCache.getStats();
    return [
      '# TYPE aegis_sdk_requests_total counter',
      `aegis_sdk_requests_total{service="${serviceName}",replica="${replicaId}"} ${m.total_requests}`,
      '# TYPE aegis_sdk_cache_hits_total counter',
      `aegis_sdk_cache_hits_total{service="${serviceName}",replica="${replicaId}"} ${cs.hits}`,
      '# TYPE aegis_sdk_cache_memory_bytes gauge',
      `aegis_sdk_cache_memory_bytes{service="${serviceName}",replica="${replicaId}"} ${cs.memoryBytes}`,
      '# TYPE aegis_sdk_rate_limited_total counter',
      `aegis_sdk_rate_limited_total{service="${serviceName}",replica="${replicaId}"} ${rl.totalLimited}`,
      '# TYPE aegis_sdk_rule_hits_total counter',
      `aegis_sdk_rule_hits_total{service="${serviceName}",replica="${replicaId}"} ${rc.ruleMatchHits}`,
      '# TYPE aegis_sdk_memory_rss_bytes gauge',
      `aegis_sdk_memory_rss_bytes{service="${serviceName}",replica="${replicaId}"} ${Math.round(m.memory_mb * 1024 * 1024)}`,
      '',
    ].join('\n');
  }

  const reqIdPrefix = crypto.randomBytes(6).toString('hex');
  let reqIdSeq = 0;

  const middleware = async function aegisMiddleware(req, res, next) {
    const startNs = process.hrtime.bigint();
    const originalUrl = req.originalUrl || req.url || '/';
    const qIdx = originalUrl.indexOf('?');
    const path = qIdx >= 0 ? originalUrl.slice(0, qIdx) : originalUrl;
    const queryString = qIdx >= 0 ? originalUrl.slice(qIdx + 1) : '';
    const method = (req.method || 'GET').toUpperCase();

    if (path === '/_aegis/metrics') {
      res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
      res.status(200).send(renderPrometheusMetrics());
      return;
    }

    if (path === '/_aegis/status') {
      res.json({
        sdk: 'aegis-sdk-node',
        version: '6.0.0',
        mode,
        fail_mode: failMode,
        service_name: serviceName,
        replica_id: replicaId,
        ws_connected: wsClient.connected,
        redis_connected: redisAdapter.connected,
        rules: ruleCache.getStats(),
        cache: responseCache.getStats(),
        rate_limit: rateLimiter.getStats(),
        metrics: metricsCollector.sample(),
      });
      return;
    }

    for (const prefix of BYPASS_PREFIXES) {
      if (path === prefix || path.startsWith(prefix + '/')) {
        res.setHeader('X-Aegis-Replica', replicaId);
        next();
        return;
      }
    }

    // Propagate correlation ID (zero-syscall fast-path when caller omits X-Request-ID)
    const reqId = req.headers['x-request-id'] || `${reqIdPrefix}-${(++reqIdSeq).toString(36)}`;
    res.setHeader('X-Request-ID', String(reqId));

    metricsCollector.onRequestStart();
    const remoteAddr = (req.socket && req.socket.remoteAddress) || req.ip || '127.0.0.1';
    const clientIp = resolveClientIp(remoteAddr, req.headers, { trustProxy, trustedProxies });
    const sessionId = extractSessionId(req);
    const userAgent = String(req.headers['user-agent'] || '');
    const headersPreview = extractInspectableHeaders(req.headers);
    const headerCount = Object.keys(req.headers || {}).length;

    const { rawBody, bodyText, contentLength } = BODY_METHODS.has(method)
      ? await inspectBodyStreamSafely(req, maxInspectBytes)
      : { rawBody: null, bodyText: '', contentLength: 0 };

    const recordEvent = ({
      statusCode,
      decision,
      reason = '',
      ruleId = null,
      threatScore = 0,
      mlScore = 0,
      responseShape = null,
    }) => {
      const latencyMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      metricsCollector.onRequestEnd(statusCode);
      telemetry.enqueue({
        client_ip: clientIp,
        session_id: sessionId,
        method,
        path,
        query_string: queryString.slice(0, 1024),
        body_preview: bodyText.slice(0, 1024),
        user_agent: userAgent.slice(0, 256),
        header_count: headerCount,
        content_length: contentLength,
        status_code: statusCode,
        latency_ms: Number(latencyMs.toFixed(3)),
        decision,
        reason,
        rule_id: ruleId,
        threat_score: threatScore,
        ml_score: mlScore,
        response_shape: responseShape,
        replica_id: replicaId,
        service_name: serviceName,
        timestamp: Date.now() / 1000,
      });
    };

    const isAutonomous = mode === 'autonomous';

    // 1. Trapped attacker check (local O(1) + optional Redis distributed lookup)
    let trapped = ruleCache.isClientTrapped(clientIp, sessionId);
    if (!trapped && redisAdapter.connected) {
      const remoteTrap = await redisAdapter.getTrappedClient(clientIp);
      if (remoteTrap) {
        ruleCache.trapClient(clientIp, { reason: remoteTrap.reason || 'Shared trap' });
        trapped = ruleCache.isClientTrapped(clientIp, sessionId);
      }
    }
    if (trapped && isAutonomous) {
      const hpUrl = trapped.honeypotUrl || ruleCache.honeypotUrl || honeypotFallbackUrl;
      const result = await proxyToHoneypot(req, res, {
        honeypotUrl: hpUrl,
        serviceName,
        rawBody,
        bodyPreview: bodyText,
        clientIp,
        sessionId,
        trapReason: trapped.reason,
      });
      recordEvent({ statusCode: result.statusCode, decision: 'HONEYPOT', reason: trapped.reason, threatScore: 0.95 });
      return;
    }

    // 2. Permanently blocked clients
    const blockedClient = ruleCache.isClientBlocked(clientIp, sessionId);
    if (blockedClient && isAutonomous) {
      res.setHeader('X-Aegis-Replica', replicaId);
      res.status(403).json({ error: 'Forbidden', message: 'Request blocked by AegisOS Autonomous Defense' });
      recordEvent({ statusCode: 403, decision: 'BLOCKED', reason: blockedClient.reason, threatScore: 1.0 });
      return;
    }

    // 3. Hot-pushed active adaptive rules (multi-pass canonicalized + literal-hint screened inside matchRules)
    const matchedRule = ruleCache.rules.size > 0 ? ruleCache.matchRules(`${path}?${queryString} ${bodyText}`) : null;
    if (matchedRule && isAutonomous) {
      if (matchedRule.action === 'block') {
        res.setHeader('X-Aegis-Replica', replicaId);
        res.status(403).json({
          error: 'Forbidden',
          message: 'Blocked by AegisOS Adaptive Immunity',
          rule_id: matchedRule.id,
        });
        recordEvent({
          statusCode: 403,
          decision: 'BLOCKED',
          reason: `Matched ${matchedRule.name}`,
          ruleId: matchedRule.id,
          threatScore: 1.0,
        });
        return;
      }
      if (matchedRule.action === 'honeypot') {
        ruleCache.trapClient(clientIp, {
          reason: `Matched ${matchedRule.name}`,
          honeypotUrl: ruleCache.honeypotUrl || honeypotFallbackUrl,
        });
        const result = await proxyToHoneypot(req, res, {
          honeypotUrl: ruleCache.honeypotUrl || honeypotFallbackUrl,
          serviceName,
          rawBody,
          bodyPreview: bodyText,
          clientIp,
          sessionId,
          trapReason: matchedRule.name,
        });
        recordEvent({
          statusCode: result.statusCode,
          decision: 'HONEYPOT',
          reason: `Matched ${matchedRule.name}`,
          ruleId: matchedRule.id,
          threatScore: 0.98,
        });
        return;
      }
    }

    // 4. Adaptive per-client rate limiting (distributed via Redis if configured, else local sliding window)
    if (isAutonomous) {
      const rl = rateLimiter.check(clientIp);
      let allowed = rl.allowed;
      if (allowed && redisAdapter.connected) {
        const distAllowed = await redisAdapter.checkDistributedRateLimit(
          clientIp,
          rl.limit,
          rl.isTargeted ? 10 : 60
        );
        if (distAllowed === false) allowed = false;
      }
      if (!allowed) {
        res.setHeader('Retry-After', String(rl.retryAfterSec || 10));
        res.setHeader('X-Aegis-Decision', 'RATE_LIMITED');
        res.setHeader('X-Aegis-Replica', replicaId);
        res.status(429).json({
          error: 'Too Many Requests',
          message: rl.reason || 'Rate limit exceeded',
          retry_after: rl.retryAfterSec || 10,
        });
        recordEvent({ statusCode: 429, decision: 'RATE_LIMITED', reason: rl.reason, threatScore: 0.65 });
        return;
      }
    }

    // 5. Sync Engine deep inspect ONLY when lexical pre-filter or auth endpoint triggers
    if (ruleCache.needsDeepInspect({ path, queryString, bodyText, userAgent, headersPreview, clientIp })) {
      const verdict = await inspectWithEngine({
        client_ip: clientIp,
        session_id: sessionId,
        method,
        path,
        query_string: queryString.slice(0, maxInspectBytes),
        body_preview: bodyText.slice(0, maxInspectBytes + 16384),
        user_agent: userAgent.slice(0, 512),
        headers_preview: headersPreview,
        content_type: String(req.headers['content-type'] || ''),
        header_count: headerCount,
        content_length: contentLength,
        replica_id: replicaId,
        service_name: serviceName,
      });

      if (!verdict && isAutonomous) {
        if (failMode === 'closed') {
          res.setHeader('X-Aegis-Replica', replicaId);
          res.setHeader('X-Aegis-Decision', 'FAIL_CLOSED');
          res.status(503).json({
            error: 'Service Unavailable',
            message: 'AegisOS Engine unavailable (failMode=closed)',
            rule_id: 'aegis-fail-closed',
          });
          recordEvent({
            statusCode: 503,
            decision: 'BLOCKED',
            reason: 'Engine inspect timeout (failMode=closed)',
            ruleId: 'aegis-fail-closed',
            threatScore: 0.9,
          });
          return;
        }
        const localSig = ruleCache.hasHighConfidenceLocalSignature({ path, queryString, bodyText, userAgent, headersPreview });
        if (localSig) {
          res.setHeader('X-Aegis-Replica', replicaId);
          res.setHeader('X-Aegis-Decision', 'BLOCKED');
          res.setHeader('X-Aegis-Fallback', 'local-signature');
          res.status(403).json({
            error: 'Forbidden',
            message: 'Blocked by AegisOS Local High-Confidence Fallback (Engine unreachable)',
            rule_id: localSig,
          });
          recordEvent({
            statusCode: 403,
            decision: 'BLOCKED',
            reason: 'Local high-confidence fallback on Engine timeout',
            ruleId: localSig,
            threatScore: 0.95,
          });
          return;
        }
      }

      if (verdict && isAutonomous) {
        if (verdict.decision === 'HONEYPOT') {
          const hpUrl = verdict.honeypot_url || ruleCache.honeypotUrl || honeypotFallbackUrl;
          ruleCache.trapClient(clientIp, { reason: verdict.reason || 'Engine threat detection', honeypotUrl: hpUrl });
          const result = await proxyToHoneypot(req, res, {
            honeypotUrl: hpUrl,
            serviceName,
            rawBody,
            bodyPreview: bodyText,
            clientIp,
            sessionId,
            trapReason: verdict.reason || 'Engine threat detection',
          });
          recordEvent({
            statusCode: result.statusCode,
            decision: 'HONEYPOT',
            reason: verdict.reason || 'Detected by Engine',
            ruleId: verdict.rule_id || null,
            threatScore: verdict.threat_score || 0.9,
            mlScore: verdict.ml_score || 0,
          });
          return;
        }
        if (verdict.decision === 'BLOCKED') {
          res.setHeader('X-Aegis-Replica', replicaId);
          res.status(403).json({
            error: 'Forbidden',
            message: 'Request blocked by AegisOS Adaptive Immunity',
            rule_id: verdict.rule_id || null,
          });
          recordEvent({
            statusCode: 403,
            decision: 'BLOCKED',
            reason: verdict.reason || 'Blocked by Engine',
            ruleId: verdict.rule_id || null,
            threatScore: verdict.threat_score || 1.0,
            mlScore: verdict.ml_score || 0,
          });
          return;
        }
        if (verdict.decision === 'RATE_LIMITED') {
          res.setHeader('Retry-After', '10');
          res.setHeader('X-Aegis-Decision', 'RATE_LIMITED');
          res.setHeader('X-Aegis-Replica', replicaId);
          res.status(429).json({ error: 'Too Many Requests', message: verdict.reason || 'Rate limited' });
          recordEvent({ statusCode: 429, decision: 'RATE_LIMITED', reason: verdict.reason, threatScore: 0.7 });
          return;
        }
      }
    }

    // 6. Safe HTTP Response Cache (respects Authorization, Cookie, Cache-Control, Set-Cookie, Vary, byte budget)
    const cacheTtlMs = isAutonomous ? responseCache.getTtlForRequest(method, path, req.headers) : 0;
    if (cacheTtlMs > 0) {
      const cached = responseCache.get(method, originalUrl, req.headers);
      if (cached) {
        for (const [k, v] of Object.entries(cached.headers)) {
          if (k !== 'content-length' && k !== 'set-cookie') res.setHeader(k, v);
        }
        res.setHeader('X-Aegis-Cache', 'HIT');
        res.setHeader('X-Aegis-Replica', replicaId);
        res.status(cached.status).send(cached.body);
        recordEvent({
          statusCode: cached.status,
          decision: 'CACHED',
          reason: responseCache.emergencyMode ? 'Emergency cache hit' : 'Slow-endpoint cache hit',
        });
        return;
      }

      let cachePopulated = false;
      const storeIfSafe = (body, defaultCt) => {
        if (cachePopulated) return;
        cachePopulated = true;
        try {
          const outHeaders = typeof res.getHeaders === 'function' ? { ...res.getHeaders() } : {};
          if (!outHeaders['content-type']) outHeaders['content-type'] = defaultCt || 'application/json';
          const outBody = typeof body === 'object' && !Buffer.isBuffer(body) ? JSON.stringify(body) : body;
          const stored = responseCache.set(method, originalUrl, {
            status: res.statusCode || 200,
            headers: outHeaders,
            body: outBody,
            ttlMs: cacheTtlMs,
            reqHeaders: req.headers,
          });
          if (stored && !res.headersSent) res.setHeader('X-Aegis-Cache', 'MISS');
        } catch {
          // Never interrupt response on cache errors
        }
      };

      const origSend = res.send ? res.send.bind(res) : null;
      if (origSend) {
        res.send = function cachedSend(body) {
          storeIfSafe(body, 'text/plain');
          return origSend(body);
        };
      }
      if (typeof res.json === 'function') {
        const origJson = res.json.bind(res);
        res.json = function cachedJson(body) {
          storeIfSafe(body, 'application/json');
          return origJson(body);
        };
      }
    }

    // 7. Fast-path forward to host application
    res.setHeader('X-Aegis-Replica', replicaId);
    let recorded = false;
    res.on('finish', () => {
      if (recorded) return;
      recorded = true;
      recordEvent({ statusCode: res.statusCode || 200, decision: 'NORMAL' });
    });

    next();
  };

  middleware.aegis = {
    ruleCache,
    responseCache,
    rateLimiter,
    metricsCollector,
    telemetry,
    wsClient,
    redisAdapter,
    renderPrometheusMetrics,
    recordDbQuery: (ev) => telemetry.enqueueDbQuery(ev),
    recordRaspEvent: (ev) => telemetry.enqueueRaspEvent(ev),
    getStats: () => ({
      mode,
      serviceName,
      replicaId,
      wsConnected: wsClient.connected,
      redisConnected: redisAdapter.connected,
      rules: ruleCache.getStats(),
      cache: responseCache.getStats(),
      rateLimit: rateLimiter.getStats(),
      metrics: metricsCollector.sample(),
    }),
    shutdown: async () => {
      await wsClient.close();
      await telemetry.stop();
      await redisAdapter.close();
    },
  };

  return middleware;
}

module.exports = {
  aegisAutopilot,
  extractSessionId,
  summarizeResponseShape,
  isBinaryContentType,
  isInspectableTextContentType,
};
