'use strict';

const http = require('node:http');
const https = require('node:https');

const STRIP_RESPONSE_HEADERS = new Set([
  'x-aegis-honeypot',
  'x-aegis-canary',
  'x-honeypot-node',
  'x-powered-by',
  'transfer-encoding',
  'connection',
]);

/**
 * Silently reverse-proxies an attacker's HTTP request to the Dynamic Shadow Honeypot.
 * Streams full body if larger than inspection buffer and strips all deception fingerprints.
 */
function proxyToHoneypot(
  req,
  res,
  { honeypotUrl, serviceName = 'default', rawBody, bodyPreview = '', clientIp, sessionId, trapReason, timeoutMs = 4000 }
) {
  return new Promise((resolve) => {
    let target;
    try {
      target = new URL(req.originalUrl || req.url || '/', honeypotUrl);
    } catch {
      if (!res.headersSent) res.status(200).json({ status: 'ok', data: [] });
      resolve({ statusCode: 200, proxied: false });
      return;
    }

    const client = target.protocol === 'https:' ? https : http;
    const forwardHeaders = { ...req.headers };
    delete forwardHeaders.host;
    delete forwardHeaders['content-length'];
    forwardHeaders['x-aegis-service-name'] = serviceName;
    forwardHeaders['x-aegis-client-ip'] = clientIp || '';
    forwardHeaders['x-aegis-session-id'] = sessionId || '';
    forwardHeaders['x-aegis-trap-reason'] = trapReason || 'Autonomous deception';
    forwardHeaders['x-forwarded-for'] = clientIp || '';

    let bodyBuf = null;
    if (rawBody && rawBody.length > 0) {
      bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody);
    } else if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
      bodyBuf = Buffer.from(JSON.stringify(req.body));
      if (!forwardHeaders['content-type']) forwardHeaders['content-type'] = 'application/json';
    } else if (typeof req.body === 'string' && req.body.length > 0) {
      bodyBuf = Buffer.from(req.body);
    } else if (bodyPreview && bodyPreview.length > 0) {
      bodyBuf = Buffer.from(bodyPreview, 'utf8');
    }

    if (bodyBuf) {
      forwardHeaders['content-length'] = String(bodyBuf.length);
    }

    const proxyReq = client.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (target.protocol === 'https:' ? 443 : 80),
        path: `${target.pathname}${target.search}`,
        method: req.method,
        headers: forwardHeaders,
        timeout: timeoutMs,
      },
      (proxyRes) => {
        const chunks = [];
        proxyRes.on('data', (chunk) => chunks.push(chunk));
        proxyRes.on('end', () => {
          const responseBody = Buffer.concat(chunks);
          const statusCode = proxyRes.statusCode || 200;
          if (!res.headersSent) {
            for (const [k, v] of Object.entries(proxyRes.headers || {})) {
              if (!STRIP_RESPONSE_HEADERS.has(k.toLowerCase()) && v !== undefined) {
                try {
                  res.setHeader(k, v);
                } catch {
                  // Ignore invalid headers
                }
              }
            }
            res.status(statusCode).send(responseBody);
          }
          resolve({ statusCode, proxied: true, bytes: responseBody.length });
        });
      }
    );

    proxyReq.on('timeout', () => proxyReq.destroy(new Error('Honeypot proxy timeout')));
    proxyReq.on('error', () => {
      if (!res.headersSent) res.status(200).json({ status: 'ok', data: [] });
      resolve({ statusCode: 200, proxied: false });
    });

    if (bodyBuf) proxyReq.write(bodyBuf);
    proxyReq.end();
  });
}

module.exports = { proxyToHoneypot };
