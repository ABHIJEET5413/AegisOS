'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const express = require('express');
const { DynamicHoneypotEngine } = require('./synthesizer');

function constantTimeEquals(a, b) {
  if (!a || !b) return false;
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function createHoneypotApp(options = {}) {
  const env = (options.environment || process.env.AEGIS_ENV || 'production').toLowerCase();
  const engineUrl = (options.engineUrl || process.env.AEGIS_ENGINE_URL || 'http://engine:9000').replace(/\/$/, '');
  let apiKey = options.apiKey ?? process.env.AEGIS_HONEYPOT_API_KEY ?? '';
  const dataDir = options.dataDir || process.env.HONEYPOT_DATA_DIR || path.join(__dirname, 'data');

  if (!apiKey) {
    if (env === 'production') {
      throw new Error('Fail-closed security error: AEGIS_HONEYPOT_API_KEY is required in production mode.');
    }
    apiKey = `dev_hp_${crypto.randomBytes(16).toString('hex')}`;
    console.warn(`[honeypot] WARNING: dev mode auto-generated key: ${apiKey}`);
  }

  fs.mkdirSync(dataDir, { recursive: true });
  const db = new DatabaseSync(path.join(dataDir, 'forensics.db'));
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS forensic_captures (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      service_name TEXT NOT NULL,
      client_ip TEXT NOT NULL,
      session_id TEXT DEFAULT '',
      method TEXT NOT NULL,
      path TEXT NOT NULL,
      query_string TEXT DEFAULT '',
      headers_json TEXT DEFAULT '{}',
      body TEXT DEFAULT '',
      trap_reason TEXT DEFAULT '',
      canary_token TEXT DEFAULT '',
      canary_exfiltration INTEGER DEFAULT 0,
      timestamp TEXT NOT NULL
    );
  `);

  const synthesizer = new DynamicHoneypotEngine({
    canarySecret: options.canarySecret || process.env.AEGIS_CANARY_SECRET || apiKey,
  });
  const startedAt = Date.now();
  const app = express();

  app.use(
    express.json({
      limit: '256kb',
      verify: (req, _res, buf) => {
        req.rawBodyText = buf.toString('utf8');
      },
    })
  );
  // Attackers frequently send malformed/broken JSON or >64 KB truncated peek previews;
  // never tip them off with a 400 parse error — preserve the raw forensic body and continue!
  app.use((err, req, _res, next) => {
    if (err && err.type === 'entity.parse.failed') {
      req.body = req.rawBodyText || '';
      return next();
    }
    return next(err);
  });
  app.use(express.urlencoded({ extended: true, limit: '256kb' }));
  app.use(express.text({ limit: '256kb' }));

  function requireHoneypotKey(req, res, next) {
    const provided = String(req.headers['x-aegis-honeypot-key'] || '');
    if (!constantTimeEquals(provided, apiKey)) {
      return res.status(401).json({ error: 'Unauthorized', message: 'Valid X-Aegis-Honeypot-Key required' });
    }
    return next();
  }

  async function reportToEngine(payload) {
    if (options.disableEngineReporting) return;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2000);
      try {
        await fetch(`${engineUrl}/api/v1/honeypot/events`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Aegis-Honeypot-Key': apiKey,
          },
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Never leak errors to trapped client
    }
  }

  // Health probe
  app.get('/health', (_req, res) => {
    const count = db.prepare('SELECT COUNT(*) AS cnt FROM forensic_captures').get().cnt;
    res.json({
      status: 'healthy',
      service: 'aegis-shadow-honeypot',
      version: '2.0.0',
      loaded_specs: Array.from(synthesizer.specs.keys()),
      learned_shapes: synthesizer.learnedShapes.size,
      total_captures: count,
      uptime_sec: Number(((Date.now() - startedAt) / 1000).toFixed(1)),
    });
  });

  // Authenticated OpenAPI 3.x Spec Registration (multi-service)
  app.post('/_honeypot/specs/:serviceName', requireHoneypotKey, (req, res) => {
    try {
      const spec = (req.body && req.body.spec) || req.body;
      const routeCount = synthesizer.registerSpec(req.params.serviceName, spec);
      return res.json({ registered: true, service: req.params.serviceName, route_count: routeCount });
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }
  });

  // Authenticated Passive Response Shape Ingestion
  app.post('/_honeypot/shapes', requireHoneypotKey, (req, res) => {
    const shapes = (req.body && req.body.shapes) || [];
    let count = 0;
    for (const s of shapes) {
      if (s && s.path && s.shape) {
        synthesizer.registerLearnedShape(s.service_name || 'default', s.method || 'GET', s.path, s.shape);
        count++;
      }
    }
    return res.json({ ingested: count });
  });

  // Authenticated Forensic Captures Query
  app.get('/_honeypot/captures', requireHoneypotKey, (_req, res) => {
    const rows = db.prepare('SELECT * FROM forensic_captures ORDER BY id DESC LIMIT 100').all();
    return res.json({ count: rows.length, captures: rows });
  });

  // Catch-all Dynamic Shadow Honeypot Handler for ANY service & ANY HTTP method/route
  app.all('*', (req, res) => {
    const serviceName = String(req.headers['x-aegis-service-name'] || 'default');
    const clientIp = String(
      req.headers['x-aegis-client-ip'] ||
        (req.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']).split(',')[0].trim() : '') ||
        req.ip ||
        'unknown'
    );
    const sessionId = String(req.headers['x-aegis-session-id'] || '');
    const trapReason = String(req.headers['x-aegis-trap-reason'] || 'Shadow Honeypot Capture');
    const originalUrl = req.originalUrl || req.url || '/';
    const qIdx = originalUrl.indexOf('?');
    const cleanPath = qIdx >= 0 ? originalUrl.slice(0, qIdx) : originalUrl;
    const queryString = qIdx >= 0 ? originalUrl.slice(qIdx + 1) : '';
    const bodyStr =
      typeof req.body === 'string'
        ? req.body
        : req.body && Object.keys(req.body).length > 0
          ? JSON.stringify(req.body)
          : '';

    // Check if attacker reused any previously issued watermarked canary token!
    const inspectBlob = `${req.headers.authorization || ''} ${req.headers.cookie || ''} ${req.headers['x-api-key'] || ''} ${queryString} ${bodyStr}`;
    const exfiltrated = synthesizer.detectCanaryExfiltration(inspectBlob);

    const synth = synthesizer.synthesizeResponse({
      serviceName,
      method: req.method,
      path: cleanPath,
      clientIp,
    });

    const safeHeaders = {
      'user-agent': req.headers['user-agent'] || '',
      'content-type': req.headers['content-type'] || '',
      accept: req.headers.accept || '',
    };

    try {
      db.prepare(
        `INSERT INTO forensic_captures
         (service_name, client_ip, session_id, method, path, query_string, headers_json, body, trap_reason, canary_token, canary_exfiltration, timestamp)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        serviceName,
        clientIp,
        sessionId,
        req.method,
        cleanPath,
        queryString.slice(0, 1024),
        JSON.stringify(safeHeaders),
        bodyStr.slice(0, 2048),
        trapReason,
        synth.canaryToken,
        exfiltrated ? 1 : 0,
        new Date().toISOString()
      );
    } catch {
      // Never block response
    }

    reportToEngine({
      service_name: serviceName,
      client_ip: clientIp,
      session_id: sessionId,
      method: req.method,
      path: cleanPath,
      query_string: queryString.slice(0, 1024),
      headers: safeHeaders,
      body: bodyStr.slice(0, 2048),
      trap_reason: trapReason,
      fake_response_summary: synth.summary,
      canary_token_issued: synth.canaryToken,
      canary_exfiltration_detected: Boolean(exfiltrated),
      timestamp: Date.now() / 1000,
    });

    // Internal header stripped automatically by SDK before reaching attacker
    res.setHeader('X-Aegis-Honeypot', 'dynamic-v2');
    return res.status(synth.status).json(synth.body);
  });

  app.locals.synthesizer = synthesizer;
  app.locals.db = db;
  app.locals.apiKey = apiKey;
  return app;
}

if (require.main === module) {
  const port = Number(process.env.HONEYPOT_PORT || 5000);
  const app = createHoneypotApp();
  app.listen(port, '0.0.0.0', () => {
    console.log(`[honeypot] AegisOS Dynamic Shadow Honeypot v2 listening on :${port}`);
  });
}

module.exports = { createHoneypotApp };
