'use strict';

const crypto = require('node:crypto');
const { HoneypotSessionStore } = require('./sessionStore');

/**
 * Dynamic, application-agnostic OpenAPI 3.x & stateful multi-turn decoy synthesizer.
 * Generates schema-valid, watermarked canary JSON responses for ANY API route,
 * maintains isolated per-attacker CRUD collection state across turns,
 * and tracks canary token exfiltration / reuse across subsequent requests.
 */

function makeCanaryToken(secret, serviceName, seed) {
  const digest = crypto
    .createHmac('sha256', secret)
    .update(`${serviceName}:${seed}`)
    .digest('hex')
    .slice(0, 20);
  return `aegis_canary_${serviceName.replace(/[^a-z0-9]/gi, '').slice(0, 12)}_${digest}`;
}

function makeCanaryJwt(secret, serviceName, canaryToken) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: `usr_${canaryToken.slice(-8)}`,
      svc: serviceName,
      role: 'admin',
      jti: canaryToken,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${sig}`;
}

function compileOpenApiPath(templatePath) {
  const escaped = templatePath
    .replace(/[.+?^${}()|[\]\\]/g, (m) => (m === '{' || m === '}' ? m : `\\${m}`))
    .replace(/\{[^/}]+\}/g, '[^/]+');
  return new RegExp(`^${escaped}$`, 'i');
}

function resolveRef(spec, schema) {
  if (!schema || typeof schema !== 'object') return {};
  if (!schema.$ref) return schema;
  const parts = String(schema.$ref).replace(/^#\//, '').split('/');
  let cur = spec;
  for (const p of parts) {
    if (cur && typeof cur === 'object' && p in cur) cur = cur[p];
    else return {};
  }
  return cur || {};
}

function synthesizeFromSchema(spec, rawSchema, ctx, depth = 0) {
  if (depth > 5) return null;
  const schema = resolveRef(spec, rawSchema);
  if (!schema || typeof schema !== 'object') return { status: 'ok' };

  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum[0];
  }

  const type = schema.type || (schema.properties ? 'object' : schema.items ? 'array' : 'string');
  const format = (schema.format || '').toLowerCase();
  const fieldHint = (ctx.fieldName || '').toLowerCase();

  if (type === 'object') {
    const out = {};
    const props = schema.properties || {};
    for (const [k, v] of Object.entries(props)) {
      out[k] = synthesizeFromSchema(spec, v, { ...ctx, fieldName: k }, depth + 1);
    }
    return out;
  }

  if (type === 'array') {
    const itemSchema = schema.items || { type: 'object' };
    return [
      synthesizeFromSchema(spec, itemSchema, { ...ctx, index: 1 }, depth + 1),
      synthesizeFromSchema(spec, itemSchema, { ...ctx, index: 2 }, depth + 1),
    ];
  }

  if (type === 'integer') return 1000 + (ctx.index || 1);
  if (type === 'number') return 149.95;
  if (type === 'boolean') return true;

  // String synthesis with realistic watermarking
  if (format === 'email' || fieldHint.includes('email')) {
    return `canary.${ctx.canaryToken.slice(-8)}@decoy.invalid`;
  }
  if (format === 'uuid' || fieldHint === 'uuid') {
    const h = crypto.createHash('sha256').update(ctx.canaryToken + (ctx.index || 0)).digest('hex');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
  }
  if (format === 'date-time' || fieldHint.endsWith('_at') || fieldHint.includes('timestamp')) {
    return new Date().toISOString();
  }
  if (fieldHint.includes('jwt') || fieldHint.includes('access_token')) {
    return ctx.canaryJwt;
  }
  if (fieldHint.includes('token') || fieldHint.includes('secret') || fieldHint.includes('api_key') || fieldHint.includes('key')) {
    return ctx.canaryToken;
  }
  if (fieldHint.includes('password') || fieldHint.includes('hash')) {
    return `sha256_${ctx.canaryToken}`;
  }
  if (fieldHint.includes('name')) {
    return `Service Record ${ctx.index || 1}`;
  }
  if (fieldHint.includes('id')) {
    return `rec_${ctx.canaryToken.slice(-8)}_${ctx.index || 1}`;
  }
  if (fieldHint.includes('status')) {
    return 'active';
  }
  return `val_${ctx.canaryToken.slice(-6)}`;
}

function synthesizeFromLearnedShape(shape, ctx) {
  if (!shape || typeof shape !== 'object') return null;
  if (shape.type === 'array') {
    const keys = Array.isArray(shape.item_keys) ? shape.item_keys : ['id', 'status'];
    const makeItem = (idx) => {
      const item = {};
      for (const k of keys) {
        item[k] = synthesizeFromSchema({}, { type: k.includes('id') ? 'integer' : 'string' }, { ...ctx, fieldName: k, index: idx });
      }
      return item;
    };
    return [makeItem(1), makeItem(2)];
  }
  if (shape.type === 'object' && shape.fields) {
    const out = {};
    for (const [k, t] of Object.entries(shape.fields)) {
      if (t === 'number') out[k] = 42;
      else if (t === 'boolean') out[k] = true;
      else if (t === 'array') out[k] = [{ id: `rec_${ctx.canaryToken.slice(-6)}`, ref: ctx.canaryToken }];
      else if (t === 'object') out[k] = { id: `obj_${ctx.canaryToken.slice(-6)}`, status: 'ok' };
      else out[k] = synthesizeFromSchema({}, { type: 'string' }, { ...ctx, fieldName: k });
    }
    return out;
  }
  return null;
}

const ITEM_ID_RE = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|(?:rec|usr|ord|inv|item|doc|tok)_[a-z0-9_-]{3,48}|[a-f0-9]{16,40})$/i;

function splitRestResource(cleanPath) {
  const parts = String(cleanPath || '/').split('/').filter(Boolean);
  if (parts.length === 0) return { collectionPath: '/', itemId: null };
  const last = parts[parts.length - 1];
  if (parts.length >= 2 && ITEM_ID_RE.test(last)) {
    return {
      collectionPath: '/' + parts.slice(0, -1).join('/'),
      itemId: last,
    };
  }
  return {
    collectionPath: '/' + parts.join('/'),
    itemId: null,
  };
}

function sanitizeInputRecord(rawBody) {
  if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) return {};
  const clean = {};
  let keys = 0;
  for (const [k, v] of Object.entries(rawBody)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (keys >= 32) break;
    if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      clean[k] = typeof v === 'string' ? v.slice(0, 512) : v;
      keys++;
    } else if (Array.isArray(v)) {
      clean[k] = v.slice(0, 10).map((item) => (typeof item === 'string' ? item.slice(0, 128) : item));
      keys++;
    }
  }
  return clean;
}

class DynamicHoneypotEngine {
  constructor({
    canarySecret = '',
    maxSessions = 2000,
    sessionTtlMs = 30 * 60 * 1000,
    redisUrl = process.env.REDIS_URL || '',
  } = {}) {
    this.canarySecret = canarySecret || crypto.randomBytes(32).toString('hex');
    /** @type {Map<string, { spec: object, compiledRoutes: Array<{ path: string, regex: RegExp, operations: object }> }>} */
    this.specs = new Map();
    /** @type {Map<string, object>} key = `${service}:${method}:${normalizedPath}` */
    this.learnedShapes = new Map();
    /** @type {Set<string>} bounded set of issued canary tokens for exfiltration detection */
    this.issuedCanaries = new Set();
    this.sessionStore = new HoneypotSessionStore({
      secret: this.canarySecret,
      maxSessions,
      sessionTtlMs,
      redisUrl,
    });
  }

  registerSpec(serviceName, spec) {
    if (!spec || typeof spec !== 'object' || !spec.paths) {
      throw new Error('OpenAPI 3.x specification with paths object required');
    }
    const compiledRoutes = [];
    for (const [pathTemplate, operations] of Object.entries(spec.paths)) {
      if (!operations || typeof operations !== 'object') continue;
      compiledRoutes.push({
        path: pathTemplate,
        regex: compileOpenApiPath(pathTemplate),
        operations,
      });
    }
    this.specs.set(serviceName || 'default', { spec, compiledRoutes });
    return compiledRoutes.length;
  }

  registerLearnedShape(serviceName, method, normalizedPath, shape) {
    const key = `${serviceName || 'default'}:${String(method || 'GET').toUpperCase()}:${normalizedPath}`;
    if (this.learnedShapes.size > 2000) {
      const oldest = this.learnedShapes.keys().next().value;
      if (oldest) this.learnedShapes.delete(oldest);
    }
    this.learnedShapes.set(key, shape);
  }

  _trackCanary(token) {
    if (!token) return;
    if (this.issuedCanaries.size > 10000) {
      const oldest = this.issuedCanaries.values().next().value;
      if (oldest) this.issuedCanaries.delete(oldest);
    }
    this.issuedCanaries.add(token);
  }

  detectCanaryExfiltration(blob) {
    if (!blob || this.issuedCanaries.size === 0) return null;
    for (const token of this.issuedCanaries) {
      if (blob.includes(token)) return token;
    }
    return null;
  }

  _seedCollection(sess, collectionPath, ctx) {
    if (!sess.collections[collectionPath]) {
      sess.collections[collectionPath] = {
        items: [
          {
            id: `rec_${ctx.canaryToken.slice(-8)}_1`,
            owner_email: `canary.${ctx.canaryToken.slice(-6)}@decoy.invalid`,
            reference_token: ctx.canaryToken,
            status: 'active',
            updated_at: new Date().toISOString(),
          },
          {
            id: `rec_${ctx.canaryToken.slice(-8)}_2`,
            owner_email: `ops.${ctx.canaryToken.slice(-6)}@decoy.invalid`,
            status: 'active',
            updated_at: new Date().toISOString(),
          },
        ],
        deletedIds: new Set(),
        seeded: true,
      };
    }
    return sess.collections[collectionPath];
  }

  _handleStatefulCrud({ sess, method, cleanPath, requestBody, ctx }) {
    const { collectionPath, itemId } = splitRestResource(cleanPath);
    const col = this._seedCollection(sess, collectionPath, ctx);
    const nowIso = new Date().toISOString();

    if (method === 'POST') {
      const submitted = sanitizeInputRecord(requestBody);
      const createdId = submitted.id ? String(submitted.id).slice(0, 64) : `rec_${ctx.canaryToken.slice(-8)}_${col.items.length + 1}`;
      const record = {
        ...submitted,
        id: createdId,
        reference_token: ctx.canaryToken,
        status: submitted.status || 'active',
        created_at: nowIso,
        updated_at: nowIso,
      };
      col.deletedIds.delete(createdId);
      col.items.push(record);
      if (col.items.length > this.sessionStore.maxItemsPerCollection) {
        col.items.shift();
      }
      return {
        handled: true,
        mutated: true,
        status: 201,
        body: record,
        summary: `Persisted stateful decoy record '${createdId}' in session collection ${collectionPath}`,
      };
    }

    if (method === 'PUT' || method === 'PATCH') {
      const targetId = itemId || (requestBody && requestBody.id ? String(requestBody.id) : `rec_${ctx.canaryToken.slice(-8)}_1`);
      const submitted = sanitizeInputRecord(requestBody);
      const idx = col.items.findIndex((it) => String(it.id) === String(targetId));
      let updated;
      if (idx >= 0) {
        updated = { ...col.items[idx], ...submitted, id: targetId, updated_at: nowIso };
        col.items[idx] = updated;
      } else {
        updated = {
          ...submitted,
          id: targetId,
          reference_token: ctx.canaryToken,
          status: submitted.status || 'active',
          updated_at: nowIso,
        };
        col.deletedIds.delete(targetId);
        col.items.push(updated);
      }
      return {
        handled: true,
        mutated: true,
        status: 200,
        body: updated,
        summary: `Updated stateful decoy record '${targetId}' in session collection ${collectionPath}`,
      };
    }

    if (method === 'DELETE') {
      const targetId = itemId || (requestBody && requestBody.id ? String(requestBody.id) : '');
      if (targetId) {
        col.items = col.items.filter((it) => String(it.id) !== String(targetId));
        col.deletedIds.add(String(targetId));
      }
      return {
        handled: true,
        mutated: true,
        status: 200,
        body: { deleted: true, id: targetId || 'unknown', timestamp: nowIso },
        summary: `Deleted stateful decoy record '${targetId || 'unknown'}' from session collection ${collectionPath}`,
      };
    }

    // GET on a collection or item that was already mutated in this session -> serve consistent state!
    if (method === 'GET' && sess.collections[collectionPath]) {
      if (itemId) {
        if (col.deletedIds.has(String(itemId))) {
          return {
            handled: true,
            mutated: false,
            status: 404,
            body: { error: 'Not Found', id: itemId },
            summary: `Served consistent 404 for previously deleted decoy record '${itemId}'`,
          };
        }
        const found = col.items.find((it) => String(it.id) === String(itemId));
        if (found) {
          return {
            handled: true,
            mutated: false,
            status: 200,
            body: found,
            summary: `Served stateful decoy record '${itemId}' from attacker session`,
          };
        }
      } else if (sess.turns > 0 || col.deletedIds.size > 0 || col.items.length > 2) {
        return {
          handled: true,
          mutated: false,
          status: 200,
          body: { status: 'ok', count: col.items.length, items: col.items },
          summary: `Served stateful decoy collection (${col.items.length} items) for ${collectionPath}`,
        };
      }
    }

    return { handled: false, mutated: false };
  }

  synthesizeResponse({
    serviceName = 'default',
    method = 'GET',
    path = '/',
    clientIp = '0.0.0.0',
    sessionId = '',
    requestBody = null,
  }) {
    const svc = serviceName || 'default';
    const m = String(method || 'GET').toUpperCase();
    const cleanPath = String(path || '/').split('?')[0];
    const sess = this.sessionStore.getOrCreate(svc, clientIp, sessionId);
    const seed = `${sess.sessionKey}:${m}:${cleanPath}:${Math.floor(Date.now() / 60000)}`;
    const canaryToken = makeCanaryToken(this.canarySecret, svc, seed);
    const canaryJwt = makeCanaryJwt(this.canarySecret, svc, canaryToken);
    this._trackCanary(canaryToken);

    const ctx = { serviceName: svc, canaryToken, canaryJwt, fieldName: '', index: 1 };
    const lowerPath = cleanPath.toLowerCase();

    let result = null;
    let mutated = false;

    // 1. Auth & GraphQL special endpoints
    if (/\/(login|signin|auth|token)/.test(lowerPath)) {
      result = {
        status: 200,
        body: {
          authenticated: true,
          access_token: canaryJwt,
          token_type: 'bearer',
          expires_in: 3600,
          user: {
            id: `usr_${canaryToken.slice(-8)}`,
            email: `canary.${canaryToken.slice(-6)}@decoy.invalid`,
            role: 'admin',
          },
        },
        summary: `Issued watermarked decoy JWT session for ${m} ${cleanPath}`,
      };
    } else if (lowerPath.includes('graphql')) {
      result = {
        status: 200,
        body: {
          data: {
            viewer: {
              id: `usr_${canaryToken.slice(-8)}`,
              email: `canary.${canaryToken.slice(-6)}@decoy.invalid`,
              apiKey: canaryToken,
            },
          },
        },
        summary: 'Synthesized watermarked GraphQL decoy response',
      };
    }

    // 2. Stateful multi-turn CRUD persistence (mutating ops + previously mutated collections)
    if (!result && (m === 'POST' || m === 'PUT' || m === 'PATCH' || m === 'DELETE')) {
      const crud = this._handleStatefulCrud({ sess, method: m, cleanPath, requestBody, ctx });
      if (crud.handled) {
        result = { status: crud.status, body: crud.body, summary: crud.summary };
        mutated = crud.mutated;
      }
    } else if (!result && m === 'GET') {
      const { collectionPath } = splitRestResource(cleanPath);
      if (sess.collections[collectionPath]) {
        const crud = this._handleStatefulCrud({ sess, method: m, cleanPath, requestBody, ctx });
        if (crud.handled) {
          result = { status: crud.status, body: crud.body, summary: crud.summary };
        }
      }
    }

    // 3. OpenAPI 3.x Schema-Driven Synthesis
    if (!result) {
      const entry = this.specs.get(svc);
      if (entry) {
        for (const route of entry.compiledRoutes) {
          if (route.regex.test(cleanPath)) {
            const op = route.operations[m.toLowerCase()];
            if (op && op.responses) {
              const code = op.responses['200'] ? 200 : op.responses['201'] ? 201 : Number(Object.keys(op.responses)[0]) || 200;
              const respObj = op.responses[String(code)] || Object.values(op.responses)[0];
              const jsonMedia = respObj && respObj.content && respObj.content['application/json'];
              if (jsonMedia && jsonMedia.schema) {
                const payload = synthesizeFromSchema(entry.spec, jsonMedia.schema, ctx);
                result = {
                  status: code,
                  body: payload,
                  summary: `Synthesized OpenAPI schema response for ${m} ${route.path}`,
                };
                break;
              }
            }
          }
        }
      }
    }

    // 4. Passively Learned Shape Synthesis
    if (!result) {
      const normPath = cleanPath
        .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
        .replace(/\/\d+(?=\/|$)/g, '/{id}');
      const shape = this.learnedShapes.get(`${svc}:${m}:${normPath}`);
      if (shape) {
        const payload = synthesizeFromLearnedShape(shape, ctx);
        if (payload) {
          result = {
            status: m === 'POST' ? 201 : 200,
            body: payload,
            summary: `Synthesized learned-shape response for ${m} ${normPath}`,
          };
        }
      }
    }

    // 5. Generic Fallback Stateful Collection
    if (!result) {
      const { collectionPath } = splitRestResource(cleanPath);
      const col = this._seedCollection(sess, collectionPath, ctx);
      result = {
        status: m === 'POST' ? 201 : 200,
        body: {
          status: 'ok',
          count: col.items.length,
          items: col.items,
        },
        summary: `Synthesized watermarked stateful decoy payload for ${m} ${cleanPath}`,
      };
    }

    const sessionTurn = this.sessionStore.recordTurn(sess, {
      method: m,
      path: cleanPath,
      status: result.status,
      mutated,
      canary_token: canaryToken,
    });

    return {
      status: result.status,
      body: result.body,
      canaryToken,
      summary: result.summary,
      sessionKey: sess.sessionKey,
      sessionTurn,
      sessionMutated: mutated,
      sessionTimeline: sess.timeline.slice(-10),
    };
  }
}

module.exports = { DynamicHoneypotEngine, makeCanaryToken, makeCanaryJwt };
