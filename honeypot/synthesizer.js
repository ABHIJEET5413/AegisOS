'use strict';

const crypto = require('node:crypto');

/**
 * Dynamic, application-agnostic OpenAPI 3.x & learned-shape response synthesizer.
 * Generates schema-valid, watermarked canary JSON responses for ANY API route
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

  // String synthesis with intelligent realistic watermarking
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

class DynamicHoneypotEngine {
  constructor({ canarySecret = '' } = {}) {
    this.canarySecret = canarySecret || crypto.randomBytes(32).toString('hex');
    /** @type {Map<string, { spec: object, compiledRoutes: Array<{ path: string, regex: RegExp, operations: object }> }>} */
    this.specs = new Map();
    /** @type {Map<string, object>} key = `${service}:${method}:${normalizedPath}` */
    this.learnedShapes = new Map();
    /** @type {Set<string>} bounded set of issued canary tokens for exfiltration detection */
    this.issuedCanaries = new Set();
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

  synthesizeResponse({ serviceName = 'default', method = 'GET', path = '/', clientIp = '0.0.0.0' }) {
    const svc = serviceName || 'default';
    const m = String(method || 'GET').toUpperCase();
    const cleanPath = String(path || '/').split('?')[0];
    const seed = `${clientIp}:${m}:${cleanPath}:${Math.floor(Date.now() / 60000)}`;
    const canaryToken = makeCanaryToken(this.canarySecret, svc, seed);
    const canaryJwt = makeCanaryJwt(this.canarySecret, svc, canaryToken);
    this._trackCanary(canaryToken);

    const ctx = { serviceName: svc, canaryToken, canaryJwt, fieldName: '', index: 1 };

    // 1. OpenAPI 3.x Schema-Driven Synthesis (highest fidelity!)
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
              return {
                status: code,
                body: payload,
                canaryToken,
                summary: `Synthesized OpenAPI schema response for ${m} ${route.path}`,
              };
            }
          }
        }
      }
    }

    // 2. Passively Learned Shape Synthesis
    const normPath = cleanPath
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
      .replace(/\/\d+(?=\/|$)/g, '/{id}');
    const shape = this.learnedShapes.get(`${svc}:${m}:${normPath}`);
    if (shape) {
      const payload = synthesizeFromLearnedShape(shape, ctx);
      if (payload) {
        return {
          status: m === 'POST' ? 201 : 200,
          body: payload,
          canaryToken,
          summary: `Synthesized learned-shape response for ${m} ${normPath}`,
        };
      }
    }

    // 3. Intelligent Generic Fallback Synthesizer (auth, graphql, admin, config, REST)
    const lowerPath = cleanPath.toLowerCase();
    if (/\/(login|signin|auth|token)/.test(lowerPath)) {
      return {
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
        canaryToken,
        summary: `Issued watermarked decoy JWT session for ${m} ${cleanPath}`,
      };
    }

    if (lowerPath.includes('graphql')) {
      return {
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
        canaryToken,
        summary: 'Synthesized watermarked GraphQL decoy response',
      };
    }

    return {
      status: m === 'POST' ? 201 : 200,
      body: {
        status: 'ok',
        count: 2,
        items: [
          {
            id: `rec_${canaryToken.slice(-8)}_1`,
            owner_email: `canary.${canaryToken.slice(-6)}@decoy.invalid`,
            reference_token: canaryToken,
            updated_at: new Date().toISOString(),
          },
          {
            id: `rec_${canaryToken.slice(-8)}_2`,
            owner_email: `ops.${canaryToken.slice(-6)}@decoy.invalid`,
            status: 'active',
            updated_at: new Date().toISOString(),
          },
        ],
      },
      canaryToken,
      summary: `Synthesized watermarked generic decoy payload for ${m} ${cleanPath}`,
    };
  }
}

module.exports = { DynamicHoneypotEngine, makeCanaryToken, makeCanaryJwt };
