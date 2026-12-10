'use strict';

/**
 * Safe HTTP response cache for AegisOS Node SDK:
 *  - Never caches requests with Authorization, Cookie, or Proxy-Authorization (unless explicitly opted in)
 *  - Respects request & response Cache-Control (no-store, no-cache, private, max-age, s-maxage)
 *  - Never caches Set-Cookie responses or Vary: * responses
 *  - Incorporates Vary header values into cache keys
 *  - Enforces both maxEntryBytes and total maxMemoryBytes with byte-accurate LRU eviction
 */

const NEVER_CACHE_PREFIXES = ['/health', '/healthz', '/readyz', '/metrics', '/_aegis'];

function parseCacheControl(headerVal) {
  const out = { noStore: false, noCache: false, isPrivate: false, maxAge: null, sMaxAge: null };
  if (!headerVal) return out;
  const parts = String(headerVal).toLowerCase().split(',');
  for (const raw of parts) {
    const token = raw.trim();
    if (token === 'no-store') out.noStore = true;
    else if (token === 'no-cache') out.noCache = true;
    else if (token === 'private') out.isPrivate = true;
    else if (token.startsWith('max-age=')) {
      const n = Number(token.slice(8));
      if (Number.isFinite(n) && n >= 0) out.maxAge = n;
    } else if (token.startsWith('s-maxage=')) {
      const n = Number(token.slice(9));
      if (Number.isFinite(n) && n >= 0) out.sMaxAge = n;
    }
  }
  return out;
}

class ResponseCache {
  constructor({
    maxEntries = 1000,
    maxEntryBytes = 256 * 1024,
    maxMemoryBytes = 32 * 1024 * 1024,
    defaultEmergencyTtlMs = 15000,
    publicCacheRoutes = [],
  } = {}) {
    this.maxEntries = maxEntries;
    this.maxEntryBytes = maxEntryBytes;
    this.maxMemoryBytes = maxMemoryBytes;
    this.defaultEmergencyTtlMs = defaultEmergencyTtlMs;
    this.publicCacheRoutes = new Set(publicCacheRoutes || []);
    this.emergencyMode = false;
    this.emergencyTtlMs = defaultEmergencyTtlMs;
    /** @type {Map<string, number>} route prefix -> ttlMs */
    this.cachedRoutes = new Map();
    /** @type {Map<string, { status: number, headers: object, body: Buffer, sizeBytes: number, varyHeaders: string[], expiresAt: number }>} */
    this.store = new Map();
    /** @type {Map<string, string[]>} baseKey -> vary header names */
    this.varyIndex = new Map();
    this.currentMemoryBytes = 0;
    this.hits = 0;
    this.misses = 0;
  }

  setEmergencyMode(enabled, ttlSec = 15) {
    this.emergencyMode = Boolean(enabled);
    if (ttlSec && ttlSec > 0) this.emergencyTtlMs = ttlSec * 1000;
    if (!this.emergencyMode && this.cachedRoutes.size === 0) {
      this.clear();
    }
  }

  setRouteCaching(routePrefix, ttlSec = 30, enabled = true) {
    if (!routePrefix) return;
    if (!enabled) this.cachedRoutes.delete(routePrefix);
    else this.cachedRoutes.set(routePrefix, (ttlSec || 30) * 1000);
  }

  applyPolicy(cachePolicy) {
    if (!cachePolicy) return;
    if (typeof cachePolicy.emergency_enabled === 'boolean') {
      this.setEmergencyMode(cachePolicy.emergency_enabled, cachePolicy.emergency_ttl_sec || 15);
    }
    if (cachePolicy.cached_routes && typeof cachePolicy.cached_routes === 'object') {
      this.cachedRoutes.clear();
      for (const [route, ttlSec] of Object.entries(cachePolicy.cached_routes)) {
        if (ttlSec > 0) this.cachedRoutes.set(route, ttlSec * 1000);
      }
    }
  }

  clear() {
    this.store.clear();
    this.varyIndex.clear();
    this.currentMemoryBytes = 0;
  }

  isRequestCacheable(method, path, reqHeaders = {}) {
    if (method !== 'GET' && method !== 'HEAD') return false;
    for (const prefix of NEVER_CACHE_PREFIXES) {
      if (path.startsWith(prefix)) return false;
    }
    const reqCc = parseCacheControl(reqHeaders['cache-control']);
    if (reqCc.noStore || reqCc.noCache || reqCc.maxAge === 0) return false;

    const isExplicitPublic = Array.from(this.publicCacheRoutes).some(
      (p) => path === p || path.startsWith(p + '/')
    );
    if (!isExplicitPublic) {
      if (reqHeaders.authorization || reqHeaders.cookie || reqHeaders['proxy-authorization']) {
        return false;
      }
    }
    return true;
  }

  getTtlForRequest(method, path, reqHeaders = {}) {
    if (!this.isRequestCacheable(method, path, reqHeaders)) return 0;
    for (const [prefix, ttlMs] of this.cachedRoutes.entries()) {
      if (path === prefix || path.startsWith(prefix + '/') || path.startsWith(prefix + '?')) {
        return ttlMs;
      }
    }
    if (this.emergencyMode) {
      return this.emergencyTtlMs;
    }
    return 0;
  }

  _buildVaryKey(baseKey, reqHeaders, varyHeaders) {
    if (!varyHeaders || varyHeaders.length === 0) return baseKey;
    const suffix = varyHeaders
      .map((h) => `${h}=${String(reqHeaders[h] || '').toLowerCase()}`)
      .join('|');
    return `${baseKey}::vary:${suffix}`;
  }

  get(method, originalUrl, reqHeaders = {}) {
    const baseKey = `${method}:${originalUrl}`;
    const varyHeaders = this.varyIndex.get(baseKey) || [];
    const key = this._buildVaryKey(baseKey, reqHeaders, varyHeaders);
    const entry = this.store.get(key);
    if (!entry) {
      this.misses++;
      return null;
    }
    if (entry.expiresAt <= Date.now()) {
      this._deleteKey(key);
      this.misses++;
      return null;
    }
    // Refresh LRU position
    this.store.delete(key);
    this.store.set(key, entry);
    this.hits++;
    return entry;
  }

  set(method, originalUrl, { status, headers = {}, body, ttlMs, reqHeaders = {} }) {
    if (!ttlMs || ttlMs <= 0) return false;
    if (status < 200 || status >= 300) return false;

    // Normalize response header keys
    const normHeaders = {};
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined) normHeaders[k.toLowerCase()] = v;
    }

    // Never cache responses with Set-Cookie, private/no-store/no-cache, or Vary: *
    if (normHeaders['set-cookie']) return false;
    const resCc = parseCacheControl(normHeaders['cache-control']);
    if (resCc.noStore || resCc.noCache || resCc.isPrivate) return false;
    if (resCc.maxAge === 0 || resCc.sMaxAge === 0) return false;

    const varyRaw = String(normHeaders.vary || '').trim();
    if (varyRaw === '*') return false;
    const varyHeaders = varyRaw
      ? varyRaw
          .split(',')
          .map((h) => h.trim().toLowerCase())
          .filter(Boolean)
          .sort()
      : [];

    // Honor origin max-age / s-maxage if stricter than policy TTL
    let effectiveTtlMs = ttlMs;
    if (resCc.sMaxAge !== null) effectiveTtlMs = Math.min(effectiveTtlMs, resCc.sMaxAge * 1000);
    else if (resCc.maxAge !== null) effectiveTtlMs = Math.min(effectiveTtlMs, resCc.maxAge * 1000);
    if (effectiveTtlMs <= 0) return false;

    const buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : String(body || ''));
    if (buf.length > this.maxEntryBytes || buf.length > this.maxMemoryBytes) return false;

    const baseKey = `${method}:${originalUrl}`;
    if (varyHeaders.length > 0) {
      this.varyIndex.set(baseKey, varyHeaders);
    }
    const key = this._buildVaryKey(baseKey, reqHeaders, varyHeaders);
    if (this.store.has(key)) {
      this._deleteKey(key);
    }

    // Evict LRU entries until both memory budget and entry count fit
    while (
      this.store.size > 0 &&
      (this.store.size >= this.maxEntries || this.currentMemoryBytes + buf.length > this.maxMemoryBytes)
    ) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey === undefined) break;
      this._deleteKey(oldestKey);
    }

    this.store.set(key, {
      status,
      headers: normHeaders,
      body: buf,
      sizeBytes: buf.length,
      varyHeaders,
      expiresAt: Date.now() + effectiveTtlMs,
    });
    this.currentMemoryBytes += buf.length;
    return true;
  }

  _deleteKey(key) {
    const existing = this.store.get(key);
    if (existing) {
      this.currentMemoryBytes = Math.max(0, this.currentMemoryBytes - existing.sizeBytes);
      this.store.delete(key);
    }
  }

  getStats() {
    return {
      emergencyMode: this.emergencyMode,
      cachedRoutes: Array.from(this.cachedRoutes.keys()),
      entries: this.store.size,
      memoryBytes: this.currentMemoryBytes,
      maxMemoryBytes: this.maxMemoryBytes,
      hits: this.hits,
      misses: this.misses,
    };
  }
}

module.exports = { ResponseCache, parseCacheControl };
