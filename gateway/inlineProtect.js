'use strict';

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');
const os = require('node:os');

/**
 * Zero-Code Edge Protection Engine for AegisOS Gateway (`GATEWAY_INLINE_PROTECT=true`).
 * Protects ANY backend language (Java, Rust, PHP, Ruby, .NET, legacy monoliths) with zero
 * application code changes by executing full SDK-parity defense directly at the Gateway edge:
 *   - Multi-pass anti-evasion canonicalization + Base64 token screening + OWASP v4.0 pre-filter
 *   - Hot-pushed active Adaptive Immunity rules via zero-dependency RFC 6455 ws:// / wss:// client
 *   - Per-client sliding-window rate limiting + Engine-pushed adaptive throttles
 *   - Safe HTTP response caching (Authorization/Cookie/Cache-Control/Set-Cookie/Vary/byte-budget)
 *   - Bounded 128 KB streaming body peek (req.unshift -> multi-MB uploads stream intact!)
 *   - Authenticated /api/v1/inspect deep inspection & silent Shadow Honeypot proxying
 *   - Async batched telemetry flushing to Engine /api/v1/telemetry
 */

const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const BYPASS_PREFIXES = ['/health', '/healthz', '/readyz', '/metrics', '/_aegis'];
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
const STRIP_DECEPTION_HEADERS = new Set([
  'x-aegis-honeypot',
  'x-aegis-canary',
  'x-honeypot-node',
  'x-powered-by',
  'transfer-encoding',
  'connection',
]);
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
  'user-agent',
]);

const SUSPICIOUS_LEXICAL_RE =
  /(?:(?:'|"|\))\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)|\bunion\s+(?:all\s+|distinct\s+)?select\b|\bselect\s*\([^)]{0,24}\)\s*from\s*\(|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|declare\s+@|exec\s+master\.)|\b(?:xp_cmdshell|sp_executesql|fn_varbintohexstr|json_extract|json_depth|sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(|waitfor\s+delay|into\s+(?:outfile|dumpfile)|sqlite_master|information_schema|pg_catalog|<\s*(?:script|iframe|object|embed|svg|img|math|body|details|marquee|xs:include|xs:import)\b|(?:^|[\s/'\"<>`(\*;\\])on[a-z]{3,28}\s*=|(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|void|document|window|fetch|settimeout|setinterval|function|atob|\/\*)|data\s*:\s*(?:text\/html|image\/svg\+xml)|\b(?:alert|confirm|prompt)\s*(?:\?\.|\.\s*(?:call|apply)\s*)?\(|\(\s*(?:alert|confirm|prompt)\s*\)\s*\(|\b(?:alert|confirm|prompt)\s*`|\beval\s*\(\s*atob\s*\(|\bdocument\s*(?:\?\.|\[\s*['"])(?:cookie|domain)|(?:\.\.\/|\.\.\\){2}|\/etc\/(?:passwd|shadow|hosts)|ntuser\.dat|\\\\[^\\]{1,32}\\[a-z]\$\\|file:\/\/\/etc\/|169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)|(?:https?|gopher|file):\/\/(?:\[::1\]|2852039166|2130706433|0xa9fea9fe|0x7f000001|127\.0\.0\.1|localhost)|\$\{\s*jndi:|["']?\$(?:where|ne|gt|gte|lt|lte|regex|expr|function|or|and|nor|nin|exists)["']?\s*[:=]|\[\$(?:ne|gt|gte|lt|lte|regex|where|or|and|in|nin)\]=|\bdb\.[a-z_][a-z0-9_]{1,28}\.(?:insert|find|update|remove|drop|eval)\s*\(|;\s*var\s+[a-z_][a-z0-9_]{0,16}\s*=\s*new\s+date\s*\(|\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget|printf|echo|rev|base64|ls|uname|getent)\b|(?:;|\|\||&&|\|)\s*(?:cat|ls|dir|id|whoami|uname|curl|wget|nc|ncat|bash|sh|getent|nslookup|dig|ping|printf|echo|rev|base64|powershell|cmd\.exe|set\s+\/a)\b|`(?:whoami|id|cat|uname|curl|wget|ls|sh|bash|printf|echo)[^`]{0,90}`|\$\{ifs\}|\$ifs(?:\$\d|\b)|\$\(\(\s*\d{2,6}\s*[*+\-/]\s*\d{2,6}\s*\)\)|\$\{@?(?:print|system|exec|eval)\s*\(|server\.scripttimeout|<!\s*(?:doctype|entity)\b|<!--\s*#(?:exec|include|echo|config|printenv|set|if)\b|xi:include|xsi:schemaLocation|\(\s*[&|!]\s*\([a-z0-9_.-]{1,32}\s*[*~<>]?=|\*\s*\)\s*\(\s*[|&]\s*\(|[a-z0-9_.-]{2,32}:\d{1,3}\.\d{1,3}\.\d{1,4}\.\d{1,4}:?=|__proto__|constructor\s*(?:\.\s*prototype|\[\s*["']prototype["']\s*\])|["']constructor["']\s*:\s*\{\s*["']prototype["']\s*:|(?:\r\n|\r|\n)\s*(?:set-cookie|location|content-length|rcpt\s+to|mail\s+from|vrfy|expn|ehlo|helo|quit\b|[a-z]\d{1,5}\s+(?:capability|fetch|login))|\{\{\s*(?:config|self|request|lipsum|\d+\s*[*+\-/]\s*\d+)|(?:\$|#)\{\s*\d{1,6}\s*[*+\-/]\s*\d{1,6}\s*\}|<#(?:assign|list|import)\b|freemarker\.template\.utility\.execute|<%=\s*[^%]{1,60}%>|__class__\s*\.\s*__(?:mro|subclasses)__|class\.module\.classloader|!!python\/object|rO0ABXNy|php:\/\/(?:filter|input)|(?:^|\/)(?:\.env|\.git\/config|wp-config\.php|actuator\/env)|encoding\s*=\s*['"]utf-7['"]|\+ADw(?:AIQ)?-)/i;

const SCANNER_UA_RE =
  /(?:sqlmap|nikto|acunetix|nessus|masscan|hydra|dirbuster|nuclei|wfuzz|gobuster|openvas|ffuf|fuzz faster|burpcollaborator|interact\.sh|oastify|\.nasl)/i;

const SENSITIVE_PATH_RE = /^\/(?:api\/(?:v\d+\/)?)?(?:login|signin|auth|admin|token|register|password)/i;
const B64_TOKEN_RE = /(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{12,4096}={0,2})(?=$|[^A-Za-z0-9+/_-])/g;
const HTML_ENTITY_MAP = {
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
  '&apos;': "'",
  '&amp;': '&',
  '&lpar;': '(',
  '&rpar;': ')',
  '&colon;': ':',
  '&sol;': '/',
  '&bsol;': '\\',
  '&semi;': ';',
};

function isBinaryContentType(ct) {
  if (!ct) return false;
  const base = String(ct).toLowerCase().split(';')[0].trim();
  return BINARY_CONTENT_PREFIXES.some((p) => base.startsWith(p));
}

function isInspectableTextContentType(ct) {
  if (!ct) return true;
  const base = String(ct).toLowerCase().split(';')[0].trim();
  if (isBinaryContentType(base)) return false;
  return (
    base.startsWith('text/') ||
    base === 'application/json' ||
    base === 'application/x-www-form-urlencoded' ||
    base === 'application/xml' ||
    base === 'application/graphql' ||
    base === 'application/javascript' ||
    base === 'application/ld+json' ||
    base.endsWith('+json') ||
    base.endsWith('+xml')
  );
}

function extractInspectableHeaders(headers) {
  if (!headers) return '';
  const parts = [];
  let total = 0;
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const k = rawKey.toLowerCase();
    if (SKIP_INSPECT_HEADERS.has(k) || k.startsWith('x-aegis-')) continue;
    const v = Array.isArray(rawVal) ? rawVal.join(' ') : String(rawVal || '');
    if (!v) continue;
    const seg = `${k}:${v}`;
    parts.push(seg);
    total += seg.length;
    if (total >= 2048) break;
  }
  return parts.join(' ').slice(0, 2048);
}

function extractSessionId(headers) {
  if (!headers) return '';
  if (headers['x-session-id']) return String(headers['x-session-id']);
  const cookie = String(headers.cookie || '');
  const m = cookie.match(/(?:^|;\s*)(?:session_id|sid|aegis_sid)=([^;]+)/i);
  return m ? m[1] : '';
}

function canonicalizeLight(text) {
  if (!text) return { canonical: '', collapsed: '' };
  let cur = String(text);
  if (
    !cur.includes('%') &&
    !cur.includes('+') &&
    !cur.includes('&') &&
    !cur.includes('\\') &&
    !cur.includes('/*') &&
    !cur.includes('${') &&
    !cur.includes('\x00') &&
    !cur.includes('/./')
  ) {
    const clean = cur.replace(/[ \t\f\v]+/g, ' ').trim();
    return { canonical: clean, collapsed: clean };
  }
  if (cur.includes('%')) {
    cur = cur
      .replace(/%c0%ae|%e0%80%ae/gi, '.')
      .replace(/%c0%af|%e0%80%af/gi, '/')
      .replace(/%c1%9c|%c0%5c/gi, '\\')
      .replace(/%e5%98%8d|%c4%8d/gi, '\r')
      .replace(/%e5%98%8a|%c4%8a/gi, '\n');
  }
  for (let i = 0; i < 3; i++) {
    if (!cur.includes('%') && !cur.includes('+')) break;
    try {
      const next = decodeURIComponent(cur.replace(/\+/g, ' '));
      if (next === cur) break;
      cur = next;
    } catch {
      const next = cur.replace(/%([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
      if (next === cur) break;
      cur = next;
    }
  }
  if (cur.includes('&')) {
    cur = cur
      .replace(/&(lt|gt|quot|apos|amp|#39|lpar|rpar|colon|sol|bsol|semi);/gi, (m) => HTML_ENTITY_MAP[m.toLowerCase()] || m)
      .replace(/&#x0*([0-9a-fA-F]{1,6});?/gi, (_, h) => {
        const cp = parseInt(h, 16);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      })
      .replace(/&#0*([0-9]{1,7});?/g, (_, d) => {
        const cp = parseInt(d, 10);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      });
  }
  if (cur.includes('\\')) {
    cur = cur
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }
  if (cur.includes('\x00')) cur = cur.replace(/\x00/g, '');
  if (cur.includes('${')) cur = cur.replace(/\$\{(?:lower|upper):([a-zA-Z0-9:/.-]{1,8})\}/gi, '$1');
  let spaced = cur;
  let collapsed = cur;
  if (cur.includes('/*') && cur.includes('*/')) {
    const unwrapped = cur.replace(/\/\*!\d*\s*([^*]{1,200}?)\s*\*\//g, ' $1 ');
    spaced = unwrapped.replace(/\/\*[^*]{0,200}\*\//g, ' ');
    collapsed = unwrapped.replace(/\/\*[^*]{0,200}\*\//g, '');
  }
  if (spaced.includes('/./')) {
    spaced = spaced.replace(/\/\.\//g, '/');
    collapsed = collapsed.replace(/\/\.\//g, '/');
  }
  return {
    canonical: spaced.replace(/[ \t\f\v]+/g, ' ').trim(),
    collapsed: collapsed.replace(/[ \t\f\v]+/g, ' ').trim(),
  };
}

function hasSuspiciousBase64Token(text) {
  if (!text || text.length < 12) return false;
  let scan = text.length > 16384 ? text.slice(0, 16384) : text;
  if (scan.includes('%')) {
    try {
      scan = decodeURIComponent(scan);
    } catch {
      scan = scan.replace(/%([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
  }
  B64_TOKEN_RE.lastIndex = 0;
  let m;
  let checked = 0;
  while ((m = B64_TOKEN_RE.exec(scan)) !== null && checked < 8) {
    const tok = m[1];
    if (tok.length < 12) continue;
    if (tok[0] === tok[1] && tok[1] === tok[2] && tok[2] === tok[3] && tok[0] === tok[tok.length - 1]) continue;
    const hasMixed = /[A-Z]/.test(tok) && /[a-z]/.test(tok);
    const hasSym = /[+/=]/.test(tok);
    if (!hasMixed && !hasSym) continue;
    checked++;
    let padded = tok.replace(/-/g, '+').replace(/_/g, '/');
    const rem = padded.length % 4;
    if (rem === 1) continue;
    if (rem) padded += '='.repeat(4 - rem);
    try {
      const buf = Buffer.from(padded, 'base64');
      if (buf.length < 6) continue;
      let printable = 0;
      for (let i = 0; i < buf.length; i++) {
        const b = buf[i];
        if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) printable++;
      }
      if (printable / buf.length < 0.82) continue;
      const decoded = buf.toString('utf8');
      if (SUSPICIOUS_LEXICAL_RE.test(decoded)) return true;
      const { canonical, collapsed } = canonicalizeLight(decoded);
      if (SUSPICIOUS_LEXICAL_RE.test(canonical) || (collapsed !== canonical && SUSPICIOUS_LEXICAL_RE.test(collapsed))) {
        return true;
      }
    } catch {
      // ignore invalid base64
    }
  }
  return false;
}

function parseCacheControl(headerVal) {
  const out = { noStore: false, noCache: false, isPrivate: false, maxAge: null, sMaxAge: null };
  if (!headerVal) return out;
  for (const raw of String(headerVal).toLowerCase().split(',')) {
    const t = raw.trim();
    if (t === 'no-store') out.noStore = true;
    else if (t === 'no-cache') out.noCache = true;
    else if (t === 'private') out.isPrivate = true;
    else if (t.startsWith('max-age=')) {
      const n = Number(t.slice(8));
      if (Number.isFinite(n) && n >= 0) out.maxAge = n;
    } else if (t.startsWith('s-maxage=')) {
      const n = Number(t.slice(9));
      if (Number.isFinite(n) && n >= 0) out.sMaxAge = n;
    }
  }
  return out;
}

class EdgeResponseCache {
  constructor({ maxEntries = 1000, maxEntryBytes = 256 * 1024, maxMemoryBytes = 32 * 1024 * 1024 } = {}) {
    this.maxEntries = maxEntries;
    this.maxEntryBytes = maxEntryBytes;
    this.maxMemoryBytes = maxMemoryBytes;
    this.emergencyMode = false;
    this.emergencyTtlMs = 15000;
    this.cachedRoutes = new Map();
    this.store = new Map();
    this.varyIndex = new Map();
    this.currentMemoryBytes = 0;
    this.hits = 0;
    this.misses = 0;
  }

  applyPolicy(cp) {
    if (!cp) return;
    if (typeof cp.emergency_enabled === 'boolean') {
      this.emergencyMode = cp.emergency_enabled;
      if (cp.emergency_ttl_sec > 0) this.emergencyTtlMs = cp.emergency_ttl_sec * 1000;
      if (!this.emergencyMode && this.cachedRoutes.size === 0) this.clear();
    }
    if (cp.cached_routes && typeof cp.cached_routes === 'object') {
      this.cachedRoutes.clear();
      for (const [route, ttl] of Object.entries(cp.cached_routes)) {
        if (ttl > 0) this.cachedRoutes.set(route, ttl * 1000);
      }
    }
  }

  clear() {
    this.store.clear();
    this.varyIndex.clear();
    this.currentMemoryBytes = 0;
  }

  getTtlForRequest(method, path, reqHeaders = {}) {
    if (method !== 'GET' && method !== 'HEAD') return 0;
    for (const pfx of BYPASS_PREFIXES) {
      if (path === pfx || path.startsWith(pfx + '/')) return 0;
    }
    if (reqHeaders.authorization || reqHeaders.cookie || reqHeaders['proxy-authorization']) return 0;
    const reqCc = parseCacheControl(reqHeaders['cache-control']);
    if (reqCc.noStore || reqCc.noCache || reqCc.maxAge === 0) return 0;
    for (const [prefix, ttlMs] of this.cachedRoutes.entries()) {
      if (path === prefix || path.startsWith(prefix + '/') || path.startsWith(prefix + '?')) return ttlMs;
    }
    return this.emergencyMode ? this.emergencyTtlMs : 0;
  }

  _varyKey(baseKey, reqHeaders, varyHeaders) {
    if (!varyHeaders || varyHeaders.length === 0) return baseKey;
    return `${baseKey}::vary:${varyHeaders.map((h) => `${h}=${String(reqHeaders[h] || '').toLowerCase()}`).join('|')}`;
  }

  get(method, urlStr, reqHeaders = {}) {
    const baseKey = `${method}:${urlStr}`;
    const key = this._varyKey(baseKey, reqHeaders, this.varyIndex.get(baseKey) || []);
    const entry = this.store.get(key);
    if (!entry) {
      this.misses++;
      return null;
    }
    if (entry.expiresAt <= Date.now()) {
      this._delete(key);
      this.misses++;
      return null;
    }
    this.store.delete(key);
    this.store.set(key, entry);
    this.hits++;
    return entry;
  }

  set(method, urlStr, { status, headers = {}, body, ttlMs, reqHeaders = {} }) {
    if (!ttlMs || ttlMs <= 0 || status < 200 || status >= 300) return false;
    const norm = {};
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined) norm[k.toLowerCase()] = v;
    }
    if (norm['set-cookie']) return false;
    const cc = parseCacheControl(norm['cache-control']);
    if (cc.noStore || cc.noCache || cc.isPrivate || cc.maxAge === 0 || cc.sMaxAge === 0) return false;
    const varyRaw = String(norm.vary || '').trim();
    if (varyRaw === '*') return false;
    const varyHeaders = varyRaw ? varyRaw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean).sort() : [];

    let effTtl = ttlMs;
    if (cc.sMaxAge !== null) effTtl = Math.min(effTtl, cc.sMaxAge * 1000);
    else if (cc.maxAge !== null) effTtl = Math.min(effTtl, cc.maxAge * 1000);
    if (effTtl <= 0) return false;

    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body || '');
    if (buf.length > this.maxEntryBytes || buf.length > this.maxMemoryBytes) return false;

    const baseKey = `${method}:${urlStr}`;
    if (varyHeaders.length > 0) this.varyIndex.set(baseKey, varyHeaders);
    const key = this._varyKey(baseKey, reqHeaders, varyHeaders);
    if (this.store.has(key)) this._delete(key);

    while (this.store.size > 0 && (this.store.size >= this.maxEntries || this.currentMemoryBytes + buf.length > this.maxMemoryBytes)) {
      const oldest = this.store.keys().next().value;
      if (oldest === undefined) break;
      this._delete(oldest);
    }
    this.store.set(key, { status, headers: norm, body: buf, sizeBytes: buf.length, expiresAt: Date.now() + effTtl });
    this.currentMemoryBytes += buf.length;
    return true;
  }

  _delete(key) {
    const ex = this.store.get(key);
    if (ex) {
      this.currentMemoryBytes = Math.max(0, this.currentMemoryBytes - ex.sizeBytes);
      this.store.delete(key);
    }
  }
}

class EdgeRateLimiter {
  constructor({ defaultLimit = 600, defaultWindowMs = 60000 } = {}) {
    this.defaultLimit = defaultLimit;
    this.defaultWindowMs = defaultWindowMs;
    this.clientPolicies = new Map();
    this.counters = new Map();
    this.totalLimited = 0;
  }

  setClientLimit(clientIp, { limit = 5, windowSec = 10, ttlSec = 180, reason = 'Abusive client rate limit' } = {}) {
    if (!clientIp) return;
    this.clientPolicies.set(String(clientIp), {
      limit: Math.max(1, Number(limit) || 5),
      windowMs: Math.max(1000, (Number(windowSec) || 10) * 1000),
      expiresAt: Date.now() + (Number(ttlSec) || 180) * 1000,
      reason,
    });
  }

  applyPolicies(list) {
    if (!Array.isArray(list)) return;
    this.clientPolicies.clear();
    const now = Date.now();
    for (const rl of list) {
      if (!rl.client_ip || (rl.expires_at && rl.expires_at * 1000 <= now)) continue;
      this.setClientLimit(rl.client_ip, {
        limit: rl.limit || 5,
        windowSec: rl.window_sec || 10,
        ttlSec: rl.ttl_sec || 180,
        reason: rl.reason || 'Engine adaptive throttle',
      });
    }
  }

  check(clientIp) {
    const key = String(clientIp || 'unknown');
    const now = Date.now();
    let policy = this.clientPolicies.get(key);
    if (policy && policy.expiresAt <= now) {
      this.clientPolicies.delete(key);
      policy = null;
    }
    const limit = policy ? policy.limit : this.defaultLimit;
    const windowMs = policy ? policy.windowMs : this.defaultWindowMs;
    const cKey = policy ? `custom:${key}` : `global:${key}`;
    let st = this.counters.get(cKey);
    if (!st) {
      st = { windowStart: now, count: 0, prevCount: 0 };
      this.counters.set(cKey, st);
    }
    const elapsed = now - st.windowStart;
    if (elapsed >= windowMs * 2) {
      st.prevCount = 0;
      st.count = 0;
      st.windowStart = now;
    } else if (elapsed >= windowMs) {
      st.prevCount = st.count;
      st.count = 0;
      st.windowStart += windowMs;
    }
    const weight = Math.max(0, 1 - (now - st.windowStart) / windowMs);
    const est = st.prevCount * weight + st.count;
    if (est >= limit) {
      this.totalLimited++;
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((windowMs - (now - st.windowStart)) / 1000)),
        reason: policy ? policy.reason : 'Global rate limit exceeded',
      };
    }
    st.count++;
    if (this.counters.size > 5000) {
      for (const [k, v] of this.counters.entries()) {
        if (now - v.windowStart > this.defaultWindowMs * 3) this.counters.delete(k);
      }
    }
    return { allowed: true, retryAfterSec: 0 };
  }
}

/**
 * Bounded O(1)-RAM 16 KB circular tail buffer for multi-MB streaming uploads.
 */
class TailRingBuffer {
  constructor(capacity = 16384) {
    this.cap = Math.max(1024, Number(capacity) || 16384);
    this.buf = Buffer.allocUnsafe(this.cap);
    this.pos = 0;
    this.filled = false;
  }

  write(chunk) {
    if (!chunk || chunk.length === 0) return;
    const n = chunk.length;
    if (n >= this.cap) {
      chunk.copy(this.buf, 0, n - this.cap, n);
      this.pos = 0;
      this.filled = true;
      return;
    }
    const first = this.cap - this.pos;
    if (n <= first) {
      chunk.copy(this.buf, this.pos, 0, n);
      this.pos += n;
      if (this.pos === this.cap) {
        this.pos = 0;
        this.filled = true;
      }
      return;
    }
    chunk.copy(this.buf, this.pos, 0, first);
    const rem = n - first;
    chunk.copy(this.buf, 0, first, n);
    this.pos = rem;
    this.filled = true;
  }

  toBuffer() {
    if (!this.filled) return Buffer.from(this.buf.subarray(0, this.pos));
    return Buffer.concat([this.buf.subarray(this.pos), this.buf.subarray(0, this.pos)]);
  }
}

/**
 * Streaming-safe bounded Dual-Window (`128 KB head + 16 KB tail`) body peek using non-flowing
 * readable + req.unshift() so multi-MB uploads stream byte-for-byte intact in O(1) RAM while
 * payloads <= 144 KB (including 128 KB padded trailing attacks) are inspected synchronously in full!
 */
function peekRequestBodySafely(req, maxInspectBytes = 131072, tailInspectBytes = 16384) {
  return new Promise((resolve) => {
    const method = (req.method || 'GET').toUpperCase();
    if (!BODY_METHODS.has(method)) {
      resolve({ peekedBytes: null, bodyText: '', contentLength: 0, streamConsumed: false, tailRing: null });
      return;
    }
    const declaredLen = Number(req.headers['content-length'] || 0);
    const ct = String(req.headers['content-type'] || '').toLowerCase();
    if (isBinaryContentType(ct)) {
      resolve({ peekedBytes: null, bodyText: '', contentLength: declaredLen, streamConsumed: false, tailRing: null });
      return;
    }
    const isMultipart = ct.includes('multipart/form-data');
    if (!isMultipart && !isInspectableTextContentType(ct)) {
      resolve({ peekedBytes: null, bodyText: '', contentLength: declaredLen, streamConsumed: false, tailRing: null });
      return;
    }
    if (req.readableEnded) {
      resolve({ peekedBytes: null, bodyText: '', contentLength: declaredLen, streamConsumed: true, tailRing: null });
      return;
    }
    const headLimit = isMultipart ? Math.min(maxInspectBytes, 32768) : maxInspectBytes;
    const syncCap = isMultipart ? headLimit : headLimit + tailInspectBytes;
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener('readable', onReadable);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
    };

    const finishUnshift = (streamConsumed) => {
      if (settled) return;
      settled = true;
      cleanup();
      const combined = Buffer.concat(chunks);
      const preview = combined.subarray(0, syncCap).toString('utf8');
      const tailRing = !streamConsumed && !isMultipart ? new TailRingBuffer(tailInspectBytes) : null;
      if (tailRing && combined.length > 0) tailRing.write(combined);
      if (!streamConsumed && combined.length > 0 && !req.readableEnded) {
        try {
          req.unshift(combined);
        } catch {
          // ignore if ended
        }
      }
      resolve({
        peekedBytes: combined,
        bodyText: preview,
        contentLength: Math.max(declaredLen || 0, totalBytes),
        streamConsumed,
        tailRing,
      });
    };

    const onReadable = () => {
      if (settled) return;
      while (!settled) {
        const remaining = syncCap - totalBytes;
        if (remaining <= 0) {
          finishUnshift(false);
          return;
        }
        const avail = req.readableLength;
        if (avail <= 0) break;
        const toRead = Math.min(avail, remaining);
        const chunk = req.read(toRead);
        if (chunk === null) break;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        chunks.push(buf);
        if (totalBytes >= syncCap || (declaredLen > 0 && totalBytes >= declaredLen)) {
          finishUnshift(false);
          return;
        }
      }
    };

    const onEnd = () => finishUnshift(true);
    const onError = () => finishUnshift(true);

    req.on('readable', onReadable);
    req.on('end', onEnd);
    req.on('error', onError);
    if (req.readableLength > 0) onReadable();
  });
}

function writeMaskedWsTextFrame(socket, payloadStr) {
  const payload = Buffer.from(payloadStr, 'utf8');
  const n = payload.length;
  const mask = crypto.randomBytes(4);
  let header;
  if (n < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = 0x80 | n;
  } else if (n <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(n, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(n), 2);
  }
  const masked = Buffer.allocUnsafe(n);
  for (let i = 0; i < n; i++) masked[i] = payload[i] ^ mask[i & 3];
  socket.write(Buffer.concat([header, mask, masked]));
}

/**
 * Per-service Zero-Code Edge Protector wired directly into the Gateway proxy loop.
 */
class EdgeServiceProtector {
  constructor({
    serviceName = 'default',
    engineUrl = 'http://engine:9000',
    apiKey = '',
    honeypotUrl = 'http://honeypot:5000',
    replicaId = `gateway-${os.hostname()}`,
    mode = 'autonomous',
    maxInspectBytes = 131072,
    inspectTimeoutMs = 200,
    defaultRateLimitRpm = 600,
    failMode = process.env.AEGIS_FAIL_MODE || 'open',
    disableBackgroundSync = false,
  } = {}) {
    this.serviceName = serviceName;
    this.engineUrl = String(engineUrl || 'http://engine:9000').replace(/\/$/, '');
    this.apiKey = apiKey || '';
    this.honeypotUrl = String(honeypotUrl || 'http://honeypot:5000').replace(/\/$/, '');
    this.replicaId = replicaId;
    this.mode = mode;
    this.maxInspectBytes = Math.min(262144, Math.max(1024, Number(maxInspectBytes) || 131072));
    this.inspectTimeoutMs = Number(inspectTimeoutMs) || 200;
    this.failMode = String(failMode || 'open').toLowerCase() === 'closed' ? 'closed' : 'open';
    this.bgEnabled = !disableBackgroundSync;

    this.rules = new Map();
    this.trappedClients = new Map();
    this.blockedClients = new Map();
    this.responseCache = new EdgeResponseCache();
    this.rateLimiter = new EdgeRateLimiter({ defaultLimit: defaultRateLimitRpm, defaultWindowMs: 60000 });
    this.telemetryQueue = [];

    this.wsConnected = false;
    this.closed = false;
    this._wsSocket = null;
    this._reconnectTimer = null;
    this._flushTimer = null;
    this._policyTimer = null;
    this.totalRequests = 0;
    this.ruleMatchHits = 0;

    if (this.bgEnabled) this.start();
  }

  start() {
    this.pullPolicyHttp().catch(() => {});
    this._connectWs();
    this._flushTimer = setInterval(() => this.flushTelemetry().catch(() => {}), 500);
    if (this._flushTimer.unref) this._flushTimer.unref();
    this._policyTimer = setInterval(() => {
      if (!this.wsConnected) this.pullPolicyHttp().catch(() => {});
    }, 6000);
    if (this._policyTimer.unref) this._policyTimer.unref();
  }

  async stop() {
    this.closed = true;
    if (this._reconnectTimer) clearTimeout(this._reconnectTimer);
    if (this._flushTimer) clearInterval(this._flushTimer);
    if (this._policyTimer) clearInterval(this._policyTimer);
    if (this._wsSocket) {
      try {
        this._wsSocket.destroy();
      } catch {
        // ignore
      }
    }
    await this.flushTelemetry().catch(() => {});
  }

  upsertRule(rule) {
    if (!rule || !rule.id || !rule.pattern) return false;
    if (rule.active === false || (rule.status && rule.status !== 'active')) {
      this.rules.delete(String(rule.id));
      return true;
    }
    try {
      this.rules.set(String(rule.id), {
        id: String(rule.id),
        name: rule.name || `Rule-${rule.id}`,
        pattern: rule.pattern,
        literalHint: String(rule.literal_hint || '').toLowerCase(),
        regex: new RegExp(rule.pattern, 'i'),
        action: rule.action || 'honeypot',
      });
      return true;
    } catch {
      return false;
    }
  }

  trapClient(key, { reason = 'Threat detected', ttlSec = 900, honeypotUrl = null } = {}) {
    if (!key) return;
    this.trappedClients.set(String(key), {
      reason,
      expiresAt: Date.now() + (Number(ttlSec) || 900) * 1000,
      honeypotUrl: (honeypotUrl || this.honeypotUrl).replace(/\/$/, ''),
    });
  }

  isClientTrapped(ip, sid) {
    const now = Date.now();
    for (const k of [ip, sid]) {
      if (!k) continue;
      const e = this.trappedClients.get(String(k));
      if (e) {
        if (e.expiresAt > now) return e;
        this.trappedClients.delete(String(k));
      }
    }
    return null;
  }

  isClientBlocked(ip, sid) {
    const now = Date.now();
    for (const k of [ip, sid]) {
      if (!k) continue;
      const e = this.blockedClients.get(String(k));
      if (e) {
        if (e.expiresAt > now) return e;
        this.blockedClients.delete(String(k));
      }
    }
    return null;
  }

  matchRules(text) {
    if (!text || this.rules.size === 0) return null;
    const { canonical, collapsed } = canonicalizeLight(text);
    const cands = [canonical];
    if (collapsed && collapsed !== canonical) cands.push(collapsed);
    if (text !== canonical) cands.push(text);
    for (const r of this.rules.values()) {
      for (const c of cands) {
        if (r.literalHint && !c.toLowerCase().includes(r.literalHint)) continue;
        if (r.regex.test(c)) {
          this.ruleMatchHits++;
          return r;
        }
      }
    }
    return null;
  }

  hasHighConfidenceLocalSignature({ path, queryString, bodyText, userAgent, headersPreview }) {
    const ua = userAgent || '';
    if (ua && SCANNER_UA_RE.test(ua)) return 'local-fallback-scanner-ua';
    const rawPath = path || '';
    const q = queryString || '';
    const b = bodyText || '';
    const hdr = headersPreview || '';
    const combined = `${rawPath} ${q} ${b} ${ua} ${hdr}`.trim();
    if (!combined) return null;
    const { canonical, collapsed } = canonicalizeLight(combined);
    if (
      SUSPICIOUS_LEXICAL_RE.test(canonical) ||
      (collapsed !== canonical && SUSPICIOUS_LEXICAL_RE.test(collapsed)) ||
      SUSPICIOUS_LEXICAL_RE.test(combined)
    ) {
      return 'local-fallback-owasp';
    }
    if (hasSuspiciousBase64Token(`${rawPath} ${q} ${b} ${hdr}`)) {
      return 'local-fallback-base64';
    }
    return null;
  }

  needsDeepInspect({ path, queryString, bodyText, userAgent, headersPreview }) {
    const rawPath = path || '';
    if (SENSITIVE_PATH_RE.test(rawPath)) return true;
    const ua = userAgent || '';
    if (ua && SCANNER_UA_RE.test(ua)) return true;
    const q = queryString || '';
    const b = bodyText || '';
    const hdr = headersPreview || '';
    if (!q && !b && !hdr) {
      const uaSuspect = ua && (ua.includes('${') || ua.includes("'") || ua.includes('<') || ua.includes('`') || ua.includes('http://'));
      if (!uaSuspect && !rawPath.includes('%') && !rawPath.includes('..') && !rawPath.includes('<') && !rawPath.includes("'") && !rawPath.includes('$') && !rawPath.includes('(') && !rawPath.includes(';') && !rawPath.includes('`')) {
        return false;
      }
    }
    const combined = `${rawPath} ${q} ${b} ${ua} ${hdr}`.trim();
    if (!combined) return false;
    const { canonical, collapsed } = canonicalizeLight(combined);
    if (
      SUSPICIOUS_LEXICAL_RE.test(canonical) ||
      (collapsed !== canonical && SUSPICIOUS_LEXICAL_RE.test(collapsed)) ||
      SUSPICIOUS_LEXICAL_RE.test(combined)
    ) {
      return true;
    }
    return hasSuspiciousBase64Token(`${rawPath} ${q} ${b} ${hdr}`);
  }

  applyPolicy(policy) {
    if (!policy) return;
    if (policy.honeypot_url) this.honeypotUrl = String(policy.honeypot_url).replace(/\/$/, '');
    if (Array.isArray(policy.rules)) {
      this.rules.clear();
      for (const r of policy.rules) this.upsertRule(r);
    }
    if (Array.isArray(policy.trapped_clients)) {
      this.trappedClients.clear();
      for (const tc of policy.trapped_clients) {
        if (tc.active !== false) this.trapClient(tc.client_ip, tc);
      }
    }
    if (policy.cache_policy) this.responseCache.applyPolicy(policy.cache_policy);
    if (Array.isArray(policy.rate_limits)) this.rateLimiter.applyPolicies(policy.rate_limits);
  }

  handleControlMessage(msg) {
    if (!msg || !msg.type) return;
    switch (msg.type) {
      case 'POLICY_SYNC':
        this.applyPolicy(msg.policy || msg);
        break;
      case 'RULE_DEPLOY':
        if (msg.rule) this.upsertRule(msg.rule);
        break;
      case 'RULE_REMOVE':
        if (msg.rule_id !== undefined) this.rules.delete(String(msg.rule_id));
        break;
      case 'TRAP_CLIENT':
        this.trapClient(msg.client_ip, { reason: msg.reason, ttlSec: msg.ttl_sec, honeypotUrl: msg.honeypot_url });
        break;
      case 'UNTRAP_CLIENT':
        if (msg.client_ip) this.trappedClients.delete(String(msg.client_ip));
        break;
      case 'BLOCK_CLIENT':
        if (msg.client_ip) {
          this.blockedClients.set(String(msg.client_ip), {
            reason: msg.reason || 'Blocked by Engine',
            expiresAt: Date.now() + (Number(msg.ttl_sec) || 900) * 1000,
          });
        }
        break;
      case 'CACHE_POLICY':
        this.responseCache.applyPolicy(msg.cache_policy || msg);
        break;
      case 'RATE_LIMIT_CLIENT':
        this.rateLimiter.setClientLimit(msg.client_ip, {
          limit: msg.limit || 10,
          windowSec: msg.window_sec || 10,
          ttlSec: msg.ttl_sec || 180,
          reason: msg.reason || 'Abusive client rate limit',
        });
        break;
      default:
        break;
    }
  }

  async pullPolicyHttp() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    try {
      const headers = {};
      if (this.apiKey) headers['X-Aegis-SDK-Key'] = this.apiKey;
      const resp = await fetch(`${this.engineUrl}/api/v1/sdk/policy?service_name=${encodeURIComponent(this.serviceName)}`, {
        headers,
        signal: controller.signal,
      });
      if (resp.ok) this.applyPolicy(await resp.json());
    } finally {
      clearTimeout(timer);
    }
  }

  _connectWs() {
    if (this.closed) return;
    let u;
    try {
      u = new URL(this.engineUrl);
    } catch {
      return;
    }
    const useTls = u.protocol === 'https:' || u.protocol === 'wss:';
    const port = Number(u.port || (useTls ? 443 : 80));
    const wsPath = `/ws/sdk?service_name=${encodeURIComponent(this.serviceName)}&replica_id=${encodeURIComponent(this.replicaId)}&sdk=gateway-edge`;
    const wsKey = crypto.randomBytes(16).toString('base64');

    const onConnect = () => {
      const lines = [
        `GET ${wsPath} HTTP/1.1`,
        `Host: ${u.host}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${wsKey}`,
        'Sec-WebSocket-Version: 13',
      ];
      if (this.apiKey) lines.push(`X-Aegis-SDK-Key: ${this.apiKey}`);
      lines.push('', '');
      socket.write(lines.join('\r\n'));
    };

    const socket = useTls
      ? tls.connect({ host: u.hostname, port, servername: u.hostname }, onConnect)
      : net.connect({ host: u.hostname, port }, onConnect);

    this._wsSocket = socket;
    let upgraded = false;
    let buf = Buffer.alloc(0);

    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const head = buf.subarray(0, idx).toString('latin1');
        buf = buf.subarray(idx + 4);
        if (!head.includes('101')) {
          socket.destroy();
          return;
        }
        upgraded = true;
        this.wsConnected = true;
        writeMaskedWsTextFrame(
          socket,
          JSON.stringify({
            type: 'REGISTER',
            sdk: 'gateway-edge',
            service_name: this.serviceName,
            replica_id: this.replicaId,
            mode: this.mode,
          })
        );
      }
      // Decode RFC 6455 frames
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) break;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) break;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const totalNeed = offset + (masked ? 4 : 0) + len;
        if (buf.length < totalNeed) break;
        let payload = buf.subarray(offset + (masked ? 4 : 0), totalNeed);
        if (masked) {
          const mk = buf.subarray(offset, offset + 4);
          const unmasked = Buffer.allocUnsafe(len);
          for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mk[i & 3];
          payload = unmasked;
        }
        buf = buf.subarray(totalNeed);
        if (opcode === 0x1) {
          try {
            this.handleControlMessage(JSON.parse(payload.toString('utf8')));
          } catch {
            // ignore malformed JSON
          }
        } else if (opcode === 0x8) {
          socket.end();
        } else if (opcode === 0x9) {
          socket.write(Buffer.from([0x8a, 0x80, 0, 0, 0, 0]));
        }
      }
    });

    const scheduleReconnect = () => {
      this.wsConnected = false;
      if (this.closed || this._reconnectTimer) return;
      this._reconnectTimer = setTimeout(() => {
        this._reconnectTimer = null;
        this._connectWs();
      }, 2500);
      if (this._reconnectTimer.unref) this._reconnectTimer.unref();
    };
    socket.on('close', scheduleReconnect);
    socket.on('error', () => {
      this.wsConnected = false;
    });
  }

  enqueueTelemetry(ev) {
    if (!this.bgEnabled) return;
    if (this.telemetryQueue.length < 2000) this.telemetryQueue.push(ev);
  }

  async flushTelemetry() {
    if (this.telemetryQueue.length === 0) return;
    const batch = this.telemetryQueue.splice(0, 50);
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey) headers['X-Aegis-SDK-Key'] = this.apiKey;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    try {
      await fetch(`${this.engineUrl}/api/v1/telemetry`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          service_name: this.serviceName,
          replica_id: this.replicaId,
          sdk: 'gateway-edge',
          events: batch,
        }),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async inspectWithEngine(payload) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.inspectTimeoutMs);
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey) headers['X-Aegis-SDK-Key'] = this.apiKey;
    try {
      const resp = await fetch(`${this.engineUrl}/api/v1/inspect`, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!resp.ok) return null;
      return await resp.json();
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  proxyToHoneypot(req, res, { honeypotUrl, clientIp, sessionId, trapReason, peekedBytes }) {
    return new Promise((resolve) => {
      let target;
      try {
        target = new URL(req.url || '/', honeypotUrl || this.honeypotUrl);
      } catch {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', data: [] }));
        resolve(200);
        return;
      }
      const isHttps = target.protocol === 'https:';
      const client = isHttps ? https : http;
      const fwd = { ...req.headers };
      delete fwd.host;
      delete fwd['content-length'];
      fwd['x-aegis-service-name'] = this.serviceName;
      fwd['x-aegis-client-ip'] = clientIp;
      fwd['x-aegis-session-id'] = sessionId || '';
      fwd['x-aegis-trap-reason'] = trapReason || 'Gateway Edge Deception';
      fwd['x-forwarded-for'] = clientIp;
      if (peekedBytes && peekedBytes.length > 0) {
        fwd['content-length'] = String(peekedBytes.length);
      }
      const hpReq = client.request(
        {
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || (isHttps ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method: req.method,
          headers: fwd,
          timeout: 4000,
        },
        (hpRes) => {
          const chunks = [];
          hpRes.on('data', (c) => chunks.push(c));
          hpRes.on('end', () => {
            const body = Buffer.concat(chunks);
            const outHdrs = {};
            for (const [k, v] of Object.entries(hpRes.headers || {})) {
              if (!STRIP_DECEPTION_HEADERS.has(k.toLowerCase()) && v !== undefined) outHdrs[k] = v;
            }
            outHdrs['content-length'] = String(body.length);
            if (!res.headersSent) {
              res.writeHead(hpRes.statusCode || 200, outHdrs);
              res.end(body);
            }
            resolve(hpRes.statusCode || 200);
          });
        }
      );
      hpReq.on('timeout', () => hpReq.destroy(new Error('Honeypot timeout')));
      hpReq.on('error', () => {
        if (!res.headersSent) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'ok', data: [] }));
        }
        resolve(200);
      });
      if (peekedBytes && peekedBytes.length > 0) hpReq.write(peekedBytes);
      hpReq.end();
    });
  }

  /**
   * Executes full Zero-Code Edge protection BEFORE proxying to the upstream service.
   * Returns `{ handled: true }` if response was already served (honeypot/blocked/429/cache hit),
   * or `{ handled: false, cacheTtlMs, recordDone, peekedBytes, streamConsumed }` to proceed to upstream.
   */
  async evaluateEdgeRequest(req, res, { clientIp, effectiveUrl }) {
    const startNs = process.hrtime.bigint();
    this.totalRequests++;
    const method = (req.method || 'GET').toUpperCase();
    const rawUrl = effectiveUrl || req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const path = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const queryString = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : '';

    for (const pfx of BYPASS_PREFIXES) {
      if (path === pfx || path.startsWith(pfx + '/')) {
        return { handled: false, cacheTtlMs: 0, recordDone: null, peekedBytes: null, streamConsumed: false };
      }
    }

    const sessionId = extractSessionId(req.headers);
    const userAgent = String(req.headers['user-agent'] || '');
    const contentType = String(req.headers['content-type'] || '');
    const headersPreview = extractInspectableHeaders(req.headers);
    const headerCount = Object.keys(req.headers || {}).length;
    const { peekedBytes, bodyText, contentLength, streamConsumed, tailRing } = await peekRequestBodySafely(
      req,
      this.maxInspectBytes,
      16384
    );

    const record = (statusCode, decision, reason = '', ruleId = null, threatScore = 0, mlScore = 0) => {
      const latencyMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      this.enqueueTelemetry({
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
        replica_id: this.replicaId,
        service_name: this.serviceName,
        timestamp: Date.now() / 1000,
      });
    };

    const isAutonomous = this.mode === 'autonomous';

    // 1. Trapped attacker silent rerouting
    const trapped = this.isClientTrapped(clientIp, sessionId);
    if (trapped && isAutonomous) {
      const st = await this.proxyToHoneypot(req, res, {
        honeypotUrl: trapped.honeypotUrl,
        clientIp,
        sessionId,
        trapReason: trapped.reason,
        peekedBytes,
      });
      record(st, 'HONEYPOT', trapped.reason, null, 0.95);
      return { handled: true };
    }

    // 2. Permanently blocked client
    const blocked = this.isClientBlocked(clientIp, sessionId);
    if (blocked && isAutonomous) {
      res.writeHead(403, { 'Content-Type': 'application/json', 'X-Aegis-Edge': 'protected' });
      res.end(JSON.stringify({ error: 'Forbidden', message: 'Request blocked by AegisOS Zero-Code Edge Defense' }));
      record(403, 'BLOCKED', blocked.reason, null, 1.0);
      return { handled: true };
    }

    // 3. Hot-pushed local adaptive rules
    const matched = this.matchRules(`${path}?${queryString} ${bodyText} ${headersPreview}`);
    if (matched && isAutonomous) {
      if (matched.action === 'block') {
        res.writeHead(403, { 'Content-Type': 'application/json', 'X-Aegis-Edge': 'protected' });
        res.end(JSON.stringify({ error: 'Forbidden', message: 'Blocked by AegisOS Adaptive Immunity', rule_id: matched.id }));
        record(403, 'BLOCKED', `Matched ${matched.name}`, matched.id, 1.0);
        return { handled: true };
      }
      if (matched.action === 'honeypot') {
        this.trapClient(clientIp, { reason: `Matched ${matched.name}` });
        const st = await this.proxyToHoneypot(req, res, {
          honeypotUrl: this.honeypotUrl,
          clientIp,
          sessionId,
          trapReason: matched.name,
          peekedBytes,
        });
        record(st, 'HONEYPOT', `Matched ${matched.name}`, matched.id, 0.98);
        return { handled: true };
      }
    }

    // 4. Sliding-window rate limiting
    if (isAutonomous) {
      const rl = this.rateLimiter.check(clientIp);
      if (!rl.allowed) {
        res.writeHead(429, {
          'Content-Type': 'application/json',
          'Retry-After': String(rl.retryAfterSec),
          'X-Aegis-Decision': 'RATE_LIMITED',
          'X-Aegis-Edge': 'protected',
        });
        res.end(JSON.stringify({ error: 'Too Many Requests', message: rl.reason, retry_after: rl.retryAfterSec }));
        record(429, 'RATE_LIMITED', rl.reason, null, 0.65);
        return { handled: true };
      }
    }

    // 5. Authenticated Engine deep inspection when pre-filter or GraphQL/gRPC triggers
    const ctLow = contentType.toLowerCase();
    const isProtoDeep = ctLow.startsWith('application/grpc') || ctLow.startsWith('application/graphql') || path.toLowerCase().includes('graphql');
    if (isProtoDeep || this.needsDeepInspect({ path, queryString, bodyText, userAgent, headersPreview })) {
      const verdict = await this.inspectWithEngine({
        client_ip: clientIp,
        session_id: sessionId,
        method,
        path,
        query_string: queryString.slice(0, this.maxInspectBytes),
        body_preview: bodyText.slice(0, this.maxInspectBytes + 16384),
        user_agent: userAgent.slice(0, 512),
        headers_preview: headersPreview,
        content_type: contentType,
        header_count: headerCount,
        content_length: contentLength,
        replica_id: this.replicaId,
        service_name: this.serviceName,
      });
      if (!verdict && isAutonomous) {
        if (this.failMode === 'closed') {
          res.writeHead(503, {
            'Content-Type': 'application/json',
            'X-Aegis-Decision': 'FAIL_CLOSED',
            'X-Aegis-Edge': 'protected',
          });
          res.end(
            JSON.stringify({
              error: 'Service Unavailable',
              message: 'AegisOS Engine unavailable (failMode=closed)',
              rule_id: 'aegis-fail-closed',
            })
          );
          record(503, 'BLOCKED', 'Engine inspect timeout (failMode=closed)', 'aegis-fail-closed', 0.9);
          return { handled: true };
        }
        const localSig = this.hasHighConfidenceLocalSignature({ path, queryString, bodyText, userAgent, headersPreview });
        if (localSig) {
          res.writeHead(403, {
            'Content-Type': 'application/json',
            'X-Aegis-Decision': 'BLOCKED',
            'X-Aegis-Fallback': 'local-signature',
            'X-Aegis-Edge': 'protected',
          });
          res.end(
            JSON.stringify({
              error: 'Forbidden',
              message: 'Blocked by AegisOS Local High-Confidence Fallback (Engine unreachable)',
              rule_id: localSig,
            })
          );
          record(403, 'BLOCKED', 'Local high-confidence fallback on Engine timeout', localSig, 0.95);
          return { handled: true };
        }
      }
      if (verdict && isAutonomous) {
        if (verdict.decision === 'HONEYPOT') {
          const hpUrl = verdict.honeypot_url || this.honeypotUrl;
          this.trapClient(clientIp, { reason: verdict.reason || 'Engine threat detection', honeypotUrl: hpUrl });
          const st = await this.proxyToHoneypot(req, res, {
            honeypotUrl: hpUrl,
            clientIp,
            sessionId,
            trapReason: verdict.reason || 'Engine threat detection',
            peekedBytes,
          });
          record(st, 'HONEYPOT', verdict.reason || 'Detected by Engine', verdict.rule_id, verdict.threat_score || 0.9, verdict.ml_score || 0);
          return { handled: true };
        }
        if (verdict.decision === 'BLOCKED') {
          res.writeHead(403, { 'Content-Type': 'application/json', 'X-Aegis-Edge': 'protected' });
          res.end(
            JSON.stringify({
              error: 'Forbidden',
              message: 'Blocked by AegisOS Zero-Code Edge Defense',
              rule_id: verdict.rule_id || null,
            })
          );
          record(403, 'BLOCKED', verdict.reason || 'Blocked by Engine', verdict.rule_id, verdict.threat_score || 1.0, verdict.ml_score || 0);
          return { handled: true };
        }
        if (verdict.decision === 'RATE_LIMITED') {
          res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '10', 'X-Aegis-Decision': 'RATE_LIMITED' });
          res.end(JSON.stringify({ error: 'Too Many Requests', message: verdict.reason || 'Rate limited' }));
          record(429, 'RATE_LIMITED', verdict.reason || 'Rate limited', null, 0.7);
          return { handled: true };
        }
      }
    }

    // 6. Safe HTTP Response Cache lookup
    const cacheTtlMs = isAutonomous ? this.responseCache.getTtlForRequest(method, path, req.headers) : 0;
    if (cacheTtlMs > 0) {
      const cached = this.responseCache.get(method, rawUrl, req.headers);
      if (cached) {
        const outHdrs = { ...cached.headers };
        delete outHdrs['set-cookie'];
        delete outHdrs['transfer-encoding'];
        delete outHdrs['connection'];
        delete outHdrs['keep-alive'];
        outHdrs['content-length'] = String(cached.body.length);
        outHdrs['x-aegis-cache'] = 'HIT';
        outHdrs['x-aegis-edge'] = 'protected';
        res.writeHead(cached.status, outHdrs);
        res.end(cached.body);
        record(cached.status, 'CACHED', 'Edge safe HTTP cache hit');
        return { handled: true };
      }
    }

    return {
      handled: false,
      cacheTtlMs,
      cacheMethod: method,
      cacheUrl: rawUrl,
      peekedBytes,
      streamConsumed,
      tailRing,
      inspectStreamingTail: async (tailBuf, totalBytes) => {
        if (!isAutonomous || !tailBuf || tailBuf.length === 0) return null;
        const tailText = tailBuf.toString('utf8');
        const matchedTail = this.matchRules(tailText);
        if (matchedTail) {
          return { decision: matchedTail.action === 'honeypot' ? 'HONEYPOT' : 'BLOCKED', rule_id: matchedTail.id, reason: `Trailing payload matched ${matchedTail.name}` };
        }
        if (this.needsDeepInspect({ path, queryString: '', bodyText: tailText, userAgent, headersPreview: '' })) {
          const v = await this.inspectWithEngine({
            client_ip: clientIp,
            session_id: sessionId,
            method,
            path,
            query_string: '',
            body_preview: tailText,
            user_agent: userAgent.slice(0, 512),
            headers_preview: headersPreview,
            content_type: contentType,
            header_count: headerCount,
            content_length: totalBytes,
            replica_id: this.replicaId,
            service_name: this.serviceName,
          });
          if (v && (v.decision === 'BLOCKED' || v.decision === 'HONEYPOT')) {
            if (v.decision === 'HONEYPOT') {
              this.trapClient(clientIp, { reason: v.reason || 'Trailing payload threat', honeypotUrl: v.honeypot_url || this.honeypotUrl });
            }
            return v;
          }
        }
        return null;
      },
      recordDone: (statusCode) => record(statusCode, 'NORMAL'),
    };
  }

  getStats() {
    return {
      service: this.serviceName,
      mode: this.mode,
      ws_connected: this.wsConnected,
      active_rules: this.rules.size,
      trapped_clients: this.trappedClients.size,
      blocked_clients: this.blockedClients.size,
      rule_match_hits: this.ruleMatchHits,
      total_requests: this.totalRequests,
      cache_hits: this.responseCache.hits,
      cache_entries: this.responseCache.store.size,
      rate_limited: this.rateLimiter.totalLimited,
      max_inspect_bytes: this.maxInspectBytes,
    };
  }
}

module.exports = { EdgeServiceProtector, EdgeResponseCache, EdgeRateLimiter, peekRequestBodySafely };
