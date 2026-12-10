'use strict';

/**
 * High-speed local rule cache with multi-pass anti-evasion canonicalization,
 * literal hint pre-screening, and linear-time OWASP v3.0 lexical pre-filter.
 * Tuned for 0% false positives on benign inputs (O'Brien, GraphQL, nested JSON, JWTs, English prose).
 */

const SUSPICIOUS_LEXICAL_RE =
  /(?:'\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)|union\s+(?:all\s+|distinct\s+)?select|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into)|<\s*(?:script|iframe|object|embed|svg|img|math)\b|on(?:error|load|mouseover|focus|click|toggle|begin)\s*=|(?:javascript|vbscript)\s*:|data\s*:\s*text\/html|(?:\.\.\/|\.\.\\){2}|\/etc\/(?:passwd|shadow)|169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)|(?:https?|gopher|file):\/\/(?:\[::1\]|2852039166|2130706433|0xa9fea9fe|0x7f000001|127\.0\.0\.1|localhost)|\$\{\s*jndi:|sqlite_master|information_schema|pg_catalog|(?:sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(|waitfor\s+delay|into\s+(?:outfile|dumpfile)|["']\$(?:where|ne|gt|gte|lt|lte|regex|expr)["']\s*:|\[\$(?:ne|gt|regex)\]=|\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget)|(?:;|\|\||&&|\|)\s*(?:cat|id|whoami|uname|curl|wget|bash|sh)\b|\$\{ifs\}|<!\s*(?:doctype|entity)\b|xi:include|__proto__|constructor\s*(?:\.\s*prototype|\[\s*["']prototype["']\s*\])|["']constructor["']\s*:\s*\{\s*["']prototype["']\s*:|(?:\r\n|\r|\n)\s*(?:set-cookie|location|content-length)\s*:|\{\{\s*(?:config|self|request|lipsum|\d+\s*\*\s*\d+)|__class__\s*\.\s*__(?:mro|subclasses)__|class\.module\.classloader|!!python\/object|rO0ABXNy|php:\/\/(?:filter|input)|(?:^|\/)(?:\.env|\.git\/config|wp-config\.php|actuator\/env))/i;

const SENSITIVE_PATH_RE = /^\/(?:api\/(?:v\d+\/)?)?(?:login|signin|auth|admin|token|register|password)/i;

const HTML_ENTITY_MAP = {
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
  '&apos;': "'",
  '&amp;': '&',
};

/**
 * Lightweight linear-time multi-pass canonicalizer mirrored from Engine `canonicalizer.py`:
 * defeats double/triple URL encoding, HTML entities, \uXXXX / \xXX escapes, null bytes,
 * MySQL versioned comments, and SQL inline comment splitting.
 */
function canonicalizeLight(text) {
  if (!text) return { canonical: '', collapsed: '' };
  let cur = String(text);

  // Up to 3 URL decoding passes
  for (let i = 0; i < 3; i++) {
    if (!cur.includes('%') && !cur.includes('+')) break;
    try {
      const next = decodeURIComponent(cur.replace(/\+/g, ' '));
      if (next === cur) break;
      cur = next;
    } catch {
      // Partial safe hex decode when malformed % sequences exist
      const next = cur.replace(/%([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
      if (next === cur) break;
      cur = next;
    }
  }

  // HTML entities
  if (cur.includes('&')) {
    cur = cur
      .replace(/&(lt|gt|quot|apos|amp|#39);/gi, (m) => HTML_ENTITY_MAP[m.toLowerCase()] || m)
      .replace(/&#x0*([0-9a-fA-F]{1,6});?/gi, (_, h) => {
        const cp = parseInt(h, 16);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      })
      .replace(/&#0*([0-9]{1,7});?/g, (_, d) => {
        const cp = parseInt(d, 10);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      });
  }

  // JS/JSON \uXXXX and \xXX escapes
  if (cur.includes('\\')) {
    cur = cur
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }

  // Null bytes & Log4j case wrappers
  if (cur.includes('\x00')) cur = cur.replace(/\x00/g, '');
  if (cur.includes('${')) {
    cur = cur.replace(/\$\{(?:lower|upper):([a-zA-Z0-9:/.-]{1,8})\}/gi, '$1');
  }

  // SQL inline & MySQL versioned comments
  let spaced = cur;
  let collapsed = cur;
  if (cur.includes('/*') && cur.includes('*/')) {
    const unwrapped = cur.replace(/\/\*!\d*\s*([^*]{1,200}?)\s*\*\//g, ' $1 ');
    spaced = unwrapped.replace(/\/\*[^*]{0,200}\*\//g, ' ');
    collapsed = unwrapped.replace(/\/\*[^*]{0,200}\*\//g, '');
  }

  return {
    canonical: spaced.replace(/[ \t\f\v]+/g, ' ').trim(),
    collapsed: collapsed.replace(/[ \t\f\v]+/g, ' ').trim(),
  };
}

function computeSpecialCharRatio(str) {
  if (!str || str.length === 0) return 0;
  let special = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    const isNormal =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 32 ||
      c === 45 ||
      c === 95 ||
      c === 47 ||
      c === 46 ||
      c === 34 ||
      c === 123 ||
      c === 125 ||
      c === 91 ||
      c === 93 ||
      c === 58 ||
      c === 44;
    if (!isNormal) special++;
  }
  return special / str.length;
}

class RuleCache {
  constructor() {
    /** @type {Map<string, object>} */
    this.rules = new Map();
    /** @type {Map<string, { reason: string, expiresAt: number, honeypotUrl?: string }>} */
    this.trappedClients = new Map();
    /** @type {Map<string, { reason: string, expiresAt: number }>} */
    this.blockedClients = new Map();
    /** @type {Map<string, number>} */
    this.elevatedClients = new Map();
    this.honeypotUrl = null;
    this.ruleMatchHits = 0;
  }

  upsertRule(rule) {
    if (!rule || !rule.id || !rule.pattern) return false;
    if (rule.active === false || (rule.status && rule.status !== 'active')) {
      this.rules.delete(String(rule.id));
      return true;
    }
    try {
      const compiled = new RegExp(rule.pattern, rule.flags || 'i');
      this.rules.set(String(rule.id), {
        id: String(rule.id),
        name: rule.name || `Rule-${rule.id}`,
        pattern: rule.pattern,
        literalHint: String(rule.literal_hint || '').toLowerCase(),
        regex: compiled,
        action: rule.action || 'honeypot',
        source: rule.source || 'builtin',
        severity: rule.severity || 'high',
        createdAt: rule.created_at || Date.now(),
      });
      return true;
    } catch {
      return false;
    }
  }

  removeRule(ruleId) {
    return this.rules.delete(String(ruleId));
  }

  syncRules(ruleList) {
    this.rules.clear();
    if (!Array.isArray(ruleList)) return;
    for (const r of ruleList) this.upsertRule(r);
  }

  trapClient(clientKey, { reason = 'Threat detected', ttlSec = 900, honeypotUrl = null } = {}) {
    if (!clientKey) return;
    this.trappedClients.set(String(clientKey), {
      reason,
      expiresAt: Date.now() + ttlSec * 1000,
      honeypotUrl: honeypotUrl || this.honeypotUrl,
    });
  }

  untrapClient(clientKey) {
    if (clientKey) this.trappedClients.delete(String(clientKey));
  }

  blockClient(clientKey, { reason = 'Blocked by adaptive rule', ttlSec = 900 } = {}) {
    if (!clientKey) return;
    this.blockedClients.set(String(clientKey), {
      reason,
      expiresAt: Date.now() + ttlSec * 1000,
    });
  }

  markElevated(clientKey, ttlSec = 120) {
    if (clientKey) this.elevatedClients.set(String(clientKey), Date.now() + ttlSec * 1000);
  }

  isClientTrapped(clientIp, sessionId) {
    const now = Date.now();
    for (const key of [clientIp, sessionId]) {
      if (!key) continue;
      const entry = this.trappedClients.get(String(key));
      if (entry) {
        if (entry.expiresAt > now) return entry;
        this.trappedClients.delete(String(key));
      }
    }
    return null;
  }

  isClientBlocked(clientIp, sessionId) {
    const now = Date.now();
    for (const key of [clientIp, sessionId]) {
      if (!key) continue;
      const entry = this.blockedClients.get(String(key));
      if (entry) {
        if (entry.expiresAt > now) return entry;
        this.blockedClients.delete(String(key));
      }
    }
    return null;
  }

  isClientElevated(clientIp) {
    if (!clientIp) return false;
    const exp = this.elevatedClients.get(String(clientIp));
    if (!exp) return false;
    if (exp > Date.now()) return true;
    this.elevatedClients.delete(String(clientIp));
    return false;
  }

  matchRules(inspectionText) {
    if (!inspectionText || this.rules.size === 0) return null;
    const { canonical, collapsed } = canonicalizeLight(inspectionText);
    const candidates = [canonical];
    if (collapsed && collapsed !== canonical) candidates.push(collapsed);
    if (inspectionText !== canonical) candidates.push(inspectionText);

    for (const rule of this.rules.values()) {
      for (const text of candidates) {
        if (rule.literalHint && !text.toLowerCase().includes(rule.literalHint)) continue;
        if (rule.regex.test(text)) {
          this.ruleMatchHits++;
          return rule;
        }
      }
    }
    return null;
  }

  needsDeepInspect({ path, queryString, bodyText, userAgent, headersPreview, clientIp }) {
    if (this.isClientElevated(clientIp)) return true;
    if (SENSITIVE_PATH_RE.test(path || '')) return true;

    const rawPath = path || '';
    const extraHdrs = `${userAgent || ''} ${headersPreview || ''}`.trim();
    const combined = `${rawPath} ${queryString || ''} ${bodyText || ''} ${extraHdrs}`.trim();
    if (!combined) return false;

    // Fast path for clean path-only requests with no query, body, or suspicious headers
    if (!queryString && !bodyText && !extraHdrs) {
      if (SUSPICIOUS_LEXICAL_RE.test(rawPath) || rawPath.includes('%')) {
        const { canonical } = canonicalizeLight(rawPath);
        if (SUSPICIOUS_LEXICAL_RE.test(canonical)) return true;
      }
      return false;
    }

    const { canonical, collapsed } = canonicalizeLight(combined);
    if (
      SUSPICIOUS_LEXICAL_RE.test(canonical) ||
      (collapsed !== canonical && SUSPICIOUS_LEXICAL_RE.test(collapsed)) ||
      SUSPICIOUS_LEXICAL_RE.test(combined)
    ) {
      return true;
    }
    const payloadOnly = `${queryString || ''} ${bodyText || ''}`.trim();
    if (payloadOnly.length > 32 && computeSpecialCharRatio(payloadOnly) > 0.35) {
      return true;
    }
    return false;
  }

  syncPolicy(policy) {
    if (!policy) return;
    if (policy.honeypot_url) this.honeypotUrl = policy.honeypot_url;
    if (Array.isArray(policy.rules)) this.syncRules(policy.rules);
    if (Array.isArray(policy.trapped_clients)) {
      this.trappedClients.clear();
      for (const tc of policy.trapped_clients) {
        if (tc.active !== false) {
          this.trapClient(tc.client_ip, {
            reason: tc.reason || 'Trapped by Engine',
            ttlSec: tc.ttl_sec || 900,
            honeypotUrl: tc.honeypot_url || this.honeypotUrl,
          });
        }
      }
    }
  }

  getStats() {
    return {
      activeRules: this.rules.size,
      trappedClients: this.trappedClients.size,
      blockedClients: this.blockedClients.size,
      ruleMatchHits: this.ruleMatchHits,
    };
  }
}

module.exports = { RuleCache, SUSPICIOUS_LEXICAL_RE, computeSpecialCharRatio, canonicalizeLight };
