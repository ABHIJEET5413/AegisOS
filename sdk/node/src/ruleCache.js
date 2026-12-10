'use strict';

/**
 * High-speed local rule cache with literal hint pre-screening and linear-time lexical pre-filter.
 * Carefully tuned to avoid false positives on benign inputs (e.g. O'Brien, GraphQL, nested JSON, JWTs).
 */

const SUSPICIOUS_LEXICAL_RE =
  /(?:'\s*(?:or|and)\s+'?\d|union\s+(?:all\s+)?select|;\s*(?:drop|truncate|alter|delete\s+from)|<\s*script|onerror\s*=|onload\s*=|javascript:|(?:\.\.\/|\.\.\\|%2e%2e){2}|\/etc\/(?:passwd|shadow)|169\.254\.169\.254|\$\{\s*jndi:|sqlite_master|information_schema|sleep\s*\(\s*\d|benchmark\s*\(|waitfor\s+delay|["']\$(?:where|ne|gt|regex)["']\s*:|\$\(\s*(?:whoami|id|cat|sh|bash))/i;

const SENSITIVE_PATH_RE = /^\/(?:api\/(?:v\d+\/)?)?(?:login|signin|auth|admin|token|register|password)/i;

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
    const lower = inspectionText.toLowerCase();
    for (const rule of this.rules.values()) {
      if (rule.literalHint && !lower.includes(rule.literalHint)) continue;
      if (rule.regex.test(inspectionText)) {
        this.ruleMatchHits++;
        return rule;
      }
    }
    return null;
  }

  needsDeepInspect({ path, queryString, bodyText, clientIp }) {
    if (this.isClientElevated(clientIp)) return true;
    if (SENSITIVE_PATH_RE.test(path || '')) return true;

    const combined = `${queryString || ''} ${bodyText || ''}`.trim();
    if (!combined) return false;

    let decoded = combined;
    try {
      decoded = decodeURIComponent(combined.replace(/\+/g, ' '));
    } catch {
      return true;
    }

    if (SUSPICIOUS_LEXICAL_RE.test(decoded) || SUSPICIOUS_LEXICAL_RE.test(combined)) {
      return true;
    }
    if (decoded.length > 32 && computeSpecialCharRatio(decoded) > 0.35) {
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

module.exports = { RuleCache, SUSPICIOUS_LEXICAL_RE, computeSpecialCharRatio };
