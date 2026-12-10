'use strict';

/**
 * Per-client sliding window rate limiter supporting Engine-pushed adaptive throttles
 * so abusive clients/scrapers are rate-limited without impacting normal users.
 */

class RateLimiter {
  constructor({ defaultLimit = 600, defaultWindowMs = 60000 } = {}) {
    this.defaultLimit = defaultLimit;
    this.defaultWindowMs = defaultWindowMs;
    /** @type {Map<string, { limit: number, windowMs: number, expiresAt: number, reason: string }>} */
    this.clientPolicies = new Map();
    /** @type {Map<string, { windowStart: number, count: number, prevCount: number }>} */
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

  clearClientLimit(clientIp) {
    this.clientPolicies.delete(String(clientIp));
  }

  applyPolicies(rateLimits) {
    if (!Array.isArray(rateLimits)) return;
    const now = Date.now();
    this.clientPolicies.clear();
    for (const rl of rateLimits) {
      if (!rl.client_ip) continue;
      if (rl.expires_at && rl.expires_at * 1000 <= now) continue;
      this.setClientLimit(rl.client_ip, {
        limit: rl.limit || 5,
        windowSec: rl.window_sec || 10,
        ttlSec: rl.ttl_sec || 180,
        reason: rl.reason || 'Engine adaptive throttle',
      });
    }
  }

  /**
   * Check and record a request for clientIp.
   * Returns { allowed: boolean, limit: number, remaining: number, retryAfterSec: number, reason?: string }
   */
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
    const counterKey = policy ? `custom:${key}` : `global:${key}`;

    let state = this.counters.get(counterKey);
    if (!state) {
      state = { windowStart: now, count: 0, prevCount: 0 };
      this.counters.set(counterKey, state);
    }

    const elapsed = now - state.windowStart;
    if (elapsed >= windowMs * 2) {
      state.prevCount = 0;
      state.count = 0;
      state.windowStart = now;
    } else if (elapsed >= windowMs) {
      state.prevCount = state.count;
      state.count = 0;
      state.windowStart += windowMs;
    }

    const weight = Math.max(0, 1 - (now - state.windowStart) / windowMs);
    const estimated = state.prevCount * weight + state.count;

    if (estimated >= limit) {
      this.totalLimited++;
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - state.windowStart)) / 1000));
      return {
        allowed: false,
        limit,
        remaining: 0,
        retryAfterSec,
        reason: policy ? policy.reason : 'Global rate limit exceeded',
        isTargeted: Boolean(policy),
      };
    }

    state.count++;

    // Periodic cleanup to keep memory bounded
    if (this.counters.size > 5000) {
      for (const [k, v] of this.counters.entries()) {
        if (now - v.windowStart > this.defaultWindowMs * 3) {
          this.counters.delete(k);
        }
      }
    }

    return {
      allowed: true,
      limit,
      remaining: Math.max(0, Math.floor(limit - estimated - 1)),
      retryAfterSec: 0,
      isTargeted: Boolean(policy),
    };
  }

  getStats() {
    return {
      targetedClients: this.clientPolicies.size,
      trackedCounters: this.counters.size,
      totalLimited: this.totalLimited,
    };
  }
}

module.exports = { RateLimiter };
