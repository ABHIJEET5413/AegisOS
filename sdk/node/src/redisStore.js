'use strict';

/**
 * Optional Redis distributed state adapter for multi-replica SDK consistency.
 * Falls back transparently to local in-memory structures with circuit-breaker backoff
 * whenever redisUrl is not provided, ioredis is not installed, or Redis is unreachable.
 */

class RedisStateAdapter {
  constructor({ redisUrl = '', serviceName = 'default', keyPrefix = 'aegis' } = {}) {
    this.redisUrl = (redisUrl || '').trim();
    this.serviceName = serviceName;
    this.prefix = keyPrefix;
    this.client = null;
    this.connected = false;
    this.circuitOpenUntil = 0;

    if (this.redisUrl) {
      this._initClient();
    }
  }

  _initClient() {
    try {
      const Redis = require('ioredis');
      this.client = new Redis(this.redisUrl, {
        lazyConnect: true,
        maxRetriesPerRequest: 1,
        connectTimeout: 1000,
        enableOfflineQueue: false,
      });
      this.client.on('ready', () => {
        this.connected = true;
      });
      this.client.on('error', () => {
        this.connected = false;
        this.circuitOpenUntil = Date.now() + 10000;
      });
      this.client.connect().catch(() => {
        this.connected = false;
        this.circuitOpenUntil = Date.now() + 10000;
      });
    } catch {
      this.client = null;
      this.connected = false;
    }
  }

  _canUse() {
    return Boolean(this.client && this.connected && Date.now() >= this.circuitOpenUntil);
  }

  async checkDistributedRateLimit(clientIp, limit, windowSec) {
    if (!this._canUse()) return null;
    const key = `${this.prefix}:rl:${this.serviceName}:${clientIp}`;
    const now = Date.now();
    const windowMs = Math.max(1000, windowSec * 1000);
    try {
      const multi = this.client.multi();
      multi.zremrangebyscore(key, 0, now - windowMs);
      multi.zcard(key);
      multi.zadd(key, now, `${now}:${Math.random()}`);
      multi.pexpire(key, windowMs + 1000);
      const res = await multi.exec();
      const count = Number(res && res[1] && res[1][1] ? res[1][1] : 0);
      return count < limit;
    } catch {
      this.circuitOpenUntil = Date.now() + 10000;
      return null;
    }
  }

  async getTrappedClient(clientIp) {
    if (!this._canUse()) return null;
    try {
      const raw = await this.client.get(`${this.prefix}:trapped:${this.serviceName}:${clientIp}`);
      return raw ? JSON.parse(raw) : null;
    } catch {
      this.circuitOpenUntil = Date.now() + 10000;
      return null;
    }
  }

  async close() {
    if (this.client) {
      try {
        await this.client.quit();
      } catch {
        // Ignore
      }
      this.client = null;
      this.connected = false;
    }
  }
}

module.exports = { RedisStateAdapter };
