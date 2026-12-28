'use strict';

const crypto = require('node:crypto');
const net = require('node:net');
const tls = require('node:tls');

/**
 * Minimal, zero-dependency Redis RESP2 helper for optional HA session persistence.
 * Falls back transparently to in-memory LRU when REDIS_URL is unset or unreachable.
 */
class OptionalRedisClient {
  constructor(redisUrl, keyPrefix = 'aegis:hp:sess:') {
    this.redisUrl = (redisUrl || '').trim();
    this.keyPrefix = keyPrefix;
    this.connected = false;
    this.parsed = null;
    if (this.redisUrl) {
      try {
        const u = new URL(this.redisUrl);
        this.parsed = {
          tls: u.protocol === 'rediss:',
          host: u.hostname || '127.0.0.1',
          port: Number(u.port || 6379),
          password: u.password ? decodeURIComponent(u.password) : '',
          username: u.username ? decodeURIComponent(u.username) : '',
          db: u.pathname && u.pathname.length > 1 ? Number(u.pathname.slice(1)) || 0 : 0,
        };
      } catch {
        this.parsed = null;
      }
    }
  }

  _encodeCmd(args) {
    let out = `*${args.length}\r\n`;
    for (const arg of args) {
      const s = String(arg);
      out += `$${Buffer.byteLength(s, 'utf8')}\r\n${s}\r\n`;
    }
    return out;
  }

  async _exec(args, timeoutMs = 400) {
    if (!this.parsed) return null;
    return new Promise((resolve) => {
      let settled = false;
      const done = (val) => {
        if (!settled) {
          settled = true;
          resolve(val);
        }
      };

      const opts = { host: this.parsed.host, port: this.parsed.port };
      const sock = this.parsed.tls ? tls.connect(opts) : net.connect(opts);
      const timer = setTimeout(() => {
        sock.destroy();
        this.connected = false;
        done(null);
      }, timeoutMs);

      let buf = '';
      sock.on('connect', () => {
        this.connected = true;
        const cmds = [];
        if (this.parsed.password) {
          cmds.push(this.parsed.username ? ['AUTH', this.parsed.username, this.parsed.password] : ['AUTH', this.parsed.password]);
        }
        if (this.parsed.db > 0) {
          cmds.push(['SELECT', String(this.parsed.db)]);
        }
        cmds.push(args);
        sock.write(cmds.map((c) => this._encodeCmd(c)).join(''));
      });

      sock.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        if (buf.endsWith('\r\n')) {
          clearTimeout(timer);
          sock.end();
          done(buf);
        }
      });

      sock.on('error', () => {
        clearTimeout(timer);
        this.connected = false;
        done(null);
      });

      sock.on('close', () => {
        clearTimeout(timer);
        done(buf || null);
      });
    });
  }

  async setSession(sessionKey, stateObj, ttlSec) {
    if (!this.parsed) return;
    try {
      const payload = JSON.stringify(stateObj);
      await this._exec(['SETEX', `${this.keyPrefix}${sessionKey}`, String(Math.max(30, ttlSec)), payload]);
    } catch {
      // Best-effort HA replication; local LRU always authoritative
    }
  }
}

/**
 * Bounded TTL LRU Stateful Attacker Session Store.
 * Isolates decoy collections, records, and timelines strictly per attacker session.
 */
class HoneypotSessionStore {
  constructor({
    secret = '',
    maxSessions = 2000,
    sessionTtlMs = 30 * 60 * 1000,
    maxItemsPerCollection = 100,
    maxTimelineEvents = 50,
    redisUrl = process.env.REDIS_URL || '',
  } = {}) {
    this.secret = secret || crypto.randomBytes(32).toString('hex');
    this.maxSessions = Math.max(1, Number(maxSessions) || 2000);
    this.sessionTtlMs = Math.max(1000, Number(sessionTtlMs) || 30 * 60 * 1000);
    this.maxItemsPerCollection = Math.max(5, Number(maxItemsPerCollection) || 100);
    this.maxTimelineEvents = Math.max(5, Number(maxTimelineEvents) || 50);
    /** @type {Map<string, object>} ordered by recency (LRU) */
    this.sessions = new Map();
    this.redis = new OptionalRedisClient(redisUrl);
    this.evictions = 0;
  }

  makeSessionKey(serviceName, clientIp, explicitSessionId = '') {
    const raw = explicitSessionId
      ? `${serviceName}:sid:${explicitSessionId}`
      : `${serviceName}:ip:${clientIp}`;
    return crypto.createHmac('sha256', this.secret).update(raw).digest('hex').slice(0, 24);
  }

  _pruneExpired(now) {
    for (const [key, sess] of this.sessions.entries()) {
      if (sess.expiresAt <= now) {
        this.sessions.delete(key);
        this.evictions++;
      } else {
        break; // Map maintains LRU order; older entries appear first
      }
    }
  }

  getOrCreate(serviceName, clientIp, explicitSessionId = '') {
    const now = Date.now();
    this._pruneExpired(now);
    const sessionKey = this.makeSessionKey(serviceName, clientIp, explicitSessionId);
    let sess = this.sessions.get(sessionKey);
    if (sess && sess.expiresAt > now) {
      // Refresh LRU position & TTL
      this.sessions.delete(sessionKey);
      sess.lastSeen = now;
      sess.expiresAt = now + this.sessionTtlMs;
      this.sessions.set(sessionKey, sess);
      return sess;
    }

    while (this.sessions.size >= this.maxSessions) {
      const oldestKey = this.sessions.keys().next().value;
      if (!oldestKey) break;
      this.sessions.delete(oldestKey);
      this.evictions++;
    }

    sess = {
      sessionKey,
      serviceName: serviceName || 'default',
      clientIp: clientIp || '0.0.0.0',
      createdAt: now,
      lastSeen: now,
      expiresAt: now + this.sessionTtlMs,
      turns: 0,
      /** @type {Record<string, { items: Array<object>, deletedIds: Set<string>, seeded: boolean }>} */
      collections: Object.create(null),
      /** @type {Array<object>} */
      timeline: [],
    };
    this.sessions.set(sessionKey, sess);
    return sess;
  }

  recordTurn(sess, entry) {
    sess.turns += 1;
    sess.lastSeen = Date.now();
    sess.expiresAt = sess.lastSeen + this.sessionTtlMs;
    sess.timeline.push({
      turn: sess.turns,
      ...entry,
      timestamp: new Date(sess.lastSeen).toISOString(),
    });
    if (sess.timeline.length > this.maxTimelineEvents) {
      sess.timeline.splice(0, sess.timeline.length - this.maxTimelineEvents);
    }

    if (this.redis.parsed) {
      const snapshot = {
        sessionKey: sess.sessionKey,
        serviceName: sess.serviceName,
        clientIp: sess.clientIp,
        turns: sess.turns,
        timeline: sess.timeline.slice(-15),
      };
      this.redis.setSession(sess.sessionKey, snapshot, Math.floor(this.sessionTtlMs / 1000));
    }
    return sess.turns;
  }

  listSummaries(limit = 50) {
    const now = Date.now();
    this._pruneExpired(now);
    const arr = Array.from(this.sessions.values()).reverse().slice(0, limit);
    return arr.map((s) => ({
      session_key: s.sessionKey,
      service_name: s.serviceName,
      client_ip: s.clientIp,
      turns: s.turns,
      collections: Object.keys(s.collections),
      timeline: s.timeline.slice(-10),
      created_at: new Date(s.createdAt).toISOString(),
      last_seen: new Date(s.lastSeen).toISOString(),
    }));
  }

  get size() {
    this._pruneExpired(Date.now());
    return this.sessions.size;
  }
}

module.exports = { HoneypotSessionStore, OptionalRedisClient };
