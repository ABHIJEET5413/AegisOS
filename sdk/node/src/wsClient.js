'use strict';

const WebSocket = require('ws');

/**
 * Authenticated bidirectional WebSocket control-plane client for Engine /ws/sdk.
 */

class EngineWsClient {
  constructor({
    engineUrl,
    apiKey = '',
    serviceName,
    replicaId,
    mode,
    ruleCache,
    responseCache,
    rateLimiter,
    metricsCollector,
    enabled = true,
  }) {
    this.engineUrl = (engineUrl || 'http://engine:9000').replace(/\/$/, '');
    this.apiKey = apiKey || '';
    this.serviceName = serviceName || 'default';
    this.wsUrl =
      this.engineUrl.replace(/^http/, 'ws') +
      `/ws/sdk?service_name=${encodeURIComponent(this.serviceName)}`;
    this.replicaId = replicaId;
    this.mode = mode;
    this.ruleCache = ruleCache;
    this.responseCache = responseCache;
    this.rateLimiter = rateLimiter;
    this.metricsCollector = metricsCollector;
    this.enabled = enabled;

    this.ws = null;
    this.connected = false;
    this.closed = false;
    this.reconnectAttempts = 0;
    this.reconnectTimer = null;
    this.heartbeatTimer = null;
    this.policyPollTimer = null;

    if (this.enabled) this.start();
  }

  start() {
    this.pullPolicyHttp().catch(() => {});
    this.connectWs();

    this.heartbeatTimer = setInterval(() => this.sendHeartbeat(), 3000);
    if (this.heartbeatTimer.unref) this.heartbeatTimer.unref();

    this.policyPollTimer = setInterval(() => {
      if (!this.connected) this.pullPolicyHttp().catch(() => {});
    }, 6000);
    if (this.policyPollTimer.unref) this.policyPollTimer.unref();
  }

  connectWs() {
    if (this.closed) return;
    const headers = {};
    if (this.apiKey) headers['X-Aegis-SDK-Key'] = this.apiKey;
    try {
      this.ws = new WebSocket(this.wsUrl, { handshakeTimeout: 3000, headers });
    } catch {
      this.scheduleReconnect();
      return;
    }

    this.ws.on('open', () => {
      this.connected = true;
      this.reconnectAttempts = 0;
      this.sendJson({
        type: 'REGISTER',
        sdk: 'node',
        service_name: this.serviceName,
        replica_id: this.replicaId,
        mode: this.mode,
        metrics: this.metricsCollector.sample(),
      });
    });

    this.ws.on('message', (raw) => {
      try {
        this.handleMessage(JSON.parse(raw.toString()));
      } catch {
        // Ignore malformed control messages
      }
    });

    this.ws.on('close', () => {
      this.connected = false;
      this.scheduleReconnect();
    });

    this.ws.on('error', () => {
      this.connected = false;
    });
  }

  scheduleReconnect() {
    if (this.closed || this.reconnectTimer) return;
    const delayMs = Math.min(8000, 500 * Math.pow(1.5, Math.min(this.reconnectAttempts, 8)));
    this.reconnectAttempts++;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connectWs();
    }, delayMs);
    if (this.reconnectTimer.unref) this.reconnectTimer.unref();
  }

  sendJson(payload) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      try {
        this.ws.send(JSON.stringify(payload));
      } catch {
        // Ignore transient write errors
      }
    }
  }

  sendHeartbeat() {
    if (!this.connected) return;
    this.sendJson({
      type: 'HEARTBEAT',
      service_name: this.serviceName,
      replica_id: this.replicaId,
      metrics: this.metricsCollector.sample(),
      sdk_stats: {
        rules: this.ruleCache.getStats(),
        cache: this.responseCache.getStats(),
        rate_limit: this.rateLimiter.getStats(),
      },
    });
  }

  handleMessage(msg) {
    if (!msg || !msg.type) return;
    switch (msg.type) {
      case 'POLICY_SYNC':
        this.applyFullPolicy(msg.policy || msg);
        break;
      case 'RULE_DEPLOY':
        if (msg.rule) this.ruleCache.upsertRule(msg.rule);
        break;
      case 'RULE_REMOVE':
        if (msg.rule_id !== undefined) this.ruleCache.removeRule(msg.rule_id);
        break;
      case 'TRAP_CLIENT':
        this.ruleCache.trapClient(msg.client_ip, {
          reason: msg.reason || 'Engine trap directive',
          ttlSec: msg.ttl_sec || 900,
          honeypotUrl: msg.honeypot_url || this.ruleCache.honeypotUrl,
        });
        if (msg.session_id) {
          this.ruleCache.trapClient(msg.session_id, {
            reason: msg.reason || 'Engine trap directive',
            ttlSec: msg.ttl_sec || 900,
            honeypotUrl: msg.honeypot_url || this.ruleCache.honeypotUrl,
          });
        }
        break;
      case 'UNTRAP_CLIENT':
        this.ruleCache.untrapClient(msg.client_ip);
        break;
      case 'BLOCK_CLIENT':
        this.ruleCache.blockClient(msg.client_ip, {
          reason: msg.reason || 'Blocked by Engine',
          ttlSec: msg.ttl_sec || 900,
        });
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

  applyFullPolicy(policy) {
    if (!policy) return;
    this.ruleCache.syncPolicy(policy);
    if (policy.cache_policy) this.responseCache.applyPolicy(policy.cache_policy);
    if (Array.isArray(policy.rate_limits)) this.rateLimiter.applyPolicies(policy.rate_limits);
  }

  async pullPolicyHttp() {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 1500);
      const headers = {};
      if (this.apiKey) headers['X-Aegis-SDK-Key'] = this.apiKey;
      try {
        const resp = await fetch(
          `${this.engineUrl}/api/v1/sdk/policy?service_name=${encodeURIComponent(this.serviceName)}`,
          { headers, signal: controller.signal }
        );
        if (resp.ok) this.applyFullPolicy(await resp.json());
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      // Fail-open
    }
  }

  async close() {
    this.closed = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    if (this.policyPollTimer) clearInterval(this.policyPollTimer);
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // Ignore
      }
    }
  }
}

module.exports = { EngineWsClient };
