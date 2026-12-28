'use strict';

/**
 * Authenticated, non-blocking, bounded ring-buffer telemetry & DB-health batcher.
 */

class TelemetryBatcher {
  constructor({
    engineUrl,
    apiKey = '',
    serviceName = 'default',
    replicaId = 'node-1',
    flushIntervalMs = 250,
    maxBatchSize = 40,
    maxQueueSize = 1000,
    enabled = true,
  }) {
    this.engineUrl = (engineUrl || 'http://engine:9000').replace(/\/$/, '');
    this.apiKey = apiKey || '';
    this.serviceName = serviceName;
    this.replicaId = replicaId;
    this.flushIntervalMs = flushIntervalMs;
    this.maxBatchSize = maxBatchSize;
    this.maxQueueSize = maxQueueSize;
    this.enabled = enabled;

    this.queue = [];
    this.dbQueue = [];
    this.raspQueue = [];
    this.flushing = false;
    this.droppedEvents = 0;
    this.sentEvents = 0;
    this.timer = null;

    if (this.enabled) {
      this.timer = setInterval(() => {
        this.flush().catch(() => {});
      }, this.flushIntervalMs);
      if (this.timer.unref) this.timer.unref();
    }
  }

  _authHeaders() {
    const h = { 'Content-Type': 'application/json' };
    if (this.apiKey) h['X-Aegis-SDK-Key'] = this.apiKey;
    return h;
  }

  enqueue(event) {
    if (!this.enabled) return;
    if (this.queue.length >= this.maxQueueSize) {
      this.queue.shift();
      this.droppedEvents++;
    }
    this.queue.push(event);
    if (this.queue.length >= this.maxBatchSize) {
      setImmediate(() => this.flush().catch(() => {}));
    }
  }

  enqueueDbQuery(event) {
    if (!this.enabled) return;
    if (this.dbQueue.length >= this.maxQueueSize) {
      this.dbQueue.shift();
    }
    this.dbQueue.push(event);
  }

  enqueueRaspEvent(event) {
    if (!this.enabled) return;
    if (this.raspQueue.length >= this.maxQueueSize) {
      this.raspQueue.shift();
    }
    this.raspQueue.push(event);
  }

  async flush(hostMetrics = null) {
    if (!this.enabled || this.flushing) return;
    if (this.queue.length === 0 && this.dbQueue.length === 0 && this.raspQueue.length === 0 && !hostMetrics) return;

    this.flushing = true;
    const batch = this.queue.splice(0, this.maxBatchSize);
    const dbBatch = this.dbQueue.splice(0, this.maxBatchSize);
    const raspBatch = this.raspQueue.splice(0, this.maxBatchSize);
    try {
      if (batch.length > 0 || hostMetrics) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 1500);
        try {
          await fetch(`${this.engineUrl}/api/v1/telemetry`, {
            method: 'POST',
            headers: this._authHeaders(),
            body: JSON.stringify({
              service_name: this.serviceName,
              replica_id: this.replicaId,
              sdk: 'node',
              events: batch,
              host_metrics: hostMetrics || undefined,
            }),
            signal: controller.signal,
          });
          this.sentEvents += batch.length;
        } finally {
          clearTimeout(timeout);
        }
      }

      if (dbBatch.length > 0) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 1500);
        try {
          await fetch(`${this.engineUrl}/api/v1/db/telemetry`, {
            method: 'POST',
            headers: this._authHeaders(),
            body: JSON.stringify({
              service_name: this.serviceName,
              replica_id: this.replicaId,
              queries: dbBatch,
            }),
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timeout);
        }
      }

      if (raspBatch.length > 0) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 1500);
        try {
          await fetch(`${this.engineUrl}/api/v1/rasp/events`, {
            method: 'POST',
            headers: this._authHeaders(),
            body: JSON.stringify({
              service_name: this.serviceName,
              replica_id: this.replicaId,
              sdk: 'node',
              events: raspBatch,
            }),
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timeout);
        }
      }
    } catch {
      // Fail-open
    } finally {
      this.flushing = false;
    }
  }

  async sendCrashReport(error, hostMetrics) {
    if (!this.enabled) return;
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 800);
      try {
        await fetch(`${this.engineUrl}/api/v1/telemetry`, {
          method: 'POST',
          headers: this._authHeaders(),
          body: JSON.stringify({
            service_name: this.serviceName,
            replica_id: this.replicaId,
            sdk: 'node',
            events: [],
            host_metrics: hostMetrics,
            crash_report: {
              message: error ? String(error.message || error) : 'Unhandled fatal error',
              stack: error && error.stack ? String(error.stack).slice(0, 2000) : '',
              timestamp: Date.now() / 1000,
            },
          }),
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      // Best-effort
    }
  }

  async stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    await this.flush();
  }
}

module.exports = { TelemetryBatcher };
