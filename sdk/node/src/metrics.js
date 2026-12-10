'use strict';

const os = require('node:os');

/**
 * Lightweight process CPU, memory, event-loop lag, and request counter collector.
 */

class ProcessMetricsCollector {
  constructor({ replicaId } = {}) {
    this.replicaId = replicaId || process.env.AEGIS_REPLICA_ID || os.hostname();
    this.lastCpuUsage = process.cpuUsage();
    this.lastWallTimeNs = process.hrtime.bigint();
    this.activeRequests = 0;
    this.totalRequests = 0;
    this.errorRequests = 0;
    this.startedAt = Date.now();
  }

  onRequestStart() {
    this.activeRequests++;
    this.totalRequests++;
  }

  onRequestEnd(statusCode) {
    this.activeRequests = Math.max(0, this.activeRequests - 1);
    if (statusCode >= 500) {
      this.errorRequests++;
    }
  }

  sample() {
    const nowNs = process.hrtime.bigint();
    const elapsedUs = Number(nowNs - this.lastWallTimeNs) / 1000;
    const cpuDelta = process.cpuUsage(this.lastCpuUsage);
    this.lastCpuUsage = process.cpuUsage();
    this.lastWallTimeNs = nowNs;

    const totalCpuUs = cpuDelta.user + cpuDelta.system;
    const cpuPercent = elapsedUs > 0 ? Math.min(100, Number(((totalCpuUs / elapsedUs) * 100).toFixed(2))) : 0;

    const mem = process.memoryUsage();
    const rssMb = Number((mem.rss / (1024 * 1024)).toFixed(2));
    const heapUsedMb = Number((mem.heapUsed / (1024 * 1024)).toFixed(2));
    const totalSysMb = Number((os.totalmem() / (1024 * 1024)).toFixed(1));

    return {
      replica_id: this.replicaId,
      hostname: os.hostname(),
      pid: process.pid,
      cpu_percent: cpuPercent,
      memory_mb: rssMb,
      heap_used_mb: heapUsedMb,
      memory_percent: totalSysMb > 0 ? Number(((rssMb / totalSysMb) * 100).toFixed(2)) : 0,
      active_requests: this.activeRequests,
      total_requests: this.totalRequests,
      error_requests: this.errorRequests,
      uptime_sec: Number(((Date.now() - this.startedAt) / 1000).toFixed(1)),
      timestamp: Date.now() / 1000,
    };
  }
}

module.exports = { ProcessMetricsCollector };
