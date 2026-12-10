'use strict';

const { aegisAutopilot } = require('./src/middleware');
const { RuleCache } = require('./src/ruleCache');
const { ResponseCache } = require('./src/responseCache');
const { RateLimiter } = require('./src/rateLimiter');
const { proxyToHoneypot } = require('./src/honeypotProxy');
const { TelemetryBatcher } = require('./src/telemetry');
const { ProcessMetricsCollector } = require('./src/metrics');
const { EngineWsClient } = require('./src/wsClient');
const { resolveClientIp, ipMatchesCidrList } = require('./src/ipResolver');
const { instrumentDb, fingerprintSql } = require('./src/dbHealth');
const { RedisStateAdapter } = require('./src/redisStore');

module.exports = {
  aegisAutopilot,
  instrumentDb,
  fingerprintSql,
  resolveClientIp,
  ipMatchesCidrList,
  RuleCache,
  ResponseCache,
  RateLimiter,
  proxyToHoneypot,
  TelemetryBatcher,
  ProcessMetricsCollector,
  EngineWsClient,
  RedisStateAdapter,
};
