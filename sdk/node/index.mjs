import cjs from './index.js';

export const {
  aegisAutopilot,
  instrumentDb,
  fingerprintSql,
  analyzeSqlSink,
  extractSqlAstShape,
  SqlAstBaseline,
  guardProcessSpawn,
  AegisRaspError,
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
} = cjs;

export default cjs;
