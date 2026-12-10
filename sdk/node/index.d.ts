export type AegisMode = 'autonomous' | 'monitor' | 'shadow';

export interface AegisOptions {
  /** Base URL of the AegisOS Autonomous Engine (e.g. 'http://engine:9000') */
  engineUrl?: string;
  /** Scoped SDK API key matching Engine AEGIS_SDK_API_KEY */
  apiKey?: string;
  /** Protection mode: 'autonomous' enforces defenses; 'monitor' observes only */
  mode?: AegisMode;
  /** Fallback Shadow Honeypot URL before Engine policy sync completes */
  honeypotUrl?: string;
  /** Logical service name for multi-service isolation */
  serviceName?: string;
  /** Unique replica identifier (defaults to container hostname) */
  replicaId?: string;
  /** Synchronous Engine inspection timeout in ms (fail-open on timeout) */
  inspectTimeoutMs?: number;
  /** Trust X-Forwarded-For ONLY from peers listed in trustedProxies (default: false) */
  trustProxy?: boolean;
  /** CIDR or exact IP allowlist for trusted reverse proxies (e.g. ['127.0.0.1/32', '10.0.0.0/8']) */
  trustedProxies?: string[];
  /** Bounded request body inspection window in bytes (default: 65536, configurable up to 131072 / 128 KB); larger bodies stream intact */
  maxInspectBytes?: number;
  /** Maximum cached HTTP response entry size in bytes (default: 262144) */
  maxCacheEntryBytes?: number;
  /** Maximum total SDK response cache memory budget in bytes (default: 33554432 / 32MB) */
  maxCacheMemoryBytes?: number;
  /** Routes explicitly opted into public response caching even with cookies */
  publicCacheRoutes?: string[];
  /** Baseline global per-client requests per minute (default: 600) */
  defaultRateLimitRpm?: number;
  /** Optional Redis URL for distributed rate limiting & shared traps across replicas */
  redisUrl?: string;
  /** Disable background sockets/timers (for isolated unit tests) */
  disableBackgroundSync?: boolean;
}

export interface DbInstrumentOptions {
  /** Database driver type: 'postgres' | 'mysql' | 'sqlite' */
  dbType?: 'postgres' | 'mysql' | 'sqlite' | 'other';
  /** Slow query threshold in ms (default: 150) */
  slowQueryMs?: number;
  /** Optional Aegis middleware handle returned by aegisAutopilot() */
  aegis?: AegisMiddlewareHandle['aegis'];
}

import type { RequestHandler } from 'express';

export interface AegisMiddlewareHandle extends RequestHandler {
  aegis: {
    getStats: () => Record<string, unknown>;
    renderPrometheusMetrics: () => string;
    recordDbQuery: (event: Record<string, unknown>) => void;
    shutdown: () => Promise<void>;
    ruleCache: unknown;
    responseCache: unknown;
    rateLimiter: unknown;
  };
}

export function aegisAutopilot(options?: AegisOptions): AegisMiddlewareHandle;
export function instrumentDb<T>(client: T, options?: DbInstrumentOptions): T;
export function resolveClientIp(
  remoteAddress: string,
  headers: Record<string, string | string[] | undefined>,
  options?: { trustProxy?: boolean; trustedProxies?: string[] }
): string;
