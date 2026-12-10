import React from 'react';
import { Gauge, Cpu, Zap, Ban, RefreshCw, Database } from 'lucide-react';
import { DbHealthSummary, EndpointMetric, MlModelStatus, RateLimitEntry } from '../types';

interface PerformancePanelProps {
  endpoints: EndpointMetric[];
  rateLimits: RateLimitEntry[];
  mlModels: Record<string, MlModelStatus>;
  dbHealth: DbHealthSummary;
  onRetrainMl: (serviceName: string) => Promise<void>;
  retrainingService: string | null;
}

export const PerformancePanel: React.FC<PerformancePanelProps> = ({
  endpoints,
  rateLimits,
  mlModels,
  dbHealth,
  onRetrainMl,
  retrainingService,
}) => {
  const modelList = Object.values(mlModels || {});

  return (
    <div className="space-y-6">
      {/* Real Database Health & Pool Saturation (Pillar 4) */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <Database className="w-5 h-5 text-emerald-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Real Database Health &amp; Slow Query Telemetry
            </h2>
          </div>
          <span className="font-mono text-xs text-slate-400">
            Queries: {dbHealth.total_queries} &bull; Slow: {dbHealth.slow_query_count} &bull; Errors: {dbHealth.error_count}
          </span>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
          <div className="rounded-lg bg-obsidian-950/80 border border-slate-800 p-3">
            <div className="text-[10px] uppercase text-slate-500">SQL p50</div>
            <div className="font-mono text-base font-bold text-slate-100 mt-1">{dbHealth.p50_ms.toFixed(1)} ms</div>
          </div>
          <div className="rounded-lg bg-obsidian-950/80 border border-slate-800 p-3">
            <div className="text-[10px] uppercase text-slate-500">SQL p95</div>
            <div className="font-mono text-base font-bold text-amber-300 mt-1">{dbHealth.p95_ms.toFixed(1)} ms</div>
          </div>
          <div className="rounded-lg bg-obsidian-950/80 border border-slate-800 p-3">
            <div className="text-[10px] uppercase text-slate-500">Slow Queries</div>
            <div className="font-mono text-base font-bold text-rose-300 mt-1">{dbHealth.slow_query_count}</div>
          </div>
          <div className="rounded-lg bg-obsidian-950/80 border border-slate-800 p-3">
            <div className="text-[10px] uppercase text-slate-500">DB Errors</div>
            <div className="font-mono text-base font-bold text-rose-400 mt-1">{dbHealth.error_count}</div>
          </div>
        </div>

        {dbHealth.pools.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-4">
            {dbHealth.pools.map((p, idx) => (
              <div key={`${p.db_type}-${idx}`} className="rounded-lg bg-obsidian-950/70 border border-slate-800 p-3 text-xs">
                <div className="flex justify-between font-mono mb-1.5">
                  <span className="uppercase text-cyan-300">{p.db_type} Connection Pool</span>
                  <span className={p.saturation_pct >= 85 ? 'text-rose-300 font-bold' : 'text-emerald-300'}>
                    {p.saturation_pct}% ({p.pool_active}/{p.pool_total}, wait={p.pool_waiting})
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                  <div
                    className={p.saturation_pct >= 85 ? 'h-full bg-rose-500' : 'h-full bg-emerald-500'}
                    style={{ width: `${Math.min(100, p.saturation_pct)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        )}

        {dbHealth.recent_slow_queries.length > 0 && (
          <div className="space-y-1.5 max-h-48 overflow-y-auto">
            {dbHealth.recent_slow_queries.map((q, idx) => (
              <div key={idx} className="rounded bg-obsidian-950/80 border border-slate-800 px-3 py-2 flex justify-between gap-2 font-mono text-[11px]">
                <span className="text-slate-300 truncate">{q.query_fingerprint}</span>
                <span className="text-amber-300 shrink-0">{q.duration_ms.toFixed(1)} ms</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Normalized Endpoint Latency & Safe Public Caching Matrix */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <Gauge className="w-5 h-5 text-cyan-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Normalized Endpoint Percentiles &amp; Safe HTTP Caching
            </h2>
          </div>
          <span className="text-xs text-slate-400">Dynamic IDs &amp; UUIDs normalized automatically</span>
        </div>

        {endpoints.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            Waiting for traffic latency telemetry...
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                  <th className="py-2 pr-3">Service</th>
                  <th className="py-2 pr-3">Normalized Route</th>
                  <th className="py-2 pr-3">Samples</th>
                  <th className="py-2 pr-3">p50</th>
                  <th className="py-2 pr-3">p95</th>
                  <th className="py-2 pr-3">p99</th>
                  <th className="py-2 text-right">Middleware Cache</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {endpoints.map((ep) => (
                  <tr key={`${ep.service_name}-${ep.endpoint}`} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{ep.service_name}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-100">{ep.endpoint}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{ep.samples}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ep.p50_ms.toFixed(1)} ms</td>
                    <td className={`py-2.5 pr-3 font-mono font-semibold ${ep.p95_ms >= 200 ? 'text-amber-300' : 'text-emerald-300'}`}>
                      {ep.p95_ms.toFixed(1)} ms
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ep.p99_ms.toFixed(1)} ms</td>
                    <td className="py-2.5 text-right">
                      {ep.cache_enabled ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 font-mono text-[10px]">
                          <Zap className="w-3 h-3" /> CACHED ({ep.cache_ttl_sec}s)
                        </span>
                      ) : (
                        <span className="text-slate-500 font-mono text-[10px]">PASS-THROUGH</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Targeted Client Rate Limits */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center gap-2.5 mb-4">
          <Ban className="w-5 h-5 text-amber-400" />
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Targeted Client Throttles ({rateLimits.length})
          </h2>
        </div>

        {rateLimits.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            No abusive clients currently throttled.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {rateLimits.map((rl) => (
              <div
                key={`${rl.service_name}-${rl.client_ip}`}
                className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-3 flex items-center justify-between text-xs"
              >
                <div>
                  <div className="font-mono font-bold text-amber-300">
                    [{rl.service_name}] {rl.client_ip}
                  </div>
                  <div className="text-slate-400 mt-0.5">{rl.reason}</div>
                </div>
                <span className="px-2 py-1 rounded bg-amber-500/20 text-amber-200 font-mono font-semibold">
                  {rl.limit} req / {rl.window_sec}s
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Per-Service Baseline Learning & IsolationForest ML Models */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center gap-2.5 mb-4">
          <Cpu className="w-5 h-5 text-violet-400" />
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Per-Service Baseline Learning &amp; Vectorized IsolationForest Models ({modelList.length})
          </h2>
        </div>

        {modelList.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            Send real application traffic through any Aegis SDK to begin automatic baseline learning.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {modelList.map((m) => (
              <div key={m.service_name} className="rounded-lg border border-slate-800 bg-obsidian-950/80 p-4 space-y-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <span className="font-mono text-sm font-bold text-slate-100">{m.service_name}</span>
                    <span
                      className={`ml-2 px-2 py-0.5 rounded font-mono uppercase text-[10px] ${
                        m.mode === 'active'
                          ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                          : m.mode === 'shadow'
                            ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                            : 'bg-violet-500/20 text-violet-300 border border-violet-500/30'
                      }`}
                    >
                      {m.mode}
                    </span>
                  </div>
                  <button
                    onClick={() => onRetrainMl(m.service_name)}
                    disabled={retrainingService === m.service_name || m.baseline_samples < 20}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-violet-500/20 hover:bg-violet-500/30 disabled:opacity-40 border border-violet-500/40 text-violet-200"
                  >
                    <RefreshCw className={`w-3 h-3 ${retrainingService === m.service_name ? 'animate-spin' : ''}`} />
                    Retrain
                  </button>
                </div>

                <div>
                  <div className="flex justify-between font-mono text-[11px] text-slate-400 mb-1">
                    <span>Real Traffic Baseline</span>
                    <span>
                      {m.baseline_samples} / {m.min_baseline_samples} ({m.learning_progress_pct}%)
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-violet-500 transition-all"
                      style={{ width: `${Math.min(100, m.learning_progress_pct)}%` }}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2 font-mono text-center">
                  <div className="rounded bg-obsidian-900 p-2">
                    <div className="text-[10px] text-slate-500">Inferences</div>
                    <div className="text-cyan-300 font-bold">{m.total_inferences}</div>
                  </div>
                  <div className="rounded bg-obsidian-900 p-2">
                    <div className="text-[10px] text-slate-500">Anomalies</div>
                    <div className="text-rose-300 font-bold">{m.anomalies_flagged}</div>
                  </div>
                  <div className="rounded bg-obsidian-900 p-2">
                    <div className="text-[10px] text-slate-500">Features</div>
                    <div className="text-slate-200 font-bold">{m.num_features ?? 15}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
