import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Skull,
  Trash2,
  Plus,
  Unlock,
  Eye,
  CheckCircle2,
  XCircle,
  FileCode2,
  FileWarning,
  Fingerprint,
  Cpu,
} from 'lucide-react';
import {
  BolaAlert,
  HoneypotLog,
  RaspEvent,
  SchemaViolation,
  SecurityRule,
  TrafficEvent,
  TrappedClient,
} from '../types';

interface SecurityPanelProps {
  selectedService: string;
  rules: SecurityRule[];
  trappedClients: TrappedClient[];
  honeypotLogs: HoneypotLog[];
  honeypotSpecs: string[];
  schemaViolations: SchemaViolation[];
  bolaAlerts: BolaAlert[];
  raspEvents: RaspEvent[];
  recentTraffic?: TrafficEvent[];
  schemas: Record<string, { mode: string; route_count: number }>;
  readonlyDemo?: boolean;
  onCreateRule: (payload: { service_name: string; name: string; pattern: string; action: string }) => Promise<void>;
  onApproveRule: (ruleId: string) => Promise<void>;
  onRejectRule: (ruleId: string) => Promise<void>;
  onDeleteRule: (ruleId: string) => Promise<void>;
  onReleaseClient: (ip: string) => Promise<void>;
  onUploadSpec: (serviceName: string, specObj: Record<string, unknown>, mode?: string) => Promise<void>;
  onSetSchemaMode: (serviceName: string, mode: string) => Promise<void>;
}

const fmtTime = (ts: number) =>
  new Date(ts * 1000).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });

export const SecurityPanel: React.FC<SecurityPanelProps> = ({
  selectedService,
  rules,
  trappedClients,
  honeypotLogs,
  honeypotSpecs,
  schemaViolations,
  bolaAlerts,
  raspEvents,
  recentTraffic = [],
  schemas,
  readonlyDemo = false,
  onCreateRule,
  onApproveRule,
  onRejectRule,
  onDeleteRule,
  onReleaseClient,
  onUploadSpec,
  onSetSchemaMode,
}) => {
  const [name, setName] = useState('');
  const [pattern, setPattern] = useState('');
  const [action, setAction] = useState<'block' | 'honeypot'>('block');
  const [ruleError, setRuleError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [specService, setSpecService] = useState(selectedService === '*' ? 'default' : selectedService);
  const [specMode, setSpecMode] = useState<'monitor' | 'enforce' | 'off'>('monitor');
  const [specJson, setSpecJson] = useState('');
  const [specMsg, setSpecMsg] = useState('');

  const governanceQueue = rules.filter(
    (r) => r.status === 'pending_approval' || r.status === 'pending_review' || r.status === 'shadow'
  );

  // v6.0 Embedded Coraza OWASP CRS v4 & SQL AST RASP live telemetry rollup
  const crsEvents = recentTraffic.filter((ev) => (ev.rule_id || '').startsWith('crs-'));
  const crsRuleCounts = crsEvents.reduce<Record<string, number>>((acc, ev) => {
    const id = ev.rule_id || 'crs-unknown';
    acc[id] = (acc[id] || 0) + 1;
    return acc;
  }, {});
  const topCrsRules = Object.entries(crsRuleCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6);
  const edgeFallbackCount = recentTraffic.filter(
    (ev) => ev.rule_id === 'aegis-local-fallback' || ev.rule_id === 'aegis-method-enforcement' || ev.rule_id === 'aegis-fail-closed'
  ).length;
  const sqlAstDriftCount = raspEvents.filter((ev) => ev.anomaly_type === 'sql_ast_drift').length;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readonlyDemo || !name.trim() || !pattern.trim()) return;
    setSubmitting(true);
    setRuleError('');
    try {
      await onCreateRule({
        service_name: selectedService || '*',
        name: name.trim(),
        pattern: pattern.trim(),
        action,
      });
      setName('');
      setPattern('');
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : 'Rule deployment failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSpecUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readonlyDemo) return;
    setSpecMsg('');
    try {
      const parsed = JSON.parse(specJson);
      await onUploadSpec(specService.trim() || 'default', parsed, specMode);
      setSpecMsg(`OpenAPI spec registered for '${specService.trim() || 'default'}' (mode=${specMode}).`);
      setSpecJson('');
    } catch (err) {
      setSpecMsg(err instanceof Error ? err.message : 'Invalid OpenAPI JSON');
    }
  };

  return (
    <div className="space-y-6">
      {/* v6.0 In-Process Coraza OWASP CRS v4 & Learned SQL AST RASP Telemetry Banner */}
      <div className="rounded-xl border border-emerald-500/30 bg-obsidian-900/90 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div className="flex items-center gap-2.5 flex-wrap">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              In-Process Coraza OWASP CRS v4 &amp; Learned SQL AST RASP
            </h2>
            <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35">
              OWASP CRS v4 &bull; PL1
            </span>
          </div>
          <span className="text-[11px] text-slate-400">
            Sub-ms Go edge enforcement (zero Python round-trip) + O(n) SQL AST allowlist drift guard
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="rounded-lg border border-slate-800 bg-obsidian-950/80 p-3">
            <div className="text-[10px] uppercase tracking-wider text-slate-400">Coraza CRS Edge Blocks</div>
            <div className="font-mono text-xl font-bold text-emerald-300 mt-0.5">{crsEvents.length}</div>
            <div className="text-[10px] text-slate-500 mt-0.5">Enforced directly in gateway-go</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-obsidian-950/80 p-3">
            <div className="text-[10px] uppercase tracking-wider text-slate-400">Edge Method / Fallback Guards</div>
            <div className="font-mono text-xl font-bold text-cyan-300 mt-0.5">{edgeFallbackCount}</div>
            <div className="text-[10px] text-slate-500 mt-0.5">RFC method &amp; failMode enforcement</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-obsidian-950/80 p-3">
            <div className="text-[10px] uppercase tracking-wider text-slate-400">SQL AST Drift Detections</div>
            <div className="font-mono text-xl font-bold text-rose-300 mt-0.5">{sqlAstDriftCount}</div>
            <div className="text-[10px] text-slate-500 mt-0.5">Zero-day structural sink mutations</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-obsidian-950/80 p-3">
            <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">Top Matched CRS Rule IDs</div>
            {topCrsRules.length === 0 ? (
              <div className="font-mono text-[11px] text-slate-500">No CRS triggers in window</div>
            ) : (
              <div className="flex flex-wrap gap-1">
                {topCrsRules.map(([ruleId, count]) => (
                  <span
                    key={ruleId}
                    className="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 font-mono text-[10px] text-emerald-200"
                  >
                    {ruleId} ({count})
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Adaptive Immunity & LLM Virtual-Patch Governance Queue */}
      <div className="rounded-xl border border-violet-500/35 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-violet-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Auto-Rule &amp; Virtual-Patch Governance Queue ({governanceQueue.length})
            </h2>
          </div>
          <span className="text-xs text-slate-400">
            ReDoS-verified &amp; 0% FP gated; promote or reject before enforcement
          </span>
        </div>

        {governanceQueue.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            No pending, draft, or shadow rules awaiting operator review.
          </div>
        ) : (
          <div className="space-y-2">
            {governanceQueue.map((r) => (
              <div
                key={r.id}
                className="rounded-lg border border-violet-500/30 bg-violet-950/15 p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="px-2 py-0.5 rounded bg-violet-500/20 text-violet-300 border border-violet-500/40 font-mono uppercase text-[10px]">
                      {r.status}
                    </span>
                    <span className="font-semibold text-slate-100">{r.name}</span>
                    <span className="font-mono text-[10px] text-slate-400">src={r.source} &bull; svc={r.service_name}</span>
                    {r.status === 'shadow' && (
                      <span className="font-mono text-[10px] text-amber-300">shadow hits: {r.shadow_hits}</span>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-cyan-300 break-all">{r.pattern}</div>
                </div>
                {!readonlyDemo && (
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => onApproveRule(r.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-200 text-xs font-medium"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Promote Active
                    </button>
                    <button
                      onClick={() => onRejectRule(r.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-xs font-medium"
                    >
                      <XCircle className="w-3.5 h-3.5" /> Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* v5.0 Deep Defense Grid: OpenAPI Schema Violations, BOLA/IDOR, and Code-Sink RASP */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Positive-Security OpenAPI Schema Violations */}
        <div className="rounded-xl border border-cyan-500/25 bg-obsidian-900/90 p-4 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <FileWarning className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                OpenAPI Schema Violations ({schemaViolations.length})
              </h3>
            </div>
          </div>
          {Object.keys(schemas).length > 0 && (
            <div className="flex flex-wrap gap-1.5 mb-3">
              {Object.entries(schemas).map(([svc, meta]) => (
                <div
                  key={svc}
                  className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-obsidian-950 border border-slate-800 text-[10px] font-mono"
                >
                  <span className="text-cyan-300">{svc}</span>
                  <span className="text-slate-500">({meta.route_count})</span>
                  {!readonlyDemo ? (
                    <select
                      value={meta.mode}
                      onChange={(e) => onSetSchemaMode(svc, e.target.value)}
                      className="bg-slate-900 border border-slate-700 rounded px-1 py-0.5 text-[10px] text-amber-300"
                    >
                      <option value="off">off</option>
                      <option value="monitor">monitor</option>
                      <option value="enforce">enforce</option>
                    </select>
                  ) : (
                    <span className="text-amber-300 uppercase">{meta.mode}</span>
                  )}
                </div>
              ))}
            </div>
          )}
          <div className="space-y-2 max-h-60 overflow-y-auto pr-1 text-[11px]">
            {schemaViolations.length === 0 ? (
              <div className="py-6 text-center text-slate-500 border border-dashed border-slate-800 rounded-lg">
                No OpenAPI positive-security violations recorded.
              </div>
            ) : (
              schemaViolations.map((sv) => (
                <div key={sv.id} className="rounded-lg border border-slate-800 bg-obsidian-950/75 p-2.5 space-y-1">
                  <div className="flex items-center justify-between gap-2 font-mono">
                    <span className="text-amber-300 font-semibold">{sv.violation_type}</span>
                    <span className="text-slate-500">{fmtTime(sv.timestamp)}</span>
                  </div>
                  <div className="font-mono text-slate-200 truncate">
                    {sv.method} {sv.path} <span className="text-cyan-300">[{sv.service_name}]</span>
                  </div>
                  <div className="text-slate-400">{sv.detail}</div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* BOLA / IDOR Enumeration Alerts */}
        <div className="rounded-xl border border-amber-500/25 bg-obsidian-900/90 p-4 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Fingerprint className="w-4 h-4 text-amber-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                BOLA / IDOR Enumeration ({bolaAlerts.length})
              </h3>
            </div>
          </div>
          <div className="space-y-2 max-h-72 overflow-y-auto pr-1 text-[11px]">
            {bolaAlerts.length === 0 ? (
              <div className="py-6 text-center text-slate-500 border border-dashed border-slate-800 rounded-lg">
                No cross-object ID enumeration bursts detected.
              </div>
            ) : (
              bolaAlerts.map((b) => (
                <div key={b.id} className="rounded-lg border border-amber-500/25 bg-amber-950/15 p-2.5 space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-amber-300 font-semibold">{b.client_ip}</span>
                    <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[10px]">
                      {b.distinct_ids} IDs &bull; seq={b.sequential_steps}
                    </span>
                  </div>
                  <div className="font-mono text-slate-200 truncate">
                    [{b.service_name}] {b.route_template}
                  </div>
                  <div className="text-slate-400 flex justify-between">
                    <span className="truncate">{b.reason}</span>
                    <span className="text-slate-500 shrink-0 ml-2">{fmtTime(b.timestamp)}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Code-Sink RASP Detections */}
        <div className="rounded-xl border border-rose-500/25 bg-obsidian-900/90 p-4 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-rose-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Code-Sink RASP Guards ({raspEvents.length})
              </h3>
            </div>
          </div>
          <div className="space-y-2 max-h-72 overflow-y-auto pr-1 text-[11px]">
            {raspEvents.length === 0 ? (
              <div className="py-6 text-center text-slate-500 border border-dashed border-slate-800 rounded-lg">
                No SQL or process-spawn sink anomalies detected.
              </div>
            ) : (
              raspEvents.map((ev) => (
                <div key={ev.id} className="rounded-lg border border-rose-500/25 bg-rose-950/15 p-2.5 space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-rose-300 font-semibold uppercase">
                      {ev.sink_type}: {ev.anomaly_type}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-200 text-[10px]">
                      {ev.blocked ? 'BLOCKED' : 'MONITOR'}
                    </span>
                  </div>
                  <div className="font-mono text-[10px] text-amber-200 bg-obsidian-950/80 rounded p-1.5 truncate">
                    {ev.snippet}
                  </div>
                  <div className="text-slate-400 flex justify-between">
                    <span className="truncate">{ev.reason}</span>
                    <span className="text-slate-500 shrink-0 ml-2">{fmtTime(ev.timestamp)}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Trapped Attackers */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <Skull className="w-5 h-5 text-rose-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Active Shadow Honeypot Traps ({trappedClients.length})
            </h2>
          </div>
          <span className="text-xs text-slate-400">Silently proxied to stateful OpenAPI canary synthesizer</span>
        </div>

        {trappedClients.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            No clients currently trapped in Shadow Honeypot.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                  <th className="py-2 pr-3">Service</th>
                  <th className="py-2 pr-3">Client IP</th>
                  <th className="py-2 pr-3">Vector</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">Hits</th>
                  <th className="py-2 pr-3">Reason</th>
                  {!readonlyDemo && <th className="py-2 text-right">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {trappedClients.map((tc) => (
                  <tr key={`${tc.service_name}-${tc.client_ip}`} className="hover:bg-rose-950/20">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{tc.service_name}</td>
                    <td className="py-2.5 pr-3 font-mono font-semibold text-rose-300">{tc.client_ip}</td>
                    <td className="py-2.5 pr-3">
                      <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30 font-mono uppercase">
                        {tc.attack_type || 'threat'}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-rose-300">{(tc.threat_score * 100).toFixed(0)}%</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{tc.hits}</td>
                    <td className="py-2.5 pr-3 text-slate-300 max-w-md truncate">{tc.reason}</td>
                    {!readonlyDemo && (
                      <td className="py-2.5 text-right">
                        <button
                          onClick={() => onReleaseClient(tc.client_ip)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs bg-slate-800 hover:bg-slate-700 text-slate-200"
                        >
                          <Unlock className="w-3.5 h-3.5" /> Release
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Active Rules + Deploy Form */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Security Rule Matrix ({rules.length})
            </h2>
          </div>

          {!readonlyDemo && (
            <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                placeholder="Rule name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-slate-100 placeholder-slate-500"
              />
              <input
                type="text"
                placeholder="Linear-time regex pattern"
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs font-mono text-slate-100 placeholder-slate-500 w-56"
              />
              <select
                value={action}
                onChange={(e) => setAction(e.target.value as 'block' | 'honeypot')}
                className="px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-slate-200"
              >
                <option value="block">BLOCK (403)</option>
                <option value="honeypot">HONEYPOT</option>
              </select>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 text-xs font-medium"
              >
                <Plus className="w-3.5 h-3.5" /> Deploy Rule
              </button>
            </form>
          )}
        </div>

        {ruleError && (
          <div className="mb-3 px-3 py-2 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">
            {ruleError}
          </div>
        )}

        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-obsidian-900">
              <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                <th className="py-2 pr-3">Rule</th>
                <th className="py-2 pr-3">Scope</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Pattern</th>
                <th className="py-2 pr-3">Hits</th>
                {!readonlyDemo && <th className="py-2 text-right">Manage</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {rules.map((r) => (
                <tr key={r.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3">
                    <div className="font-medium text-slate-100">{r.name}</div>
                    <div className="font-mono text-[10px] text-slate-500">{r.source} &bull; {r.id}</div>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-cyan-300">{r.service_name}</td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={`px-2 py-0.5 rounded font-mono uppercase text-[10px] ${
                        r.status === 'active'
                          ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                          : r.status === 'shadow'
                            ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                            : r.status === 'pending_approval' || r.status === 'pending_review'
                              ? 'bg-violet-500/20 text-violet-300 border border-violet-500/30'
                              : 'bg-slate-700/50 text-slate-400'
                      }`}
                    >
                      {r.status}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 font-mono uppercase text-[10px] text-slate-300">{r.action}</td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-cyan-300/90 max-w-sm truncate" title={r.pattern}>
                    {r.pattern}
                  </td>
                  <td className="py-2.5 pr-3 font-mono font-bold text-slate-200">{r.hit_count}</td>
                  {!readonlyDemo && (
                    <td className="py-2.5 text-right">
                      {r.source !== 'builtin' && (
                        <button
                          onClick={() => onDeleteRule(r.id)}
                          className="p-1.5 rounded hover:bg-rose-500/20 text-slate-400 hover:text-rose-300"
                          title="Delete rule"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Dynamic OpenAPI Shadow Honeypot & Positive-Security Schema Manager */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2.5">
            <FileCode2 className="w-5 h-5 text-cyan-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              OpenAPI 3.x Specs — Positive-Security &amp; Stateful Honeypot ({honeypotSpecs.length} loaded)
            </h2>
          </div>
          <div className="flex gap-1.5 flex-wrap">
            {honeypotSpecs.map((s) => (
              <span key={s} className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[11px] border border-cyan-500/30">
                {s}
              </span>
            ))}
          </div>
        </div>
        {!readonlyDemo && (
          <form onSubmit={handleSpecUpload} className="space-y-2.5">
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={specService}
                onChange={(e) => setSpecService(e.target.value)}
                placeholder="Target service_name (e.g. billing-api)"
                className="px-3 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs font-mono text-slate-100 w-64"
              />
              <select
                value={specMode}
                onChange={(e) => setSpecMode(e.target.value as 'monitor' | 'enforce' | 'off')}
                className="px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-slate-200"
              >
                <option value="monitor">Schema Mode: monitor</option>
                <option value="enforce">Schema Mode: enforce</option>
                <option value="off">Schema Mode: off</option>
              </select>
              <button
                type="submit"
                className="px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 text-xs font-medium"
              >
                Upload OpenAPI 3.x Spec
              </button>
            </div>
            <textarea
              rows={3}
              value={specJson}
              onChange={(e) => setSpecJson(e.target.value)}
              placeholder='{"openapi":"3.0.3","paths":{"/api/v1/users/{id}":{"get":{"responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string","format":"uuid"},"email":{"type":"string","format":"email"}}}}}}}}}}}'
              className="w-full p-2.5 rounded-lg bg-obsidian-950 border border-slate-700 font-mono text-[11px] text-slate-200 placeholder-slate-600"
            />
            {specMsg && <div className="text-xs text-cyan-300 font-mono">{specMsg}</div>}
          </form>
        )}
      </div>

      {/* Shadow Honeypot Forensic Captures */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <Eye className="w-5 h-5 text-amber-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Stateful Shadow Honeypot Forensic Payload Log ({honeypotLogs.length})
            </h2>
          </div>
          <span className="text-xs text-slate-400">Tracks multi-turn sessions, canary issuance &amp; exfiltration reuse</span>
        </div>

        {honeypotLogs.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            No attacker payloads captured yet.
          </div>
        ) : (
          <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
            {honeypotLogs.map((log) => (
              <div key={log.id} className="rounded-lg border border-rose-500/25 bg-rose-950/15 p-3 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                    <span className="font-mono text-cyan-300">[{log.service_name}]</span>
                    <span className="font-mono font-semibold text-rose-300">{log.client_ip}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 font-mono text-slate-200">{log.method}</span>
                    <span className="font-mono text-slate-200 break-all">
                      {log.path}
                      {log.query_string ? `?${log.query_string}` : ''}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    {log.canary_exfiltration_detected && (
                      <span className="px-2 py-0.5 rounded bg-rose-500/30 text-rose-200 border border-rose-400 font-mono font-bold text-[10px] animate-pulse">
                        CANARY EXFILTRATED
                      </span>
                    )}
                    {log.extracted_rule_id && (
                      <span className="px-2 py-0.5 rounded bg-violet-500/20 text-violet-300 border border-violet-500/30 font-mono text-[10px]">
                        {log.extracted_rule_id}
                      </span>
                    )}
                    <span className="font-mono text-slate-500">{fmtTime(log.timestamp)}</span>
                  </div>
                </div>
                {log.body && (
                  <div className="font-mono text-[11px] bg-obsidian-950/80 border border-slate-800 rounded p-2 text-amber-200 break-all">
                    Body: {log.body}
                  </div>
                )}
                <div className="text-slate-400 flex flex-wrap justify-between gap-2">
                  <span>Synthesized: <span className="text-emerald-300">{log.fake_response_summary}</span></span>
                  <span className="text-slate-500">{log.trap_reason}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
