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
} from 'lucide-react';
import { HoneypotLog, SecurityRule, TrappedClient } from '../types';

interface SecurityPanelProps {
  selectedService: string;
  rules: SecurityRule[];
  trappedClients: TrappedClient[];
  honeypotLogs: HoneypotLog[];
  honeypotSpecs: string[];
  onCreateRule: (payload: { service_name: string; name: string; pattern: string; action: string }) => Promise<void>;
  onApproveRule: (ruleId: string) => Promise<void>;
  onRejectRule: (ruleId: string) => Promise<void>;
  onDeleteRule: (ruleId: string) => Promise<void>;
  onReleaseClient: (ip: string) => Promise<void>;
  onUploadSpec: (serviceName: string, specObj: Record<string, unknown>) => Promise<void>;
}

const fmtTime = (ts: number) =>
  new Date(ts * 1000).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });

export const SecurityPanel: React.FC<SecurityPanelProps> = ({
  selectedService,
  rules,
  trappedClients,
  honeypotLogs,
  honeypotSpecs,
  onCreateRule,
  onApproveRule,
  onRejectRule,
  onDeleteRule,
  onReleaseClient,
  onUploadSpec,
}) => {
  const [name, setName] = useState('');
  const [pattern, setPattern] = useState('');
  const [action, setAction] = useState<'block' | 'honeypot'>('block');
  const [ruleError, setRuleError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [specService, setSpecService] = useState(selectedService === '*' ? 'default' : selectedService);
  const [specJson, setSpecJson] = useState('');
  const [specMsg, setSpecMsg] = useState('');

  const governanceQueue = rules.filter((r) => r.status === 'pending_approval' || r.status === 'shadow');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !pattern.trim()) return;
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
    setSpecMsg('');
    try {
      const parsed = JSON.parse(specJson);
      await onUploadSpec(specService.trim() || 'default', parsed);
      setSpecMsg(`OpenAPI spec registered for '${specService.trim() || 'default'}'.`);
      setSpecJson('');
    } catch (err) {
      setSpecMsg(err instanceof Error ? err.message : 'Invalid OpenAPI JSON');
    }
  };

  return (
    <div className="space-y-6">
      {/* Adaptive Immunity Governance Queue (Shadow + Approval Required) */}
      <div className="rounded-xl border border-violet-500/35 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-violet-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Auto-Rule Governance Queue ({governanceQueue.length})
            </h2>
          </div>
          <span className="text-xs text-slate-400">
            ReDoS-safe &amp; validated 0% FP on live normal traffic; promote or reject before enforcement
          </span>
        </div>

        {governanceQueue.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            No pending or shadow auto-rules awaiting review.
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
                    <span className="font-mono text-[10px] text-slate-400">svc={r.service_name}</span>
                    {r.status === 'shadow' && (
                      <span className="font-mono text-[10px] text-amber-300">shadow hits: {r.shadow_hits}</span>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-cyan-300 break-all">{r.pattern}</div>
                </div>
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
              </div>
            ))}
          </div>
        )}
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
          <span className="text-xs text-slate-400">Silently proxied to OpenAPI dynamic canary synthesizer</span>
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
                  <th className="py-2 text-right">Action</th>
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
                    <td className="py-2.5 text-right">
                      <button
                        onClick={() => onReleaseClient(tc.client_ip)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs bg-slate-800 hover:bg-slate-700 text-slate-200"
                      >
                        <Unlock className="w-3.5 h-3.5" /> Release
                      </button>
                    </td>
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
                <th className="py-2 text-right">Manage</th>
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
                            : r.status === 'pending_approval'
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
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Dynamic OpenAPI Shadow Honeypot Spec Manager */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2.5">
            <FileCode2 className="w-5 h-5 text-cyan-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Dynamic Shadow Honeypot OpenAPI Specs ({honeypotSpecs.length} loaded)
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
        <form onSubmit={handleSpecUpload} className="space-y-2.5">
          <div className="flex gap-2">
            <input
              type="text"
              value={specService}
              onChange={(e) => setSpecService(e.target.value)}
              placeholder="Target service_name (e.g. billing-api)"
              className="px-3 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs font-mono text-slate-100 w-64"
            />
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
      </div>

      {/* Shadow Honeypot Forensic Captures */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <Eye className="w-5 h-5 text-amber-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Shadow Honeypot Forensic Payload Log ({honeypotLogs.length})
            </h2>
          </div>
          <span className="text-xs text-slate-400">Tracks canary issuance &amp; token exfiltration reuse</span>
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
