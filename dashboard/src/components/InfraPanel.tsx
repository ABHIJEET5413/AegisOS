import React, { useState } from 'react';
import {
  Server,
  HeartPulse,
  TrendingUp,
  Terminal,
  ChevronDown,
  ChevronUp,
  Sliders,
  Flame,
  Sparkles,
} from 'lucide-react';
import {
  IncidentPostmortem,
  LlmAdvisorStatus,
  MttrIncident,
  ReplicaInfo,
  RuntimeAlert,
  ScalingEvent,
  ServicePolicy,
} from '../types';

interface InfraPanelProps {
  replicas: ReplicaInfo[];
  incidents: MttrIncident[];
  scalingEvents: ScalingEvent[];
  runtimeAlerts: RuntimeAlert[];
  postmortems: IncidentPostmortem[];
  llmAdvisor?: LlmAdvisorStatus;
  services: Record<string, ServicePolicy>;
  avgMttr: number;
  drivers: Record<string, boolean>;
  readonlyDemo?: boolean;
  onUpdateService: (serviceName: string, patch: Record<string, unknown>) => Promise<void>;
  onGeneratePostmortem: (incidentId: number) => Promise<void>;
  onSuggestRule: (incidentId: number) => Promise<void>;
}

const fmtTime = (ts: number) =>
  ts ? new Date(ts * 1000).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '--';

export const InfraPanel: React.FC<InfraPanelProps> = ({
  replicas,
  incidents,
  scalingEvents,
  runtimeAlerts,
  postmortems,
  llmAdvisor,
  services,
  avgMttr,
  drivers,
  readonlyDemo = false,
  onUpdateService,
  onGeneratePostmortem,
  onSuggestRule,
}) => {
  const [expandedIncident, setExpandedIncident] = useState<number | null>(null);
  const serviceNames = Object.keys(services);
  const [editSvc, setEditSvc] = useState(serviceNames[0] || 'default');
  const activePolicy = services[editSvc];
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState('');
  const [llmBusyId, setLlmBusyId] = useState<number | null>(null);
  const [llmMsg, setLlmMsg] = useState('');

  const [driverVal, setDriverVal] = useState(activePolicy?.driver || 'passive');
  const [govVal, setGovVal] = useState(activePolicy?.security.rule_governance || 'shadow');
  const [mlModeVal, setMlModeVal] = useState(activePolicy?.security.ml_mode || 'learning');
  const [scaleUpRps, setScaleUpRps] = useState(String(activePolicy?.scaling.scale_up_rps ?? 80));
  const [maxReplicas, setMaxReplicas] = useState(String(activePolicy?.scaling.max_replicas ?? 6));

  const selectService = (name: string) => {
    setEditSvc(name);
    const p = services[name];
    if (p) {
      setDriverVal(p.driver);
      setGovVal(p.security.rule_governance);
      setMlModeVal(p.security.ml_mode);
      setScaleUpRps(String(p.scaling.scale_up_rps));
      setMaxReplicas(String(p.scaling.max_replicas));
    }
    setSaveMsg('');
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readonlyDemo) return;
    setSaving(true);
    setSaveMsg('');
    try {
      await onUpdateService(editSvc, {
        driver: driverVal,
        security: { rule_governance: govVal, ml_mode: mlModeVal },
        scaling: { scale_up_rps: Number(scaleUpRps) || 80, max_replicas: Number(maxReplicas) || 6 },
      });
      setSaveMsg(`Policy saved for '${editSvc}'.`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Live Service Policy Editor */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2.5">
            <Sliders className="w-5 h-5 text-cyan-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Live Multi-Service Policy Editor
            </h2>
          </div>
          <div className="flex gap-1.5 text-[11px] font-mono">
            {Object.entries(drivers).map(([drv, ok]) => (
              <span
                key={drv}
                className={`px-2 py-0.5 rounded border uppercase ${
                  ok ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-slate-800 text-slate-500 border-slate-700'
                }`}
              >
                {drv}: {ok ? 'ready' : 'offline'}
              </span>
            ))}
          </div>
        </div>

        <form onSubmit={handleSavePolicy} className="grid grid-cols-1 md:grid-cols-6 gap-3 items-end text-xs">
          <div>
            <label className="block text-[10px] uppercase text-slate-400 mb-1">Service</label>
            <select
              value={editSvc}
              onChange={(e) => selectService(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-slate-100 font-mono"
            >
              {(serviceNames.length ? serviceNames : ['default']).map((n) => (
                <option key={n} value={n}>{n}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[10px] uppercase text-slate-400 mb-1">Orchestrator Driver</label>
            <select
              value={driverVal}
              disabled={readonlyDemo}
              onChange={(e) => setDriverVal(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-slate-100 disabled:opacity-50"
            >
              <option value="passive">Passive (Observe + WAF)</option>
              <option value="docker">Docker SDK</option>
              <option value="kubernetes">Kubernetes</option>
              <option value="webhook">HMAC Webhook</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] uppercase text-slate-400 mb-1">Auto-Rule Governance</label>
            <select
              value={govVal}
              disabled={readonlyDemo}
              onChange={(e) => setGovVal(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-slate-100 disabled:opacity-50"
            >
              <option value="shadow">Shadow (Verify 0% FP)</option>
              <option value="approval_required">Approval Required</option>
              <option value="auto_deploy">Auto Deploy</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] uppercase text-slate-400 mb-1">ML Mode</label>
            <select
              value={mlModeVal}
              disabled={readonlyDemo}
              onChange={(e) => setMlModeVal(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-slate-100 disabled:opacity-50"
            >
              <option value="learning">Learning</option>
              <option value="shadow">Shadow</option>
              <option value="active">Active</option>
            </select>
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            <div>
              <label className="block text-[10px] uppercase text-slate-400 mb-1">Up RPS</label>
              <input
                type="number"
                value={scaleUpRps}
                disabled={readonlyDemo}
                onChange={(e) => setScaleUpRps(e.target.value)}
                className="w-full px-2 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 font-mono text-slate-100 disabled:opacity-50"
              />
            </div>
            <div>
              <label className="block text-[10px] uppercase text-slate-400 mb-1">Max Rep</label>
              <input
                type="number"
                value={maxReplicas}
                disabled={readonlyDemo}
                onChange={(e) => setMaxReplicas(e.target.value)}
                className="w-full px-2 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 font-mono text-slate-100 disabled:opacity-50"
              />
            </div>
          </div>
          <button
            type="submit"
            disabled={saving || readonlyDemo}
            className="px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 font-medium disabled:opacity-40"
          >
            {readonlyDemo ? 'Read-Only Sandbox' : saving ? 'Saving...' : 'Apply Policy'}
          </button>
        </form>
        {saveMsg && <div className="mt-2 text-xs font-mono text-emerald-300">{saveMsg}</div>}
      </div>

      {/* eBPF / Runtime Security Alert Bridge (Falco & Cilium Tetragon) */}
      <div className="rounded-xl border border-rose-500/30 bg-obsidian-900/90 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2.5">
            <Flame className="w-5 h-5 text-rose-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              eBPF Runtime Security Alerts — Falco &amp; Cilium Tetragon ({runtimeAlerts.length})
            </h2>
          </div>
          <span className="text-xs text-slate-400">
            Ingests kernel syscall/exec alerts into Pillar 3 quarantine_or_replace
          </span>
        </div>

        {runtimeAlerts.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            No kernel/eBPF runtime compromise alerts reported via /api/v1/runtime/alerts.
          </div>
        ) : (
          <div className="overflow-x-auto max-h-64 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Service / Pod</th>
                  <th className="py-2 pr-3">Rule</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2">Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {runtimeAlerts.map((a) => (
                  <tr key={a.id} className="hover:bg-rose-950/20">
                    <td className="py-2 pr-3 font-mono text-slate-400">{fmtTime(a.timestamp)}</td>
                    <td className="py-2 pr-3 font-mono uppercase text-cyan-300">{a.source}</td>
                    <td className="py-2 pr-3 font-mono text-slate-200">
                      {a.service_name} <span className="text-slate-500">({a.pod_or_container || 'host'})</span>
                    </td>
                    <td className="py-2 pr-3 text-slate-100">{a.rule_name}</td>
                    <td className="py-2 pr-3">
                      <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30 font-mono uppercase text-[10px]">
                        {a.severity}
                      </span>
                    </td>
                    <td className="py-2 font-mono text-amber-300">{a.remediation_action}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Live Replica Fleet */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <Server className="w-5 h-5 text-cyan-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Active Managed Replica Fleet ({replicas.length})
            </h2>
          </div>
        </div>

        {replicas.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            Waiting for SDK heartbeats or driver-discovered replicas...
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3.5">
            {replicas.map((rep) => {
              const isHealthy = rep.status === 'healthy';
              return (
                <div
                  key={`${rep.service_name}-${rep.replica_id}`}
                  className={`rounded-lg border p-3.5 ${
                    isHealthy ? 'border-emerald-500/30 bg-emerald-950/10' : 'border-rose-500/40 bg-rose-950/20'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-slate-100 truncate">{rep.replica_id}</span>
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                        isHealthy ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300 animate-pulse'
                      }`}
                    >
                      {rep.status}
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-cyan-300">
                    {rep.service_name} &bull; {rep.driver_type}
                  </div>
                  <div className="mt-3 grid grid-cols-3 gap-2 text-center">
                    <div className="rounded bg-obsidian-950/70 py-1.5">
                      <div className="text-[10px] text-slate-500">CPU</div>
                      <div className="font-mono text-xs font-semibold text-cyan-300">{rep.cpu_percent.toFixed(1)}%</div>
                    </div>
                    <div className="rounded bg-obsidian-950/70 py-1.5">
                      <div className="text-[10px] text-slate-500">RAM</div>
                      <div className="font-mono text-xs font-semibold text-violet-300">{rep.memory_mb.toFixed(0)}MB</div>
                    </div>
                    <div className="rounded bg-obsidian-950/70 py-1.5">
                      <div className="text-[10px] text-slate-500">Uptime</div>
                      <div className="font-mono text-xs font-semibold text-emerald-300">{rep.uptime_sec.toFixed(0)}s</div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Self-Healing MTTR Incidents + Opt-In LLM Post-Mortems */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2.5">
            <HeartPulse className="w-5 h-5 text-emerald-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Self-Healing MTTR Incident Log ({incidents.length})
            </h2>
          </div>
          <div className="flex items-center gap-3 font-mono text-xs">
            <span className="text-slate-400">
              LLM Advisor: <span className={llmAdvisor?.enabled ? 'text-violet-300' : 'text-slate-500'}>{llmAdvisor?.provider || 'none'}</span>
            </span>
            <span className="text-emerald-300">
              Average MTTR: <span className="font-bold">{avgMttr > 0 ? `${avgMttr.toFixed(2)}s` : 'No outages'}</span>
            </span>
          </div>
        </div>

        {llmMsg && <div className="mb-3 px-3 py-2 rounded-lg bg-violet-950/40 border border-violet-500/35 text-xs text-violet-200 font-mono">{llmMsg}</div>}

        {incidents.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            Zero service crashes or health failures recorded.
          </div>
        ) : (
          <div className="space-y-2.5">
            {incidents.map((inc) => {
              const isOpen = expandedIncident === inc.id;
              return (
                <div key={inc.id} className="rounded-lg border border-slate-800 bg-obsidian-950/70 overflow-hidden">
                  <div className="p-3.5 flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            inc.status === 'healed'
                              ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                              : 'bg-rose-500/20 text-rose-300 border border-rose-500/30 animate-pulse'
                          }`}
                        >
                          {inc.status}
                        </span>
                        <span className="font-mono text-xs text-cyan-300">[{inc.service_name}]</span>
                        <span className="font-mono text-xs font-semibold text-slate-200">
                          {inc.replica_id} &rarr; {inc.new_replica_id || 'healing...'}
                        </span>
                      </div>
                      <div className="text-xs text-slate-300">{inc.failure_reason}</div>
                    </div>

                    <div className="flex items-center gap-2 flex-wrap">
                      <div className="text-right mr-1">
                        <div className="text-[10px] uppercase text-slate-500">MTTR</div>
                        <div className="font-mono text-sm font-bold text-emerald-300">
                          {inc.mttr_seconds > 0 ? `${inc.mttr_seconds.toFixed(2)}s` : '...'}
                        </div>
                      </div>
                      {!readonlyDemo && llmAdvisor?.enabled && (
                        <>
                          <button
                            disabled={llmBusyId === inc.id}
                            onClick={async () => {
                              setLlmBusyId(inc.id);
                              setLlmMsg('');
                              try {
                                await onGeneratePostmortem(inc.id);
                                setLlmMsg(`Draft post-mortem generated for incident #${inc.id}.`);
                              } catch (err) {
                                setLlmMsg(err instanceof Error ? err.message : 'Post-mortem failed');
                              } finally {
                                setLlmBusyId(null);
                              }
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-violet-500/20 hover:bg-violet-500/30 border border-violet-500/40 text-xs text-violet-200"
                          >
                            <Sparkles className="w-3.5 h-3.5" /> Post-Mortem
                          </button>
                          <button
                            disabled={llmBusyId === inc.id}
                            onClick={async () => {
                              setLlmBusyId(inc.id);
                              setLlmMsg('');
                              try {
                                await onSuggestRule(inc.id);
                                setLlmMsg(`Draft virtual-patch saved to Governance Queue for incident #${inc.id}.`);
                              } catch (err) {
                                setLlmMsg(err instanceof Error ? err.message : 'Rule suggestion failed');
                              } finally {
                                setLlmBusyId(null);
                              }
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-xs text-cyan-200"
                          >
                            Draft Patch
                          </button>
                        </>
                      )}
                      <button
                        onClick={() => setExpandedIncident(isOpen ? null : inc.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
                      >
                        <Terminal className="w-3.5 h-3.5 text-amber-400" />
                        Logs
                        {isOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>
                  {isOpen && (
                    <pre className="p-3.5 border-t border-slate-800 bg-black/70 text-[11px] font-mono text-rose-200/90 overflow-x-auto max-h-60 whitespace-pre-wrap">
                      {inc.crash_logs || 'No crash output captured.'}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {postmortems.length > 0 && (
          <div className="mt-5 pt-4 border-t border-slate-800 space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-violet-300 flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5" /> Draft Incident Post-Mortems ({postmortems.length})
            </h3>
            {postmortems.map((pm) => (
              <div key={pm.id} className="rounded-lg border border-violet-500/30 bg-violet-950/15 p-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-violet-300 font-semibold">
                    Incident #{pm.incident_id} [{pm.service_name}] &bull; {pm.provider}/{pm.model}
                  </span>
                  <span className="text-slate-500">{fmtTime(pm.timestamp)}</span>
                </div>
                <div className="text-slate-100">{pm.summary}</div>
                <div className="text-slate-400">Root Cause: {pm.root_cause}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Scaling History */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center gap-2.5 mb-4">
          <TrendingUp className="w-5 h-5 text-amber-400" />
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Autonomous Scaling History ({scalingEvents.length})
          </h2>
        </div>

        {scalingEvents.length === 0 ? (
          <div className="py-5 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-lg">
            No auto-scaling actions triggered yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Service</th>
                  <th className="py-2 pr-3">Direction</th>
                  <th className="py-2 pr-3">Replicas</th>
                  <th className="py-2 pr-3">Trigger</th>
                  <th className="py-2">Emergency Cache</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scalingEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 pr-3 font-mono text-slate-400">{fmtTime(ev.timestamp)}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{ev.service_name}</td>
                    <td className="py-2 pr-3 font-mono uppercase text-amber-300">SCALE {ev.direction}</td>
                    <td className="py-2 pr-3 font-mono font-bold text-slate-100">{ev.from_replicas} &rarr; {ev.to_replicas}</td>
                    <td className="py-2 pr-3 font-mono text-slate-300">{ev.trigger_metric} = {ev.trigger_value}</td>
                    <td className="py-2">{ev.emergency_cache_enabled ? 'ACTIVE' : 'Standby'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
