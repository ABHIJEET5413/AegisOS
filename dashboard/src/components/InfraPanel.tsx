import React, { useState } from 'react';
import { Server, HeartPulse, TrendingUp, Terminal, ChevronDown, ChevronUp, Sliders } from 'lucide-react';
import { MttrIncident, ReplicaInfo, ScalingEvent, ServicePolicy } from '../types';

interface InfraPanelProps {
  replicas: ReplicaInfo[];
  incidents: MttrIncident[];
  scalingEvents: ScalingEvent[];
  services: Record<string, ServicePolicy>;
  avgMttr: number;
  drivers: Record<string, boolean>;
  onUpdateService: (serviceName: string, patch: Record<string, unknown>) => Promise<void>;
}

const fmtTime = (ts: number) =>
  ts ? new Date(ts * 1000).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '--';

export const InfraPanel: React.FC<InfraPanelProps> = ({
  replicas,
  incidents,
  scalingEvents,
  services,
  avgMttr,
  drivers,
  onUpdateService,
}) => {
  const [expandedIncident, setExpandedIncident] = useState<number | null>(null);
  const serviceNames = Object.keys(services);
  const [editSvc, setEditSvc] = useState(serviceNames[0] || 'default');
  const activePolicy = services[editSvc];
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState('');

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
              onChange={(e) => setDriverVal(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-slate-100"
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
              onChange={(e) => setGovVal(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-slate-100"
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
              onChange={(e) => setMlModeVal(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-slate-100"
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
                onChange={(e) => setScaleUpRps(e.target.value)}
                className="w-full px-2 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[10px] uppercase text-slate-400 mb-1">Max Rep</label>
              <input
                type="number"
                value={maxReplicas}
                onChange={(e) => setMaxReplicas(e.target.value)}
                className="w-full px-2 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 font-mono text-slate-100"
              />
            </div>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 font-medium"
          >
            {saving ? 'Saving...' : 'Apply Policy'}
          </button>
        </form>
        {saveMsg && <div className="mt-2 text-xs font-mono text-emerald-300">{saveMsg}</div>}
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

      {/* Self-Healing MTTR Incidents */}
      <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <HeartPulse className="w-5 h-5 text-emerald-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Self-Healing MTTR Incident Log ({incidents.length})
            </h2>
          </div>
          <div className="font-mono text-xs text-emerald-300">
            Average MTTR: <span className="font-bold">{avgMttr > 0 ? `${avgMttr.toFixed(2)}s` : 'No outages'}</span>
          </div>
        </div>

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

                    <div className="flex items-center gap-3">
                      <div className="text-right">
                        <div className="text-[10px] uppercase text-slate-500">MTTR</div>
                        <div className="font-mono text-sm font-bold text-emerald-300">
                          {inc.mttr_seconds > 0 ? `${inc.mttr_seconds.toFixed(2)}s` : '...'}
                        </div>
                      </div>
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
