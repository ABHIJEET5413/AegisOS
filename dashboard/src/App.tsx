import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Cpu,
  FileCheck2,
  HeartPulse,
  KeyRound,
  LogOut,
  Radio,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  Sparkles,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { RadialGauge } from './components/RadialGauge';
import { AuthPrincipalInfo, AutonomousAction, FullEngineState, TrafficEvent } from './types';

const SecurityPanel = lazy(() =>
  import('./components/SecurityPanel').then((m) => ({ default: m.SecurityPanel }))
);
const InfraPanel = lazy(() =>
  import('./components/InfraPanel').then((m) => ({ default: m.InfraPanel }))
);
const PerformancePanel = lazy(() =>
  import('./components/PerformancePanel').then((m) => ({ default: m.PerformancePanel }))
);
const AuditPanel = lazy(() =>
  import('./components/AuditPanel').then((m) => ({ default: m.AuditPanel }))
);

type TabKey = 'warroom' | 'security' | 'infra' | 'performance' | 'audit';
type TrafficFilter = 'ALL' | 'NORMAL' | 'THREAT' | 'OPTIMIZED';

const API_BASE = (import.meta.env.VITE_ENGINE_API_URL as string | undefined) || '';
const TOKEN_STORAGE_KEY = 'aegis_warroom_jwt';

function resolveWsUrl(token: string, serviceName: string): string {
  const explicit = import.meta.env.VITE_ENGINE_WS_URL as string | undefined;
  const base = explicit
    ? explicit
    : `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws/dashboard`;
  const params = new URLSearchParams({ token });
  if (serviceName && serviceName !== '*') params.set('service_name', serviceName);
  return `${base}?${params.toString()}`;
}

const fmtClock = (ts: number) =>
  new Date(ts * 1000).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });

function classifyTrafficColor(decision: string) {
  const d = (decision || 'NORMAL').toUpperCase();
  if (d === 'HONEYPOT' || d === 'BLOCKED') {
    return {
      group: 'THREAT' as const,
      dot: 'bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.8)]',
      row: 'bg-rose-950/25 border-rose-500/25 hover:bg-rose-950/35',
      badge: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    };
  }
  if (d === 'RATE_LIMITED' || d === 'CACHED') {
    return {
      group: 'OPTIMIZED' as const,
      dot: 'bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.8)]',
      row: 'bg-amber-950/20 border-amber-500/25 hover:bg-amber-950/30',
      badge: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    };
  }
  return {
    group: 'NORMAL' as const,
    dot: 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)]',
    row: 'bg-obsidian-950/60 border-slate-800/80 hover:bg-slate-900/70',
    badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  };
}

function pillarBadgeStyle(pillar: string) {
  switch (pillar) {
    case 'security':
      return 'bg-rose-500/20 text-rose-300 border-rose-500/35';
    case 'scaling':
      return 'bg-amber-500/20 text-amber-300 border-amber-500/35';
    case 'healing':
      return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/35';
    case 'performance':
      return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/35';
    default:
      return 'bg-slate-700/40 text-slate-300 border-slate-600/40';
  }
}

export default function App() {
  const [token, setToken] = useState<string>(() => sessionStorage.getItem(TOKEN_STORAGE_KEY) || '');
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [loginError, setLoginError] = useState('');
  const [loggingIn, setLoggingIn] = useState(false);
  const [sandboxAvailable, setSandboxAvailable] = useState(false);
  const [probeResult, setProbeResult] = useState<string>('');

  const [selectedService, setSelectedService] = useState<string>('*');
  const [state, setState] = useState<FullEngineState | null>(null);
  const [principal, setPrincipal] = useState<AuthPrincipalInfo | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [activeTab, setActiveTab] = useState<TabKey>('warroom');
  const [trafficFilter, setTrafficFilter] = useState<TrafficFilter>('ALL');
  const [retrainingService, setRetrainingService] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    fetch(`${API_BASE}/health`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d && d.readonly_demo) setSandboxAvailable(true);
      })
      .catch(() => {});
  }, []);

  const enterSandbox = async () => {
    setLoggingIn(true);
    setLoginError('');
    try {
      const resp = await fetch(`${API_BASE}/api/v1/auth/sandbox-token`, { method: 'POST' });
      if (!resp.ok) {
        setLoginError('Public Read-Only Sandbox is not enabled on this Engine.');
        return;
      }
      const data = await resp.json();
      sessionStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
      setToken(data.access_token);
    } catch {
      setLoginError('Unable to reach AegisOS Engine.');
    } finally {
      setLoggingIn(false);
    }
  };

  const logout = useCallback(() => {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    setToken('');
    setPrincipal(null);
    setState(null);
    setWsConnected(false);
    wsRef.current?.close();
  }, []);

  const authFetch = useCallback(
    async (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers || {});
      if (token) headers.set('Authorization', `Bearer ${token}`);
      const resp = await fetch(`${API_BASE}${path}`, { ...init, headers });
      if (resp.status === 401) {
        logout();
        throw new Error('Session expired or unauthorized');
      }
      return resp;
    },
    [token, logout]
  );

  const fetchSnapshot = useCallback(async () => {
    if (!token) return;
    try {
      const q = selectedService && selectedService !== '*' ? `?service_name=${encodeURIComponent(selectedService)}` : '';
      const resp = await authFetch(`/api/v1/state${q}`);
      if (resp.ok) {
        setState(await resp.json());
      }
    } catch {
      // Handled via authFetch / WS reconnect
    }
  }, [token, selectedService, authFetch]);

  useEffect(() => {
    if (!token) return;
    authFetch('/api/v1/auth/me')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setPrincipal(d);
      })
      .catch(() => {});
  }, [token, authFetch]);

  useEffect(() => {
    if (!token) return;
    fetchSnapshot();
    let reconnectTimer: number | undefined;
    let alive = true;

    const connect = () => {
      if (!alive || !token) return;
      try {
        const ws = new WebSocket(resolveWsUrl(token, selectedService));
        wsRef.current = ws;

        ws.onopen = () => setWsConnected(true);
        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'SNAPSHOT' && msg.state) {
              setState(msg.state);
            } else if (msg.type === 'TRAFFIC_EVENT' && msg.event) {
              const newEv: TrafficEvent = msg.event;
              if (selectedService !== '*' && newEv.service_name !== selectedService) return;
              setState((prev) => {
                if (!prev) return prev;
                const counts = { ...prev.gauges.decision_counts };
                counts[newEv.decision] = (counts[newEv.decision] || 0) + 1;
                return {
                  ...prev,
                  gauges: { ...prev.gauges, decision_counts: counts },
                  traffic: [newEv, ...prev.traffic].slice(0, 120),
                };
              });
            } else if (msg.type === 'TELEMETRY_TICK' && msg.tick) {
              if (selectedService !== '*' && msg.service_name !== selectedService) return;
              setState((prev) => {
                if (!prev) return prev;
                return {
                  ...prev,
                  timeseries: [...prev.timeseries, msg.tick].slice(-90),
                  gauges: {
                    ...prev.gauges,
                    cpu_percent: msg.tick.cpu_percent,
                    memory_mb: msg.tick.memory_mb,
                    memory_percent: msg.tick.memory_percent,
                    rps: msg.tick.rps,
                    active_replicas: msg.tick.active_replicas,
                    avg_mttr: msg.tick.avg_mttr,
                  },
                  replicas: Array.isArray(msg.replicas) ? msg.replicas : prev.replicas,
                };
              });
            } else if (msg.type === 'AUTONOMOUS_ACTION' && msg.action) {
              const act: AutonomousAction = msg.action;
              if (selectedService !== '*' && act.service_name !== selectedService) return;
              setState((prev) => (prev ? { ...prev, actions: [act, ...prev.actions].slice(0, 80) } : prev));
              fetchSnapshot();
            } else if (msg.type === 'RULE_DEPLOYED' || msg.type === 'HONEYPOT_EVENT' || msg.type === 'INCIDENT_UPDATE') {
              fetchSnapshot();
            }
          } catch {
            // Ignore malformed message
          }
        };
        ws.onclose = (ev) => {
          setWsConnected(false);
          if (ev.code === 4401) {
            logout();
            return;
          }
          if (alive) reconnectTimer = window.setTimeout(connect, 2500);
        };
        ws.onerror = () => setWsConnected(false);
      } catch {
        setWsConnected(false);
        if (alive) reconnectTimer = window.setTimeout(connect, 2500);
      }
    };

    connect();
    const poll = window.setInterval(fetchSnapshot, 8000);
    return () => {
      alive = false;
      window.clearInterval(poll);
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      wsRef.current?.close();
    };
  }, [token, selectedService, fetchSnapshot, logout]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    const cred = apiKeyInput.trim();
    if (!cred) return;
    setLoggingIn(true);
    setLoginError('');
    try {
      // Support direct OIDC / Bearer JWT sign-in (header.payload.sig) in addition to Admin/RBAC API keys
      if (cred.split('.').length === 3) {
        const meResp = await fetch(`${API_BASE}/api/v1/auth/me`, {
          headers: { Authorization: `Bearer ${cred}` },
        });
        if (!meResp.ok) {
          setLoginError('Invalid or expired OIDC / JWT Bearer token.');
          return;
        }
        const meData = await meResp.json();
        sessionStorage.setItem(TOKEN_STORAGE_KEY, cred);
        setPrincipal(meData);
        setToken(cred);
        setApiKeyInput('');
        return;
      }
      const resp = await fetch(`${API_BASE}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: cred }),
      });
      if (!resp.ok) {
        setLoginError('Invalid Admin or RBAC API key.');
        return;
      }
      const data = await resp.json();
      sessionStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
      setToken(data.access_token);
      setApiKeyInput('');
    } catch {
      setLoginError('Unable to reach AegisOS Engine.');
    } finally {
      setLoggingIn(false);
    }
  };

  const filteredTraffic = useMemo(() => {
    if (!state) return [];
    if (trafficFilter === 'ALL') return state.traffic;
    return state.traffic.filter((ev) => classifyTrafficColor(ev.decision).group === trafficFilter);
  }, [state, trafficFilter]);

  const chartData = useMemo(() => {
    if (!state) return [];
    return state.timeseries.map((pt) => ({
      time: fmtClock(pt.timestamp),
      rps: pt.rps,
      cpu: pt.cpu_percent,
    }));
  }, [state]);

  // Admin Login Gate when unauthenticated
  if (!token) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4">
        <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-obsidian-900/95 p-7 shadow-2xl shadow-black/50 space-y-6">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-cyan-500 to-emerald-500 p-[1px]">
              <div className="w-full h-full rounded-[11px] bg-obsidian-950 flex items-center justify-center">
                <Shield className="w-6 h-6 text-cyan-400" />
              </div>
            </div>
            <div>
              <h1 className="text-lg font-bold text-white">AegisOS War Room</h1>
              <p className="text-xs text-slate-400">Authenticated Autonomous Control Plane</p>
            </div>
          </div>

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Admin API Key (<code className="text-cyan-300">AEGIS_ADMIN_API_KEY</code>)
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder="Enter your AegisOS Admin API Key"
                  className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                  autoFocus
                />
              </div>
            </div>
            {loginError && (
              <div className="text-xs text-rose-300 bg-rose-950/40 border border-rose-500/40 rounded-lg px-3 py-2">
                {loginError}
              </div>
            )}
            <button
              type="submit"
              disabled={loggingIn}
              className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors disabled:opacity-50"
            >
              {loggingIn ? 'Authenticating...' : 'Sign In to War Room'}
            </button>
            {sandboxAvailable && (
              <button
                type="button"
                disabled={loggingIn}
                onClick={enterSandbox}
                className="w-full py-2.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-200 font-semibold text-sm transition-colors"
              >
                Enter Public Read-Only Sandbox
              </button>
            )}
          </form>
        </div>
      </div>
    );
  }

  const g = state?.gauges;
  const counts = g?.decision_counts || {};
  const normalCount = counts.NORMAL || 0;
  const redCount = (counts.HONEYPOT || 0) + (counts.BLOCKED || 0);
  const yellowCount = (counts.CACHED || 0) + (counts.RATE_LIMITED || 0);
  const totalCount = Math.max(1, normalCount + redCount + yellowCount);
  const allServiceNames = Object.keys(state?.services || {});

  return (
    <div className="min-h-screen flex flex-col">
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-obsidian-950/90 backdrop-blur-md">
        <div className="max-w-[1600px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-500 to-emerald-500 p-[1px]">
              <div className="w-full h-full rounded-[11px] bg-obsidian-950 flex items-center justify-center">
                <Shield className="w-5 h-5 text-cyan-400" />
              </div>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">AegisOS</h1>
                <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                  v7.0 WAR ROOM
                </span>
                {principal && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold uppercase bg-violet-500/15 text-violet-300 border border-violet-500/35">
                    {principal.role}
                    {principal.auth_method === 'oidc' ? ' • OIDC' : ''}
                  </span>
                )}
                {state?.engine.readonly_demo && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                    READ-ONLY SANDBOX
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 hidden sm:block">
                Multi-Service Autonomous Cyber-Immune &amp; Self-Healing Control Plane
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5 flex-wrap justify-end">
            {/* Multi-Service Selector */}
            <select
              value={selectedService}
              onChange={(e) => setSelectedService(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-obsidian-900 border border-slate-700 text-xs font-mono text-cyan-300"
              aria-label="Select protected service"
            >
              <option value="*">All Services ({allServiceNames.length})</option>
              {allServiceNames.map((svc) => (
                <option key={svc} value={svc}>{svc}</option>
              ))}
            </select>

            {state?.engine.emergency_cache_enabled && (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-amber-500/20 text-amber-300 border border-amber-500/40 animate-pulse">
                <Zap className="w-3.5 h-3.5" /> EMERGENCY CACHE
              </span>
            )}

            <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono bg-slate-800/80 text-slate-300 border border-slate-700/80">
              <Server className="w-3.5 h-3.5 text-cyan-400" />
              SDKs: {state?.engine.connected_sdks.length ?? 0} &bull; {state?.engine.storage_backend?.toUpperCase() || 'SQLITE'}
            </span>

            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold border ${
                wsConnected
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                  : 'bg-amber-500/15 text-amber-300 border-amber-500/35'
              }`}
            >
              <Radio className={`w-3.5 h-3.5 ${wsConnected ? 'animate-pulse' : ''}`} />
              {wsConnected ? 'LIVE' : 'SYNC'}
            </span>

            <button
              onClick={fetchSnapshot}
              className="p-2 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-300 border border-slate-700/80"
              title="Refresh snapshot"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              onClick={logout}
              className="p-2 rounded-lg bg-slate-800/80 hover:bg-rose-900/50 text-slate-300 hover:text-rose-300 border border-slate-700/80"
              title="Sign out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="max-w-[1600px] mx-auto px-4 sm:px-6 flex items-center gap-1 border-t border-slate-800/60 overflow-x-auto">
          {[
            { key: 'warroom', label: 'War Room Live', icon: Activity },
            {
              key: 'security',
              label: `Security, Governance & Honeypot (${state?.gauges.pending_rules ?? 0} pending)`,
              icon: ShieldAlert,
            },
            {
              key: 'infra',
              label: `Services, Replicas & Healing (${state?.replicas.length ?? 0})`,
              icon: HeartPulse,
            },
            { key: 'performance', label: 'Performance, DB Health & ML', icon: Cpu },
            {
              key: 'audit',
              label: `Audit Trail & RBAC (${state?.audit_logs?.length ?? 0})`,
              icon: FileCheck2,
            },
          ].map(({ key, label, icon: Icon }) => (
            <button
              key={key}
              onClick={() => setActiveTab(key as TabKey)}
              className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
                activeTab === key
                  ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {label}
            </button>
          ))}
        </div>
      </header>

      <main className="flex-1 max-w-[1600px] w-full mx-auto px-4 sm:px-6 py-5 space-y-5">
        {!state ? (
          <div className="py-24 text-center space-y-3">
            <div className="w-10 h-10 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto" />
            <div className="text-sm text-slate-400 font-mono">Loading AegisOS Control Plane...</div>
          </div>
        ) : activeTab === 'security' ? (
          <Suspense
            fallback={
              <div className="py-16 text-center text-xs text-slate-400 font-mono">Loading Security Panel...</div>
            }
          >
            <SecurityPanel
            selectedService={selectedService}
            rules={state.rules}
            trappedClients={state.trapped_clients}
            honeypotLogs={state.honeypot_logs}
            honeypotSpecs={state.honeypot_specs}
            schemaViolations={state.schema_violations || []}
            bolaAlerts={state.bola_alerts || []}
            raspEvents={state.rasp_events || []}
            recentTraffic={state.traffic || []}
            schemas={state.engine.schemas || {}}
            readonlyDemo={Boolean(state.engine.readonly_demo)}
            onCreateRule={async (payload) => {
              const r = await authFetch('/api/v1/rules', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
              });
              if (!r.ok) {
                const err = await r.json().catch(() => ({}));
                throw new Error(err.detail || 'Rule rejected');
              }
              await fetchSnapshot();
            }}
            onApproveRule={async (ruleId) => {
              await authFetch(`/api/v1/rules/${encodeURIComponent(ruleId)}/approve`, { method: 'POST' });
              await fetchSnapshot();
            }}
            onRejectRule={async (ruleId) => {
              await authFetch(`/api/v1/rules/${encodeURIComponent(ruleId)}/reject`, { method: 'POST' });
              await fetchSnapshot();
            }}
            onDeleteRule={async (ruleId) => {
              await authFetch(`/api/v1/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
              await fetchSnapshot();
            }}
            onReleaseClient={async (ip) => {
              const q = selectedService !== '*' ? `?service_name=${encodeURIComponent(selectedService)}` : '';
              await authFetch(`/api/v1/clients/${encodeURIComponent(ip)}/release${q}`, { method: 'POST' });
              await fetchSnapshot();
            }}
            onUploadSpec={async (svcName, specObj, mode) => {
              const r = await authFetch(`/api/v1/schemas/${encodeURIComponent(svcName)}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ spec: specObj, mode }),
              });
              if (!r.ok) {
                const err = await r.json().catch(() => ({}));
                throw new Error(err.detail || 'Spec upload failed');
              }
              await fetchSnapshot();
            }}
            onSetSchemaMode={async (svcName, mode) => {
              await authFetch(`/api/v1/schemas/${encodeURIComponent(svcName)}/mode`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ mode }),
              });
              await fetchSnapshot();
            }}
          />
          </Suspense>
        ) : activeTab === 'infra' ? (
          <Suspense
            fallback={
              <div className="py-16 text-center text-xs text-slate-400 font-mono">Loading Infrastructure Panel...</div>
            }
          >
            <InfraPanel
            replicas={state.replicas}
            incidents={state.incidents}
            scalingEvents={state.scaling_events}
            runtimeAlerts={state.runtime_alerts || []}
            postmortems={state.postmortems || []}
            llmAdvisor={state.engine.llm_advisor}
            services={state.services}
            avgMttr={state.gauges.avg_mttr}
            drivers={state.engine.drivers}
            readonlyDemo={Boolean(state.engine.readonly_demo)}
            onUpdateService={async (svcName, patch) => {
              await authFetch(`/api/v1/services/${encodeURIComponent(svcName)}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(patch),
              });
              await fetchSnapshot();
            }}
            onGeneratePostmortem={async (incidentId) => {
              const r = await authFetch(`/api/v1/incidents/${incidentId}/postmortem`, { method: 'POST' });
              if (!r.ok) {
                const err = await r.json().catch(() => ({}));
                throw new Error(err.detail || 'Post-mortem generation failed');
              }
              await fetchSnapshot();
            }}
            onSuggestRule={async (incidentId) => {
              const r = await authFetch(`/api/v1/incidents/${incidentId}/suggest-rule`, { method: 'POST' });
              if (!r.ok) {
                const err = await r.json().catch(() => ({}));
                throw new Error(err.detail || 'Rule suggestion failed');
              }
              await fetchSnapshot();
            }}
          />
          </Suspense>
        ) : activeTab === 'performance' ? (
          <Suspense
            fallback={
              <div className="py-16 text-center text-xs text-slate-400 font-mono">Loading Performance Panel...</div>
            }
          >
            <PerformancePanel
            endpoints={state.endpoints}
            rateLimits={state.rate_limits}
            mlModels={state.ml_models}
            dbHealth={state.db_health}
            retrainingService={retrainingService}
            onRetrainMl={async (svcName) => {
              setRetrainingService(svcName);
              try {
                await authFetch(`/api/v1/ml/${encodeURIComponent(svcName)}/retrain`, { method: 'POST' });
                await fetchSnapshot();
              } finally {
                setRetrainingService(null);
              }
            }}
          />
          </Suspense>
        ) : activeTab === 'audit' ? (
          <Suspense
            fallback={
              <div className="py-16 text-center text-xs text-slate-400 font-mono">Loading Audit Trail &amp; RBAC...</div>
            }
          >
            <AuditPanel
              logs={state.audit_logs || []}
              chain={state.audit_chain}
              principal={principal}
              oidcEnabled={Boolean(state.engine.oidc_enabled || principal?.oidc_enabled)}
              onVerifyChain={async () => {
                const r = await authFetch('/api/v1/audit/verify');
                return r.ok ? r.json() : null;
              }}
            />
          </Suspense>
        ) : (
          <>
            {state.engine.readonly_demo && (
              <section className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <span className="font-semibold text-emerald-300">Interactive Live Sandbox Mode:</span>{' '}
                  <span className="text-slate-300">
                    Destructive admin mutations are disabled. Trigger safe live Engine probes to inspect real-time decisions:
                  </span>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  {(
                    [
                      ['benign', 'Benign Request'],
                      ['sqli', 'SQLi Probe'],
                      ['xss', 'XSS Probe'],
                      ['graphql_abuse', 'GraphQL Abuse'],
                    ] as const
                  ).map(([kind, label]) => (
                    <button
                      key={kind}
                      onClick={async () => {
                        const r = await authFetch('/api/v1/sandbox/probe', {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          body: JSON.stringify({ probe: kind }),
                        });
                        if (r.ok) {
                          const d = await r.json();
                          setProbeResult(`${label} -> ${d.decision} (${d.reason || 'clean'})`);
                          fetchSnapshot();
                        }
                      }}
                      className="px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 font-mono"
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {probeResult && <div className="w-full font-mono text-[11px] text-cyan-300">{probeResult}</div>}
              </section>
            )}
            <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3.5">
              <RadialGauge
                label="CPU Load"
                value={g?.cpu_percent ?? 0}
                max={100}
                displayValue={`${(g?.cpu_percent ?? 0).toFixed(1)}%`}
                subtitle="Avg across fleet"
                accent={(g?.cpu_percent ?? 0) > 75 ? 'rose' : 'cyan'}
              />
              <RadialGauge
                label="RAM Usage"
                value={g?.memory_mb ?? 0}
                max={1024}
                displayValue={`${(g?.memory_mb ?? 0).toFixed(0)} MB`}
                subtitle={`${(g?.memory_percent ?? 0).toFixed(1)}% host`}
                accent="violet"
              />
              <RadialGauge
                label="Throughput"
                value={g?.rps ?? 0}
                max={120}
                displayValue={`${(g?.rps ?? 0).toFixed(1)}/s`}
                subtitle={state.engine.redis_connected ? 'Redis HA active' : 'Local memory state'}
                accent={(g?.rps ?? 0) > 50 ? 'amber' : 'emerald'}
              />
              <RadialGauge
                label="Active Replicas"
                value={g?.active_replicas ?? 0}
                max={Math.max(4, g?.total_replicas ?? 4)}
                displayValue={`${g?.active_replicas ?? 0} / ${g?.total_replicas ?? 0}`}
                subtitle={`${allServiceNames.length} service(s)`}
                accent="emerald"
              />
              <RadialGauge
                label="Avg MTTR"
                value={Math.min(30, g?.avg_mttr ?? 0)}
                max={30}
                displayValue={g && g.avg_mttr > 0 ? `${g.avg_mttr.toFixed(2)}s` : '0.00s'}
                subtitle={`${state.incidents.length} incident(s)`}
                accent="cyan"
              />
              <RadialGauge
                label="Traps & Rules"
                value={g?.trapped_attackers ?? 0}
                max={10}
                displayValue={`${g?.trapped_attackers ?? 0} / ${g?.active_rules ?? 0}`}
                subtitle={`${g?.pending_rules ?? 0} awaiting review`}
                accent={(g?.trapped_attackers ?? 0) > 0 ? 'rose' : 'emerald'}
              />
            </section>

            <section className="grid grid-cols-1 xl:grid-cols-3 gap-4">
              <div className="xl:col-span-2 rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-4">
                <div className="flex items-center justify-between mb-3">
                  <div>
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Real-Time RPS &amp; CPU Telemetry
                    </h2>
                    <p className="text-[11px] text-slate-500">Multi-service sliding-window feed</p>
                  </div>
                </div>
                <div className="h-48">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={chartData}>
                      <defs>
                        <linearGradient id="rpsGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                          <stop offset="95%" stopColor="#22d3ee" stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="cpuGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#a78bfa" stopOpacity={0.25} />
                          <stop offset="95%" stopColor="#a78bfa" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(51,65,85,0.35)" />
                      <XAxis dataKey="time" stroke="#64748b" fontSize={10} tickLine={false} />
                      <YAxis stroke="#64748b" fontSize={10} tickLine={false} width={36} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#090f1d',
                          borderColor: '#1e293b',
                          borderRadius: '0.5rem',
                          fontSize: '12px',
                        }}
                      />
                      <Area type="monotone" dataKey="rps" stroke="#22d3ee" strokeWidth={2} fill="url(#rpsGrad)" isAnimationActive={false} />
                      <Area type="monotone" dataKey="cpu" stroke="#a78bfa" strokeWidth={1.8} fill="url(#cpuGrad)" isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-4 flex flex-col justify-between">
                <div>
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                    Traffic Classification
                  </h2>
                  <div className="h-3 rounded-full overflow-hidden bg-slate-800 flex mb-4">
                    <div className="bg-emerald-500" style={{ width: `${(normalCount / totalCount) * 100}%` }} />
                    <div className="bg-amber-400" style={{ width: `${(yellowCount / totalCount) * 100}%` }} />
                    <div className="bg-rose-500" style={{ width: `${(redCount / totalCount) * 100}%` }} />
                  </div>
                  <div className="grid grid-cols-3 gap-2 text-center">
                    <div className="rounded-lg bg-emerald-950/25 border border-emerald-500/25 p-2.5">
                      <div className="text-[10px] uppercase text-emerald-400">Normal</div>
                      <div className="font-mono text-lg font-bold text-emerald-300">{normalCount}</div>
                    </div>
                    <div className="rounded-lg bg-amber-950/25 border border-amber-500/25 p-2.5">
                      <div className="text-[10px] uppercase text-amber-400">Cached/RL</div>
                      <div className="font-mono text-lg font-bold text-amber-300">{yellowCount}</div>
                    </div>
                    <div className="rounded-lg bg-rose-950/25 border border-rose-500/25 p-2.5">
                      <div className="text-[10px] uppercase text-rose-400">Trapped/Blk</div>
                      <div className="font-mono text-lg font-bold text-rose-300">{redCount}</div>
                    </div>
                  </div>
                </div>
              </div>
            </section>

            <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              <div className="xl:col-span-7 rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-4 flex flex-col">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-emerald-400" />
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                      Live Color-Coded Traffic Stream
                    </h2>
                  </div>
                  <div className="flex items-center gap-1 text-[11px]">
                    {(
                      [
                        ['ALL', 'All'],
                        ['NORMAL', 'Normal'],
                        ['THREAT', 'Honeypot/Blocked'],
                        ['OPTIMIZED', 'Cached/Limited'],
                      ] as const
                    ).map(([key, label]) => (
                      <button
                        key={key}
                        onClick={() => setTrafficFilter(key)}
                        className={`px-2 py-1 rounded-md font-medium ${
                          trafficFilter === key ? 'bg-slate-700 text-white' : 'bg-obsidian-950 text-slate-400'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-1.5 max-h-[430px] overflow-y-auto pr-1 font-mono text-[11px]">
                  {filteredTraffic.length === 0 ? (
                    <div className="py-12 text-center text-slate-500 font-sans text-xs">
                      Waiting for live HTTP traffic from connected AegisOS SDKs...
                    </div>
                  ) : (
                    filteredTraffic.map((ev, idx) => {
                      const style = classifyTrafficColor(ev.decision);
                      return (
                        <div
                          key={`${ev.timestamp}-${idx}`}
                          className={`rounded-lg border px-3 py-2 flex items-center justify-between gap-2 ${style.row}`}
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span className={`w-2 h-2 rounded-full shrink-0 ${style.dot}`} />
                            <span className="text-slate-500 shrink-0">{fmtClock(ev.timestamp)}</span>
                            <span className="text-cyan-400 shrink-0">[{ev.service_name}]</span>
                            <span className="px-1.5 py-0.5 rounded bg-slate-800/90 text-slate-200 shrink-0">{ev.method}</span>
                            <span className="text-slate-100 truncate">{ev.path}{ev.query_string ? `?${ev.query_string}` : ''}</span>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            {ev.paranoia_level && ev.paranoia_level > 1 && (
                              <span className="px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300 border border-violet-500/40 text-[10px]">
                                PL{ev.paranoia_level}
                              </span>
                            )}
                            {ev.ja4 && (
                              <span className="hidden xl:inline text-[10px] text-slate-500" title={`JA4: ${ev.ja4}`}>
                                {ev.ja4.slice(0, 10)}
                              </span>
                            )}
                            <span className="text-slate-400 hidden sm:inline">{ev.client_ip}</span>
                            <span className="text-cyan-300 w-14 text-right">{ev.latency_ms.toFixed(1)}ms</span>
                            <span className={`px-2 py-0.5 rounded border text-[10px] font-bold uppercase ${style.badge}`}>
                              {ev.decision}
                            </span>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              <div className="xl:col-span-5 rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-4 flex flex-col">
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2">
                    <Sparkles className="w-4 h-4 text-cyan-400" />
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                      Autonomous MAPE-K Actions
                    </h2>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500">{state.actions.length} events</span>
                </div>
                <div className="space-y-2 max-h-[430px] overflow-y-auto pr-1">
                  {state.actions.map((act) => (
                    <div key={act.id} className="rounded-lg border border-slate-800/90 bg-obsidian-950/75 p-3 text-xs space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className={`px-2 py-0.5 rounded border font-mono text-[10px] font-bold uppercase ${pillarBadgeStyle(act.pillar)}`}>
                            {act.pillar}
                          </span>
                          <span className="font-mono text-[10px] text-cyan-300">[{act.service_name}]</span>
                          <span className="font-mono text-[10px] text-slate-400">{act.action_type}</span>
                        </div>
                        <span className="font-mono text-[10px] text-slate-500">{fmtClock(act.timestamp)}</span>
                      </div>
                      <p className="text-slate-200 leading-relaxed">{act.summary}</p>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          </>
        )}
      </main>
    </div>
  );
}
