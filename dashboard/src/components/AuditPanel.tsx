import React, { useMemo, useState } from 'react';
import { CheckCircle2, FileCheck2, Lock, RefreshCw, ShieldAlert, UserCheck } from 'lucide-react';
import { AuditChainStatus, AuditLogEntry, AuthPrincipalInfo } from '../types';

interface Props {
  logs: AuditLogEntry[];
  chain?: AuditChainStatus;
  principal: AuthPrincipalInfo | null;
  oidcEnabled: boolean;
  onVerifyChain: () => Promise<AuditChainStatus | null>;
}

const fmtDate = (ts: number) =>
  new Date(ts * 1000).toLocaleString([], {
    hour12: false,
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });

function roleBadgeStyle(role: string) {
  switch (role) {
    case 'admin':
      return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40';
    case 'secops':
      return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
    case 'sre':
      return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
    default:
      return 'bg-slate-700/40 text-slate-300 border-slate-600/40';
  }
}

export const AuditPanel: React.FC<Props> = ({ logs, chain, principal, oidcEnabled, onVerifyChain }) => {
  const [verifying, setVerifying] = useState(false);
  const [liveChain, setLiveChain] = useState<AuditChainStatus | null>(null);
  const [filterText, setFilterText] = useState('');

  const effChain = liveChain || chain;

  const filteredLogs = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return logs;
    return logs.filter(
      (l) =>
        l.actor.toLowerCase().includes(q) ||
        l.action.toLowerCase().includes(q) ||
        l.resource.toLowerCase().includes(q) ||
        l.service_name.toLowerCase().includes(q) ||
        l.role.toLowerCase().includes(q)
    );
  }, [logs, filterText]);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await onVerifyChain();
      if (res) setLiveChain(res);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Cryptographic Hash Chain Verification Card */}
        <section
          className={`rounded-xl border p-4 space-y-3 ${
            effChain?.valid === false
              ? 'border-rose-500/50 bg-rose-950/25'
              : 'border-emerald-500/35 bg-obsidian-900/90'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {effChain?.valid === false ? (
                <ShieldAlert className="w-5 h-5 text-rose-400" />
              ) : (
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              )}
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  Tamper-Evident SHA-256 Audit Chain
                </h2>
                <p className="text-[11px] text-slate-400">
                  Every control-plane mutation is cryptographically linked to its predecessor
                </p>
              </div>
            </div>
            <button
              onClick={handleVerify}
              disabled={verifying}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-xs font-mono disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
              {verifying ? 'Verifying...' : 'Verify Chain'}
            </button>
          </div>

          <div className="grid grid-cols-3 gap-2 text-xs font-mono">
            <div className="rounded-lg bg-obsidian-950/75 border border-slate-800 p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">Integrity</div>
              <div className={`font-bold mt-0.5 ${effChain?.valid === false ? 'text-rose-400' : 'text-emerald-300'}`}>
                {effChain ? (effChain.valid ? 'INTACT' : `TAMPERED (#${effChain.first_tampered_id})`) : 'READY'}
              </div>
            </div>
            <div className="rounded-lg bg-obsidian-950/75 border border-slate-800 p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">Verified Entries</div>
              <div className="font-bold text-slate-100 mt-0.5">{effChain?.checked_entries ?? logs.length}</div>
            </div>
            <div className="rounded-lg bg-obsidian-950/75 border border-slate-800 p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">Head SHA-256</div>
              <div className="text-cyan-300 truncate mt-0.5" title={effChain?.head_hash || ''}>
                {effChain?.head_hash ? `${effChain.head_hash.slice(0, 14)}...` : 'genesis'}
              </div>
            </div>
          </div>
          {effChain?.reason && <p className="text-[11px] font-mono text-slate-400">{effChain.reason}</p>}
        </section>

        {/* Active RBAC Principal & OIDC SSO Identity Card */}
        <section className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <UserCheck className="w-5 h-5 text-cyan-400" />
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  Enterprise RBAC &amp; OIDC/SSO Session
                </h2>
                <p className="text-[11px] text-slate-400">
                  4-role multi-tenant access control (viewer, secops, sre, admin)
                </p>
              </div>
            </div>
            <span
              className={`px-2.5 py-0.5 rounded-full border text-[10px] font-mono font-semibold uppercase ${
                oidcEnabled
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                  : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}
            >
              OIDC/JWKS: {oidcEnabled ? 'ENABLED' : 'OPT-IN OFF'}
            </span>
          </div>

          <div className="grid grid-cols-3 gap-2 text-xs font-mono">
            <div className="rounded-lg bg-obsidian-950/75 border border-slate-800 p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">Principal</div>
              <div className="text-slate-100 truncate mt-0.5">{principal?.subject || 'admin'}</div>
            </div>
            <div className="rounded-lg bg-obsidian-950/75 border border-slate-800 p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">Role / Auth</div>
              <div className="mt-0.5 flex items-center gap-1.5">
                <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${roleBadgeStyle(principal?.role || 'admin')}`}>
                  {principal?.role || 'admin'}
                </span>
                <span className="text-slate-400 text-[10px]">{principal?.auth_method || 'jwt'}</span>
              </div>
            </div>
            <div className="rounded-lg bg-obsidian-950/75 border border-slate-800 p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">Tenant Scope</div>
              <div className="text-cyan-300 truncate mt-0.5">
                {(principal?.allowed_services || ['*']).join(', ')}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 text-[11px] text-slate-400">
            <Lock className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <span>
              Zero paid IdP required: configure <code>AEGIS_OIDC_ISSUER</code> + <code>AEGIS_OIDC_JWKS_URL</code> for Keycloak, Authentik, Dex, Okta, or Auth0.
            </span>
          </div>
        </section>
      </div>

      {/* Immutable Audit Log Ledger */}
      <section className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileCheck2 className="w-4 h-4 text-cyan-400" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Control-Plane Audit Trail ({filteredLogs.length})
            </h2>
          </div>
          <input
            type="text"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Filter by actor, role, action, or service..."
            className="px-3 py-1.5 rounded-lg bg-obsidian-950 border border-slate-700 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-64"
          />
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-400">
                <th className="py-2 pr-3">#</th>
                <th className="py-2 pr-3">Time</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Role</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Service</th>
                <th className="py-2 pr-3">Resource</th>
                <th className="py-2">Entry SHA-256</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-500 font-sans">
                    No audit mutations recorded yet. Admin, SecOps, and SRE policy changes appear here automatically.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-900/60">
                    <td className="py-2 pr-3 text-slate-500">{entry.id}</td>
                    <td className="py-2 pr-3 text-slate-400 whitespace-nowrap">{fmtDate(entry.timestamp)}</td>
                    <td className="py-2 pr-3 text-slate-100">{entry.actor}</td>
                    <td className="py-2 pr-3">
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${roleBadgeStyle(entry.role)}`}>
                        {entry.role}
                      </span>
                    </td>
                    <td className="py-2 pr-3 text-cyan-300">{entry.action}</td>
                    <td className="py-2 pr-3 text-slate-300">{entry.service_name}</td>
                    <td className="py-2 pr-3 text-slate-400 truncate max-w-[220px]" title={entry.resource}>
                      {entry.resource}
                    </td>
                    <td className="py-2 text-emerald-300/90" title={entry.entry_hash}>
                      {entry.entry_hash.slice(0, 16)}...
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
