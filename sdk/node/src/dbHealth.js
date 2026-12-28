'use strict';

/**
 * Pillar 4 DB Health + v5.0 Opt-In Code-Sink RASP for Node.js (`pg`, `mysql2`, `better-sqlite3`, `node:sqlite`)
 * and Process-Execution Sink Guard (`guardProcessSpawn`).
 *
 * Preserves 100% backward compatibility with existing query latency/error/pool telemetry.
 */

class AegisRaspError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'AegisRaspError';
    this.code = 'AEGIS_RASP_BLOCKED';
    this.details = details;
  }
}

function fingerprintSql(sql) {
  if (!sql) return '';
  return String(sql)
    .replace(/'(?:''|[^'])*'/g, "'?'")
    .replace(/\b\d+(?:\.\d+)?\b/g, '?')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 240);
}

function detectOperation(sql) {
  const m = String(sql || '')
    .trim()
    .match(/^([A-Za-z]+)/);
  return m ? m[1].toUpperCase() : 'QUERY';
}

function readPoolMetrics(client) {
  if (!client || typeof client !== 'object') {
    return { pool_total: 0, pool_active: 0, pool_idle: 0, pool_waiting: 0 };
  }
  if (typeof client.totalCount === 'number') {
    const total = client.totalCount;
    const idle = Number(client.idleCount || 0);
    const waiting = Number(client.waitingCount || 0);
    return {
      pool_total: total,
      pool_active: Math.max(0, total - idle),
      pool_idle: idle,
      pool_waiting: waiting,
    };
  }
  if (Array.isArray(client._allConnections)) {
    const total = client._allConnections.length;
    const idle = Array.isArray(client._freeConnections) ? client._freeConnections.length : 0;
    const waiting = Array.isArray(client._connectionQueue) ? client._connectionQueue.length : 0;
    return {
      pool_total: total,
      pool_active: Math.max(0, total - idle),
      pool_idle: idle,
      pool_waiting: waiting,
    };
  }
  return { pool_total: 0, pool_active: 0, pool_idle: 0, pool_waiting: 0 };
}

/**
 * Tokenizes an outbound SQL query at the database driver sink to detect high-confidence
 * structural injection mutations without false-positiving parameterized ORM queries.
 * Returns null if clean, or `{ anomaly_type, severity, reason, fingerprint }`.
 */
function analyzeSqlSink(sql) {
  if (!sql || typeof sql !== 'string') return null;
  const raw = sql.trim();
  if (!raw) return null;

  // Mask single-quoted string literals safely (handling escaped '' pairs) for structural inspection
  const literals = [];
  const skeleton = raw.replace(/'(?:''|[^'])*'/g, (match) => {
    literals.push(match.slice(1, -1));
    return "'__STR__'";
  });
  const lower = skeleton.toLowerCase();

  // 1. Unexpected stacked multi-statements (`; DROP`, `; DELETE`, `; ALTER`, `; TRUNCATE`, `; EXEC`, `; GRANT`)
  if (/;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|update\s+[a-z_][a-z0-9_]*\s+set|exec(?:ute)?\b|declare\s+@|grant\b|shutdown\b)/i.test(skeleton)) {
    return {
      anomaly_type: 'stacked_query',
      severity: 'critical',
      reason: 'Stacked DDL/DML statement detected at SQL driver sink',
      fingerprint: fingerprintSql(raw),
    };
  }

  // 2. Raw inline tautology outside parameterized placeholders (`OR 1=1`, `OR 'a'='a'`, `OR 2>1`)
  const rawNoSpaces = raw.toLowerCase();
  if (
    /\b(?:or|and)\s+(\d{1,6})\s*=\s*\1\b/i.test(rawNoSpaces) ||
    /\b(?:or|and)\s+'([^']{1,16})'\s*=\s*'\1'/i.test(rawNoSpaces) ||
    /\bwhere\b[^;]{0,120}\bor\s+true\s*(?:--|#|\/\*|$)/i.test(rawNoSpaces)
  ) {
    return {
      anomaly_type: 'tautology_injection',
      severity: 'critical',
      reason: 'Literal boolean tautology predicate detected at SQL driver sink',
      fingerprint: fingerprintSql(raw),
    };
  }

  // 3. UNION SELECT targeting system catalogs or NULL-probing extraction
  if (
    /\bunion\s+(?:all\s+)?select\b/i.test(lower) &&
    (/\b(?:information_schema|pg_catalog|sqlite_master|mysql\.user|sysobjects)\b/i.test(lower) ||
      /\bunion\s+(?:all\s+)?select\s+(?:null|1|'\__str__')\s*,/i.test(lower) ||
      /--|\/\*|#/.test(skeleton))
  ) {
    return {
      anomaly_type: 'union_extraction',
      severity: 'critical',
      reason: 'Anomalous UNION SELECT extraction structure detected at SQL driver sink',
      fingerprint: fingerprintSql(raw),
    };
  }

  // 4. Trailing SQL comment truncation (`--` or `/*!` inside WHERE/VALUES clauses)
  if (/(?:--|\/\*!)/.test(skeleton) && /\b(?:where|from|values|set)\b/i.test(lower)) {
    return {
      anomaly_type: 'comment_truncation',
      severity: 'high',
      reason: 'SQL comment truncation sequence detected in query skeleton at driver sink',
      fingerprint: fingerprintSql(raw),
    };
  }

  // 5. Dangerous file I/O or OS execution SQL primitives
  if (/\b(?:into\s+(?:outfile|dumpfile)|load_file\s*\(|xp_cmdshell|pg_sleep\s*\(|sleep\s*\(\s*\d)/i.test(lower)) {
    return {
      anomaly_type: 'dangerous_sql_primitive',
      severity: 'critical',
      reason: 'Dangerous SQL file/timing/OS primitive detected at driver sink',
      fingerprint: fingerprintSql(raw),
    };
  }

  return null;
}

const DEFAULT_DISALLOWED_BINARIES = new Set(['nc', 'ncat', 'netcat', 'socat', 'telnet', 'nmap', 'curl', 'wget']);
const SHELL_META_RE = /(?:;|\|\||&&|\||`|\$\(|\r|\n|>|<)/;

/**
 * Opt-in Process-Execution Code-Sink RASP guard wrapping `child_process.spawn` / `execFile`
 * or any `(command, args, opts)` runner.
 */
function guardProcessSpawn(
  spawnFn,
  {
    mode = 'monitor', // 'monitor' | 'block'
    allowedBinaries = null,
    disallowedBinaries = null,
    allowShellMetacharacters = false,
    aegis = null,
    onRaspEvent = null,
  } = {}
) {
  const allowSet = Array.isArray(allowedBinaries) ? new Set(allowedBinaries.map((b) => String(b).toLowerCase())) : null;
  const denySet = Array.isArray(disallowedBinaries)
    ? new Set(disallowedBinaries.map((b) => String(b).toLowerCase()))
    : DEFAULT_DISALLOWED_BINARIES;

  return function guardedSpawn(command, args = [], opts = {}) {
    const cmdStr = String(command || '').trim();
    const baseBin = cmdStr.split(/[\\/]/).pop().toLowerCase();
    const argList = Array.isArray(args) ? args.map((a) => String(a)) : [];

    let anomaly = null;
    if (allowSet && !allowSet.has(baseBin) && !allowSet.has(cmdStr.toLowerCase())) {
      anomaly = {
        anomaly_type: 'disallowed_binary',
        severity: 'critical',
        reason: `Process binary '${baseBin}' is not in RASP allowedBinaries list`,
      };
    } else if (!allowSet && denySet.has(baseBin)) {
      anomaly = {
        anomaly_type: 'high_risk_binary',
        severity: 'critical',
        reason: `High-risk process binary '${baseBin}' invoked at process sink`,
      };
    } else if ((baseBin === 'sh' || baseBin === 'bash' || baseBin === 'cmd' || baseBin === 'cmd.exe' || baseBin === 'powershell' || baseBin === 'powershell.exe') && argList.some((a) => /^-i$|^-[a-z]*c$|-enc/i.test(a))) {
      anomaly = {
        anomaly_type: 'shell_invocation',
        severity: 'critical',
        reason: `Shell command interpreter invocation '${baseBin} ${argList.slice(0, 2).join(' ')}' detected at process sink`,
      };
    } else if (!allowShellMetacharacters) {
      const badArg = argList.find((a) => SHELL_META_RE.test(a));
      if (badArg !== undefined || SHELL_META_RE.test(cmdStr)) {
        anomaly = {
          anomaly_type: 'shell_metacharacter',
          severity: 'high',
          reason: `Shell metacharacter injection detected in process sink arguments for '${baseBin}'`,
        };
      }
    }

    if (anomaly) {
      const blocked = mode === 'block';
      const ev = {
        sink_type: 'process_spawn',
        mode,
        blocked,
        anomaly_type: anomaly.anomaly_type,
        fingerprint: `${baseBin} ${argList.join(' ')}`.trim().slice(0, 200),
        reason: anomaly.reason,
        severity: anomaly.severity,
        timestamp: Date.now() / 1000,
      };
      if (typeof onRaspEvent === 'function') onRaspEvent(ev);
      if (aegis && typeof aegis.recordRaspEvent === 'function') aegis.recordRaspEvent(ev);
      if (blocked) {
        throw new AegisRaspError(anomaly.reason, ev);
      }
    }

    return spawnFn(command, args, opts);
  };
}

function instrumentDb(
  client,
  { dbType = 'postgres', aegis = null, onReport = null, rasp = null, onRaspEvent = null } = {}
) {
  if (!client || typeof client !== 'object') return client;

  const raspEnabled = Boolean(rasp && rasp.sqlStructureGuard);
  const raspMode = rasp && rasp.mode === 'block' ? 'block' : 'monitor';

  const checkSqlRasp = (sqlText) => {
    if (!raspEnabled) return;
    const hit = analyzeSqlSink(sqlText);
    if (!hit) return;
    const blocked = raspMode === 'block';
    const ev = {
      sink_type: 'sql',
      mode: raspMode,
      blocked,
      anomaly_type: hit.anomaly_type,
      fingerprint: hit.fingerprint,
      reason: hit.reason,
      severity: hit.severity,
      timestamp: Date.now() / 1000,
    };
    if (typeof onRaspEvent === 'function') onRaspEvent(ev);
    if (aegis && typeof aegis.recordRaspEvent === 'function') aegis.recordRaspEvent(ev);
    if (blocked) {
      throw new AegisRaspError(hit.reason, ev);
    }
  };

  const emit = (sqlText, durationMs, errorMsg = '') => {
    const event = {
      db_type: dbType,
      operation: detectOperation(sqlText),
      query_fingerprint: fingerprintSql(sqlText),
      duration_ms: Number(durationMs.toFixed(3)),
      error: errorMsg ? String(errorMsg).slice(0, 200) : '',
      ...readPoolMetrics(client),
      timestamp: Date.now() / 1000,
    };
    if (typeof onReport === 'function') {
      onReport(event);
    }
    if (aegis && typeof aegis.recordDbQuery === 'function') {
      aegis.recordDbQuery(event);
    }
  };

  for (const methodName of ['query', 'execute']) {
    if (typeof client[methodName] === 'function') {
      const orig = client[methodName].bind(client);
      client[methodName] = function wrappedQuery(...args) {
        const sqlText = typeof args[0] === 'string' ? args[0] : args[0] && args[0].text ? args[0].text : '';
        checkSqlRasp(sqlText);
        const t0 = process.hrtime.bigint();
        const maybeCallback = args[args.length - 1];
        if (typeof maybeCallback === 'function') {
          args[args.length - 1] = (err, res) => {
            const ms = Number(process.hrtime.bigint() - t0) / 1e6;
            emit(sqlText, ms, err ? err.message || String(err) : '');
            return maybeCallback(err, res);
          };
          return orig(...args);
        }
        try {
          const result = orig(...args);
          if (result && typeof result.then === 'function') {
            return result.then(
              (val) => {
                emit(sqlText, Number(process.hrtime.bigint() - t0) / 1e6);
                return val;
              },
              (err) => {
                emit(sqlText, Number(process.hrtime.bigint() - t0) / 1e6, err ? err.message || String(err) : 'DB error');
                throw err;
              }
            );
          }
          emit(sqlText, Number(process.hrtime.bigint() - t0) / 1e6);
          return result;
        } catch (err) {
          emit(sqlText, Number(process.hrtime.bigint() - t0) / 1e6, err ? err.message || String(err) : 'DB error');
          throw err;
        }
      };
    }
  }

  if (typeof client.prepare === 'function') {
    const origPrepare = client.prepare.bind(client);
    client.prepare = function wrappedPrepare(sqlText) {
      checkSqlRasp(sqlText);
      const stmt = origPrepare(sqlText);
      for (const fn of ['all', 'get', 'run']) {
        if (stmt && typeof stmt[fn] === 'function') {
          const origFn = stmt[fn].bind(stmt);
          stmt[fn] = function wrappedStmtExec(...args) {
            const t0 = process.hrtime.bigint();
            try {
              const out = origFn(...args);
              emit(sqlText, Number(process.hrtime.bigint() - t0) / 1e6);
              return out;
            } catch (err) {
              emit(sqlText, Number(process.hrtime.bigint() - t0) / 1e6, err ? err.message : 'SQLite error');
              throw err;
            }
          };
        }
      }
      return stmt;
    };
  }

  return client;
}

module.exports = {
  instrumentDb,
  fingerprintSql,
  readPoolMetrics,
  analyzeSqlSink,
  guardProcessSpawn,
  AegisRaspError,
};
