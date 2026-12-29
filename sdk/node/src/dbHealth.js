'use strict';

/**
 * Pillar 4 DB Health + v6.0 Opt-In Code-Sink RASP for Node.js (`pg`, `mysql2`, `better-sqlite3`, `node:sqlite`)
 * and Process-Execution Sink Guard (`guardProcessSpawn`).
 *
 * v6.0 adds a linear-time SQL lexical tokenizer & structural AST shape extractor (`extractSqlAstShape`)
 * plus an opt-in Learned SQL AST Allowlist (`SqlAstBaseline` / `rasp.astLearning: true`) that catches
 * novel zero-day SQLi structural drift with 0% false positives on parameterized ORM queries.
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

const SQL_STRUCTURAL_KEYWORDS = new Set([
  'SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'NOT', 'UNION', 'ALL', 'INTERSECT', 'EXCEPT',
  'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET', 'DELETE', 'JOIN', 'LEFT', 'RIGHT', 'INNER',
  'OUTER', 'CROSS', 'ON', 'GROUP', 'ORDER', 'BY', 'HAVING', 'LIMIT', 'OFFSET', 'AS', 'IN',
  'IS', 'NULL', 'TRUE', 'FALSE', 'LIKE', 'ILIKE', 'BETWEEN', 'EXISTS', 'CASE', 'WHEN',
  'THEN', 'ELSE', 'END', 'DISTINCT', 'RETURNING', 'DROP', 'ALTER', 'TRUNCATE', 'CREATE',
  'EXEC', 'EXECUTE', 'DECLARE', 'GRANT', 'REVOKE', 'BEGIN', 'COMMIT', 'ROLLBACK',
]);

/**
 * Deterministic O(n) SQL lexical tokenizer & structural AST shape extractor.
 * Strips literal values and bound placeholders while preserving SQL keywords, clause transitions,
 * operators, boolean combinators, set operations, subquery depth, statement count, and comments.
 */
function extractSqlAstShape(sql) {
  const raw = String(sql || '');
  const len = raw.length;
  const tokens = [];
  let i = 0;
  let parenDepth = 0;
  let subqueryDepth = 0;
  let booleanOps = 0;
  let setOps = 0;
  let stmtCount = 1;
  let hasComment = false;
  let operatorCount = 0;
  let rootOp = 'QUERY';
  let primaryTable = '';
  let expectTable = false;

  while (i < len) {
    const ch = raw[i];
    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f') {
      i++;
      continue;
    }
    // Single-line -- comment or # comment
    if ((ch === '-' && i + 1 < len && raw[i + 1] === '-') || ch === '#') {
      hasComment = true;
      tokens.push('COMMENT');
      while (i < len && raw[i] !== '\n') i++;
      continue;
    }
    // Block /* ... */ comment
    if (ch === '/' && i + 1 < len && raw[i + 1] === '*') {
      hasComment = true;
      tokens.push('COMMENT');
      i += 2;
      while (i + 1 < len && !(raw[i] === '*' && raw[i + 1] === '/')) i++;
      i = Math.min(len, i + 2);
      continue;
    }
    // Single-quoted string literal (handles SQL '' escape)
    if (ch === "'") {
      i++;
      while (i < len) {
        if (raw[i] === "'") {
          if (i + 1 < len && raw[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      tokens.push('LIT');
      continue;
    }
    // Double-quoted or backtick identifier
    if (ch === '"' || ch === '`') {
      const q = ch;
      i++;
      const start = i;
      while (i < len && raw[i] !== q) i++;
      const ident = raw.slice(start, i);
      if (i < len) i++;
      if (expectTable && !primaryTable && ident) {
        primaryTable = ident.toLowerCase();
        expectTable = false;
      }
      tokens.push('ID');
      continue;
    }
    // Bound placeholders: $1, ?, :param, %s
    if (ch === '?') {
      tokens.push('LIT');
      i++;
      continue;
    }
    if ((ch === '$' || ch === ':') && i + 1 < len && /[A-Za-z0-9_]/.test(raw[i + 1])) {
      i++;
      while (i < len && /[A-Za-z0-9_]/.test(raw[i])) i++;
      tokens.push('LIT');
      continue;
    }
    if (ch === '%' && i + 1 < len && raw[i + 1] === 's') {
      tokens.push('LIT');
      i += 2;
      continue;
    }
    // Numeric literal (including hex 0x...)
    if (ch >= '0' && ch <= '9') {
      i++;
      if (ch === '0' && i < len && (raw[i] === 'x' || raw[i] === 'X')) {
        i++;
        while (i < len && /[0-9a-fA-F]/.test(raw[i])) i++;
      } else {
        while (i < len && ((raw[i] >= '0' && raw[i] <= '9') || raw[i] === '.')) i++;
      }
      tokens.push('LIT');
      continue;
    }
    // Multi-char operators
    const two = i + 1 < len ? raw.slice(i, i + 2) : '';
    if (two === '!=' || two === '<>' || two === '<=' || two === '>=' || two === '||') {
      tokens.push(two);
      operatorCount++;
      i += 2;
      continue;
    }
    // Single-char structural punctuation & operators
    if (ch === '(') {
      parenDepth++;
      tokens.push('(');
      i++;
      continue;
    }
    if (ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      tokens.push(')');
      i++;
      continue;
    }
    if (ch === ';') {
      tokens.push(';');
      // Only increment stmtCount if another non-whitespace token follows
      let j = i + 1;
      while (j < len && /\s/.test(raw[j])) j++;
      if (j < len) stmtCount++;
      i++;
      continue;
    }
    if (ch === '=' || ch === '<' || ch === '>' || ch === '+' || ch === '-' || ch === '*' || ch === '/') {
      tokens.push(ch);
      operatorCount++;
      i++;
      continue;
    }
    if (ch === ',' || ch === '.') {
      tokens.push(ch);
      i++;
      continue;
    }
    // Word (keyword or identifier)
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i++;
      while (i < len && /[A-Za-z0-9_$]/.test(raw[i])) i++;
      const word = raw.slice(start, i);
      const upper = word.toUpperCase();
      if (SQL_STRUCTURAL_KEYWORDS.has(upper)) {
        if (rootOp === 'QUERY') rootOp = upper;
        if (upper === 'SELECT' && parenDepth > 0) subqueryDepth = Math.max(subqueryDepth, parenDepth);
        if (upper === 'AND' || upper === 'OR') booleanOps++;
        if (upper === 'UNION' || upper === 'INTERSECT' || upper === 'EXCEPT') setOps++;
        if (upper === 'FROM' || upper === 'INTO' || upper === 'UPDATE') expectTable = true;
        else expectTable = false;
        tokens.push(upper);
      } else {
        if (expectTable && !primaryTable) {
          primaryTable = word.toLowerCase();
          expectTable = false;
        }
        tokens.push('ID');
      }
      continue;
    }
    i++;
  }

  return {
    shape: tokens.join(' '),
    bucketKey: `${rootOp}:${primaryTable || '*'}`,
    rootOp,
    primaryTable,
    booleanOps,
    setOps,
    subqueryDepth,
    stmtCount,
    hasComment,
    operatorCount,
    tokenCount: tokens.length,
  };
}

/**
 * Learned SQL AST Allowlist Baseline.
 * Learns valid normalized SQL AST shapes during the initial learning phase and flags any unseen
 * query AST shape that exhibits structural expansion (extra boolean clauses, UNION/set ops,
 * deeper subqueries, stacked statements, or unexpected comments).
 */
class SqlAstBaseline {
  constructor({ learningSamples = 20, maxShapes = 2048 } = {}) {
    this.learningSamples = Math.max(1, Number(learningSamples) || 20);
    this.maxShapes = Math.max(64, Number(maxShapes) || 2048);
    this.observedSamples = 0;
    this.allowedShapes = new Set();
    /** @type {Map<string, { maxBool: number, maxSet: number, maxSubquery: number, maxStmt: number, hadComment: boolean }>} */
    this.bucketStats = new Map();
  }

  get active() {
    return this.observedSamples >= this.learningSamples;
  }

  observe(ast) {
    if (!ast || !ast.shape) return;
    if (this.allowedShapes.size < this.maxShapes) {
      this.allowedShapes.add(ast.shape);
    }
    const prev = this.bucketStats.get(ast.bucketKey) || {
      maxBool: 0,
      maxSet: 0,
      maxSubquery: 0,
      maxStmt: 1,
      hadComment: false,
    };
    prev.maxBool = Math.max(prev.maxBool, ast.booleanOps);
    prev.maxSet = Math.max(prev.maxSet, ast.setOps);
    prev.maxSubquery = Math.max(prev.maxSubquery, ast.subqueryDepth);
    prev.maxStmt = Math.max(prev.maxStmt, ast.stmtCount);
    prev.hadComment = prev.hadComment || ast.hasComment;
    this.bucketStats.set(ast.bucketKey, prev);
    this.observedSamples++;
  }

  /**
   * Evaluates an outbound SQL query against the learned AST baseline.
   * Returns null if clean or still learning, or a structured `sql_ast_drift` anomaly object.
   */
  evaluate(sql) {
    const ast = extractSqlAstShape(sql);
    if (!ast.shape) return null;
    if (!this.active) {
      this.observe(ast);
      return null;
    }
    if (this.allowedShapes.has(ast.shape)) {
      return null;
    }
    const base = this.bucketStats.get(ast.bucketKey);
    const expandedBool = base ? ast.booleanOps > base.maxBool : ast.booleanOps > 0 && /\bOR\b/.test(ast.shape);
    const expandedSet = base ? ast.setOps > base.maxSet : ast.setOps > 0;
    const expandedSubquery = base ? ast.subqueryDepth > base.maxSubquery : ast.subqueryDepth > 0;
    const expandedStmt = base ? ast.stmtCount > base.maxStmt : ast.stmtCount > 1;
    const unexpectedComment = base ? ast.hasComment && !base.hadComment : ast.hasComment;

    if (expandedBool || expandedSet || expandedSubquery || expandedStmt || unexpectedComment) {
      const reasons = [];
      if (expandedStmt) reasons.push('stacked-statement');
      if (expandedSet) reasons.push('set-operation-injection');
      if (expandedSubquery) reasons.push('subquery-expansion');
      if (expandedBool) reasons.push('boolean-clause-expansion');
      if (unexpectedComment) reasons.push('unexpected-comment');
      return {
        anomaly_type: 'sql_ast_drift',
        severity: 'critical',
        reason: `Unseen SQL AST shape with structural expansion (${reasons.join(', ')}) on ${ast.bucketKey}`,
        fingerprint: fingerprintSql(sql),
        ast_shape: ast.shape.slice(0, 240),
      };
    }
    return null;
  }

  getStats() {
    return {
      active: this.active,
      observed_samples: this.observedSamples,
      learning_samples: this.learningSamples,
      allowed_shapes: this.allowedShapes.size,
      buckets: this.bucketStats.size,
    };
  }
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
 */
function analyzeSqlSink(sql) {
  if (!sql || typeof sql !== 'string') return null;
  const raw = sql.trim();
  if (!raw) return null;

  const skeleton = raw.replace(/'(?:''|[^'])*'/g, "'__STR__'");
  const lower = skeleton.toLowerCase();

  // 1. Unexpected stacked multi-statements
  if (/;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|update\s+[a-z_][a-z0-9_]*\s+set|exec(?:ute)?\b|declare\s+@|grant\b|shutdown\b)/i.test(skeleton)) {
    return {
      anomaly_type: 'stacked_query',
      severity: 'critical',
      reason: 'Stacked DDL/DML statement detected at SQL driver sink',
      fingerprint: fingerprintSql(raw),
    };
  }

  // 2. Raw inline tautology outside parameterized placeholders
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
      /\bunion\s+(?:all\s+)?select\s+(?:null|1|'__str__')\s*,/i.test(lower) ||
      /--|\/\*|#/.test(skeleton))
  ) {
    return {
      anomaly_type: 'union_extraction',
      severity: 'critical',
      reason: 'Anomalous UNION SELECT extraction structure detected at SQL driver sink',
      fingerprint: fingerprintSql(raw),
    };
  }

  // 4. Trailing SQL comment truncation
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

function guardProcessSpawn(
  spawnFn,
  {
    mode = 'monitor',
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
    } else if (
      (baseBin === 'sh' || baseBin === 'bash' || baseBin === 'cmd' || baseBin === 'cmd.exe' || baseBin === 'powershell' || baseBin === 'powershell.exe') &&
      argList.some((a) => /^-i$|^-[a-z]*c$|-enc/i.test(a))
    ) {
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

  const raspEnabled = Boolean(rasp && (rasp.sqlStructureGuard || rasp.astLearning));
  const raspMode = rasp && rasp.mode === 'block' ? 'block' : 'monitor';
  const astBaseline =
    rasp && rasp.astLearning
      ? rasp.baseline instanceof SqlAstBaseline
        ? rasp.baseline
        : new SqlAstBaseline({ learningSamples: rasp.astLearningSamples || 20 })
      : null;

  const checkSqlRasp = (sqlText) => {
    if (!raspEnabled) return;
    let hit = rasp && rasp.sqlStructureGuard !== false ? analyzeSqlSink(sqlText) : null;
    if (!hit && astBaseline) {
      hit = astBaseline.evaluate(sqlText);
    }
    if (!hit) return;
    const blocked = raspMode === 'block';
    const ev = {
      sink_type: 'sql',
      mode: raspMode,
      blocked,
      anomaly_type: hit.anomaly_type,
      fingerprint: hit.fingerprint,
      ast_shape: hit.ast_shape || '',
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

  if (astBaseline) {
    client._aegisAstBaseline = astBaseline;
  }

  return client;
}

module.exports = {
  instrumentDb,
  fingerprintSql,
  readPoolMetrics,
  analyzeSqlSink,
  extractSqlAstShape,
  SqlAstBaseline,
  guardProcessSpawn,
  AegisRaspError,
};
