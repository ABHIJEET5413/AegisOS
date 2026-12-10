'use strict';

/**
 * Lightweight optional DB instrumentation wrapper for Pillar 4 (Real DB Health).
 * Supports `pg` (Pool/Client), `mysql2` (Pool/Connection), and `better-sqlite3` / `node:sqlite`.
 * Scrubs literal values to safe SQL fingerprints and reports query latency, errors, and pool saturation.
 */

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
  // pg.Pool exposes totalCount, idleCount, waitingCount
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
  // mysql2 Pool exposes _allConnections / _freeConnections / _connectionQueue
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

function instrumentDb(client, { dbType = 'postgres', aegis = null, onReport = null } = {}) {
  if (!client || typeof client !== 'object') return client;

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

  // Wrap async query()/execute() methods (pg, mysql2)
  for (const methodName of ['query', 'execute']) {
    if (typeof client[methodName] === 'function') {
      const orig = client[methodName].bind(client);
      client[methodName] = function wrappedQuery(...args) {
        const sqlText = typeof args[0] === 'string' ? args[0] : args[0] && args[0].text ? args[0].text : '';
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

  // Wrap synchronous prepare() statements (better-sqlite3 / node:sqlite)
  if (typeof client.prepare === 'function') {
    const origPrepare = client.prepare.bind(client);
    client.prepare = function wrappedPrepare(sqlText) {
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

module.exports = { instrumentDb, fingerprintSql, readPoolMetrics };
