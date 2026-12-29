'use strict';

/**
 * AegisOS v7.0 Zero-Code Auto-Instrumentation RASP Preloader for Node.js.
 *
 * Usage (zero application code edits):
 *   AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block NODE_OPTIONS="--require aegis-sdk-node/register" node app.js
 *
 * Safely hooks `Module._load` (never crashes when optional DB drivers are absent) to auto-wrap:
 *   - `pg` (Pool / Client prototypes)
 *   - `mysql2` & `mysql2/promise` (createConnection / createPool)
 *   - `better-sqlite3` (Database constructor)
 *   - `child_process` & `node:child_process` (spawn / execFile / exec)
 */

const Module = require('node:module');
const childProcess = require('node:child_process');
const {
  instrumentDb,
  analyzeSqlSink,
  SqlAstBaseline,
  guardProcessSpawn,
  AegisRaspError,
} = require('./src/dbHealth');

const state = {
  installed: false,
  mode: 'monitor',
  astLearning: false,
  astLearningSamples: 20,
  onRaspEvent: null,
  aegis: null,
  baseline: null,
  origModuleLoad: null,
  origChildProcess: null,
  patchedModules: new Set(),
  events: [],
};

function emitRaspEvent(ev) {
  ev.auto_rasp = true;
  if (state.events.length < 500) {
    state.events.push(ev);
  }
  if (typeof state.onRaspEvent === 'function') {
    state.onRaspEvent(ev);
  }
  if (state.aegis && typeof state.aegis.recordRaspEvent === 'function') {
    state.aegis.recordRaspEvent(ev);
  }
}

function checkSqlDirect(sqlText) {
  if (!sqlText || typeof sqlText !== 'string') return;
  let hit = analyzeSqlSink(sqlText);
  if (!hit && state.baseline) {
    hit = state.baseline.evaluate(sqlText);
  }
  if (!hit) return;
  const blocked = state.mode === 'block';
  const ev = {
    sink_type: 'sql',
    mode: state.mode,
    blocked,
    anomaly_type: hit.anomaly_type,
    fingerprint: hit.fingerprint,
    ast_shape: hit.ast_shape || '',
    reason: hit.reason,
    severity: hit.severity,
    auto_rasp: true,
    timestamp: Date.now() / 1000,
  };
  emitRaspEvent(ev);
  if (blocked) {
    throw new AegisRaspError(hit.reason, ev);
  }
}

function patchChildProcess(cp) {
  if (!cp || cp._aegisAutoRaspPatched) return cp;
  state.origChildProcess = {
    spawn: cp.spawn,
    execFile: cp.execFile,
    exec: cp.exec,
  };
  const raspOpts = () => ({
    mode: state.mode,
    aegis: state.aegis,
    onRaspEvent: (ev) => {
      ev.auto_rasp = true;
      emitRaspEvent(ev);
    },
  });

  const origSpawn = cp.spawn;
  cp.spawn = function aegisAutoSpawn(command, args, options) {
    const guarded = guardProcessSpawn(origSpawn.bind(cp), raspOpts());
    return guarded(command, Array.isArray(args) ? args : [], options);
  };

  const origExecFile = cp.execFile;
  cp.execFile = function aegisAutoExecFile(file, args, options, callback) {
    const argList = Array.isArray(args) ? args : [];
    const guarded = guardProcessSpawn(() => origExecFile.apply(cp, [file, args, options, callback]), raspOpts());
    return guarded(file, argList);
  };

  const origExec = cp.exec;
  cp.exec = function aegisAutoExec(command, options, callback) {
    const parts = String(command || '').trim().split(/\s+/);
    const bin = parts[0] || '';
    const argList = parts.slice(1);
    const guarded = guardProcessSpawn(() => origExec.apply(cp, [command, options, callback]), raspOpts());
    return guarded(bin, argList);
  };

  Object.defineProperty(cp, '_aegisAutoRaspPatched', { value: true, configurable: true });
  return cp;
}

function wrapDbModule(request, exported) {
  if (!exported || (typeof exported !== 'object' && typeof exported !== 'function')) {
    return exported;
  }

  // 1. `pg` (node-postgres): patch Pool.prototype.query & Client.prototype.query
  if (request === 'pg' && !exported._aegisAutoRaspPatched) {
    for (const ctorName of ['Pool', 'Client']) {
      const Ctor = exported[ctorName];
      if (Ctor && Ctor.prototype && typeof Ctor.prototype.query === 'function') {
        const origQ = Ctor.prototype.query;
        Ctor.prototype.query = function aegisPgQuery(...args) {
          const sql = typeof args[0] === 'string' ? args[0] : args[0] && args[0].text ? args[0].text : '';
          checkSqlDirect(sql);
          return origQ.apply(this, args);
        };
      }
    }
    try {
      Object.defineProperty(exported, '_aegisAutoRaspPatched', { value: true, configurable: true });
    } catch (_) {}
    state.patchedModules.add('pg');
    return exported;
  }

  // 2. `mysql2` / `mysql2/promise`: wrap createConnection & createPool returns with instrumentDb
  if ((request === 'mysql2' || request === 'mysql2/promise') && !exported._aegisAutoRaspPatched) {
    for (const factory of ['createConnection', 'createPool']) {
      if (typeof exported[factory] === 'function') {
        const origFactory = exported[factory];
        exported[factory] = function aegisMysqlFactory(...args) {
          const connOrPromise = origFactory.apply(this, args);
          const wrapTarget = (target) =>
            instrumentDb(target, {
              dbType: 'mysql',
              aegis: state.aegis,
              onRaspEvent: emitRaspEvent,
              rasp: {
                sqlStructureGuard: true,
                astLearning: state.astLearning,
                baseline: state.baseline,
                mode: state.mode,
              },
            });
          if (connOrPromise && typeof connOrPromise.then === 'function') {
            return connOrPromise.then(wrapTarget);
          }
          return wrapTarget(connOrPromise);
        };
      }
    }
    try {
      Object.defineProperty(exported, '_aegisAutoRaspPatched', { value: true, configurable: true });
    } catch (_) {}
    state.patchedModules.add(request);
    return exported;
  }

  // 3. `better-sqlite3`: wrap Database constructor so returned DB instances get instrumentDb
  if (request === 'better-sqlite3' && typeof exported === 'function' && !exported._aegisAutoRaspPatched) {
    const OrigDatabase = exported;
    function AegisSqliteDatabase(...args) {
      const db = new OrigDatabase(...args);
      return instrumentDb(db, {
        dbType: 'sqlite',
        aegis: state.aegis,
        onRaspEvent: emitRaspEvent,
        rasp: {
          sqlStructureGuard: true,
          astLearning: state.astLearning,
          baseline: state.baseline,
          mode: state.mode,
        },
      });
    }
    AegisSqliteDatabase.prototype = OrigDatabase.prototype;
    Object.setPrototypeOf(AegisSqliteDatabase, OrigDatabase);
    Object.defineProperty(AegisSqliteDatabase, '_aegisAutoRaspPatched', { value: true, configurable: true });
    state.patchedModules.add('better-sqlite3');
    return AegisSqliteDatabase;
  }

  if (request === 'child_process' || request === 'node:child_process') {
    state.patchedModules.add('child_process');
    return patchChildProcess(exported);
  }

  return exported;
}

function installAutoRasp({
  mode = process.env.AEGIS_RASP_MODE || 'monitor',
  astLearning = /^(true|1|yes)$/i.test(process.env.AEGIS_RASP_AST_LEARNING || 'false'),
  astLearningSamples = Number(process.env.AEGIS_RASP_AST_SAMPLES || 20),
  onRaspEvent = null,
  aegis = null,
} = {}) {
  state.mode = String(mode).toLowerCase() === 'block' ? 'block' : 'monitor';
  state.astLearning = Boolean(astLearning);
  state.astLearningSamples = Math.max(1, Number(astLearningSamples) || 20);
  state.onRaspEvent = onRaspEvent;
  state.aegis = aegis;
  state.baseline = state.astLearning ? new SqlAstBaseline({ learningSamples: state.astLearningSamples }) : null;

  if (state.installed) {
    return state;
  }

  patchChildProcess(childProcess);
  state.patchedModules.add('child_process');

  state.origModuleLoad = Module._load;
  Module._load = function aegisAutoRaspLoad(request, parent, isMain) {
    const exported = state.origModuleLoad.apply(this, arguments);
    try {
      return wrapDbModule(request, exported);
    } catch (_) {
      return exported;
    }
  };
  state.installed = true;
  return state;
}

function uninstallAutoRasp() {
  if (!state.installed) return;
  if (state.origModuleLoad) {
    Module._load = state.origModuleLoad;
    state.origModuleLoad = null;
  }
  if (state.origChildProcess) {
    childProcess.spawn = state.origChildProcess.spawn;
    childProcess.execFile = state.origChildProcess.execFile;
    childProcess.exec = state.origChildProcess.exec;
    delete childProcess._aegisAutoRaspPatched;
    state.origChildProcess = null;
  }
  state.installed = false;
  state.onRaspEvent = null;
  state.aegis = null;
  state.baseline = null;
  state.events = [];
  state.patchedModules.clear();
}

function getAutoRaspState() {
  return {
    installed: state.installed,
    mode: state.mode,
    astLearning: state.astLearning,
    patchedModules: Array.from(state.patchedModules),
    eventCount: state.events.length,
    baseline: state.baseline ? state.baseline.getStats() : null,
  };
}

// Auto-activate when loaded via `NODE_OPTIONS="--require aegis-sdk-node/register"` with AEGIS_AUTO_RASP=true
if (/^(true|1|yes)$/i.test(process.env.AEGIS_AUTO_RASP || '')) {
  installAutoRasp();
}

module.exports = {
  installAutoRasp,
  uninstallAutoRasp,
  getAutoRaspState,
  wrapDbModule,
  checkSqlDirect,
};
