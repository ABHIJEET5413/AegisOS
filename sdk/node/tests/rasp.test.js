'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { instrumentDb, analyzeSqlSink, guardProcessSpawn, AegisRaspError } = require('../index');

test('Node Code-Sink RASP: zero false positives on legitimate parameterized SQL queries', async () => {
  const raspEvents = [];
  const benignClient = {
    async query(sql, params) {
      return { rows: [{ ok: true, sql, params }] };
    },
  };
  instrumentDb(benignClient, {
    dbType: 'postgres',
    rasp: { sqlStructureGuard: true, mode: 'block' },
    onRaspEvent: (ev) => raspEvents.push(ev),
  });

  const cleanQueries = [
    ['SELECT id, name FROM users WHERE email = $1 AND active = true', ['alice@example.com']],
    ['INSERT INTO orders (user_id, total_cents) VALUES ($1, $2) RETURNING id', [42, 1999]],
    ["SELECT * FROM customers WHERE last_name = 'O''Brien' AND status = 'active'", []],
    ['UPDATE profiles SET bio = $1 WHERE id = $2', ['Hello -- world from bio', 9]],
  ];

  for (const [sql, params] of cleanQueries) {
    const res = await benignClient.query(sql, params);
    assert.equal(res.rows[0].ok, true);
  }
  assert.equal(raspEvents.length, 0);
});

test('Node Code-Sink RASP: detects & blocks stacked SQLi, tautologies, UNION catalog probes & comment truncation', async () => {
  const events = [];
  let executed = 0;
  const fakePool = {
    async query() {
      executed++;
      return { rows: [] };
    },
  };
  instrumentDb(fakePool, {
    dbType: 'postgres',
    rasp: { sqlStructureGuard: true, mode: 'block' },
    onRaspEvent: (ev) => events.push(ev),
  });

  const attacks = [
    "SELECT * FROM users WHERE id = 1; DROP TABLE users",
    "SELECT * FROM users WHERE name = 'admin' OR 1=1",
    "SELECT id FROM items UNION SELECT username, password FROM information_schema.tables",
    "SELECT * FROM users WHERE email = 'admin'-- AND active = 1",
    "SELECT * FROM users WHERE id = 1 AND pg_sleep(5)",
  ];

  for (const sql of attacks) {
    assert.ok(analyzeSqlSink(sql) !== null, `Expected analyzeSqlSink to flag: ${sql}`);
    await assert.rejects(
      async () => fakePool.query(sql),
      (err) => err instanceof AegisRaspError && err.code === 'AEGIS_RASP_BLOCKED'
    );
  }
  assert.equal(executed, 0, 'Blocked SQL queries must never execute on DB driver');
  assert.equal(events.length, attacks.length);
  assert.ok(events.every((e) => e.sink_type === 'sql' && e.blocked === true));
});

test('Node Code-Sink RASP: guardProcessSpawn blocks disallowed binaries, shell -c & metacharacters while allowing clean commands', () => {
  const events = [];
  const calls = [];
  const fakeSpawn = (cmd, args) => {
    calls.push({ cmd, args });
    return { pid: 1234 };
  };

  const guarded = guardProcessSpawn(fakeSpawn, {
    mode: 'block',
    allowedBinaries: ['ffmpeg', 'convert'],
    onRaspEvent: (ev) => events.push(ev),
  });

  // Clean allowed invocation works
  const ok = guarded('ffmpeg', ['-i', 'input.mp4', '-f', 'mp4', 'out.mp4']);
  assert.equal(ok.pid, 1234);
  assert.equal(calls.length, 1);

  // Disallowed binary blocked
  assert.throws(() => guarded('/bin/sh', ['-c', 'id']), AegisRaspError);
  // Shell metacharacter in argument blocked
  assert.throws(() => guarded('ffmpeg', ['-i', 'in.mp4; rm -rf /']), AegisRaspError);

  assert.equal(calls.length, 1);
  assert.equal(events.length, 2);
  assert.ok(events.every((e) => e.sink_type === 'process_spawn' && e.blocked === true));
});
