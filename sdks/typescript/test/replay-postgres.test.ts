import test from 'node:test';
import assert from 'node:assert/strict';
import {setTimeout as delay} from 'node:timers/promises';
import * as api from '../src/index.ts';
import type {Pool} from '../interop/replay/pg.mjs';
import {live, url, waitingOnLock} from './support/postgres.ts';
type QueryFactory = typeof import('../interop/replay/pg.mjs')['query'];
const A = api as any;
function value(r: any): any {assert.equal(r.ok, true, r.ok ? 'Result accepted' : JSON.stringify(r)); return r.value;}
const context = (timeoutMs = 10000) => value(api.withDeadline({timeoutMs}));
const claim = (namespace = [0,255], key = [255,0], retainUntil = 100) => value(A.Claim.create({namespace: new Uint8Array(namespace), key: new Uint8Array(key), retainUntil}));
async function adapter(): Promise<any> {
  const pkg = JSON.parse(await (await import('node:fs/promises')).readFile('package.json', 'utf8'));
  assert.equal(typeof pkg.exports['./replay-postgres']?.default, 'string', 'replay-postgres is an exported adapter');
  return import('../src/replay/postgres.ts');
}
async function database(t: {skip(reason: string): void}, run: (a: Pool, b: Pool, table: string, pg: any, query: QueryFactory) => Promise<void>) {
  if (!url && process.env.CI !== undefined) throw new Error('CI requires REQUESTSEAL_REPLAY_PG_URL');
  if (!url) {console.log('SKIP PostgreSQL replay: REQUESTSEAL_REPLAY_PG_URL is unset'); t.skip('REQUESTSEAL_REPLAY_PG_URL is unset'); return;}
  const pg = await adapter();
  const {pool, query} = await import('../interop/replay/pg.mjs');
  const a = pool(url), b = pool(url), table = 'fix_replay_' + crypto.randomUUID().replaceAll('-', '');
  try {await a.query(value(pg.ddl(table))); await a.query(value(pg.ddlIndex(table))); await run(a, b, table, pg, query);}
  finally {try {await a.query(`DROP TABLE IF EXISTS "${table}"`);} finally {await Promise.all([a.end(), b.end()]);}}
}
test('derived claims share committed replay state across PostgreSQL pools', live, async t => {
  await database(t, async (a, b, table, pg, query) => {
    const namespace = new Uint8Array([1]);
    const commitment = ({signer, nonce}: {signer: string; nonce: string}) =>
      api.ok(new TextEncoder().encode(JSON.stringify([signer, nonce])));
    const replay = (pool: Pool) => ({namespace, commitment, store: value(pg.createStore({table, query: query(pool)})), timeoutMs: 5000});
    const facts = {signer: 'sender-one', nonce: 'same-nonce'};
    const results = await Promise.all([api.Replay.claimDerived(replay(a), facts, 100), api.Replay.claimDerived(replay(b), facts, 100)]);
    assert.equal(results.filter(result => result.ok && api.isReplayReceipt(result.value)).length, 1);
    assert.equal(results.filter(result => !result.ok && result.error.kind === 'core' && result.error.reason === 'replayed' && result.error.layer === 'replay').length, 1);

    const other = await api.Replay.claimDerived(replay(b), {...facts, signer: 'sender-two'}, 100);
    assert.ok(other.ok && api.isReplayReceipt(other.value));
    assert.equal(value(await api.Replay.sweep(replay(a).store, 100, context())), 2);
    const expired = await api.Replay.claimDerived(replay(a), facts, 100);
    assert.ok(!expired.ok && expired.error.kind === 'core' && expired.error.reason === 'store_failed' && expired.error.layer === 'replay');
  });
});

test('derived claim returns a replay timeout against a PostgreSQL uniqueness lock', live, async t => {
  await database(t, async (a, b, table, pg) => {
    const holder = await b.connect();
    const signals: {store?: AbortSignal; commitment?: AbortSignal} = {};
    const store = value(pg.createStore({table, query: async (sql: string, params: readonly string[], c: {signal: AbortSignal}) => {
      signals.store = c.signal;
      return (await a.query(sql, [...params])).rowCount;
    }}));
    const commitment = (key: Uint8Array, c: api.Context) => { signals.commitment = c.signal; return api.ok(key); };
    const replay = {namespace: new Uint8Array([1]), commitment, store, timeoutMs: 500};
    const key = new Uint8Array([2]);
    try {
      await holder.query('BEGIN');
      await holder.query(`INSERT INTO "${table}" VALUES (decode('01','hex'),decode('02','hex'),100)`);
      const result = await api.Replay.claimDerived(replay, key, 100);
      assert.ok(!result.ok && result.error.kind === 'core' && result.error.reason === 'store_timeout' && result.error.layer === 'replay');
      assert.ok(signals.store);
      assert.equal(signals.store, signals.commitment);
      assert.ok(signals.store.aborted);
    } finally {
      try { await holder.query('ROLLBACK'); } finally { holder.release(); }
    }
  });
});

test('PostgreSQL adapter validates identifiers and returns the exact DDL', async () => {
  const pg = await adapter();
  const ddl = value(pg.ddl('replay'));
  assert.match(ddl, /CREATE TABLE "replay"/);
  assert.match(ddl, /CHECK \(\(namespace = ''::bytea\) = \(key = ''::bytea\)\)/);
  assert.match(ddl, /INSERT INTO "replay" VALUES \(''::bytea, ''::bytea, -1\)/);
  for (const name of ['', 'a.b', 'A', '1a', 'a;DROP TABLE a', 'a'.repeat(64), 'a\n']) assert.equal(pg.ddl(name).error.reason, 'invalid_store');
  // The sweep index turns the retention DELETE from a growing full-table scan
  // into an index scan; a 46-byte name keeps the derived identifier inside
  // PostgreSQL's 63-byte limit (mirror of the reference ddl_index/1).
  assert.equal(value(pg.ddlIndex('replay_claims')), `CREATE INDEX "replay_claims_retain_until_idx" ON "replay_claims" (retain_until) WHERE namespace <> ''::bytea`);
  assert.equal(value(pg.ddlIndex('c'.repeat(46))), `CREATE INDEX "${'c'.repeat(46)}_retain_until_idx" ON "${'c'.repeat(46)}" (retain_until) WHERE namespace <> ''::bytea`);
  for (const name of ['c'.repeat(47), 'a'.repeat(64), '', 'A']) assert.equal(pg.ddlIndex(name).error.reason, 'invalid_store');
  assert.equal(pg.createStore({query: 1, table: 'valid'}).error.reason, 'invalid_store');
  assert.equal(pg.createStore({query: () => {}, table: 'valid', unknown: true}).error.reason, 'invalid_store');
});
test('64 PostgreSQL claims across two pools have one winner and preserve byte parameters', {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false}, async t => {
  await database(t, async (a, b, table, pg, query) => {
    let writes = 0, reads = 0;
    const observe = (sql: string, params: readonly string[], c: {signal: AbortSignal; remainingMs: number}) => {
      if (sql.startsWith('INSERT')) {
        writes++;
        assert.match(sql, /FOR SHARE\nON CONFLICT \(namespace, key\) DO NOTHING$/);
        assert.deepEqual(params, ['00ff', 'ff00', '100']);
      } else {
        reads++;
        assert.match(sql, /^SELECT 1 FROM /);
        assert.deepEqual(params, ['00ff', 'ff00']);
      }
      assert.equal(Object.isFrozen(params), true);
      assert.equal(c.signal instanceof AbortSignal, true);
      assert.ok(c.remainingMs > 0);
    };
    const stores = [a,b].map(p => value(pg.createStore({table, query: query(p, observe)})));
    const results = await Promise.all(Array.from({length: 64}, (_, i) => stores[i % 2].claim(claim(), context())));
    assert.equal(results.filter(r => value(r) === 'claimed').length, 1);
    assert.equal(results.filter(r => value(r) === 'already_claimed').length, 63);
    assert.equal(writes, 64);
    assert.equal(reads, 63);
    assert.equal((await a.query(`SELECT count(*) AS count FROM "${table}" WHERE namespace <> ''::bytea`)).rows[0]?.count, '1');
    console.log('POSTGRES concurrency: 64 claims across two pools; claimed=1 already_claimed=63 rows=1');
  });
});
test('PostgreSQL sweeps only at the exclusive end and duplicate retention survives pool replacement', {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false}, async t => {
  await database(t, async (a,b,table,pg,query) => {
    const store = value(pg.createStore({table, query: query(a)}));
    assert.equal(value(await store.claim(claim(), context())), 'claimed');
    assert.equal(value(await store.claim(claim([0,255], [255,0], 200), context())), 'already_claimed');
    const other = value(pg.createStore({table, query: query(b)}));
    assert.equal(value(await other.claim(claim(), context())), 'already_claimed');
    assert.equal(value(await other.claim(claim([255,0]), context())), 'claimed');
    assert.equal(value(await other.sweep(99, context())), 0);
    for (const now of [-1, 253402300800]) assert.equal((await other.sweep(now, context())).error.reason, 'invalid_options');
    assert.equal(value(await other.sweep(100, context())), 2);
    assert.equal((await other.claim(claim(), context())).error.reason, 'store_failed');
    assert.equal(value(await other.claim(claim([0,255],[255,0],253402300799), context())), 'claimed');
    assert.equal(value(await other.sweep(253402300798, context())), 0);
    assert.equal(value(await other.sweep(253402300799, context())), 1);
    console.log('POSTGRES sweep: at 99=0; at 100=2; at 253402300798=0; at 253402300799=1; -1/253402300800 rejected');
  });
});
test('a real PostgreSQL uniqueness lock exceeds Context without success and passes its abort signal', {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false}, async t => {
  await database(t, async (a,b,table,pg,query) => {
    const holder = await b.connect();
    try {
      await holder.query('BEGIN');
      await holder.query(`INSERT INTO "${table}" VALUES (decode('00ff','hex'),decode('ff00','hex'),100)`);
      const c = context(80);
      let observedSignal: AbortSignal | undefined;
      // This check isolates Context cancellation; pg's own query_timeout can
      // settle first, which does not establish that the Context signal fired.
      const store = value(pg.createStore({table, query: async (sql: string, params: readonly string[], operation: {signal: AbortSignal}) => {
        observedSignal = operation.signal;
        return (await a.query(sql, [...params])).rowCount;
      }}));
      const r = await store.claim(claim(), c);
      assert.equal(r.ok, false); assert.equal(r.error.reason, 'store_timeout'); assert.equal(r.error.retryable, false);
      assert.equal(observedSignal, c.signal); assert.equal(c.signal.aborted, true);
      console.log('POSTGRES locked claim: store_timeout retryable=false signal=passed aborted=true');
    } finally {await holder.query('ROLLBACK'); holder.release();}
  });
});
test('real PostgreSQL query faults are bounded and malformed claims never query', {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false}, async t => {
  await database(t, async (a,_b,table,pg,query) => {
    let calls = 0;
    const store = value(pg.createStore({table, query: query(a, () => {calls++;})}));
    assert.equal((await store.claim({...claim()}, context())).error.reason, 'invalid_claim');
    assert.equal(calls, 0);
    await a.query(`DROP TABLE "${table}"`);
    const r = await store.claim(claim(), context());
    assert.equal(r.ok, false); assert.deepEqual(r.error, {kind: 'replay', reason: 'store_failed', retryable: false});
    assert.equal(calls, 1);
    console.log('POSTGRES missing table: store_failed; malformed claim query=0');
  });
});
test('a backend terminated during a claim reports an indeterminate result', {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false}, async t => {
  await database(t, async (a,b,table,pg,query) => {
    const blocker = await b.connect();
    try {
      await blocker.query('BEGIN');
      await blocker.query(`LOCK TABLE "${table}" IN ACCESS EXCLUSIVE MODE`);
      let calls = 0;
      const store = value(pg.createStore({table, query: query(a, () => {calls++;})}));
      const attempt = api.Replay.claim(store, claim(), context());
      const deadline = performance.now() + 5_000;
      let pid: number | undefined;
      while (pid === undefined && performance.now() < deadline) {
        const waiting = await b.query("SELECT pid FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND starts_with(query, $1)", [`INSERT INTO "${table}"`]);
        pid = waiting.rows[0]?.pid;
        if (pid === undefined) await delay(10);
      }
      assert.ok(pid, 'the claim reached the server and was waiting on the table lock');
      const stopped = await b.query('SELECT pg_terminate_backend($1) AS stopped', [pid]);
      assert.equal(stopped.rows[0]?.stopped, true);
      const result = await attempt;
      assert.equal(calls, 1, 'a missing INSERT acknowledgement never dispatches a lookup or retry');
      assert.equal(result.ok, false);
      if (!result.ok) assert.deepEqual(result.error, {kind: 'replay', reason: 'store_indeterminate', retryable: false});
    } finally {
      try { await blocker.query('ROLLBACK'); } finally { blocker.release(); }
    }
    assert.equal((await b.query(`SELECT count(*) AS count FROM "${table}" WHERE namespace <> ''::bytea`)).rows[0]?.count, '0');
  });
});
test('PostgreSQL retains the exact signed bigint minimum and sweeps negative ends at zero', {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false}, async t => {
  await database(t, async (a,_b,table,pg,query) => {
    const store = value(pg.createStore({table, query: query(a)}));
    const min = -9223372036854775808n;
    for (const end of [min, -1n]) {
      const c = value(api.Claim.create({namespace: new Uint8Array([1]), key: new Uint8Array([end === min ? 1 : 2]), retainUntil: end}));
      assert.equal(value(await api.Replay.claim(store, c, context())), 'claimed');
    }
    const rows = (await a.query(`SELECT retain_until::text AS end FROM "${table}" WHERE namespace <> ''::bytea ORDER BY retain_until`)).rows;
    assert.deepEqual(rows.map(r => r.end), [min.toString(), '-1']);
    assert.equal(value(await api.Replay.sweep(store, 0, context())), 2);
    console.log('POSTGRES negative ends: bigint minimum exact; sweep(0)=2');
  });
});

const sentinel = "namespace = ''::bytea AND key = ''::bytea";
test('a server lock timeout is a store timeout', live, async t => {
  await database(t, async (a,b,table,pg) => {
    const session = await a.connect(), holder = await b.connect();
    try {
      await session.query("SET lock_timeout = '100ms'");
      await holder.query('BEGIN');
      await holder.query(`LOCK TABLE "${table}" IN ACCESS EXCLUSIVE MODE`);
      const codes: unknown[] = [];
      const store = value(pg.createStore({table, query: async (sql: string, params: readonly string[]) => {
        try {return (await session.query(sql, params)).rowCount;}
        catch (error) {codes.push((error as {code?: unknown}).code); throw error;}
      }}));
      const result = await store.claim(claim(), context());
      assert.deepEqual(codes, ['55P03']);
      assert.deepEqual(result.error, {kind: 'replay', reason: 'store_timeout', retryable: false});
    } finally {
      try {await holder.query('ROLLBACK');} finally {holder.release(); await session.query('RESET lock_timeout'); session.release();}
    }
  });
});

test('cutoff advances with zero deletions and refuses claims at or below it', live, async t => {
  await database(t, async (a,_b,table,pg,query) => {
    const store = value(pg.createStore({table, query: query(a)}));
    assert.equal(value(await store.sweep(100, context())), 0);
    for (const end of [99, 100]) assert.equal((await store.claim(claim([1], [2], end), context())).error.reason, 'store_failed');
    assert.equal(value(await store.claim(claim([1], [2], 101), context())), 'claimed');
  });
});

test('missing, out-of-range and null cutoff rows fail closed', live, async t => {
  await database(t, async (a,_b,table,pg,query) => {
    const store = value(pg.createStore({table, query: query(a)}));
    await a.query(`ALTER TABLE "${table}" ALTER COLUMN retain_until DROP NOT NULL`);
    for (const end of ['-2', '253402300800', null]) {
      await a.query(`UPDATE "${table}" SET retain_until = $1 WHERE ${sentinel}`, [end]);
      assert.equal((await store.claim(claim(), context())).error.reason, 'store_failed');
      assert.equal((await store.sweep(100, context())).error.reason, 'store_failed');
    }
    await a.query(`DELETE FROM "${table}" WHERE ${sentinel}`);
    assert.equal((await store.claim(claim(), context())).error.reason, 'store_failed');
    assert.equal((await store.sweep(100, context())).error.reason, 'store_failed');
    assert.equal((await a.query(`SELECT 1 FROM "${table}"`)).rowCount, 0);
  });
});

test('cutoff migration initializes a legacy table and preserves a greater cutoff', live, async t => {
  await database(t, async (a,_b,table,pg,query) => {
    await a.query(`DROP TABLE "${table}"`);
    await a.query(`CREATE TABLE "${table}" (namespace bytea NOT NULL, key bytea NOT NULL, retain_until bigint NOT NULL, PRIMARY KEY (namespace, key))`);
    const store = value(pg.createStore({table, query: query(a)}));
    assert.equal((await store.claim(claim(), context())).error.reason, 'store_failed');
    for (const raw of [undefined, null, -1, 1.25, 253402300800, '100']) assert.equal(pg.cutoffDdl(table, raw).error.reason, 'invalid_store');
    assert.equal(pg.cutoffDdl(table).error.reason, 'invalid_store');
    assert.equal(pg.cutoffDdl('invalid-table', 100).error.reason, 'invalid_store');
    for (const end of [100, 99]) await a.query(value(pg.cutoffDdl(table, end)));
    assert.equal((await a.query(`SELECT retain_until AS value FROM "${table}" WHERE ${sentinel}`)).rows[0]?.value, '100');
    assert.equal((await store.claim(claim(), context())).error.reason, 'store_failed');
    assert.equal(value(await store.claim(claim([0,255], [255,0], 101), context())), 'claimed');
  });
});

test('a waiting claim rechecks the cutoff committed by the sweep lock holder', live, async t => {
  await database(t, async (a,b,table,pg,query) => {
    const writer = value(pg.createStore({table, query: query(a)}));
    const holder = await b.connect();
    try {
      await holder.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await holder.query(`UPDATE "${table}" SET retain_until = 100 WHERE ${sentinel}`);
      const pending = writer.claim(claim(), context());
      try {await waitingOnLock(b, `INSERT INTO "${table}"`);}
      finally {await holder.query('COMMIT');}
      assert.equal((await pending).error.reason, 'store_failed');
      assert.equal((await b.query(`SELECT 1 FROM "${table}" WHERE namespace <> ''::bytea`)).rowCount, 0);
    } finally {try {await holder.query('ROLLBACK');} finally {holder.release();}}
  });
});

test('a claim invisible to a waiting sweep is still refused and a subsequent sweep removes it', live, async t => {
  await database(t, async (a,b,table,pg,query) => {
    const sweeper = value(pg.createStore({table, query: query(a)}));
    const holder = await b.connect();
    try {
      await holder.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await holder.query(`SELECT retain_until FROM "${table}" WHERE ${sentinel} FOR SHARE`);
      await holder.query(`INSERT INTO "${table}" VALUES (decode('00ff','hex'), decode('ff00','hex'), 100)`);
      const pending = sweeper.sweep(100, context());
      try {await waitingOnLock(b, `WITH cutoff AS (\n  UPDATE "${table}"`);}
      finally {await holder.query('COMMIT');}
      assert.equal(value(await pending), 0);
      assert.equal((await b.query(`SELECT 1 FROM "${table}" WHERE namespace <> ''::bytea`)).rowCount, 1);
      assert.equal(value(await sweeper.claim(claim(), context())), 'already_claimed');
      assert.equal(value(await sweeper.sweep(100, context())), 1);
      assert.equal((await sweeper.claim(claim(), context())).error.reason, 'store_failed');
    } finally {try {await holder.query('ROLLBACK');} finally {holder.release();}}
  });
});

test('two concurrent sweeps preserve the greater cutoff', live, async t => {
  await database(t, async (a,b,table,pg,query) => {
    const holder = await a.connect();
    const first = value(pg.createStore({table, query: query(a)}));
    const second = value(pg.createStore({table, query: query(b)}));
    try {
      await holder.query('BEGIN');
      await holder.query(`SELECT retain_until FROM "${table}" WHERE ${sentinel} FOR SHARE`);
      const prefix = `WITH cutoff AS (\n  UPDATE "${table}"`;
      const pending = [first.sweep(101, context()), second.sweep(100, context())];
      try {
        const deadline = performance.now() + 5000;
        let count = 0;
        while (count !== 2 && performance.now() < deadline) {
          count = (await a.query("SELECT pid FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND starts_with(query, $1)", [prefix])).rowCount;
          if (count !== 2) await delay(10);
        }
        assert.equal(count, 2);
      } finally {await holder.query('COMMIT');}
      assert.deepEqual((await Promise.all(pending)).map(result => value(result)), [0, 0]);
      assert.equal((await a.query(`SELECT retain_until AS value FROM "${table}" WHERE ${sentinel}`)).rows[0]?.value, '101');
    } finally {try {await holder.query('ROLLBACK');} finally {holder.release();}}
  });
});

test('a failed read after a definite zero-row INSERT is a store failure', live, async t => {
  await database(t, async (a,b,table,pg,query) => {
    const ordinary = value(pg.createStore({table, query: query(a)}));
    assert.equal(value(await ordinary.claim(claim(), context())), 'claimed');
    let calls = 0;
    const store = value(pg.createStore({table, query: async (sql: string, params: readonly string[]) => {
      calls++;
      if (sql.startsWith('SELECT')) await b.query(`DROP TABLE "${table}"`);
      return (await a.query(sql, params)).rowCount;
    }}));
    assert.equal((await store.claim(claim(), context())).error.reason, 'store_failed');
    assert.equal(calls, 2);
  });
});

test('store options read own choices once and refuse inherited or unknown choices', live, async t => {
  await database(t, async (a,_b,table,pg,query) => {
    let reads = 0;
    const realQuery = query(a);
    const store = value(pg.createStore({query: realQuery, get table() {return ++reads === 1 ? table : 'different_table';}}));
    assert.equal(value(await store.claim(claim(), context())), 'claimed');
    assert.equal(value(await store.claim(claim(), context())), 'already_claimed');
    assert.equal(reads, 1);
    assert.equal(pg.createStore(Object.assign(Object.create({table}), {query: realQuery})).error.reason, 'invalid_store');
    assert.equal(pg.createStore({table, query: realQuery, extra: true}).error.reason, 'invalid_store');
    assert.equal(pg.createStore({table, get query() {throw new Error('input');}}).error.reason, 'invalid_store');
  });
});
