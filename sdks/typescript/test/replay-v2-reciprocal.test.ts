import assert from 'node:assert/strict';
import test from 'node:test';
import {resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {Claim, Replay, withDeadline, type Result} from '../src/index.ts';
import {createStore, ddl, ddlIndex} from '../src/replay/postgres.ts';
import {cleanupReplay} from './support/replay-cleanup.ts';
import {requireHex, spawnPeer} from './support/peer-process.ts';

function value<T>(result: Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
const context = () => value(withDeadline({timeoutMs: 10000}));
const namespace = new Uint8Array([0, 255, 128]);
const replayClaim = (key: Uint8Array, retainUntil: number) => value(Claim.create({namespace, key, retainUntil}));
const cwd = resolve('interop/replay-v2');

for (const owner of ['typescript', 'elixir'] as const) test(`shared PostgreSQL table created by ${owner} exchanges claims and cutoffs with Elixir 2.0.0`, {timeout: 60000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool, query} = await import('../interop/replay/pg.mjs');
  const db = pool(url);
  const table = 'cross_v2_' + crypto.randomUUID().replaceAll('-', '');
  const control = await db.connect(), claimant = await db.connect();
  let peer: ReturnType<typeof spawnPeer> | undefined;
  let bodyFailed = false;
  try {
    await requireHex({cwd, signal: t.signal});
    if (owner === 'typescript') {
      await db.query(value(ddl(table)));
      await db.query(value(ddlIndex(table)));
    }
    const process = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', table, owner], {cwd, signal: t.signal});
    peer = process;
    await process.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = process.waitLine(line => line.startsWith('RESULT='), 10000);
      process.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    const elixirClaim = (key: Uint8Array, end: number, barrier?: number) => send({operation: 'claim', namespace: Buffer.from(namespace).toString('hex'), key: Buffer.from(key).toString('hex'), end, barrier});
    const store = value(createStore({table, query: query(db)}));
    const counts = async () => (await control.query(`SELECT count(*) AS n FROM "${table}" WHERE namespace <> ''::bytea`)).rows[0]?.n;
    assert.equal(await counts(), '0');

    const first = new Uint8Array([0, 255]), second = new Uint8Array([255, 0]);
    assert.equal(value(await Replay.claim(store, replayClaim(first, 100), context())), 'claimed');
    assert.equal(await elixirClaim(first, 100), 'already_claimed');
    assert.equal(await elixirClaim(second, 200), 'claimed');
    assert.equal(value(await Replay.claim(store, replayClaim(second, 200), context())), 'already_claimed');
    assert.deepEqual((await control.query(`SELECT encode(namespace,'hex') AS namespace, encode(key,'hex') AS key, retain_until::text AS end FROM "${table}" WHERE namespace <> ''::bytea ORDER BY key`)).rows,
      [{namespace: '00ff80', key: '00ff', end: '100'}, {namespace: '00ff80', key: 'ff00', end: '200'}]);

    const barrier = crypto.getRandomValues(new Uint32Array(1))[0]! & 0x7fffffff;
    const lockedStore = value(createStore({table, query: async (sql: string, params: readonly string[]) => {
      await claimant.query('SELECT pg_advisory_lock_shared($1)', [barrier]);
      try {return (await claimant.query(sql, params)).rowCount;}
      finally {await claimant.query('SELECT pg_advisory_unlock_shared($1)', [barrier]);}
    }}));
    for (let nonce = 0; nonce < 8; nonce++) {
      const key = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`nonce → ${owner} ${nonce}`)));
      await control.query('SELECT pg_advisory_lock($1)', [barrier]);
      const outcomes = Promise.allSettled([Replay.claim(lockedStore, replayClaim(key, 300), context()), elixirClaim(key, 300, barrier)]);
      let blocked = 0;
      try {
        const deadline = performance.now() + 5000;
        while (blocked !== 2 && performance.now() < deadline) {
          blocked = (await control.query("SELECT pid FROM pg_locks WHERE locktype='advisory' AND classid=0 AND objid=$1 AND NOT granted", [barrier])).rowCount;
          if (blocked !== 2) await delay(10);
        }
      } finally {await control.query('SELECT pg_advisory_unlock($1)', [barrier]);}
      const [typescript, elixir] = await outcomes;
      assert.equal(blocked, 2);
      assert.ok(typescript.status === 'fulfilled' && elixir.status === 'fulfilled', 'both peers return a claim decision');
      assert.deepEqual([value(typescript.value), elixir.value].sort(), ['already_claimed', 'claimed']);
    }
    assert.equal(await counts(), '10');

    assert.equal(await send({operation: 'sweep', now: 100}), 1);
    const afterElixir = await Replay.claim(store, replayClaim(first, 100), context());
    assert.ok(!afterElixir.ok);
    assert.equal(afterElixir.error.reason, 'store_failed');
    // An existing claim whose submitted retention is stale is still refused by both peers.
    assert.equal(await elixirClaim(second, 100), 'store_failed');
    assert.equal(value(await Replay.claim(store, replayClaim(second, 100), context())), 'already_claimed');
    assert.equal(value(await Replay.sweep(store, 200, context())), 1);
    assert.equal(await elixirClaim(second, 200), 'store_failed');
    assert.equal(await counts(), '8');
    assert.equal((await control.query(`SELECT retain_until AS cutoff FROM "${table}" WHERE namespace = ''::bytea AND key = ''::bytea`)).rows[0]?.cutoff, '200');
    process.end();
    assert.equal(await process.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table, bodyFailed});}
});
