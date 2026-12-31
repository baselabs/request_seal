import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:net';
import {Claim, Replay, Telemetry, createMemoryStore, withDeadline, type ReplayStore, type Result} from '../src/index.ts';
import {createStore, ddl} from '../src/replay/postgres.ts';
import type {Pool} from '../interop/replay/pg.mjs';
import {loseAcknowledgement} from './support/replay-acknowledgement.ts';

const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
const live = {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false};
function value<T>(result: Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
const context = () => value(withDeadline({timeoutMs: 10000}));
const claim = (key: number) => value(Claim.create({namespace: new Uint8Array([0, 255]), key: new Uint8Array([key]), retainUntil: 100}));
function reason(result: Result<unknown>): string {assert.ok(!result.ok); return result.error.reason;}
async function fixture(run: (db: Pool, tables: readonly [string, string], make: (table: string) => ReplayStore) => Promise<void>) {
  assert.ok(url, 'Qualification provides PostgreSQL');
  const {pool, query} = await import('../interop/replay/pg.mjs');
  const db = pool(url), id = crypto.randomUUID().replaceAll('-', '');
  const tables = [`left_${id}`, `right_${id}`] as const;
  try {
    for (const table of tables) await db.query(value(ddl(table)));
    await run(db, tables, table => value(createStore({table, query: query(db)})));
  } finally {
    try {await db.query(`DROP TABLE IF EXISTS "${tables[0]}", "${tables[1]}"`);}
    finally {await db.end();}
  }
}
async function has(db: Pool, table: string, key: number): Promise<boolean> {
  return (await db.query(`SELECT 1 FROM "${table}" WHERE namespace = decode('00ff','hex') AND key = decode($1,'hex')`, [key.toString(16).padStart(2, '0')])).rowCount === 1;
}

test('pair detects repeated caller ports through normalization and refuses nested or unsafe destinations', live, async () => {
  await fixture(async (_db, [left, right], make) => {
    const destination = make(left), retiring = make(right);
    const port = {claim: destination.claim, sweep: destination.sweep};
    assert.equal(reason(Replay.pair(port, port)), 'invalid_store');
    assert.equal(reason(Replay.pair(value(Replay.store(port)), value(Replay.store(port)))), 'invalid_store');
    assert.equal(reason(Replay.pair(value(Replay.store(port)), port)), 'invalid_store');
    assert.equal(reason(Replay.pair(destination, destination)), 'invalid_store');
    assert.equal(reason(Replay.pair(value(createMemoryStore({maxEntries: 2})), retiring)), 'invalid_store');
    const pair = value(Replay.pair(destination, retiring));
    assert.equal(reason(Replay.pair(pair, retiring)), 'invalid_store');
    assert.equal(reason(Replay.pair(destination, pair)), 'invalid_store');
    assert.equal(reason(Replay.pair({}, retiring)), 'invalid_store');
  });
});

test('pair claim outcomes preserve both stores and emit bounded telemetry under one context', live, async () => {
  await fixture(async (db, [left, right], make) => {
    const destination = make(left), retiring = make(right);
    const pair = value(Replay.pair(destination, retiring));
    const events: {position: string; outcome: string; operation: string; reason: string | null}[] = [];
    const handle = value(Telemetry.attach((event: import('../src/index.ts').TelemetryEvent) => {
      if (event.event !== 'replayPair') return;
      assert.deepEqual(Object.keys(event).sort(), ['detail', 'durationMs', 'event', 'layer', 'operation', 'outcome', 'position', 'reason']);
      assert.ok(Object.isFrozen(event));
      events.push({position: event.position, operation: event.operation, outcome: event.outcome, reason: event.reason});
    }));
    try {
      for (const [key, destinationSeed, retiringSeed, outcome] of [[1, false, false, 'claimed'], [2, true, false, 'already_claimed'], [3, false, true, 'already_claimed']] as const) {
        if (destinationSeed) assert.equal(value(await Replay.claim(destination, claim(key), context())), 'claimed');
        if (retiringSeed) assert.equal(value(await Replay.claim(retiring, claim(key), context())), 'claimed');
        assert.equal(value(await Replay.claim(pair, claim(key), context())), outcome);
        assert.equal(await has(db, left, key), true);
        assert.equal(await has(db, right, key), !destinationSeed);
      }
      assert.deepEqual(events.map(e => [e.position, e.outcome, e.operation, e.reason]), [
        ['destination', 'claimed', 'claim', null], ['retiring', 'claimed', 'claim', null],
        ['destination', 'already_claimed', 'claim', null],
        ['destination', 'claimed', 'claim', null], ['retiring', 'already_claimed', 'claim', null],
      ]);
    } finally {handle.detach();}
    const cancelled = new AbortController();
    const stop = value(Telemetry.attach((event: import('../src/index.ts').TelemetryEvent) => {
      if (event.event === 'replayPair' && event.position === 'destination' && event.outcome === 'claimed') cancelled.abort();
    }));
    try {
      const shared = value(withDeadline({timeoutMs: 10000, signal: cancelled.signal}));
      assert.equal(reason(await Replay.claim(pair, claim(4), shared)), 'store_timeout');
      assert.equal(await has(db, left, 4), true);
      assert.equal(await has(db, right, 4), false);
    } finally {stop.detach();}
  });
});

test('a real connection setup failure stops at the destination and is indeterminate after a destination write', live, async () => {
  await fixture(async (db, [left, right], make) => {
    const {pool, query} = await import('../interop/replay/pg.mjs');
    const socket = createServer();
    await new Promise<void>(resolve => socket.listen(0, '127.0.0.1', resolve));
    const address = socket.address();
    await new Promise<void>((resolve, reject) => socket.close(error => error ? reject(error) : resolve()));
    assert.ok(address && typeof address !== 'string');
    const target = new URL(url!);
    target.hostname = '127.0.0.1';
    target.port = String(address.port);
    const unavailable = pool(target.toString());
    try {
      const healthy = make(left), failed = value(createStore({table: right, query: query(unavailable)}));
      assert.equal(reason(await Replay.claim(value(Replay.pair(failed, healthy)), claim(5), context())), 'store_unavailable');
      assert.equal(await has(db, left, 5), false);
      assert.equal(reason(await Replay.claim(value(Replay.pair(healthy, failed)), claim(6), context())), 'store_indeterminate');
      assert.equal(await has(db, left, 6), true);
    } finally {await unavailable.end();}
  });
});

for (const [position, retiringOutcome, expected] of [
  ['destination', 'fresh', 'store_indeterminate'], ['destination', 'duplicate', 'already_claimed'],
  ['destination', 'failure', 'store_indeterminate'], ['retiring', 'fresh', 'store_indeterminate'],
] as const) test(`pair handles a lost ${position} acknowledgement with retiring state ${retiringOutcome}`, live, async () => {
  await fixture(async (db, [left, right], make) => {
    const {pool, query} = await import('../interop/replay/pg.mjs');
    if (retiringOutcome === 'duplicate') assert.equal(value(await Replay.claim(make(right), claim(7), context())), 'claimed');
    if (retiringOutcome === 'failure') await db.query(`DELETE FROM "${right}" WHERE namespace = ''::bytea`);
    const locked = position === 'destination' ? left : right;
    const proxy = await loseAcknowledgement(url!, /^INSERT 0 1$/);
    const proxied = pool(proxy.url);
    let statements = 0;
    try {
      const withLoss = value(createStore({table: locked, query: query(proxied, () => {statements++;})}));
      const pair = value(position === 'destination' ? Replay.pair(withLoss, make(right)) : Replay.pair(make(left), withLoss));
      const outcome = await Replay.claim(pair, claim(7), context());
      assert.equal(outcome.ok ? outcome.value : outcome.error.reason, expected);
      assert.equal(proxy.lost(), 1);
      assert.equal(statements, 1);
      assert.equal(await has(db, left, 7), true);
      assert.equal(await has(db, right, 7), retiringOutcome !== 'failure');
    } finally {try {await proxied.end();} finally {await proxy.close();}}
  });
});

test('sweeps sum local deletions and preserve external ownership and destination-first errors', live, async () => {
  await fixture(async (db, [left, right], make) => {
    const first = make(left), second = make(right);
    const managed = (store: ReplayStore): ReplayStore => ({claim: store.claim, sweep: () => ({ok: false, error: 'externally_managed'})});
    assert.equal(value(await Replay.claim(first, claim(1), context())), 'claimed');
    assert.equal(value(await Replay.claim(second, claim(2), context())), 'claimed');
    assert.equal(value(await Replay.sweep(value(Replay.pair(first, second)), 100, context())), 2);
    const later = value(Claim.create({namespace: new Uint8Array([0,255]), key: new Uint8Array([3]), retainUntil: 200}));
    assert.equal(value(await Replay.claim(first, later, context())), 'claimed');
    assert.equal(value(await Replay.claim(second, later, context())), 'claimed');
    assert.equal(reason(await Replay.sweep(value(Replay.pair(managed(first), managed(second))), 200, context())), 'externally_managed');
    assert.equal(value(await Replay.sweep(value(Replay.pair(managed(first), second)), 200, context())), 1);
    assert.equal(await has(db, left, 3), true);
    assert.equal(value(await Replay.sweep(value(Replay.pair(first, managed(second))), 200, context())), 1);
    await db.query(`DELETE FROM "${left}" WHERE namespace = ''::bytea`);
    assert.equal(reason(await Replay.sweep(value(Replay.pair(first, second)), 300, context())), 'store_failed');
    assert.equal((await db.query(`SELECT retain_until FROM "${right}" WHERE namespace = ''::bytea`)).rows[0]?.retain_until, '300');
    assert.equal(reason(await Replay.sweep(value(Replay.pair(first, managed(second))), 400, context())), 'store_failed');
    assert.equal(reason(await Replay.sweep(value(Replay.pair(managed(second), first)), 400, context())), 'store_failed');
  });
});

for (const position of ['destination', 'retiring'] as const) test(`an indeterminate ${position} sweep takes precedence over a definite failure`, live, async () => {
  await fixture(async (db, [left, right], make) => {
    const {pool, query} = await import('../interop/replay/pg.mjs');
    const failed = position === 'destination' ? right : left;
    const affected = position === 'destination' ? left : right;
    await db.query(`DELETE FROM "${failed}" WHERE namespace = ''::bytea`);
    const proxy = await loseAcknowledgement(url!, /^DELETE 0$/);
    const proxied = pool(proxy.url);
    try {
      const ambiguous = value(createStore({table: affected, query: query(proxied)}));
      const pair = value(position === 'destination' ? Replay.pair(ambiguous, make(failed)) : Replay.pair(make(failed), ambiguous));
      assert.equal(reason(await Replay.sweep(pair, 100, context())), 'store_indeterminate');
      assert.equal(proxy.lost(), 1);
      assert.equal((await db.query(`SELECT retain_until FROM "${affected}" WHERE namespace = ''::bytea`)).rows[0]?.retain_until, '100');
    } finally {try {await proxied.end();} finally {await proxy.close();}}
  });
});

test('a definite refusal stops at the destination or preserves the destination reservation when retiring refuses', live, async () => {
  await fixture(async (db, [left, right], make) => {
    const first = make(left), second = make(right);
    await db.query(`DELETE FROM "${right}" WHERE namespace = ''::bytea`);
    assert.equal(reason(await Replay.claim(value(Replay.pair(second, first)), claim(8), context())), 'store_failed');
    assert.equal(await has(db, left, 8), false);
    assert.equal(reason(await Replay.claim(value(Replay.pair(first, second)), claim(9), context())), 'store_failed');
    assert.equal(await has(db, left, 9), true);
    assert.equal(await has(db, right, 9), false);
  });
});

test('a full retiring memory store leaves the PostgreSQL claim spent', live, async () => {
  await fixture(async (db, [left], make) => {
    const retiring = value(createMemoryStore({maxEntries: 1}));
    assert.equal(value(await Replay.claim(retiring, claim(10), context())), 'claimed');
    const pair = value(Replay.pair(make(left), retiring));
    assert.equal(reason(await Replay.claim(pair, claim(11), context())), 'store_full');
    assert.equal(await has(db, left, 11), true);
    assert.equal(value(await Replay.claim(pair, claim(11), context())), 'already_claimed');
  });
});
