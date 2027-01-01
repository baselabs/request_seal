import test from 'node:test';
import assert from 'node:assert/strict';
import * as api from '../src/index.ts';
import {createStore, ddl, ddlIndex} from '../src/replay/postgres.ts';
import {approval, context, ed25519, gateInput, http, now, refused, text, value} from './support/custody.ts';
import {live, url, waitingOnLock, whileHeld} from './support/postgres.ts';
import type {Pool} from '../interop/replay/pg.mjs';

async function database(run: (pools: readonly [Pool, Pool], stores: readonly [api.ReplayStore, api.ReplayStore], table: string) => Promise<void>): Promise<void> {
  if (!url) throw new Error('CI requires REQUESTSEAL_REPLAY_PG_URL');
  const {pool, query} = await import('../interop/replay/pg.mjs');
  const a = pool(url), b = pool(url), table = 'gate_' + crypto.randomUUID().replaceAll('-', '');
  try {
    await a.query(value(ddl(table)));
    await a.query(value(ddlIndex(table)));
    await run([a, b], [value(createStore({table, query: query(a)})), value(createStore({table, query: query(b)}))], table);
  } finally {try {await a.query(`DROP TABLE IF EXISTS "${table}"`);} finally {await Promise.all([a.end(), b.end()]);}}
}
const rows = async (pool: Pool, table: string) => Number((await pool.query(`SELECT count(*) AS count FROM "${table}" WHERE namespace <> ''::bytea`)).rows[0]?.count);

test('processes that share one PostgreSQL table spend a decision once', live, async t => {
  await database(async (pools, stores, table) => {
    const a = await approval(), local = ed25519(t), namespace = text('release-keys');
    const handles = await Promise.all(stores.map(store => local({issuedFor: 'release', admission: {...a.config, once: {store, namespace}}})));
    const results = await Promise.all(Array.from({length: 8}, (_, i) => handles[i % 2]!.sign('ed25519', a.base, context(), http)));
    assert.equal(results.filter(result => result.ok).length, 1);
    for (const result of results) if (!result.ok) refused(result, 'custody/gate_spent');
    assert.equal(await rows(pools[0], table), 1);
    assert.equal(value(await api.Replay.sweep(stores[1], 1_700_000_030, context())), 0);
    assert.equal(value(await api.Replay.sweep(stores[1], 1_700_000_031, context())), 1);
  });
});

test('a claim that waits past the deadline releases no signature', live, async t => {
  await database(async ([a, b], [store], table) => {
    const approved = await approval(), handle = await ed25519(t)({issuedFor: 'release', admission: {...approved.config, once: {store, namespace: text('release-keys')}}});
    await whileHeld(b, `LOCK TABLE "${table}" IN ACCESS EXCLUSIVE MODE`, [], async () => {
      const pending = handle.sign('ed25519', approved.base, context(1500), http);
      await waitingOnLock(b, table);
      refused(await pending, 'custody/deadline_exceeded');
    });
    // The abandoned claim may still have committed, so the next use spends the decision or finds it spent.
    const next = await handle.sign('ed25519', approved.base, context(), http);
    if (!next.ok) refused(next, 'custody/gate_spent');
    assert.equal(await rows(a, table), 1);
  });
});

test('a denied key spends neither a decision nor a replay claim', live, async t => {
  await database(async ([pool], [store], table) => {
    const a = await approval(), handle = await ed25519(t)({issuedFor: 'release', admission: {...a.config, once: {store, namespace: text('release-keys')}}});
    const key = value(await handle.publicKey()), deny = value(api.DenySet.create([value(await key.thumbprint())])), empty = value(api.DenySet.create([]));
    const spec = {label: 'sig', algorithm: 'ed25519', signatureInput: gateInput, issuedFor: 'release'};
    refused(await api.sign(a.request, {...spec, deny}, handle), 'core/input.key_denied');
    assert.equal(await rows(pool, table), 0);
    const signed = value(await api.sign(a.request, {...spec, deny: empty}, handle));
    assert.equal(await rows(pool, table), 1);

    const verify = (denied: api.DenySet) => api.verify(signed, value(api.Policy.create({
      algorithms: ['ed25519'], components: '("@method" "@path")', keyResolver: () => api.ok({algorithm: 'ed25519', key}),
      freshness: {clock: () => now, maxAge: 60, skew: 0, requireExpires: true}, content: 'not_required', deny: denied,
      replay: {identifier: 'nonce', scope: 'key', namespace: text('orders'), store, timeoutMs: 5000},
    })), {label: 'sig'});
    refused(await verify(deny), 'core/key.key_denied');
    assert.equal(await rows(pool, table), 1);
    value(await verify(empty));
    assert.equal(await rows(pool, table), 2);
    refused(await verify(empty), 'core/replay.replayed');
  });
});
