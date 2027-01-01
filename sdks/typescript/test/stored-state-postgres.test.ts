import assert from 'node:assert/strict';
import test from 'node:test';
import * as api from '../src/index.ts';
import * as responses from '../src/idempotency/postgres.ts';
import * as journals from '../src/journal/postgres.ts';
import {encodeAttempts, encodeContents} from '../src/journal/entry.ts';
import type {Query} from '../src/postgres.ts';
import type {Pool} from '../interop/replay/pg.mjs';
import {databaseClock, live, untilClock, url, waitingOnLock, whileHeld} from './support/postgres.ts';
import {loseAcknowledgement} from './support/replay-acknowledgement.ts';
import {attemptSigner, context, ed25519, now, policy, record, refused, request, reservation, signed, target, value, verified, type Signer} from './support/stored-state.ts';

const {Idempotency, Journal} = api;
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const bytes = (text: string) => new Uint8Array(Buffer.from(text, 'latin1'));
const answer = {status: 201, headers: [['content-type', 'text/plain']], body: 'accepted'}, allow = {allowHeaders: ['content-type']};
const state = (result: api.Result<api.IdempotencyReserveResult>) => value(result).state;
const reserve = (store: api.IdempotencyStore, facts: api.IdempotencyRecord) => Idempotency.reserve(store, facts, context());
const complete = (store: api.IdempotencyStore, held: unknown) => Idempotency.store(store, held, answer, allow, context());
type Observe = (sql: string) => unknown;
type Tables = Readonly<{
  a: Pool; b: Pool; responses: string; journal: string; start: number;
  responseStore: (pool: Pool, observe?: Observe) => api.IdempotencyStore;
  journalStore: (pool: Pool, observe?: Observe) => api.JournalStore;
}>;
/** Two pools over fresh tables that the library's own DDL created. */
async function database(run: (tables: Tables) => Promise<void>): Promise<void> {
  assert.ok(url, 'CI requires REQUESTSEAL_REPLAY_PG_URL');
  const {pool, rowQuery} = await import('../interop/replay/pg.mjs');
  const a = pool(url), b = pool(url), suffix = crypto.randomUUID().replaceAll('-', '');
  const names = {responses: 'responses_' + suffix, journal: 'journal_' + suffix};
  try {
    for (const statement of [responses.ddl(names.responses), responses.ddlIndex(names.responses), journals.ddl(names.journal), journals.ddlIndex(names.journal)]) await a.query(value(statement));
    await run({
      a, b, ...names, start: await databaseClock(a),
      responseStore: (from, observe) => value(responses.createStore({query: rowQuery(from, observe), table: names.responses})),
      journalStore: (from, observe) => value(journals.createStore({query: rowQuery(from, observe), table: names.journal})),
    });
  } finally {
    try {await a.query(`DROP TABLE IF EXISTS "${names.responses}", "${names.journal}"`);} finally {await Promise.all([a.end(), b.end()]);}
  }
}
const count = async (pool: Pool, table: string) => (await pool.query(`SELECT 1 FROM "${table}"`)).rowCount;
async function journaled(store: api.JournalStore, body = 'parcel'): Promise<api.JournalEntry> {
  const message = await request(body, [['content-type', 'text/plain']], null);
  const entry = value(await Journal.entry(message, {namespace: 'shipping', operationKey: 'order-7', retainUntil: now + 300, now}));
  assert.equal(value(await Journal.record(store, entry, context())), 'recorded');
  return entry;
}
const load = async (store: api.JournalStore) => {
  const entry = value(await Journal.load(store, 'shipping', 'order-7', context()));
  assert.ok(entry !== 'not_found');
  return entry;
};
const attempt = async (store: api.JournalStore, owner: Signer) => {
  const message = value(await Journal.reissue(store, 'shipping', 'order-7', {sign: attemptSigner(owner, 'order-7')}, context()));
  assert.ok(message !== 'not_found');
  return message;
};
const send = (store: api.JournalStore, entry: api.JournalEntry, message: api.Message) => Journal.sent(store, entry, message, {now}, context());

test('the DDL is the shared schema and bounds the table name', () => {
  assert.equal(value(responses.ddl('responses')), `CREATE TABLE "responses" (
  namespace bytea NOT NULL,
  principal bytea NOT NULL,
  key bytea NOT NULL,
  fingerprint bytea NOT NULL,
  retain_until bigint NOT NULL,
  in_progress_until bigint NOT NULL,
  response bytea,
  reservation_token bytea CHECK (octet_length(reservation_token) = 16),
  PRIMARY KEY (namespace, principal, key)
)
`);
  assert.equal(value(journals.ddl('journal')), `CREATE TABLE "journal" (
  namespace bytea NOT NULL,
  operation_key bytea NOT NULL,
  digest bytea NOT NULL,
  entry bytea NOT NULL,
  attempts bytea NOT NULL,
  retain_until bigint NOT NULL,
  PRIMARY KEY (namespace, operation_key)
)
`);
  const query = async () => ({rowCount: 0, rows: []});
  for (const [module, kind] of [[responses, 'idempotency'], [journals, 'journal']] as const) {
    const longest = 't'.repeat(46);
    assert.equal(value(module.ddlIndex(longest)), `CREATE INDEX "${longest}_retain_until_idx" ON "${longest}" (retain_until)`);
    value<unknown>(module.createStore({query, table: longest}));
    for (const table of ['', 'A', '1a', 'a.b', 'a"', 'a\n', 't'.repeat(47), 7])
      for (const result of [module.ddl(table), module.ddlIndex(table), module.createStore({query, table})]) refused(result, `${kind}/invalid_store`);
    for (const options of [null, {table: 't'}, {query: 1, table: 't'}, {query, table: 't', extra: 1}, Object.create({query, table: 't'})]) refused(module.createStore(options), `${kind}/invalid_store`);
  }
});

test('a wrong row shape is a store failure', async t => {
  const facts = await record(await verified(await ed25519(t))), entry = value(await Journal.entry(await request('parcel', [], null), {namespace: 'shipping', operationKey: 'order-7', retainUntil: now + 300, now}));
  const message = await signed(await request('parcel', [['idempotency-key', 'order-7']]), await ed25519(t));
  const held = reservation(await Idempotency.reserve({reserve: () => ({ok: true, value: {state: 'reserved', token: new Uint8Array(16)}}), store: () => {}, sweep: () => {}}, facts, context()));
  const shapes: readonly unknown[] = [
    undefined, null, 1, [], {rowCount: 1}, {rows: []}, {rowCount: null, rows: []}, {rowCount: '1', rows: []}, {rowCount: -1, rows: []}, {rowCount: 0.5, rows: []}, {rowCount: 1, rows: {}},
    {rowCount: 2, rows: [{}, {}]}, {rowCount: 1, rows: [null]}, {rowCount: 1, rows: [{}]}, {rowCount: 1, rows: [{lease_end: 1, now: 1}]}, {rowCount: 1, rows: [{lease_end: '1', now: '1', extra: '1'}]},
    {rowCount: 1, rows: [{lease_end: '01', now: '1'}]}, {rowCount: 1, rows: [{digest: bytes('x'), attempts: bytes('x')}]}, {rowCount: 1, rows: [{digest: hex(entry.digest), attempts: 'zz'}]},
  ];
  for (const [index, shape] of shapes.entries()) {
    const query = async () => shape, response = value(responses.createStore({query, table: 't'})), journal = value(journals.createStore({query, table: 't'}));
    refused(await reserve(response, facts), 'idempotency/store_failed', `reserve ${index}`);
    refused(await complete(response, held), 'idempotency/store_failed', `store ${index}`);
    refused(await Idempotency.sweep(response, now, context()), 'idempotency/store_failed', `sweep ${index}`);
    refused(await Journal.record(journal, entry, context()), 'journal/store_failed', `record ${index}`);
    refused(await Journal.load(journal, 'shipping', 'order-7', context()), 'journal/store_failed', `load ${index}`);
    refused(await send(journal, entry, message), 'journal/store_failed', `sent ${index}`);
    refused(await Journal.outcome(journal, entry, 1, 'unknown', context()), 'journal/store_failed', `outcome ${index}`);
    refused(await Journal.sweep(journal, now, context()), 'journal/store_failed', `sweep ${index}`);
    refused(await Journal.forget(journal, 'shipping', 'order-7', context()), 'journal/store_failed', `forget ${index}`);
  }
});

const fixedResponse = '0000000332303100000001310000000c636f6e74656e742d747970650000000a746578742f706c61696e000000086163636570746564';
const legacyResponse = '0000000332303100000001310000001361757468656e7469636174696f6e2d696e666f000000116e6578746e6f6e63653d6578616d706c65000000086163636570746564';
test('verified request bytes find stored rows and a tokenless ended lease is renewed', live, async t => {
  const signer = await ed25519(t), components = '("@method" "@target-uri" "content-digest" "x-operation")';
  await database(async ({a, responses: table, responseStore, start}) => {
    const store = responseStore(a);
    const insert = `INSERT INTO "${table}" (namespace, principal, key, fingerprint, retain_until, in_progress_until, response) VALUES ($1, $2, $3, decode($4,'hex'), $5, $6, decode($7,'hex'))`;
    const row = [Buffer.from('shipping'), Buffer.from('account-7'), Buffer.from('"order 7"'), '394cd29f0fe5f3bd0b951dce11dd8fb527ef0bc8449a3e7d9701e31e6f3b2eae', start + 300];
    await a.query(insert, [...row, start, fixedResponse]);
    await a.query(insert, [row[0], Buffer.from('account-8'), ...row.slice(2), start + 300, null]);
    const facts = async (body: string, changes = {}) => {
      const message = await signed(await request(body, [['x-operation', '"order 7"']]), signer, {components});
      const verification = value(await api.verify(message, policy(signer.key, {components, replay: 'not_required'}), {label: 'sig'}));
      return record({message, verification}, {namespace: 'shipping', principal: 'account-7', field: 'x-operation', now: start, lease: 30, retention: 300, ...changes});
    };
    const found = value(await reserve(store, await facts('parcel')));
    assert.ok(found.state === 'stored');
    assert.deepEqual([found.response.status, found.response.headers, found.response.body], [201, answer.headers, bytes('accepted')]);
    const pending = await facts('parcel', {principal: 'account-8'});
    assert.equal(state(await reserve(store, pending)), 'in_progress');
    await a.query(`UPDATE "${table}" SET in_progress_until = $1 WHERE principal = $2`, [start, Buffer.from('account-8')]);
    assert.equal(value(await complete(store, reservation(await reserve(store, pending)))), 'stored');
    assert.equal((await a.query(`SELECT encode(response,'hex') AS response FROM "${table}" WHERE principal = $1 AND reservation_token IS NULL`, [Buffer.from('account-8')])).rows[0]?.response, fixedResponse);
    assert.equal(state(await reserve(store, await facts('different'))), 'conflict');
    for (const scope of [{namespace: 'packing'}, {principal: 'owner-8'}]) assert.equal(state(await reserve(store, await facts('parcel', scope))), 'reserved');
    for (const [response, reason] of [[legacyResponse, 'legacy_response'], [fixedResponse + '00', 'invalid_response']] as const) {
      await a.query(`UPDATE "${table}" SET response = decode($1,'hex') WHERE namespace = $2 AND principal = $3`, [response, row[0], row[1]]);
      refused(await reserve(store, await facts('parcel')), `idempotency/${reason}`);
    }
  });
});

test('concurrent reservations have one winner and a renewed lease fences it', live, async t => {
  const from = await verified(await ed25519(t));
  await database(async ({a, b, responses: table, responseStore, start}) => {
    const first = responseStore(a), second = responseStore(b), facts = await record(from, {now: start, lease: 30, retention: 300});
    const results = await Promise.all(Array.from({length: 16}, (_, index) => reserve(index % 2 ? first : second, facts)));
    assert.deepEqual(results.map(state).sort(), [...Array.from({length: 15}, () => 'in_progress'), 'reserved']);
    const winner = results.find(result => state(result) === 'reserved');
    assert.ok(winner);
    // The operation outlived its lease: another caller reserves, and the late completion is refused.
    await a.query(`UPDATE "${table}" SET in_progress_until = $1`, [start]);
    const current = reservation(await reserve(second, facts));
    assert.equal(value(await complete(first, reservation(winner))), 'not_reserved');
    assert.equal(value(await complete(second, facts)), 'not_reserved');
    assert.equal(value(await complete(second, current)), 'stored');
    assert.equal(value(await complete(second, current)), 'not_reserved');
    assert.equal(state(await reserve(first, facts)), 'stored');
    assert.equal(value(await Idempotency.sweep(second, facts.retainUntil - 1, context())), 0);
    assert.equal(value(await Idempotency.sweep(second, facts.retainUntil, context())), 1);
  });
});

test('the database clock starts the lease and refuses only ended retention', live, async t => {
  const from = await verified(await ed25519(t));
  await database(async ({a, responses: table, responseStore, start}) => {
    const store = responseStore(a);
    for (const [end, name] of [[0, 'now'], [-100, 'past']] as const)
      assert.equal(state(await reserve(store, await record(from, {now: start - 300 + end, lease: 5, retention: 300}))), 'expired', name);
    assert.equal(await count(a, table), 0);
    // Neither a prepared time ahead of the database nor an ended prepared lease matters here.
    for (const [prepared, retention, principal] of [[start + 1000, 300, 'ahead'], [start - 100, 1000, 'behind'], [start - 100, 105, 'short']] as const) {
      reservation(await reserve(store, await record(from, {now: prepared, lease: 30, retention, principal})));
      const row = (await a.query(`SELECT in_progress_until::text AS lease, retain_until::text AS retain FROM "${table}" WHERE principal = $1`, [Buffer.from(principal)])).rows[0];
      const lease = Number(row?.lease), retain = prepared + retention;
      assert.equal(Number(row?.retain), retain);
      if (principal === 'short') assert.equal(lease, retain);
      else assert.ok(lease >= start + 30 && lease <= start + 40, String(lease - start));
    }
    // A shorter retention never shortens the stored one.
    await a.query(`UPDATE "${table}" SET in_progress_until = 0`);
    reservation(await reserve(store, await record(from, {now: start, lease: 30, retention: 60, principal: 'behind'})));
    assert.equal(Number((await a.query(`SELECT retain_until::text AS retain FROM "${table}" WHERE principal = $1`, [Buffer.from('behind')])).rows[0]?.retain), start + 900);
  });
});

test('a reservation that waits behind a sweep starts its lease after the wait', live, async t => {
  const from = await verified(await ed25519(t));
  await database(async ({a, b, responses: table, responseStore}) => {
    for (const [retention, expected, statements] of [[60, 'reserved', 2], [2, 'expired', 1]] as const) {
      await a.query(`DELETE FROM "${table}"`);
      const start = await databaseClock(a), facts = await record(from, {now: start, lease: 1, retention});
      await a.query(`INSERT INTO "${table}" VALUES ($1, $2, $3, $4, 1, 1)`, [facts.namespace, facts.principal, facts.key, facts.fingerprint].map(part => Buffer.from(part)));
      let admissions = 0;
      const store = responseStore(a, sql => {if (sql.startsWith('INSERT')) admissions++;});
      const pending = await whileHeld(b, `DELETE FROM "${table}" WHERE retain_until <= 1`, [], async () => {
        const waiting = reserve(store, facts);
        await waitingOnLock(b, table);
        // Both the lease and the shorter retention that the statement computed end during its wait.
        await untilClock(b, start + 3);
        return {waiting};
      });
      assert.equal(state(await pending.waiting), expected);
      assert.ok(admissions >= statements, String(admissions));
      const rows = (await a.query(`SELECT in_progress_until::text AS lease FROM "${table}"`)).rows;
      assert.equal(rows.length, expected === 'reserved' ? 1 : 0);
      if (expected === 'reserved') assert.ok(Number(rows[0]?.lease) >= start + 4);
    }
  });
});

test('a completion judges the clock after it holds the row', live, async t => {
  const from = await verified(await ed25519(t));
  await database(async ({a, b, responses: table, responseStore, start}) => {
    const store = responseStore(a), lock = `SELECT 1 FROM "${table}" FOR UPDATE`;
    const completing = async (held: unknown, statement: string, until?: number) => (await whileHeld(b, statement, [], async () => {
      const waiting = complete(store, held);
      await waitingOnLock(b, table);
      if (until !== undefined) await untilClock(b, until);
      return {waiting};
    })).waiting;
    const held = async (principal: string, lease: number) => reservation(await reserve(store, await record(from, {now: start, lease, retention: 300, principal})));
    // The holder changes nothing, so PostgreSQL does not evaluate a plain condition again.
    const short = await held('short', 1);
    const end = Number((await a.query(`SELECT in_progress_until::text AS lease FROM "${table}"`)).rows[0]?.lease);
    assert.equal(value(await completing(short, lock, end)), 'not_reserved');
    assert.equal(value(await completing(await held('live', 30), lock)), 'stored');
    // The holder replaces the token while the completion waits.
    assert.equal(value(await completing(await held('replaced', 30), `UPDATE "${table}" SET reservation_token = decode('${'00'.repeat(16)}','hex') WHERE response IS NULL`)), 'not_reserved');
    assert.equal((await a.query(`SELECT 1 FROM "${table}" WHERE response IS NOT NULL`)).rowCount, 1);
  });
});

test('a sweep between the conflict and the read leads to a new reservation', live, async t => {
  const from = await verified(await ed25519(t));
  await database(async ({a, b, responses: table, responseStore, start}) => {
    const facts = await record(from, {now: start, lease: 30, retention: 300});
    reservation(await reserve(responseStore(b), facts));
    let reads = 0;
    const store = responseStore(a, async sql => {
      if (sql.startsWith('SELECT') && ++reads === 1) await b.query(`DELETE FROM "${table}"`);
    });
    assert.equal(state(await reserve(store, facts)), 'reserved');
    assert.deepEqual([reads, await count(a, table)], [1, 1]);
  });
});

test('a lost acknowledgement is indeterminate and the committed row stays', live, async t => {
  const owner = await ed25519(t), from = await verified(owner);
  await database(async ({a, responseStore, journalStore, start}) => {
    const {pool} = await import('../interop/replay/pg.mjs'), store = responseStore(a), journal = journalStore(a);
    const losing = async (command: RegExp, run: (pool: Pool) => Promise<api.Result<unknown>>, rule: string) => {
      const proxy = await loseAcknowledgement(url!, command), route = pool(proxy.url);
      try {
        refused(await run(route), rule);
        assert.equal(proxy.lost(), 1);
      } finally {try {await route.end();} finally {proxy.close();}}
    };
    const facts = await record(from, {now: start, lease: 30, retention: 300});
    await losing(/^INSERT 0 1$/, route => reserve(responseStore(route), facts), 'idempotency/store_indeterminate');
    assert.equal(state(await reserve(store, facts)), 'in_progress');
    const other = await record(from, {now: start, lease: 30, retention: 300, principal: 'other'}), held = reservation(await reserve(store, other));
    await losing(/^UPDATE 1$/, route => complete(responseStore(route), held), 'idempotency/store_indeterminate');
    assert.equal(state(await reserve(store, other)), 'stored');

    const entry = value(await Journal.entry(await request('parcel', [], null), {namespace: 'shipping', operationKey: 'order-7', retainUntil: start + 300, now: start}));
    await losing(/^INSERT 0 1$/, route => Journal.record(journalStore(route), entry, context()), 'journal/store_indeterminate');
    assert.equal(value(await Journal.record(journal, entry, context())), 'already_recorded');
    const message = await attempt(journal, owner);
    await losing(/^UPDATE 1$/, route => send(journalStore(route), entry, message), 'journal/store_indeterminate');
    assert.deepEqual((await load(journal)).attempts.map(({number, outcome}) => [number, outcome]), [[1, null]]);
  });
});

test('an unreachable database, a lock past the deadline and a server lock timeout have their own reasons', live, async t => {
  const facts = await record(await verified(await ed25519(t)));
  await database(async ({a, b, responses: table, journal, journalStore, responseStore}) => {
    const {pool} = await import('../interop/replay/pg.mjs');
    const closed = pool('postgresql://nobody@127.0.0.1:1/none');
    try {
      refused(await reserve(responseStore(closed), facts), 'idempotency/store_unavailable');
      refused(await Journal.load(journalStore(closed), 'shipping', 'order-7', context()), 'journal/store_unavailable');
    } finally {await closed.end();}
    const session = await a.connect();
    try {
      await session.query("SET lock_timeout = '100ms'");
      // The driver's own result object, with all its members.
      const query: Query = (sql, params) => session.query(sql, params);
      const limited = value(responses.createStore({query, table})), limitedJournal = value(journals.createStore({query, table: journal}));
      await whileHeld(b, `LOCK TABLE "${table}", "${journal}" IN ACCESS EXCLUSIVE MODE`, [], async () => {
        refused(await reserve(limited, facts), 'idempotency/store_timeout');
        refused(await Journal.sweep(limitedJournal, now, context()), 'journal/store_timeout');
        refused(await Idempotency.sweep(responseStore(a), now, context(80)), 'idempotency/store_timeout');
        refused(await Journal.forget(journalStore(a), 'shipping', 'order-7', context(80)), 'journal/store_timeout');
      });
    } finally {await session.query('RESET lock_timeout'); session.release();}
  });
});

const contents = '00000004504f53540000001f68747470733a2f2f6170692e6578616d706c652e746573742f6f726465727300000001310000000c636f6e74656e742d747970650000000a746578742f706c61696e0000000670617263656c';
const pinBytes = '00000038000000056b65792d310000002b6b50724b5f716d7856576159564139777742463649756f3376567a7a37547848435477584279677253346b';
const attempts = '00000001310000000131000000209d724ed972795053b98a68d8d68dedd154498a3dc1022dd0571f530a55f180840000000a3137363030303030303000000007756e6b6e6f776e';
test('fixed journal rows load and sign again, and a changed or broken row is corrupt', live, async t => {
  const owner = await ed25519(t);
  await database(async ({a, journal: table, journalStore, start}) => {
    const store = journalStore(a);
    const insert = (digest: string, entry: string, history: string) => a.query(
      `INSERT INTO "${table}" VALUES ($1, $2, decode($3,'hex'), decode($4,'hex'), decode($5,'hex'), $6)`, [Buffer.from('shipping'), Buffer.from('order-7'), digest, entry, history, start + 300]);
    const digest = '18de4c82b916f464a7f6e51f5bf56e546f746910d681771971727e7dd16b5123';
    await insert(digest, contents, attempts);
    const entry = await load(store);
    assert.deepEqual([hex(entry.digest), entry.method, entry.target, entry.fields, entry.body, entry.retainUntil],
      [digest, 'POST', target, [['content-type', 'text/plain']], bytes('parcel'), start + 300]);
    assert.deepEqual([hex(encodeContents(entry)), hex(encodeAttempts(entry.attempts))], [contents, attempts]);
    assert.equal(value(await send(store, entry, await attempt(store, owner))), 2);
    for (const [column, broken] of [['digest', '00'.repeat(32)], ['entry', contents + '00'], ['attempts', attempts + '00']] as const) {
      const before = (await a.query(`SELECT encode(${column},'hex') AS value FROM "${table}"`)).rows[0]?.value;
      await a.query(`UPDATE "${table}" SET ${column} = decode($1,'hex')`, [broken]);
      refused(await Journal.load(store, 'shipping', 'order-7', context()), 'journal/journal_corrupt', column);
      refused(await Journal.reissue(store, 'shipping', 'order-7', {sign: () => {throw new Error('The signer ran');}}, context()), 'journal/journal_corrupt', column);
      await a.query(`UPDATE "${table}" SET ${column} = decode($1,'hex')`, [before]);
    }
    await a.query(`DELETE FROM "${table}"`);
    await insert('da62dd5f75150a2a1c1deb52ffdf92effc2009957fffbc6c2e93228b029ce2c6', contents + pinBytes, '0000000130');
    const pinned = await load(store);
    assert.deepEqual(pinned.signer, {keyid: 'key-1', thumbprint: 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k'});
    assert.equal(hex(encodeContents(pinned)), contents + pinBytes);
  });
});

test('a stale entry cannot write after a sweep or forget and a replacement', live, async t => {
  const owner = await ed25519(t);
  await database(async ({a, b, journalStore}) => {
    const store = journalStore(a), other = journalStore(b);
    const removals: readonly (() => Promise<api.Result<unknown>>)[] = [
      () => Journal.sweep(other, now + 300, context()), () => Journal.forget(other, 'shipping', 'order-7', context()),
    ];
    for (const remove of removals) {
      const first = await journaled(store), message = await attempt(other, owner);
      assert.equal(value(await send(other, first, message)), 1);
      assert.equal(value(await Journal.sweep(other, now + 299, context())), 0);
      value(await remove());
      const replacement = await journaled(store, 'replacement');
      assert.equal(value(await send(other, first, message)), 'not_found');
      assert.equal(value(await send(other, replacement, await attempt(other, owner))), 1);
      assert.equal(value(await Journal.outcome(other, first, 1, 'answered', context())), 'not_found');
      assert.deepEqual((await load(other)).attempts.map(({outcome}) => outcome), [null]);
      assert.equal(value(await Journal.outcome(store, replacement, 1, 'answered', context())), 'classified');
      assert.equal(value(await Journal.outcome(other, replacement, 1, 'refused', context())), 'already_classified');
      refused(await Journal.reissue(other, 'shipping', 'order-7', {sign: attemptSigner(owner, 'order-7')}, context()), 'journal/already_answered');
      assert.equal(value(await Journal.forget(other, 'shipping', 'order-7', context())), 'forgotten');
    }
  });
});

test('concurrent sends that read the same attempts get the numbers 1 and 2', live, async t => {
  const owner = await ed25519(t);
  await database(async ({a, b, journalStore}) => {
    const entry = await journaled(journalStore(a)), message = await attempt(journalStore(a), owner);
    let writers = 0, updates = 0, open = () => {};
    const gate = new Promise<void>(resolve => {open = resolve;});
    // Neither send writes before both have read the empty list.
    const together = async (sql: string) => {
      if (!sql.startsWith('UPDATE')) return;
      updates++;
      if (++writers === 2) open();
      await gate;
    };
    const numbers = await Promise.all([send(journalStore(a, together), entry, message), send(journalStore(b, together), entry, message)]);
    assert.deepEqual(numbers.map(number => value(number)).sort(), [1, 2]);
    assert.equal(updates, 3);
    assert.deepEqual((await load(journalStore(a))).attempts.map(({number}) => number), [1, 2]);
  });
});

test('a send that waits behind an answer is refused', live, async t => {
  const owner = await ed25519(t);
  await database(async ({a, b, journal: table, journalStore}) => {
    const store = journalStore(a), entry = await journaled(store), message = await attempt(store, owner);
    assert.equal(value(await send(store, entry, message)), 1);
    const answered = encodeAttempts((await load(store)).attempts.map(({number, digest, sentAt}) => ({number, digest, sentAt, outcome: 'answered' as const})));
    const {waiting} = await whileHeld(b, `UPDATE "${table}" SET attempts = $1`, [Buffer.from(answered)], async () => {
      const pending = send(store, entry, message);
      await waitingOnLock(b, table);
      return {waiting: pending};
    });
    refused(await waiting, 'journal/already_answered');
  });
});

test('a record that waits behind an uncommitted insert compares the committed digest', live, async () => {
  await database(async ({a, b, journal: table, journalStore}) => {
    const store = journalStore(a), entry = await journaled(store), row = `SELECT namespace, operation_key, digest, entry, attempts, retain_until FROM "${table}"`;
    const saved = (await a.query(row)).rows[0];
    assert.ok(saved);
    for (const [digest, end, expected] of [[saved.digest, 'COMMIT', 'already_recorded'], [Buffer.alloc(32), 'COMMIT', 'conflict'], [Buffer.alloc(32), 'ROLLBACK', 'recorded']] as const) {
      await a.query(`DELETE FROM "${table}"`);
      const {waiting}: Readonly<{waiting: ReturnType<typeof Journal.record>}> = await whileHeld(b, `INSERT INTO "${table}" VALUES ($1, $2, $3, $4, $5, $6)`, [saved.namespace, saved.operation_key, digest, saved.entry, saved.attempts, saved.retain_until], async () => {
        const pending = Journal.record(store, entry, context());
        await waitingOnLock(b, table);
        return {waiting: pending};
      }, end);
      assert.equal(value(await waiting), expected);
    }
    // The winner is forgotten before the digest is read, so the insert runs again.
    let reads = 0;
    const racing = journalStore(a, async sql => {if (sql.startsWith('SELECT') && ++reads === 1) await b.query(`DELETE FROM "${table}"`);});
    assert.equal(value(await Journal.record(racing, entry, context())), 'recorded');
    assert.deepEqual([reads, await count(a, table)], [1, 1]);
  });
});
