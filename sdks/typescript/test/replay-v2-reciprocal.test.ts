import {
  AuthorityPolicy, ServicePolicy, signAuthorityRequest, signServiceRequest, verifyAuthorityRequest, verifyServiceRequest,
} from '../src/index.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHmac} from 'node:crypto';
import {resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {readFile} from 'node:fs/promises';
import {Claim, Custody, DiscoverySource, Fingerprint, Gate, Idempotency, JWE, JWS, Journal, Message, Nested, Policy, Profile, PublicKey, Quorum, Replay, VerificationRecord, WebBotAuth, buildSignatureBase, ok, ruleId, sign, verify, verifyQuorum, withDeadline, type JwsQuorumResult, type JwsResult, type KeyHandle, type Message as HttpMessage, type ReplayClaim, type ReplayStore, type Result} from '../src/index.ts';
import * as responses from '../src/idempotency/postgres.ts';
import {JWE_ALGORITHMS, JWE_ENCRYPTION_ALGORITHMS} from '../src/crypto/algorithm.ts';
import {ENCRYPTION} from '../src/jose/support.ts';
import * as journals from '../src/journal/postgres.ts';
import {importRecordKey} from '../src/public_key.ts';
import {createStore, ddl, ddlIndex} from '../src/replay/postgres.ts';
import type {Connection, Pool} from '../interop/replay/pg.mjs';
import {cleanupReplay} from './support/replay-cleanup.ts';
import {keys, response, trusting} from './support/directory.ts';
import {peer as httpsPeer} from './support/discovery-peer.ts';
import {requireHex, spawnPeer} from './support/peer-process.ts';
import {databaseClock, untilClock, waitingOnLock} from './support/postgres.ts';
import {b64, flipped, segment, signed as tokenOf, signer as tokenSigner, unb64} from './support/jose-tokens.ts';
import {jweMembers, jwsMembers} from './support/jose-policy.ts';
import * as state from './support/stored-state.ts';
import {digestKey, framedKey, join, lp, nonce as nonceIdentity, operationDigest, operationFramed, principal, principals, salted, text} from './support/replay-frames.ts';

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

const now = 1735689600, components = '("@method" "@authority" "x-note")', operation = ['"@method"', '"x-note"'];
type Fields = readonly (readonly [string, string])[];
type Algorithm = 'ed25519' | 'hmac-sha256';
type Selection = Readonly<{
  profile: 'rfc9421' | 'web_bot_auth' | 'extension'; scope: 'key' | 'principal' | 'credential';
  identifier: 'nonce' | 'operation'; encoding: 'digest' | 'framed'; namespace: Uint8Array; revision?: string | number;
  algorithm?: Algorithm; salt?: Uint8Array; clock?: readonly [lower: number, upper: number];
}>;
type QuorumSelection = Readonly<{
  slots: readonly Readonly<{id: 'editor' | 'gateway' | 'reviewer'; algorithm: Algorithm; required: boolean; principal: string}>[];
  mode: 'all' | number; unit: 'key' | 'principal'; salt: Uint8Array;
  replay: 'not_required' | Readonly<{scope: 'namespace' | 'principals'; identifier: 'nonce' | 'operation'; encoding: 'digest' | 'framed'; namespace: Uint8Array}>;
}>;
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const requestWith = async (fields: Fields) => value(await Message.request('GET', 'https://example.com/orders', fields, ''));
const fieldsOf = (message: HttpMessage): Fields => message.fields.map(field => [field.name, Buffer.from(field.value).toString('latin1')] as const);

// Replay.key in the Elixir peer and the PostgreSQL claim must both match these fixed keys.
const boundedKeys = {
  service: {
    digest: {
      typescript: 'b845293fb022a534ed892221fd49af081050b2ab36480dd2c80e92923d2f6aa2',
      elixir: 'b845293fb022a534ed892221fd49af081050b2ab36480dd2c80e92923d2f6aa2',
    },
    framed: {
      typescript: '726571756573742d7365616c207265706c6179206672616d656420763100000019736572766963652d6672616d65642d747970657363726970740000002e657874656e73696f6e00000008626173656c61627300000007736572766963650000000501726561640000000100000000137072696e636970616c00000006686f6c646572000000106e6f6e6365000000076f6e652d757365',
      elixir: '726571756573742d7365616c207265706c6179206672616d656420763100000015736572766963652d6672616d65642d656c697869720000002e657874656e73696f6e00000008626173656c61627300000007736572766963650000000501726561640000000100000000137072696e636970616c00000006686f6c646572000000106e6f6e6365000000076f6e652d757365',
    },
  },
  authority: {
    digest: {
      typescript: '0849ff8864621d6f330906d094ea11175828102013f5fa1bceeb4b3d4e4d6f22',
      elixir: '0849ff8864621d6f330906d094ea11175828102013f5fa1bceeb4b3d4e4d6f22',
    },
    framed: {
      typescript: '726571756573742d7365616c207265706c6179206672616d65642076310000001b617574686f726974792d6672616d65642d7479706573637269707400000030657874656e73696f6e00000008626173656c61627300000009617574686f726974790000000501726561640000000100000000137072696e636970616c00000006686f6c646572000000106e6f6e6365000000076f6e652d757365',
      elixir: '726571756573742d7365616c207265706c6179206672616d656420763100000017617574686f726974792d6672616d65642d656c6978697200000030657874656e73696f6e00000008626173656c61627300000009617574686f726974790000000501726561640000000100000000137072696e636970616c00000006686f6c646572000000106e6f6e6365000000076f6e652d757365',
    },
  },
} as const;

/** Published RFC 9421 Appendix B.1.5 shared secret. */
const sharedSecret = async () => new Uint8Array(Buffer.from((await readFile('conformance/sources/rfc9421/keys/hmac.txt', 'utf8')).trim(), 'base64'));
/** Sign and verify with this library under the choices that exchange.exs also applies. */
async function signedPeer() {
  // Published RFC 9421 Appendix B.1.4 test key.
  const pem = (name: string) => readFile(`conformance/sources/rfc9421/keys/${name}.pem`, 'utf8');
  const handle = value(await Custody.local('ed25519', await pem('ed25519_private')));
  const key = value(await PublicKey.import(await pem('ed25519_public'), 'pem'));
  const shared = value(await Custody.local('hmac-sha256', {hmac: await sharedSecret()}));
  return {
    release: async () => {await handle.release(); await shared.release();},
    async sign(profile: Selection['profile'], fields: Fields, nonce: string, algorithm: Algorithm = 'ed25519', label = 's'): Promise<Fields> {
      const message = await requestWith(fields);
      return fieldsOf(value(profile === 'web_bot_auth'
        ? await WebBotAuth.sign(message, {label: 's', agent: {location: 'https://signature-agent.test', type: 'directory'}, key,
          algorithm: 'ed25519', created: now, expires: now + 60, nonce, components}, handle)
        : await sign(message, {label, algorithm, signatureInput: `${components};created=${now};expires=${now + 60};nonce="${nonce}"`},
          algorithm === 'ed25519' ? handle : shared)));
    },
    async verify(selection: Selection, fields: Fields, store: ReplayStore): Promise<string> {
      const {profile, scope, identifier, encoding, namespace, revision, algorithm = 'ed25519', salt, clock} = selection, message = await requestWith(fields);
      const facts = scope === 'credential' ? {credentialId: 'credential-1', issuedFor: 'orders'}
        : scope === 'principal' && profile !== 'web_bot_auth' ? {replayScope: {principal: 'principal-1'}} : {};
      const keyResolver = () => ok({algorithm, key: algorithm === 'ed25519' ? key : shared, ...facts});
      // An attributed Web Bot Auth signature tries discovery first, which cannot meet a required purpose.
      const required = scope === 'credential' && profile !== 'web_bot_auth' ? {requireIssuedFor: 'orders'} : {};
      const choices = {
        algorithms: [algorithm], components, content: 'not_required', ...required,
        replay: {scope, identifier: identifier === 'nonce' ? 'nonce' : {operation}, encoding, namespace, store, timeoutMs: 5000},
      };
      const freshness = {clock: () => clock ?? now, maxAge: 60, skew: 0};
      let result: Result<unknown>;
      if (profile === 'web_bot_auth') {
        result = await WebBotAuth.verify(message, value(WebBotAuth.Policy.create({
          ...choices, freshness, agents: () => ({ok: false}), cache: null, unresolved: {heldKeys: keyResolver}, testKeys: 'allow',
        })));
      } else {
        const policy = value(Policy.create({...choices, ...(salt ? {keyIdentitySalt: salt} : {}), freshness: {...freshness, requireExpires: true}, keyResolver}));
        if (profile === 'rfc9421') result = await verify(message, policy, {label: 's'});
        else {
          const [inputs, signatures] = value(Profile.dictionaries(message, 16));
          result = await Profile.verifyLabel(message, policy, 's', inputs[0]![1], signatures.s, {name: ['test_pkg', 'orders'], revision} as unknown);
        }
      }
      return result.ok ? 'accepted' : result.error.reason;
    },
    async signBounded(profile: 'service' | 'authority'): Promise<Fields> {
      const message = await requestWith([]);
      const spec = {origin: 'https://example.com', keyid: 'fixture', idempotencyKey: null};
      const options = {clock: () => 100, nonce: 'one-use'};
      const result = profile === 'service' ? await signServiceRequest(message, spec, handle, options)
        : await signAuthorityRequest(message, {...spec, version: '2026-11-26',
          installation: '00000000-0000-4000-8000-000000000001.1', grant: null}, handle, options);
      return fieldsOf(value(result));
    },
    async verifyBounded(profile: 'service' | 'authority', encoding: 'digest' | 'framed', namespace: Uint8Array,
      fields: Fields, store: ReplayStore): Promise<{status: string; key?: string; retain_until?: number}> {
      const request = await requestWith(fields);
      const policy = {origin: 'https://example.com', testKeys: 'allow' as const,
        keyResolver: () => ok({key, principal: 'holder'}), freshness: {clock: () => 101, skew: 0},
        replay: {scope: 'principal' as const, identifier: 'nonce' as const, encoding, namespace, store, timeoutMs: 5000}};
      const result = profile === 'service' ? await verifyServiceRequest(request, value(ServicePolicy.create(policy)))
        : await verifyAuthorityRequest(request, value(AuthorityPolicy.create(policy)));
      if (!result.ok) return {status: result.error.reason};
      assert.ok(result.value.replay !== 'not_required');
      const derived = value(await Replay.key(request, result.value, {principal: 'holder'}, 'nonce',
        encoding === 'framed' ? {encoding, namespace} : {encoding}));
      return {status: 'accepted', key: hex(derived), retain_until: result.value.replay.retainUntil};
    },
    async verifyQuorum({slots, mode, unit, salt, replay}: QuorumSelection, fields: Fields, store: ReplayStore): Promise<unknown> {
      const clock = () => now;
      const quorum = value(Quorum.create({
        mode: mode === 'all' ? mode : {threshold: mode}, unit, unexpected: 'reject', invalid: 'reject', keyIdentitySalt: salt,
        slots: slots.map(({id, algorithm, required, principal}) => ({id, required, principal, policy: value(Policy.create({
          algorithms: [algorithm], components, content: 'not_required', replay: 'not_required',
          keyResolver: () => ok({algorithm, key: algorithm === 'ed25519' ? key : shared}),
          freshness: {clock, maxAge: 60, skew: 0, requireExpires: true},
        }))})),
        replay: replay === 'not_required' ? replay
          : {...replay, identifier: replay.identifier === 'nonce' ? 'nonce' : {operation}, store, timeoutMs: 5000},
      }));
      const result = await verifyQuorum(await requestWith(fields), quorum);
      if (!result.ok) return result.error.reason;
      const {count, satisfied, qualifying} = result.value;
      return {count, satisfied, labels: qualifying.map(({slot, label}) => [slot, label])};
    },
  };
}

test('signed requests spend one claim across TypeScript and Elixir 2.0.0', {timeout: 120000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool, query} = await import('../interop/replay/pg.mjs');
  const db = pool(url), table = 'signed_v2_' + crypto.randomUUID().replaceAll('-', '');
  const control = await db.connect(), claimant = await db.connect();
  let peer: ReturnType<typeof spawnPeer> | undefined;
  let local: Awaited<ReturnType<typeof signedPeer>> | undefined;
  let bodyFailed = false;
  try {
    await requireHex({cwd, signal: t.signal});
    const typescript = local = await signedPeer();
    const child = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', table, 'elixir'], {cwd, signal: t.signal});
    peer = child;
    await child.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = child.waitLine(line => line.startsWith('RESULT='), 10000);
      child.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    const elixirVerify = (selection: Selection, fields: Fields, extra: object = {}) =>
      send({operation: 'verify', ...selection, namespace: hex(selection.namespace), ...(selection.salt ? {salt: hex(selection.salt)} : {}), fields, ...extra});
    const claims: ReplayClaim[] = [];
    const recording = (store: ReplayStore): ReplayStore =>
      ({...store, claim: (claim, c) => {claims.push(claim); return store.claim(claim, c);}});
    const store = recording(value(createStore({table, query: query(db)})));
    const rows = async (namespace: Uint8Array) => (await control.query(
      `SELECT encode(namespace,'hex') AS namespace, encode(key,'hex') AS key, retain_until::text AS end FROM "${table}" WHERE namespace = decode($1,'hex') ORDER BY key`, [hex(namespace)])).rows;
    let sequence = 0;
    const fresh = () => ({
      nonce: `nonce-${++sequence}`, namespace: crypto.getRandomValues(new Uint8Array(8)),
      // The long value makes every framed operation key longer than a caller key.
      unsigned: [['X-Note', `${sequence} ${'n'.repeat(256)}`]] as const,
    });
    const signedBy = async (signer: 'typescript' | 'elixir', profile: Selection['profile'], unsigned: Fields, nonce: string, algorithm: Algorithm = 'ed25519', label = 's'): Promise<Fields> =>
      signer === 'typescript' ? typescript.sign(profile, unsigned, nonce, algorithm, label) : await send({operation: 'sign', profile, nonce, algorithm, label, fields: unsigned}) as Fields;

    for (const profile of ['rfc9421', 'web_bot_auth', 'extension'] as const)
      for (const scope of ['key', 'principal', 'credential'] as const)
        for (const identifier of ['nonce', 'operation'] as const)
          for (const encoding of ['digest', 'framed'] as const)
            for (const signer of ['typescript', 'elixir'] as const) {
              const {nonce, namespace, unsigned} = fresh(), name = [profile, scope, identifier, encoding, signer].join(' ');
              const selection = {profile, scope, identifier, encoding, namespace, revision: 'v1'};
              const fields = await signedBy(signer, profile, unsigned, nonce);
              claims.length = 0;
              // The library that did not sign the request accepts it; its signer then refuses the replay.
              const outcomes = signer === 'typescript'
                ? [await elixirVerify(selection, fields), await typescript.verify(selection, fields, store)]
                : [await typescript.verify(selection, fields, store), await elixirVerify(selection, fields)];
              assert.deepEqual(outcomes, ['accepted', 'replayed'], name);
              assert.equal(claims.length, 1, name);
              const claim = claims[0]!;
              assert.deepEqual(await rows(namespace), [{namespace: hex(claim.namespace), key: hex(claim.key), end: String(claim.retainUntil)}], name);
              if (encoding === 'digest') assert.equal(claim.key.length, 32, name);
              else if (identifier === 'operation') assert.ok(claim.key.length > 256, name);
            }

    for (const profile of ['service', 'authority'] as const)
      for (const encoding of ['digest', 'framed'] as const)
        for (const sender of ['typescript', 'elixir'] as const) {
          const namespace = text(`${profile}-${encoding}-${sender}`);
          const fields = sender === 'typescript' ? await typescript.signBounded(profile)
            : await send({operation: 'bounded_sign', profile, fields: []}) as Fields;
          const local = () => typescript.verifyBounded(profile, encoding, namespace, fields, store);
          const remote = () => send({operation: 'bounded_verify', profile, encoding, namespace: hex(namespace), fields});
          claims.length = 0;
          const results = sender === 'typescript' ? [await remote(), await local()] : [await local(), await remote()];
          const key = boundedKeys[profile][encoding][sender];
          assert.deepEqual(results, [{status: 'accepted', key, retain_until: 400}, {status: 'replayed'}]);
          assert.deepEqual(claims.map(claim => [hex(claim.key), claim.retainUntil]), [[key, 400]]);
          assert.deepEqual(await rows(namespace), [{namespace: hex(namespace), key, end: '400'}]);
        }

    // An Elixir atom revision is another member type; an integer revision is the same in both.
    {
      const {nonce, namespace, unsigned} = fresh();
      const selection = {profile: 'extension', scope: 'principal', identifier: 'nonce', encoding: 'framed', namespace, revision: 'v1'} as const;
      const fields = await signedBy('typescript', 'extension', unsigned, nonce);
      const frame = (tag: number, revision: string) => framedKey(namespace,
        join(text('extension'), lp('test_pkg'), lp('orders'), lp(Uint8Array.of(0)), lp(join(Uint8Array.of(tag), text(revision)))), principal('principal-1'), nonceIdentity(nonce));
      assert.equal(await elixirVerify(selection, fields, {atom_revision: true}), 'accepted');
      assert.equal(await typescript.verify(selection, fields, store), 'accepted');
      assert.equal(await elixirVerify(selection, fields), 'replayed');
      assert.deepEqual((await rows(namespace)).map(row => row.key).sort(), [hex(frame(1, 'v1')), hex(frame(2, 'v1'))].sort());
      assert.equal(await elixirVerify({...selection, revision: 7}, fields), 'accepted');
      assert.equal(await typescript.verify({...selection, revision: 7}, fields, store), 'replayed');
      assert.ok((await rows(namespace)).some(row => row.key === hex(frame(3, '7'))));
    }

    // Neither library names the shared secret: only its tag under the policy salt joins the claims.
    const secret = await sharedSecret();
    for (const encoding of ['digest', 'framed'] as const) for (const signer of ['typescript', 'elixir'] as const) {
      const {nonce, namespace, unsigned} = fresh(), name = ['salted', encoding, signer].join(' ');
      const fields = await signedBy(signer, 'rfc9421', unsigned, nonce, 'hmac-sha256');
      const keys: string[] = [];
      for (const salt of [crypto.getRandomValues(new Uint8Array(32)), crypto.getRandomValues(new Uint8Array(32))]) {
        const selection = {profile: 'rfc9421', scope: 'key', identifier: 'nonce', encoding, namespace, algorithm: 'hmac-sha256', salt} as const;
        claims.length = 0;
        const outcomes = signer === 'typescript'
          ? [await elixirVerify(selection, fields), await typescript.verify(selection, fields, store)]
          : [await typescript.verify(selection, fields, store), await elixirVerify(selection, fields)];
        assert.deepEqual(outcomes, ['accepted', 'replayed'], name);
        const tag = new Uint8Array(createHmac('sha256', secret).update(join(text('request-seal key-identity v1'), lp(salt))).digest());
        const scope = salted(salt, tag), identity = nonceIdentity(nonce);
        const expected = hex(encoding === 'digest' ? await digestKey('rfc9421', scope, identity) : framedKey(namespace, 'rfc9421', scope, identity));
        assert.deepEqual(claims.map(claim => hex(claim.key)), [expected], name);
        keys.push(expected);
        // A new salt adds a row; the first claim stays.
        assert.deepEqual((await rows(namespace)).map(row => row.key), [...keys].sort(), name);
      }
    }

    // Two signers share one claim. Three slots hold two keys, so the configured principals repeat one value.
    const elixirQuorum = ({salt, replay, ...rest}: QuorumSelection, fields: Fields) => send({operation: 'quorum', ...rest, fields, salt: hex(salt),
      replay: replay === 'not_required' ? replay : {...replay, namespace: hex(replay.namespace)}});
    const signedByAll = async (signer: 'typescript' | 'elixir', unsigned: Fields, nonce: string, labels: readonly (readonly [string, Algorithm])[]) => {
      let fields = unsigned;
      for (const [label, algorithm] of labels) fields = await signedBy(signer, 'rfc9421', fields, nonce, algorithm, label);
      return fields;
    };
    const slots = (required: boolean): QuorumSelection['slots'] => [
      {id: 'editor', algorithm: 'ed25519', required, principal: 'z'},
      {id: 'gateway', algorithm: 'hmac-sha256', required: false, principal: 'a'},
      {id: 'reviewer', algorithm: 'ed25519', required: false, principal: 'a'},
    ];
    const quorumSalt = crypto.getRandomValues(new Uint8Array(32));
    for (const scope of ['namespace', 'principals'] as const) for (const identifier of ['nonce', 'operation'] as const)
      for (const encoding of ['digest', 'framed'] as const) for (const signer of ['typescript', 'elixir'] as const) {
        const {nonce, namespace, unsigned} = fresh(), name = ['quorum', scope, identifier, encoding, signer].join(' ');
        const selection: QuorumSelection = {slots: slots(true), mode: 'all', unit: 'key', salt: quorumSalt, replay: {scope, identifier, encoding, namespace}};
        const fields = await signedByAll(signer, unsigned, nonce, [['first', 'ed25519'], ['second', 'hmac-sha256']]);
        // The same operation without the optional signature, under another label.
        const changed = await signedByAll(signer, unsigned, nonce, [['renamed', 'ed25519']]);
        claims.length = 0;
        const outcomes = signer === 'typescript'
          ? [await elixirQuorum(selection, fields), await typescript.verifyQuorum(selection, fields, store)]
          : [await typescript.verifyQuorum(selection, fields, store), await elixirQuorum(selection, fields)];
        const met = {count: 2, satisfied: ['editor', 'gateway'], labels: [['editor', 'first'], ['gateway', 'second']]};
        assert.deepEqual(outcomes, [met, 'replayed'], name);
        assert.equal(await elixirQuorum(selection, changed), 'replayed', name);
        assert.equal(await typescript.verifyQuorum(selection, changed, store), 'replayed', name);
        const lines = [['"@method"', 'GET'], ['"x-note"', unsigned[0][1]]] as const;
        const claimScope = scope === 'namespace' ? text('namespace') : principals('a', 'a', 'z');
        const expected = hex(encoding === 'digest'
          ? await digestKey('rfc9421', claimScope, identifier === 'nonce' ? nonceIdentity(nonce) : operationDigest(lines))
          : framedKey(namespace, 'rfc9421', claimScope, identifier === 'nonce' ? nonceIdentity(nonce) : operationFramed(lines)));
        assert.deepEqual(claims.map(claim => hex(claim.key)), [expected, expected], name);
        assert.deepEqual(await rows(namespace), [{namespace: hex(namespace), key: expected, end: String(claims[0]!.retainUntil)}], name);
      }

    // Four valid signatures compete for three slots. Both libraries select the same ones.
    for (const signer of ['typescript', 'elixir'] as const) {
      const {nonce, unsigned} = fresh();
      const fields = await signedByAll(signer, unsigned, nonce, [['delta', 'hmac-sha256'], ['beta', 'ed25519'], ['alpha', 'ed25519'], ['gamma', 'hmac-sha256']]);
      for (const mode of ['all', 2] as const) for (const unit of ['key', 'principal'] as const) {
        const selection: QuorumSelection = {slots: slots(mode === 'all'), mode, unit, salt: quorumSalt, replay: 'not_required'};
        const verdict = await typescript.verifyQuorum(selection, fields, store), name = ['selection', signer, mode, unit].join(' ');
        assert.ok(typeof verdict === 'object' && verdict !== null && 'count' in verdict, name);
        assert.equal(verdict.count, 2, name);
        assert.deepEqual(await elixirQuorum(selection, fields), verdict, name);
      }
    }

    // Both libraries judge one signature at the same interval bounds. It is valid from `now` to `now + 59`.
    {
      const {nonce, namespace, unsigned} = fresh();
      const selection = {profile: 'rfc9421', scope: 'key', identifier: 'nonce', encoding: 'digest', namespace} as const;
      const fields = await signedBy('elixir', 'rfc9421', unsigned, nonce);
      for (const [clock, reason] of [[[now - 2, now - 1], 'created_in_future'], [[now, now + 60], 'expired'], [[now + 1, now], 'invalid_clock']] as const) {
        assert.equal(await elixirVerify({...selection, clock}, fields), reason);
        assert.equal(await typescript.verify({...selection, clock}, fields, store), reason);
      }
      assert.deepEqual(await rows(namespace), []);
      assert.equal(await elixirVerify({...selection, clock: [now - 1, now]}, fields), 'accepted');
      assert.equal(await typescript.verify({...selection, clock: [now - 1, now]}, fields, store), 'replayed');
      assert.equal(await typescript.verify({...selection, clock: [now, now + 59]}, fields, store), 'replayed');
      assert.equal(await elixirVerify({...selection, clock: [now, now + 59]}, fields), 'replayed');
      assert.equal((await rows(namespace)).length, 1);
    }

    const barrier = crypto.getRandomValues(new Uint32Array(1))[0]! & 0x7fffffff;
    const locked = value(createStore({table, query: async (sql: string, params: readonly string[]) => {
      await claimant.query('SELECT pg_advisory_lock_shared($1)', [barrier]);
      try {return (await claimant.query(sql, params)).rowCount;}
      finally {await claimant.query('SELECT pg_advisory_unlock_shared($1)', [barrier]);}
    }}));
    for (const signer of ['typescript', 'elixir'] as const) for (const encoding of ['digest', 'framed'] as const) {
      const {nonce, namespace, unsigned} = fresh();
      const selection = {profile: 'rfc9421', scope: 'key', identifier: 'operation', encoding, namespace} as const;
      const fields = await signedBy(signer, 'rfc9421', unsigned, nonce);
      await control.query('SELECT pg_advisory_lock($1)', [barrier]);
      const outcomes = Promise.allSettled([typescript.verify(selection, fields, locked), elixirVerify(selection, fields, {barrier})]);
      let blocked = 0;
      try {
        const deadline = performance.now() + 4000;
        while (blocked !== 2 && performance.now() < deadline) {
          blocked = (await control.query("SELECT pid FROM pg_locks WHERE locktype='advisory' AND classid=0 AND objid=$1 AND NOT granted", [barrier])).rowCount;
          if (blocked !== 2) await delay(10);
        }
      } finally {await control.query('SELECT pg_advisory_unlock($1)', [barrier]);}
      const settled = await outcomes;
      assert.equal(blocked, 2);
      assert.deepEqual(settled.map(outcome => outcome.status === 'fulfilled' ? outcome.value : String(outcome.reason)).sort(), ['accepted', 'replayed']);
      assert.equal((await rows(namespace)).length, 1);
    }
    child.end();
    assert.equal(await child.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {
    await local?.release();
    await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table, bodyFailed});
  }
});

type Signed = Readonly<{fields: Fields; body: string}>;
type StateRequest =
  | Signed & Readonly<{operation: 'reserve'; principal: string; now: number; lease: number; retention: number}>
  | Readonly<{operation: 'complete'; principal: string; status: number; headers: Fields; body: string}>
  | Readonly<{operation: 'sweep_responses'; now: number}>
  | Signed & Readonly<{operation: 'record' | 'sent'; key: string}>
  | Readonly<{operation: 'load' | 'reissue'; key: string}>
  | Readonly<{operation: 'outcome'; key: string; number: number; outcome: string}>;
/** One library over the shared tables. `hold` keeps the transition's transaction open while `during` runs. */
type Library = Readonly<{
  run: (request: StateRequest) => Promise<unknown>;
  hold: <T>(request: StateRequest, during: () => Promise<T>) => Promise<Readonly<{held: unknown; during: T}>>;
}>;
const shown = (result: Result<unknown>): unknown => result.ok ? result.value : result.error.reason;

/** This library under the choices that StoredExchange in exchange.exs also applies. */
async function storedState(db: Pool, tables: Readonly<{responses: string; journal: string}>, signer: state.Signer): Promise<Library> {
  const {rowQuery} = await import('../interop/replay/pg.mjs');
  const reservations = new Map<string, unknown>();
  const over = (source: Pick<Pool, 'query'>) => {
    const answers = value(responses.createStore({query: rowQuery(source), table: tables.responses}));
    const journal = value(journals.createStore({query: rowQuery(source), table: tables.journal}));
    const post = async ({fields, body}: Signed) => value(await Message.request('POST', state.target, fields, body));
    const load = async (key: string) => {
      const entry = value(await Journal.load(journal, 'shipping', key, context()));
      assert.ok(entry !== 'not_found');
      return entry;
    };
    return async (request: StateRequest): Promise<unknown> => {
      switch (request.operation) {
        case 'reserve': {
          const {principal, now, lease, retention} = request, message = await post(request);
          const verification = value(await verify(message, state.policy(signer.key, {replay: 'not_required'}), {label: 'sig'}));
          const result = await Idempotency.reserve(answers, await state.record({message, verification}, {principal, now, lease, retention}), context());
          if (!result.ok) return result.error.reason;
          if (result.value.state === 'reserved') reservations.set(principal, result.value.reservation);
          if (result.value.state !== 'stored') return result.value.state;
          const {status, headers, body} = result.value.response;
          return {status, headers, body: hex(body)};
        }
        case 'complete': {
          const {principal, status, headers, body} = request;
          return shown(await Idempotency.store(answers, reservations.get(principal), {status, headers, body: new Uint8Array(Buffer.from(body, 'hex'))},
            {allowHeaders: ['content-type']}, context()));
        }
        case 'sweep_responses': return shown(await Idempotency.sweep(answers, request.now, context()));
        case 'record': {
          const entry = value(await Journal.entry(await post(request), {namespace: 'shipping', operationKey: request.key, retainUntil: state.now + 300, now: state.now}));
          return shown(await Journal.record(journal, entry, context()));
        }
        case 'load': {
          const {digest, method, target, fields, body, retainUntil, attempts} = await load(request.key);
          return {digest: hex(digest), method, target, fields, body: Buffer.from(body).toString('utf8'), end: retainUntil,
            attempts: attempts.map(({number, digest, sentAt, outcome}) => [number, hex(digest), sentAt, outcome])};
        }
        case 'reissue': {
          const result = await Journal.reissue(journal, 'shipping', request.key, {sign: async (rebuilt: HttpMessage) => ok(await state.signed(rebuilt, signer))}, context());
          return result.ok && result.value !== 'not_found' ? fieldsOf(result.value) : shown(result);
        }
        case 'sent': return shown(await Journal.sent(journal, await load(request.key), await post(request), {now: state.now}, context()));
        case 'outcome': return shown(await Journal.outcome(journal, await load(request.key), request.number, request.outcome, context()));
      }
    };
  };
  return {
    run: over(db),
    async hold(request, during) {
      const session: Connection = await db.connect();
      try {
        await session.query('BEGIN ISOLATION LEVEL READ COMMITTED');
        const held = await over(session)(request), result = await during();
        await session.query('COMMIT');
        return {held, during: result};
      } finally {try {await session.query('ROLLBACK');} finally {session.release();}}
    },
  };
}

// The holder is also the library that creates both tables.
for (const holding of ['typescript', 'elixir'] as const) test(`stored responses and journal entries are shared with Elixir 2.0.0 while ${holding} holds each lock`, {timeout: 90000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool} = await import('../interop/replay/pg.mjs');
  const db = pool(url), base = 'cross_v2_' + crypto.randomUUID().replaceAll('-', '');
  const tables = {responses: base + '_r', journal: base + '_j'};
  const control = await db.connect(), claimant = await db.connect();
  const pem = (name: string) => readFile(`conformance/sources/rfc9421/keys/${name}.pem`, 'utf8');
  let peer: ReturnType<typeof spawnPeer> | undefined, handle: state.Signer['handle'] | undefined, bodyFailed = false;
  try {
    handle = value(await Custody.local('ed25519', await pem('ed25519_private')));
    const signer = {handle, key: value(await PublicKey.import(await pem('ed25519_public'), 'pem'))};
    await requireHex({cwd, signal: t.signal});
    const child = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', base, 'typescript'], {cwd, signal: t.signal});
    peer = child;
    await child.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = child.waitLine(line => line.startsWith('RESULT='), 10000);
      child.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    if (holding === 'elixir') assert.equal(await send({operation: 'state_tables'}), 'created');
    else for (const statement of [responses.ddl(tables.responses), responses.ddlIndex(tables.responses), journals.ddl(tables.journal), journals.ddlIndex(tables.journal)]) await db.query(value(statement));
    const typescript = await storedState(db, tables, signer);
    const elixir: Library = {
      run: request => send({operation: 'state', request}),
      async hold(request, during) {
        const held = await send({operation: 'hold', request}), result = await during();
        assert.equal(await send({operation: 'commit'}), 'committed');
        return {held, during: result};
      },
    };
    const [holder, waiter] = holding === 'typescript' ? [typescript, elixir] : [elixir, typescript];
    /** Start the waiter behind the holder's transaction, which commits at the given database second. */
    const behind = async (held: StateRequest, waiting: StateRequest, until?: number): Promise<readonly [unknown, unknown]> => {
      const result = await holder.hold(held, async () => {
        // Settle later: a rejected wait must not end the process before the holder commits.
        const pending = Promise.allSettled([waiter.run(waiting)]);
        await waitingOnLock(db, base);
        if (until !== undefined) await untilClock(db, until);
        return {pending};
      });
      const [outcome] = await result.during.pending;
      if (outcome.status === 'rejected') throw outcome.reason;
      return [result.held, outcome.value];
    };
    const post = async (body: string, key = '"create-1"'): Promise<Signed> =>
      ({fields: fieldsOf(await state.signed(await state.request(body, [['idempotency-key', key]]), signer)), body});
    const first = await post('first'), changed = await post('changed');
    const reserve = (principal: string, now: number, choices: Partial<Signed & {lease: number; retention: number}> = {}): StateRequest =>
      ({operation: 'reserve', ...first, principal, now, lease: 30, retention: 300, ...choices});
    const answer = {status: 201, headers: [['content-type', 'text/plain']] as Fields, body: '00ff80c3a9'};
    const complete = (principal: string): StateRequest => ({operation: 'complete', principal, ...answer});
    const leaseEnd = async (principal: string) => Number((await control.query(
      `SELECT in_progress_until::text AS lease FROM "${tables.responses}" WHERE principal = $1`, [Buffer.from(principal)])).rows[0]?.lease);

    for (const [name, one, other] of [['holder first', holder, waiter], ['waiter first', waiter, holder]] as const) {
      const now = await databaseClock(db);
      assert.equal(await one.run(reserve(name, now)), 'reserved', name);
      assert.equal(await other.run(reserve(name, now, await post('first'))), 'in_progress', name);
      assert.equal(await other.run(reserve(name, now, changed)), 'conflict', name);
      assert.equal(await one.run(complete(name)), 'stored', name);
      assert.equal(await one.run(complete(name)), 'not_reserved', name);
      assert.deepEqual(await other.run(reserve(name, now, await post('first'))), answer, name);
      assert.deepEqual(await one.run(reserve(name, now)), answer, name);
      assert.equal(await other.run(reserve(name, now, changed)), 'conflict', name);
    }

    // Two reservations at once: the holder's wins.
    let start = await databaseClock(db);
    assert.deepEqual(await behind(reserve('concurrent', start), reserve('concurrent', start)), ['reserved', 'in_progress']);

    // An insert that waits behind a sweep starts its lease after the wait.
    await control.query(`INSERT INTO "${tables.responses}" VALUES ('orders', 'swept', '"create-1"', decode(repeat('00', 32), 'hex'), 1, 1)`);
    start = await databaseClock(db);
    assert.deepEqual(await behind({operation: 'sweep_responses', now: 1}, reserve('swept', start, {lease: 1, retention: 60}), start + 3), [1, 'reserved']);
    assert.ok(await leaseEnd('swept') >= start + 4);

    // The holder's own reservation locks the row and changes nothing. The lease ends while the completion waits.
    start = await databaseClock(db);
    assert.equal(await waiter.run(reserve('late', start, {lease: 2})), 'reserved');
    assert.deepEqual(await behind(reserve('late', start), complete('late'), await leaseEnd('late')), ['in_progress', 'not_reserved']);
    assert.equal(await holder.run(reserve('late', start)), 'reserved');
    assert.equal(await waiter.run(complete('late')), 'not_reserved');
    assert.equal(await holder.run(complete('late')), 'stored');
    assert.deepEqual(await waiter.run(reserve('late', start)), answer);

    const loaded = async (key: string) => {
      const entry = await typescript.run({operation: 'load', key});
      assert.deepEqual(await elixir.run({operation: 'load', key}), entry, key);
      return entry as {attempts: [number: number, digest: string, sentAt: number, outcome: string | null][]};
    };
    for (const [key, one, other] of [['"order-1"', holder, waiter], ['"order-2"', waiter, holder]] as const) {
      const record = {operation: 'record', key, ...await post('parcel', key)} as const;
      assert.equal(await one.run(record), 'recorded', key);
      assert.equal(await other.run(record), 'already_recorded', key);
      assert.equal(await other.run({...record, ...await post('changed', key)}), 'conflict', key);
      const sent = async (signing: Library) => ({operation: 'sent', key, body: 'parcel', fields: await signing.run({operation: 'reissue', key}) as Fields} as const);
      const message = await sent(one);
      assert.equal(await one.run(message), 1, key);
      assert.equal(await other.run(message), 2, key);
      const attempts = (await loaded(key)).attempts;
      // Both libraries give the same signed request the same digest.
      assert.equal(attempts[0]?.[1], attempts[1]?.[1], key);
      assert.equal(await one.run({operation: 'outcome', key, number: 1, outcome: 'unknown'}), 'classified', key);
      assert.equal(await other.run({operation: 'outcome', key, number: 1, outcome: 'answered'}), 'already_classified', key);
      const retry = await sent(other);
      assert.equal(await other.run(retry), 3, key);
      assert.equal(await other.run({operation: 'outcome', key, number: 3, outcome: 'answered'}), 'classified', key);
      assert.deepEqual((await loaded(key)).attempts.map(([number, , sentAt, outcome]) => [number, sentAt, outcome]),
        [[1, state.now, 'unknown'], [2, state.now, null], [3, state.now, 'answered']], key);
      for (const library of [one, other]) {
        assert.equal(await library.run(retry), 'already_answered', key);
        assert.equal(await library.run({operation: 'reissue', key}), 'already_answered', key);
      }
    }

    // A record that waits behind an uncommitted insert compares the committed digest.
    for (const [key, body, expected] of [['"order-3"', 'parcel', 'already_recorded'], ['"order-4"', 'changed', 'conflict']] as const)
      assert.deepEqual(await behind({operation: 'record', key, ...await post('parcel', key)}, {operation: 'record', key, ...await post(body, key)}), ['recorded', expected], key);
    // Two sends at once: both are kept, with the numbers 1 and 2.
    const concurrent = {operation: 'sent', key: '"order-3"', ...await post('parcel', '"order-3"')} as const;
    assert.deepEqual(await behind(concurrent, concurrent), [1, 2]);
    assert.deepEqual((await loaded('"order-3"')).attempts.map(([number]) => number), [1, 2]);
    child.end();
    assert.equal(await child.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {
    await handle?.release();
    await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table: Object.values(tables), bodyFailed});
  }
});

test('approvals, commitments and MAC tags agree between TypeScript and Elixir 2.0.0', {timeout: 60000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool, query} = await import('../interop/replay/pg.mjs');
  const db = pool(url), table = 'gate_v2_' + crypto.randomUUID().replaceAll('-', '');
  const control = await db.connect(), claimant = await db.connect(), owned: KeyHandle[] = [];
  let peer: ReturnType<typeof spawnPeer> | undefined;
  let bodyFailed = false;
  try {
    await requireHex({cwd, signal: t.signal});
    const child = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', table, 'elixir'], {cwd, signal: t.signal});
    peer = child;
    await child.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = child.waitLine(line => line.startsWith('RESULT='), 10000);
      child.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
    const covered = '("@method" "@path" "x-note")', store = value(createStore({table, query: query(db)}));
    const inner = value(await Custody.local('ed25519', await readFile('conformance/sources/rfc9421/keys/ed25519_private.pem', 'utf8')));
    owned.push(inner);
    const requestOf = async (note: string) => value(await Message.request('POST', 'https://example.com/orders', [['x-note', note]], ''));
    /** Sign the peer's exact base behind an approval. The result is the signature or the refusal. */
    const approve = async (note: string, decision: string, approved: Uint8Array): Promise<string> => {
      const wrapper = value(await Gate.wrap(inner, {
        port: () => ({ok: true, value: {decision, commitment: approved, notAfter: now + 120, nonce: 'one'}}), once: {store, namespace},
        requiredComponents: ['"@method"', '"@path"', '"x-note"'], maxLifetime: 60, clock: () => now, skew: 5, tag: 'release',
      }));
      const base = value(buildSignatureBase(await requestOf(note), `${covered};created=${now};expires=${now + 60};nonce="one";tag="release"`));
      const result = await wrapper.sign('ed25519', base, context(), {operation: 'http'});
      value(await wrapper.release());
      return result.ok ? encode(result.value) : ruleId(result.error);
    };
    const peerApproves = (note: string, decision: string, approved: string) => send({operation: 'approve', note, decision, approved, namespace: encode(namespace)});

    for (const [first, note] of [['typescript', 'plain'], ['elixir', 'a, b']] as const) {
      const local = value(await Gate.commitment(await requestOf(note), covered)), remote = await send({operation: 'commitment', note});
      assert.equal(encode(local), remote, 'both libraries compute one commitment');
      // Each library signs under the commitment that the other one computed.
      const decision = `decision-${first}`, results = {typescript: '', elixir: ''};
      for (const library of first === 'typescript' ? ['typescript', 'elixir'] as const : ['elixir', 'typescript'] as const)
        results[library] = library === 'typescript' ? await approve(note, decision, new Uint8Array(Buffer.from(String(remote), 'hex'))) : String(await peerApproves(note, decision, encode(local)));
      assert.match(results[first], /^[0-9a-f]{128}$/, `${first} signs first`);
      assert.equal(results[first === 'typescript' ? 'elixir' : 'typescript'], first === 'typescript' ? 'gate_spent' : 'custody/gate_spent');
      const key = value(await Fingerprint.digest('request-seal signing-gate', [new TextEncoder().encode(decision)]));
      assert.deepEqual((await control.query(`SELECT encode(key,'hex') AS key, retain_until::text AS end FROM "${table}" WHERE namespace = decode($1,'hex') AND key = decode($2,'hex')`, [encode(namespace), encode(key)])).rows,
        [{key: encode(key), end: String(now + 126)}], 'the claim is kept until the approval ends');
    }
    assert.equal((await control.query(`SELECT count(*) AS n FROM "${table}" WHERE namespace <> ''::bytea`)).rows[0]?.n, '2');

    const secret = crypto.getRandomValues(new Uint8Array(32)), fields = [new Uint8Array(), new Uint8Array([0, 255, 128]), new TextEncoder().encode('ledger')];
    const mac = value(await Custody.local('hmac-sha256', {hmac: secret}, {capabilities: ['mac']}));
    owned.push(mac);
    for (const label of ['ledger operation v1', 'a b'])
      assert.equal(encode(value(await mac.mac(label, fields, context()))), await send({operation: 'mac', label, secret: encode(secret), fields: fields.map(encode)}));
    child.end();
    assert.equal(await child.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {
    for (const handle of owned) await handle.release();
    await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table, bodyFailed});
  }
});

test('verification records agree between TypeScript and Elixir 2.0.0', {timeout: 60000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool} = await import('../interop/replay/pg.mjs');
  const db = pool(url), table = 'record_v2_' + crypto.randomUUID().replaceAll('-', '');
  const control = await db.connect(), claimant = await db.connect(), owned: KeyHandle[] = [];
  let peer: ReturnType<typeof spawnPeer> | undefined;
  let server: Awaited<ReturnType<typeof httpsPeer>> | undefined;
  let bodyFailed = false;
  try {
    await requireHex({cwd, signal: t.signal});
    const child = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', table, 'elixir'], {cwd, signal: t.signal});
    peer = child;
    await child.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = child.waitLine(line => line.startsWith('RESULT='), 10000);
      child.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
    /** Each library records its own verification of one signed request, then checks the other's bytes. */
    const agree = async (kind: string, signed: HttpMessage, verification: unknown, extra: Record<string, unknown> = {}) => {
      const local = value(await VerificationRecord.encode(value(await VerificationRecord.fromVerification(verification))));
      const fields = signed.fields.map(field => [field.name, new TextDecoder().decode(field.value)]);
      const remote = new Uint8Array(Buffer.from(String(await send({operation: 'record', kind, fields, ...extra})), 'hex'));
      assert.equal(encode(remote), encode(local), `${kind}: both libraries write the same record`);
      assert.equal(value(await VerificationRecord.reverify(remote)), true);
      assert.equal(encode(value(await VerificationRecord.encode(value(await VerificationRecord.decode(remote))))), encode(remote));
      assert.equal(await send({operation: 'reverify', record: encode(local)}), encode(local));
      const changed = new Uint8Array(local);
      changed[20] = changed[20]! ^ 1;
      assert.equal(await send({operation: 'reverify', record: encode(changed)}), 'invalid_record');
      assert.equal((await VerificationRecord.reverify(changed)).ok, false);
      return JSON.parse(new TextDecoder().decode(local)).record as Readonly<Record<string, unknown>>;
    };
    const pem = (name: string) => readFile(`conformance/sources/rfc9421/keys/${name}.pem`, 'utf8');
    const request = async () => value(await Message.request('GET', 'https://example.com/orders', [], ''));
    const signedBy = async (algorithm: string, name: string) => {
      const handle = value(await Custody.local(algorithm, await pem(`${name}_private`)));
      owned.push(handle);
      return value(await sign(await request(), {label: 's', algorithm, signatureInput: `("@method" "@authority");created=${now};keyid="exchange"`}, handle));
    };
    const accepting = (algorithm: string, key: PublicKey) => value(Policy.create({
      algorithms: [algorithm], components: '()', keyResolver: () => ok({algorithm, key}), freshness: 'not_evaluated', content: 'not_required', replay: 'not_required',
    }));

    const publicKey = value(await PublicKey.import(await pem('ed25519_public'), 'pem')), signed = await signedBy('ed25519', 'ed25519');
    await agree('ed25519', signed, value(await verify(signed, accepting('ed25519', publicKey), {label: 's', capture: true})));

    // The corpus holds the same RSA key as a PSS-only SPKI with its restrictions.
    const wire = JSON.parse(await readFile('../../corpus/cases/verification_record/capture-restricted-rsa-pss.json', 'utf8')) as {expected: {bytes: {b64: string}}};
    const restricted = JSON.parse(Buffer.from(wire.expected.bytes.b64, 'base64url').toString()).record.key as Readonly<Record<string, unknown>>;
    const pssOnly = value(await importRecordKey(restricted)), rsa = await signedBy('rsa-pss-sha512', 'rsa_pss');
    const kept = await agree('rsa-pss', rsa, value(await verify(rsa, accepting('rsa-pss-sha512', pssOnly), {label: 's', capture: true})));
    assert.deepEqual(kept.key, restricted);

    const [inputs, signatures] = value(Profile.dictionaries(signed, 16));
    assert.equal(inputs.length, 1);
    const stamp: object = {name: ['example', 'request'], source: 'édition', enabled: true, limit: -5, note: null};
    const extended = value(await Profile.verifyLabel(signed, accepting('ed25519', publicKey), 's', inputs[0]![1], signatures.s, stamp, {capture: true}));
    assert.deepEqual((await agree('extension', signed, extended)).profile, {...stamp, revision: 'édition'});

    // Both libraries fetch the same signed directory over HTTPS.
    const crawler = await keys(), {Discovery: Network} = await import('../src/discovery/node.ts');
    const directory: Awaited<ReturnType<typeof httpsPeer>> = await httpsPeer((_request, reply) => {
      const {body, fields} = response(`127.0.0.1:${directory.port}`, [crawler], [crawler], now);
      reply.writeHead(200, {...Object.fromEntries(fields), 'content-length': body.length});
      reply.end(body);
    });
    server = directory;
    const location = `https://127.0.0.1:${directory.port}`, handle = value(await Custody.local('ed25519', crawler.secret.export({format: 'jwk'})));
    owned.push(handle);
    const source = value(DiscoverySource.create({type: 'directory', location, cacerts: [directory.ca], permittedAddresses: ['127.0.0.1']}));
    const set = value(await Network.fetch(source, {clock: () => now}));
    const crawled = value(await WebBotAuth.sign(await request(), {
      label: 's', agent: {location, type: 'directory'}, key: crawler.key, algorithm: 'ed25519', created: now, expires: now + 60, nonce: null,
    }, handle));
    const policy = trusting(() => ok(set), {freshness: {clock: () => now, maxAge: 60, skew: 0}});
    const agent = value(await WebBotAuth.verify(crawled, policy, {capture: true})).signatures.s;
    assert.deepEqual((await agree('directory', crawled, agent, {location, ca: encode(directory.ca)})).directory, {fetched_at: now, origin: location});
    child.end();
    assert.equal(await child.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {
    await server?.close();
    for (const handle of owned) await handle.release();
    await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table, bodyFailed});
  }
});

type Form = 'embedded' | 'detached' | 'quorum';
/** Public keys and tokens from one library. */
type Issued = Readonly<{keys: readonly Readonly<Record<string, unknown>>[]; tokens: readonly string[]}>;
/** New keys and tokens of one form. Only the embedded form is signed outside the library, which refuses `jwk`. */
async function issue(form: Form, payload: Uint8Array): Promise<Issued> {
  const first = tokenSigner(), second = tokenSigner(), keys = [first.jwk, second.jwk];
  if (form === 'embedded') return {keys, tokens: [tokenOf(first, {alg: 'EdDSA', jwk: first.jwk}, payload)]};
  const tokens: string[] = [];
  for (const [kid, {key}] of [['first', first], ['second', second]] as const) {
    const handle = value(await Custody.local({jws: 'EdDSA'}, key.export({format: 'jwk'})));
    try {tokens.push(value(await JWS.sign([['alg', 'EdDSA'], ['kid', kid]], payload, handle)));}
    finally {value(await handle.release());}
  }
  return {keys, tokens: form === 'quorum' ? tokens : [segment(tokens[0]!, 1, '')]};
}
/** Verify one form with the policy that the peer uses. The answer is the verified facts or the refusal. */
async function verifyTokens(form: Form, {keys: jwks, tokens}: Issued, payload: Uint8Array): Promise<unknown> {
  const first = value(await PublicKey.import(jwks[0])), second = value(await PublicKey.import(jwks[1]));
  const members = {expected: {}, permitted: [], embedded_key: 'refuse'}, answer = {algorithm: 'EdDSA', key: first};
  const policy = {algorithms: ['EdDSA'], timeout: 5000, protected: members, key_resolver: () => ok(answer)};
  if (form === 'quorum') {
    const result: Result<JwsQuorumResult> = await JWS.verifyQuorum(tokens, {
      signers: {first: answer, second: {algorithm: 'EdDSA', key: second}}, mode: {threshold: 2}, timeout: 5000, protected: members,
    });
    return result.ok ? {payload: hex(result.value.payload), signers: result.value.signer_thumbprints} : ruleId(result.error);
  }
  const expected = value(await first.thumbprint());
  const result: Result<JwsResult> = form === 'detached'
    ? await JWS.verifyDetached(tokens[0], payload, {...policy, protected: {...members, permitted: ['kid']}})
    : await JWS.verify(tokens[0], {
      ...policy, protected: {...members, embedded_key: 'require'},
      // Accept the token's own key only when it is the key that the caller expects.
      key_resolver: async (request: Readonly<{embedded_key: PublicKey}>) =>
        value(await request.embedded_key.thumbprint()) === expected ? ok({algorithm: 'EdDSA', key: 'embedded'}) : {ok: false},
    });
  return result.ok ? {payload: hex(result.value.payload)} : ruleId(result.error);
}

test('embedded keys, detached payloads and JWS quorums agree between TypeScript and Elixir 2.0.0', {timeout: 60000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool} = await import('../interop/replay/pg.mjs');
  const db = pool(url), table = 'jose_v2_' + crypto.randomUUID().replaceAll('-', '');
  const control = await db.connect(), claimant = await db.connect();
  let peer: ReturnType<typeof spawnPeer> | undefined;
  let bodyFailed = false;
  try {
    await requireHex({cwd, signal: t.signal});
    const child = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', table, 'elixir'], {cwd, signal: t.signal});
    peer = child;
    await child.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = child.waitLine(line => line.startsWith('RESULT='), 10000);
      child.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    const payload = new Uint8Array([0, 255, 128, ...new TextEncoder().encode('{"édition":1}')]);
    for (const issuer of ['typescript', 'elixir'] as const) for (const form of ['embedded', 'detached', 'quorum'] as const) {
      const issued = issuer === 'typescript' ? await issue(form, payload) : await send({operation: 'jose_sign', form, payload: hex(payload)}) as Issued;
      const both = async (presented: Issued, bytes: Uint8Array): Promise<unknown> => {
        const local = await verifyTokens(form, presented, bytes), remote = await send({operation: 'jose_verify', form, ...presented, payload: hex(bytes)});
        assert.deepEqual(local, remote, `both libraries give one answer to the ${form} form from ${issuer}`);
        return local;
      };
      const signers: string[] = [];
      for (const jwk of issued.keys) signers.push(value(await value(await PublicKey.import(jwk)).thumbprint()));
      assert.deepEqual(await both(issued, payload), {payload: hex(payload), ...(form === 'quorum' ? {signers: signers.sort()} : {})});
      const [token] = issued.tokens;
      assert.ok(token);
      // A changed signature, a changed payload and a missing signer.
      if (form === 'embedded') assert.equal(await both({...issued, tokens: [segment(token, 2, b64(flipped(unb64(token.split('.')[2]!))))]}, payload), 'jose/crypto.invalid_signature');
      else if (form === 'detached') assert.equal(await both(issued, flipped(payload)), 'jose/crypto.invalid_signature');
      else assert.equal(await both({...issued, tokens: [token, token]}, payload), 'jose/crypto.quorum_not_met');
    }
    child.end();
    assert.equal(await child.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table, bodyFailed});}
});

test('every encryption algorithm opens in both directions between TypeScript and Elixir 2.0.0', {timeout: 120000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool} = await import('../interop/replay/pg.mjs');
  const db = pool(url), table = 'jwe_v2_' + crypto.randomUUID().replaceAll('-', '');
  const control = await db.connect(), claimant = await db.connect();
  let peer: ReturnType<typeof spawnPeer> | undefined;
  let bodyFailed = false;
  try {
    await requireHex({cwd, signal: t.signal});
    const child = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', table, 'elixir'], {cwd, signal: t.signal});
    peer = child;
    await child.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = child.waitLine(line => line.startsWith('RESULT='), 10000);
      child.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    const selectors = await send({operation: 'jwe_selectors'}) as Record<'decrypt' | 'encrypt' | 'encryption', string[]>;
    assert.deepEqual(selectors.decrypt.toSorted(), JWE_ALGORITHMS.toSorted());
    assert.deepEqual(selectors.encrypt.toSorted(), JWE_ENCRYPTION_ALGORITHMS.toSorted());
    assert.deepEqual(selectors.encryption.toSorted(), ENCRYPTION.toSorted());

    type Exchange = Readonly<{algorithm: string; encryption: string; curve?: string; members?: readonly (readonly [string, string])[]; nested?: boolean}>;
    const payload = new Uint8Array([0, 255, 128, ...new TextEncoder().encode('{"édition":1}')]);
    const exchange = async (sender: 'typescript' | 'elixir', {algorithm, encryption, curve, members = [], nested = false}: Exchange) => {
      const label = [sender, algorithm, encryption, curve, nested ? 'nested' : ''].join(' ');
      const header = [['alg', algorithm], ['enc', encryption], ...members, ...(nested ? [['cty', 'JWS']] : [])];
      const shared = algorithm === 'A128KW' || algorithm === 'A256KW' ? crypto.getRandomValues(new Uint8Array(algorithm === 'A128KW' ? 16 : 32)) : undefined;
      const author = tokenSigner(), content = nested ? new TextEncoder().encode(tokenOf(author, {alg: 'EdDSA', kid: 'first'}, payload)) : payload;
      // The receiver makes the key. An AES key is shared, so each library puts it in its own custody.
      const receives = sender === 'elixir', owned = receives || shared
        ? value(shared ? await Custody.local({jwe: algorithm}, {aes: shared}) : await Custody.generate({jwe: algorithm}, curve ? {curve} : {bits: 2048, timeoutMs: 30000}))
        : undefined;
      try {
        const published = shared ? {aes: hex(shared)} : owned ? value(value(await owned.publicKey()).jwk()) : await send({operation: 'jwe_recipient', algorithm, curve});
        const token = receives
          ? await send({operation: 'jwe_encrypt', header, payload: hex(content), key: published})
          : value(await JWE.encrypt(header, content, shared ? owned : value(await PublicKey.import(published))));
        assert.equal(typeof token, 'string', label);
        const open = async (compact: string): Promise<unknown> => {
          if (!receives) return send({operation: 'jwe_decrypt', algorithm, encryption, token: compact, ...(shared ? {key: published} : {}), ...(nested ? {signer: author.jwk} : {})});
          const jwe = {algorithms: [algorithm], encryption: [encryption], max_plaintext: 1024, timeout: 5000, ...jweMembers('cty'), key_resolver: () => ok({algorithm, key: owned})};
          if (!nested) {
            const result = await JWE.decrypt(compact, jwe);
            return result.ok ? {payload: hex(result.value.plaintext)} : ruleId(result.error);
          }
          const key = value(await PublicKey.import(author.jwk));
          const jws = {algorithms: ['EdDSA'], timeout: 5000, ...jwsMembers('kid'), key_resolver: () => ok({algorithm: 'EdDSA', key})};
          const result = await Nested.decrypt(compact, {jwe, jws}, {content_types: ['JWS']});
          return result.ok ? {payload: hex(result.value.jws.payload)} : ruleId(result.error);
        };
        assert.deepEqual(await open(String(token)), {payload: hex(payload)}, label);
        assert.equal(await open(segment(String(token), 4, b64(flipped(unb64(String(token).split('.')[4]!))))), 'jose/crypto.decryption_failed', label);
        if (!receives && !shared) assert.equal(await send({operation: 'jwe_release'}), true);
      } finally {await owned?.release();}
    };
    let pairs = 0;
    for (const sender of ['typescript', 'elixir'] as const) {
      for (const algorithm of JWE_ENCRYPTION_ALGORITHMS) for (const encryption of ENCRYPTION)
        for (const curve of algorithm.startsWith('ECDH') ? ['P-256', 'P-384', 'X25519'] : [undefined]) {
          await exchange(sender, {algorithm, encryption, ...(curve ? {curve} : {})});
          pairs++;
        }
      await exchange(sender, {algorithm: 'ECDH-ES+A256KW', encryption: 'A256GCM', curve: 'X25519', members: [['apu', b64('Alice')], ['apv', b64('Bob')]]});
      await exchange(sender, {algorithm: 'ECDH-ES', encryption: 'A128GCM', curve: 'P-256', members: [['apu', b64('Alice')]]});
      await exchange(sender, {algorithm: 'ECDH-ES', encryption: 'A256GCM', curve: 'P-384', nested: true});
    }
    assert.equal(pairs, 2 * (4 + 4 + 18), 'each algorithm, content cipher and curve in both directions');
    child.end();
    assert.equal(await child.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table, bodyFailed});}
});

test('derived keys and batch decryption agree between TypeScript and Elixir 2.0.0', {timeout: 60000, skip: process.env.REQUESTSEAL_REPLAY_ELIXIR !== '1'}, async t => {
  const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
  assert.ok(url, 'The reciprocal qualification job requires PostgreSQL');
  const {pool} = await import('../interop/replay/pg.mjs');
  const db = pool(url), table = 'derive_v2_' + crypto.randomUUID().replaceAll('-', '');
  const control = await db.connect(), claimant = await db.connect();
  let peer: ReturnType<typeof spawnPeer> | undefined;
  let bodyFailed = false;
  try {
    await requireHex({cwd, signal: t.signal});
    const child = spawnPeer('mix', ['run', '--no-compile', '--no-deps-check', 'exchange.exs', table, 'elixir'], {cwd, signal: t.signal});
    peer = child;
    await child.waitLine(line => line === 'READY=2.0.0', 15000);
    const send = async (request: Record<string, unknown>): Promise<unknown> => {
      const answer = child.waitLine(line => line.startsWith('RESULT='), 10000);
      child.write(JSON.stringify(request) + '\n');
      return JSON.parse((await answer).slice('RESULT='.length));
    };
    const ikm = crypto.getRandomValues(new Uint8Array(64)), message = crypto.getRandomValues(new Uint8Array(40)), cek = crypto.getRandomValues(new Uint8Array(32));
    const domains = [new TextEncoder().encode('tenant-é'), new Uint8Array([0]), crypto.getRandomValues(new Uint8Array(255))];
    const parent = value(await Custody.local({derive: 'hkdf-sha256'}, {ikm}));
    t.after(() => parent.release());
    const derive = async (algorithm: string | Readonly<{jwe: string}>, domain: Uint8Array, curve?: string): Promise<KeyHandle> => {
      const result = await Custody.derive(parent, algorithm, domain, curve ? {curve} : {});
      assert.ok(result.ok, JSON.stringify(result));
      t.after(() => result.value.release());
      return result.value;
    };
    const answers = new Set<string>();
    for (const domain of domains) {
      const shared = {operation: 'derive', root: hex(ikm), domain: hex(domain)};
      const agree = async (local: object, request: Record<string, unknown>) => {
        assert.deepEqual(await send({...shared, ...request}), local, JSON.stringify(request));
        answers.add(JSON.stringify(local));
      };
      const publicHalf = async (key: KeyHandle) => ({public_key: {...value(value(await key.publicKey()).jwk())}});
      await agree(await publicHalf(await derive('ed25519', domain)), {kind: 'http', algorithm: 'ed25519'});
      await agree({tag: hex(value(await (await derive('hmac-sha256', domain)).sign('hmac-sha256', message, context())))}, {kind: 'http', algorithm: 'hmac-sha256', message: hex(message)});
      for (const jwe of ['A128KW', 'A256KW'])
        await agree({wrapped: hex(value(await (await derive({jwe}, domain)).wrap({jwe}, cek, context())).encrypted_key)}, {kind: 'jwe', algorithm: jwe, cek: hex(cek)});
      for (const curve of ['P-256', 'P-384', 'X25519'])
        await agree(await publicHalf(await derive({jwe: 'ECDH-ES+A256KW'}, domain, curve)), {kind: 'jwe', algorithm: 'ECDH-ES+A256KW', curve});
    }
    assert.equal(answers.size, 7 * domains.length, 'each family and domain has its own key');

    // Each side derives the recipient's key itself. One token has a changed tag, and one is for another domain.
    const [domain, foreign] = domains as [Uint8Array, Uint8Array, Uint8Array], forged = 'jose/crypto.decryption_failed';
    for (const [algorithm, curve] of [['A256KW', undefined], ['ECDH-ES+A256KW', 'X25519']] as const) for (const encryption of ['A128GCM', 'A256GCM'])
      for (const sender of ['typescript', 'elixir'] as const) {
        const own = await derive({jwe: algorithm}, domain, curve), other = await derive({jwe: algorithm}, foreign, curve);
        const recipient = async (key: KeyHandle): Promise<KeyHandle | PublicKey> => curve ? value(await key.publicKey()) : key;
        const remote = (name: Uint8Array) => ({root: hex(ikm), domain: hex(name), ...(curve ? {curve} : {})});
        const items: {token: string; expected: {page: string}}[] = [], payloads: string[] = [];
        for (let index = 0; index < 5; index++) {
          const page = `p${index}`, payload = crypto.getRandomValues(new Uint8Array(20 + index)), header = [['alg', algorithm], ['enc', encryption], ['page', page]];
          const key = index === 3 ? other : own, name = index === 3 ? foreign : domain;
          const token = sender === 'typescript'
            ? value(await JWE.encrypt(header, payload, await recipient(key)))
            : String(await send({operation: 'jwe_encrypt', header, payload: hex(payload), key: curve ? value(value(await key.publicKey()).jwk()) : remote(name)}));
          items.push({token: index === 1 ? segment(token, 4, b64(flipped(unb64(token.split('.')[4]!)))) : token, expected: {page}});
          payloads.push(hex(payload));
        }
        const expected = payloads.map((payload, index) => index === 1 || index === 3 ? forged : {payload});
        const open = async (): Promise<unknown> => {
          if (sender === 'typescript') return send({operation: 'jwe_decrypt_many', algorithm, encryption, items, key: remote(domain)});
          const results = value(await JWE.decryptMany(items, {algorithms: [algorithm], encryption: [encryption], max_plaintext: 1024, max_tokens: 16, max_total_input: 65536, max_total_plaintext: 65536,
            timeout: 5000, resolve_timeout: 2000, unwrap_timeout: 2000, protected: {permitted: []}, key_resolver: () => ok({algorithm, key: own})}));
          return results.map(result => result.ok ? {payload: hex(result.value.plaintext)} : ruleId(result.error));
        };
        assert.deepEqual(await open(), expected, [sender, algorithm, encryption].join(' '));
      }
    child.end();
    assert.equal(await child.waitExit(5000), 0);
  } catch (error) {bodyFailed = true; throw error;}
  finally {await cleanupReplay({...(peer ? {peer} : {}), control, claimant, db, table, bodyFailed});}
});
