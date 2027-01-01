import assert from 'node:assert/strict';
import test from 'node:test';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {decodeResponse, encodeResponse} from '../src/idempotency/response.ts';
import {components, context, ed25519, fieldsOf, now, policy, record, refused, request, reservation, signed, value, verified, type Choices} from './support/stored-state.ts';
type Outcome = Extract<api.TelemetryEvent, {reason: string | null}>;

const {Idempotency} = api;
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex').toUpperCase();
const unhex = (text: string) => new Uint8Array(Buffer.from(text, 'hex'));
/** Length-prefixed parts as hexadecimal text. */
const frame = (...parts: readonly string[]) => parts.map(part => part.length.toString(16).padStart(8, '0') + hex(bytes(part))).join('').toUpperCase();
const bytes = (text: string) => new Uint8Array(Buffer.from(text, 'latin1'));
const intent = {namespace: 'orders', principal: 'account', now, retention: 120};
const accepted = {status: 200, headers: [], body: 'accepted'};
/** A memory store whose clock the test moves. */
function timed(maxEntries = 2) {
  const clock = {now};
  return {clock, store: value(api.createIdempotencyMemoryStore({maxEntries, clock: () => clock.now}))};
}
const state = (result: api.Result<api.IdempotencyReserveResult>) => value(result).state;
/** A store that answers one fixed reservation. */
const answering = (reserve: () => unknown) => ({reserve, store: () => ({ok: true, value: 'not_reserved'}), sweep: () => ({ok: true, value: 0})});

test('a new signed attempt returns the stored response and a changed body conflicts', async t => {
  const signer = await ed25519(t), journal = value(api.createJournalMemoryStore({maxEntries: 2})), {store} = timed();
  const choices = {namespace: 'orders', operationKey: '"create-1"', retainUntil: now + 120, now};
  const entry = value(await api.Journal.entry(await request('first'), choices));
  const different = value(await api.Journal.entry(await request('different'), choices));
  assert.equal(value(await api.Journal.record(journal, entry, context())), 'recorded');
  assert.equal(value(await api.Journal.record(journal, entry, context())), 'already_recorded');
  assert.equal(value(await api.Journal.record(journal, different, context())), 'conflict');
  const attempt = async (keyid: string) => {
    const message = value(await api.Journal.reissue(journal, 'orders', '"create-1"',
      {sign: (rebuilt: api.Message) => signed(rebuilt, signer, {keyid}).then(api.ok)}, context()));
    assert.ok(message !== 'not_found');
    return message;
  };
  const first = await attempt('primary'), retry = await attempt('alias');
  assert.notDeepEqual(fieldsOf(first), fieldsOf(retry));

  const selected = policy(signer.key);
  refused(await Idempotency.prepare(first, policy(signer.key, {}, {spend: 'caller'}), 'sig', intent), 'idempotency/invalid_options');
  const prepared = value(await Idempotency.prepare(first, selected, 'sig', intent));
  refused(await Idempotency.prepare(first, selected, 'sig', intent), 'core/replay.replayed');
  const held = reservation(await Idempotency.reserve(store, prepared, context()));
  assert.equal(state(await Idempotency.reserve(store, prepared, context())), 'in_progress');
  const response = {status: 201, headers: [['content-type', 'text/plain'], ['set-cookie', 'secret']], body: 'created'};
  assert.equal(value(await Idempotency.store(store, held, response, {allowHeaders: ['content-type', 'set-cookie']}, context())), 'stored');

  const same = value(await Idempotency.prepare(retry, selected, 'sig', intent));
  assert.deepEqual(same.fingerprint, prepared.fingerprint);
  const answer = value(await Idempotency.reserve(store, same, context()));
  assert.ok(answer.state === 'stored');
  assert.equal(answer.response.status, 201);
  assert.deepEqual(answer.response.headers, [['content-type', 'text/plain']]);
  assert.deepEqual(answer.response.body, bytes('created'));

  const changed = await signed(await request('different'), signer);
  const conflict = value(await Idempotency.prepare(changed, selected, 'sig', intent));
  assert.equal(state(await Idempotency.reserve(store, conflict, context())), 'conflict');
  const again = await signed(await request('first'), signer);
  const other = value(await Idempotency.prepare(again, selected, 'sig', {...intent, principal: 'another'}));
  assert.equal(state(await Idempotency.reserve(store, other, context())), 'reserved');
});

test('prepare refuses in order and before the nonce is claimed', async t => {
  const signer = await ed25519(t), message = await signed(await request('first'), signer), selected = policy(signer.key);
  const response = value(await api.Message.response(200, [], ''));
  const weaker = (changes: Choices, replay: Choices = {}) => policy(signer.key, changes, replay);
  const keyless = await request('first', []), undigested = await request('first', undefined, null);
  const streamed = value(api.Message.create({...message, body: {state: 'unavailable'}}));
  const cases: readonly (readonly [rule: string, message: unknown, policy: unknown, options: unknown])[] = [
    // The first wrong argument decides, so each row also has the faults that later rows test.
    ['invalid_options', response, {}, {...intent, retention: 1}],
    ['invalid_options', response, {}, {...intent, lease: 0}],
    ['invalid_options', response, {}, {...intent, lease: 301, retention: 400}],
    ['invalid_options', response, {}, {...intent, lease: 121}],
    ['invalid_options', response, {}, {...intent, now: -1}],
    ['invalid_options', response, {}, {...intent, now: 253_402_300_799}],
    ['invalid_options', response, {}, {...intent, namespace: ''}],
    ['invalid_options', response, {}, {...intent, principal: 'p'.repeat(257)}],
    ['invalid_options', response, {}, {...intent, field: 'Idempotency-Key'}],
    ['invalid_options', response, {}, {...intent, unknown: 1}],
    ['invalid_options', response, {}, {...intent, context: {}}],
    ['invalid_options', response, {}, {namespace: 'orders', principal: 'account', now}],
    ['invalid_options', response, {}, {...intent, get lease() {return 30;}}],
    ['invalid_policy', response, {}, intent],
    ['invalid_policy', response, weaker({replay: 'not_required'}), intent],
    ['invalid_policy', response, weaker({}, {identifier: {operation: ['"@method"', '"@target-uri"']}}), intent],
    ['invalid_policy', response, weaker({content: 'not_required'}), intent],
    ['invalid_policy', response, weaker({content: {kind: 'representation', algorithms: ['sha-256'], section: 'headers'}}), intent],
    ['invalid_policy', response, weaker({content: {kind: 'content', algorithms: ['sha-256'], section: 'trailers'}}), intent],
    ['invalid_policy', response, weaker({components: '("@method" "@target-uri" "content-digest")'}), intent],
    ['invalid_policy', response, selected, {...intent, field: 'x-operation'}],
    ['invalid_options', response, weaker({}, {spend: 'caller'}), intent],
    ['invalid_message', response, selected, intent],
    ['invalid_message', {...message}, selected, intent],
    ['body_unavailable', streamed, selected, intent],
    ['missing_idempotency_key', keyless, selected, intent],
    ['ambiguous_idempotency_key', await request('first', [['idempotency-key', 'a'], ['Idempotency-Key', 'a']]), selected, intent],
    ['invalid_idempotency_key', await request('first', [['idempotency-key', 'k'.repeat(257)]]), selected, intent],
    ['invalid_idempotency_key', await request('first', [['idempotency-key', '']]), selected, intent],
    ['content_not_checked', undigested, selected, intent],
  ];
  for (const [index, [reason, given, chosen, options]] of cases.entries())
    refused(await Idempotency.prepare(given, chosen, 'sig', options), `idempotency/${reason}`, `${index} ${reason}`);
  refused(await Idempotency.prepare(message, selected, 'other', intent), 'core/fields.unknown_label');
  // None of the refusals claimed the nonce.
  assert.deepEqual(value(await Idempotency.prepare(message, selected, 'sig', intent)).key, bytes('"create-1"'));
});

test('outer whitespace refuses a key or digest before the nonce is claimed', async t => {
  const signer = await ed25519(t), selected = policy(signer.key);
  for (const [name, reason] of [['idempotency-key', 'invalid_idempotency_key'], ['content-digest', 'content_not_checked']] as const)
    for (const pad of [(text: string) => ' ' + text, (text: string) => text + '\t']) {
      const message = await signed(await request('first'), signer);
      const padded = value(api.Message.create({...message, fields: message.fields.map(field =>
        field.name === name ? {name, value: bytes(pad(Buffer.from(field.value).toString('latin1'))), section: 'headers'} : field)}));
      refused(await Idempotency.prepare(padded, selected, 'sig', intent), `idempotency/${reason}`);
      const verification = value(await api.verify(message, selected, {label: 'sig'}));
      refused(await Idempotency.facts(padded, verification, intent), `idempotency/${reason}`);
      assert.deepEqual(value(await Idempotency.facts(message, verification, intent)).key, bytes('"create-1"'));
    }
});

test('facts accepts only a branded verification and reads the covered components from the message', async t => {
  const signer = await ed25519(t), {message, verification} = await verified(signer);
  refused(await Idempotency.facts(message, {...verification}, intent), 'idempotency/invalid_verification');
  // This message has no signature with the verified label.
  refused(await Idempotency.facts(await request('first'), verification, intent), 'idempotency/invalid_verification');
  const partial = async (covered: string, content: unknown, options: Choices = {}) => {
    const part = await signed(await request('first'), signer, {components: covered});
    const checked = value(await api.verify(part, policy(signer.key, {components: covered, content, replay: 'not_required'}), {label: 'sig'}));
    return Idempotency.facts(part, checked, {...intent, ...options});
  };
  const content = {kind: 'content', algorithms: ['sha-256'], section: 'headers'};
  refused(await partial('("@target-uri" "content-digest" "idempotency-key")', content), 'idempotency/method_not_covered');
  refused(await partial('("@method" "content-digest" "idempotency-key")', content), 'idempotency/target_not_covered');
  refused(await partial(components, 'not_required'), 'idempotency/content_not_checked');
  refused(await partial('("@method" "@target-uri" "content-digest")', content), 'idempotency/missing_idempotency_key');
  // The fingerprint follows the message given, not the one verified.
  const moved = value(api.Message.create({...message, rawTarget: '/other'}));
  const [original, changed] = [value(await Idempotency.facts(message, verification, intent)), value(await Idempotency.facts(moved, verification, intent))];
  assert.notDeepEqual(original.fingerprint, changed.fingerprint);
});

test('a record has fixed identity bytes and owns them', async t => {
  const signer = await ed25519(t), covered = '("@method" "@target-uri" "content-digest" "x-operation")';
  const message = await signed(await request('parcel', [['x-operation', '"order 7"']]), signer, {components: covered});
  const verification = value(await api.verify(message, policy(signer.key, {components: covered, replay: 'not_required'}), {label: 'sig'}));
  const namespace = bytes('shipping');
  const facts = value(await Idempotency.facts(message, verification, {namespace, principal: 'é', field: 'x-operation', now, retention: 300}));
  namespace.fill(0);
  facts.key.fill(0);
  assert.equal(hex(facts.fingerprint), '394CD29F0FE5F3BD0B951DCE11DD8FB527EF0BC8449A3E7D9701E31E6F3B2EAE');
  assert.deepEqual(facts.namespace, bytes('shipping'));
  assert.deepEqual(facts.principal, new Uint8Array([0xc3, 0xa9]));
  assert.deepEqual(facts.key, bytes('"order 7"'));
  assert.deepEqual([facts.now, facts.inProgressUntil, facts.retainUntil], [now, now + 30, now + 300]);
  assert.equal(api.isIdempotencyRecord(facts), true);
  assert.equal(api.isIdempotencyRecord({...facts}), false);
});

test('a request body has at most 1 MiB', async t => {
  const signer = await ed25519(t), limit = 1_048_576;
  const exact = await verified(signer, 'limit', new Uint8Array(limit));
  value(await Idempotency.facts(exact.message, exact.verification, intent));
  const larger = value(api.Message.create({...exact.message, body: {state: 'retained', bytes: new Uint8Array(limit + 1), maxBytes: limit + 1}}));
  refused(await Idempotency.prepare(larger, policy(signer.key), 'sig', intent), 'idempotency/body_unavailable');
  refused(await Idempotency.facts(larger, exact.verification, intent), 'idempotency/body_unavailable');
});

const fixedResponse = '0000000332303100000001310000000C636F6E74656E742D747970650000000A746578742F706C61696E000000086163636570746564';
const legacyResponse = '0000000332303100000001310000001361757468656E7469636174696F6E2D696E666F000000116E6578746E6F6E63653D6578616D706C65000000086163636570746564';
test('response bytes are fixed and only current ones are returned', async t => {
  const allowed = new Set(['content-type']);
  const encoded = encodeResponse({status: 201, headers: [['content-type', 'text/plain']], body: 'accepted'}, allowed);
  assert.ok(encoded);
  assert.equal(hex(encoded), fixedResponse);
  const decoded = decodeResponse(unhex(fixedResponse));
  assert.ok(typeof decoded === 'object');
  assert.deepEqual([decoded.status, decoded.headers, decoded.body], [201, [['content-type', 'text/plain']], bytes('accepted')]);
  const facts = await record(await verified(await ed25519(t)));
  const stored = (response: Uint8Array) => Idempotency.reserve(answering(() => ({ok: true, value: {state: 'stored', response}})), facts, context());
  assert.equal(state(await stored(unhex(fixedResponse))), 'stored');
  refused(await stored(unhex(legacyResponse)), 'idempotency/legacy_response');
  for (const framed of [frame('204', '0', 'x'), frame('100', '0', ''), frame('200', '1', 'set-cookie', 'v', '')])
    refused(await stored(unhex(framed)), 'idempotency/legacy_response', framed);
  for (const broken of ['', fixedResponse + '00', fixedResponse.slice(0, -2), frame('200', '0'), frame('099', '0', ''), frame('600', '0', ''),
    frame('200', '00', ''), frame('200', '65', ''), frame('200', '1', 'Upper', 'v', '')])
    refused(await stored(unhex(broken)), 'idempotency/invalid_response', broken);
});

test('only a final repeatable response with bounded fields is stored', () => {
  const allow = new Set(['content-type', 'x-kept']);
  const encodes = (response: unknown, allowed = allow) => encodeResponse(response, allowed) !== undefined;
  for (const status of [200, 204, 205, 299, 300, 400, 503, 599]) assert.equal(encodes({status, headers: [], body: ''}), true, String(status));
  for (const status of [100, 199, 206, 304, 401, 407, 600, 200.5, '200', null]) assert.equal(encodes({status, headers: [], body: ''}), false, String(status));
  for (const status of [204, 205]) assert.equal(encodes({status, headers: [], body: 'x'}), false, String(status));
  const pairs = (count: number) => Array.from({length: count}, () => ['x-kept', 'v']);
  assert.equal(encodes({...accepted, headers: pairs(64)}), true);
  assert.equal(encodes({...accepted, headers: pairs(65)}), false);
  assert.equal(encodes({...accepted, headers: [['x-kept', 'v'.repeat(4096)]]}), true);
  assert.equal(encodes({...accepted, headers: [['x-kept', 'v'.repeat(4097)]]}), false);
  assert.equal(encodes({...accepted, headers: [['n'.repeat(256), 'v']]}), true);
  assert.equal(encodes({...accepted, headers: [['n'.repeat(257), 'v']]}), false);
  // A name is checked even when it would be dropped.
  for (const pair of [['X-Kept', 'v'], ['x kept', 'v'], ['', 'v'], ['x-kept', 'a\nb'], ['x-kept', '\u0100'], ['x-kept'], ['x-kept', 'v', 'w'], ['x-kept', 1], 'x-kept'])
    assert.equal(encodes({...accepted, headers: [pair]}), false, JSON.stringify(pair));
  assert.equal(encodes({...accepted, body: new Uint8Array(1_048_576)}), true);
  assert.equal(encodes({...accepted, body: new Uint8Array(1_048_577)}), false);
  assert.equal(encodes({...accepted, body: 'x'.repeat(1_048_577)}), false);
  assert.equal(encodes({...accepted, body: '\u0100'}), false);
  const sparse: unknown[] = [];
  sparse.length = 1;
  const guarded: unknown[] = [];
  Object.defineProperty(guarded, 0, {enumerable: true, get() {throw new Error('read');}});
  for (const headers of [sparse, guarded, [sparse], null, {}]) assert.equal(encodes({...accepted, headers}), false);
  for (const response of [null, [], {status: 200, headers: []}, {...accepted, extra: 1}, {status: 200, headers: [], get body() {return 'x';}}])
    assert.equal(encodes(response), false);
});

test('delivery, credential and nominated headers are never stored', () => {
  const names = (headers: readonly (readonly [string, string | Uint8Array])[]) => {
    const encoded = encodeResponse({...accepted, headers}, new Set(headers.map(([name]) => name)));
    assert.ok(encoded);
    const decoded = decodeResponse(encoded);
    assert.ok(typeof decoded === 'object');
    return decoded.headers.map(([name]) => name);
  };
  const excluded = ['authentication-info', 'authorization', 'connection', 'content-digest', 'content-length', 'cookie', 'date', 'keep-alive',
    'proxy-authenticate', 'proxy-authentication-info', 'proxy-authorization', 'proxy-connection', 'repr-digest', 'set-cookie', 'set-cookie2',
    'signature', 'signature-input', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'www-authenticate'];
  assert.deepEqual(names([...excluded.map(name => [name, 'v'] as const), ['content-type', 'text/plain']]), ['content-type']);
  assert.deepEqual(names([['connection', 'X-Hop ,\tx-second'], ['x-hop', 'a'], ['x-second', 'b'], ['x-kept', 'c']]), ['x-kept']);
  // KELVIN SIGN (U+212A) lowercases to the ASCII letter k.
  assert.deepEqual(names([['connection', new Uint8Array([0xe2, 0x84, 0xaa, 0x69, 0x6e, 0x64])], ['kind', 'a'], ['x-kept', 'b']]), ['x-kept']);
  // A header that the caller did not allow is dropped.
  const encoded = encodeResponse({...accepted, headers: [['x-other', 'v']]}, new Set());
  assert.ok(encoded);
  assert.equal(hex(encoded), frame('200', '0', 'accepted'));
});

test('store checks its options, reservation, response and store in order', async t => {
  const {store} = timed(), held = reservation(await Idempotency.reserve(store, await record(await verified(await ed25519(t))), context()));
  const many = Array.from({length: 65}, (_, index) => `x-${index}`);
  for (const options of [null, {}, {allowHeaders: 'x'}, {allowHeaders: ['X']}, {allowHeaders: ['']}, {allowHeaders: many}, {allowHeaders: [], extra: 1}])
    refused(await Idempotency.store({}, {}, {}, options, context()), 'idempotency/invalid_options');
  refused(await Idempotency.store({}, {}, {}, {allowHeaders: []}, {} as api.Context), 'idempotency/invalid_options');
  refused(await Idempotency.store({}, {...held}, {}, {allowHeaders: []}, context()), 'idempotency/invalid_record');
  refused(await Idempotency.store({}, held, {...accepted, status: 204}, {allowHeaders: []}, context()), 'idempotency/invalid_response');
  refused(await Idempotency.store({}, held, accepted, {allowHeaders: []}, context()), 'idempotency/invalid_store');
  // None of the refusals used the reservation.
  assert.equal(value(await Idempotency.store(store, held, accepted, {allowHeaders: many.slice(1)}, context())), 'stored');
});

test('a replaced lease cannot complete', async t => {
  const {store, clock} = timed(), request = await verified(await ed25519(t));
  const first = reservation(await Idempotency.reserve(store, await record(request, {retention: 120}), context()));
  clock.now = now + 5;
  const second = reservation(await Idempotency.reserve(store, await record(request, {now: now + 5, retention: 115}), context()));
  const complete = (held: unknown) => Idempotency.store(store, held, {...accepted, status: 202}, {allowHeaders: []}, context());
  assert.equal(value(await complete(first)), 'not_reserved');
  assert.equal(value(await complete(second)), 'stored');
  assert.equal(value(await complete(second)), 'not_reserved');
  clock.now = now + 119;
  assert.equal(value(await Idempotency.sweep(store, now + 119, context())), 0);
  clock.now = now + 120;
  assert.equal(value(await Idempotency.sweep(store, now + 120, context())), 1);
});

test('admission, renewal, completion and sweep share the store clock', async t => {
  const signer = await ed25519(t), {store, clock} = timed();
  const first = await record(await verified(signer)), race = await verified(signer, 'race');
  const reserve = (facts: api.IdempotencyRecord) => Idempotency.reserve(store, facts, context());
  const complete = (held: unknown) => Idempotency.store(store, held, accepted, {allowHeaders: []}, context());
  const sweep = (cutoff: number) => Idempotency.sweep(store, cutoff, context());
  assert.deepEqual((await Promise.all([reserve(first), reserve(first)])).map(state).sort(), ['in_progress', 'reserved']);
  assert.equal(value(await sweep(now)), 0);

  clock.now = now + 5;
  assert.equal(state(await reserve(await record(await verified(signer, 'late')))), 'expired');
  const previous = reservation(await reserve(await record(race, {now: now + 5, lease: 1, retention: 5})));
  clock.now = now + 6;
  const renewed = await record(race, {now: now + 6, lease: 3, retention: 4});
  const [second, stale, none] = await Promise.all([reserve(renewed), complete(previous), sweep(now + 6)]);
  const current = reservation(second);
  assert.deepEqual([value(stale), value(none)], ['not_reserved', 0]);

  clock.now = now + 10;
  const fresh = await record(race, {now: now + 10, lease: 3, retention: 10});
  const [third, ended, swept] = await Promise.all([reserve(fresh), complete(current), sweep(now + 10)]);
  const next = reservation(third);
  assert.equal(value(ended), 'not_reserved');
  assert.ok([1, 2].includes(value(swept)));
  assert.equal(value(await complete(next)), 'stored');
  assert.equal(state(await reserve(fresh)), 'stored');
});

test('the memory store refuses ended, early and excess records and a cutoff ahead of its clock', async t => {
  const signer = await ed25519(t), {store, clock} = timed(1), request = await verified(signer);
  const reserve = async (changes: Choices, from = request) => Idempotency.reserve(store, await record(from, changes), context());
  assert.equal(state(await reserve({now: now + 1})), 'expired');
  assert.equal(state(await reserve({now: now - 5, lease: 5})), 'expired');
  assert.equal(state(await reserve({now: now - 5, lease: 5, retention: 5})), 'expired');
  const held = reservation(await reserve({}));
  // A full store keeps its row, and the clock never moves back.
  refused(await reserve({}, await verified(signer, 'second')), 'idempotency/store_full');
  refused(await Idempotency.sweep(store, now + 1, context()), 'idempotency/store_failed');
  clock.now = now + 5;
  assert.equal(value(await Idempotency.sweep(store, now + 5, context())), 0);
  clock.now = now;
  assert.equal(value(await Idempotency.store(store, held, accepted, {allowHeaders: []}, context())), 'not_reserved');
  clock.now = now + 10;
  assert.equal(value(await Idempotency.sweep(store, now + 10, context())), 1);
  assert.equal(state(await reserve({now: now + 10}, await verified(signer, 'second'))), 'reserved');
  for (const options of [undefined, {}, {maxEntries: 0}, {maxEntries: 10_000_001}, {maxEntries: 1.5}, {maxEntries: 1, clock: 1}, {maxEntries: 1, extra: 1}])
    refused(api.createIdempotencyMemoryStore(options), 'idempotency/invalid_options');
  for (const clock of [() => -1, () => 1.5, () => 'now', () => {throw new Error('clock');}]) {
    const broken = value(api.createIdempotencyMemoryStore({maxEntries: 1, clock}));
    refused(await Idempotency.reserve(broken, await record(request), context()), 'idempotency/store_failed');
  }
});

test('a blocked clock times out without a reservation and the next call proceeds', async t => {
  let reads = 0, resume = (_: number) => {};
  const first = new Promise<number>(resolve => {resume = resolve;});
  const store = value(api.createIdempotencyMemoryStore({maxEntries: 2, clock: () => ++reads === 1 ? first : now}));
  const facts = await record(await verified(await ed25519(t)));
  refused(await Idempotency.reserve(store, facts, context(50)), 'idempotency/store_timeout');
  resume(now);
  await first;
  assert.equal(state(await Idempotency.reserve(store, facts, context())), 'reserved');
  assert.equal(reads, 2);
});

test('a store answer that arrives after the deadline is a timeout although it was written', async t => {
  const {store} = timed(), facts = await record(await verified(await ed25519(t)));
  let deliver = () => {};
  const late = new Promise<void>(resolve => {deliver = resolve;});
  const slow = {...store, reserve: async (given: api.IdempotencyRecord) => {
    const answer = await store.reserve(given, context());
    await late;
    return answer;
  }};
  refused(await Idempotency.reserve(slow, facts, context(50)), 'idempotency/store_timeout');
  deliver();
  assert.equal(state(await Idempotency.reserve(store, facts, context())), 'in_progress');
});

test('an undeclared store answer is a store failure with a closed telemetry reason', async t => {
  const facts = await record(await verified(await ed25519(t))), events: Outcome[] = [];
  const handle = value(api.Telemetry.attach((event: api.TelemetryEvent) => {if (event.event === 'idempotencyReserve') events.push(event);}));
  try {
    const answers: readonly (() => unknown)[] = [
      () => {throw new Error('canary');}, () => Promise.reject(new Error('canary')), () => 'reserved', () => ({ok: true}),
      () => ({ok: false, error: {wire: 'canary'}}), () => ({ok: false, error: 'canary'}),
      () => ({ok: true, value: {state: 'canary'}}), () => ({ok: true, value: {state: 'reserved', token: new Uint8Array(15)}}),
      () => ({ok: true, value: {state: 'reserved', token: new Uint8Array(17)}}), () => ({ok: true, value: {state: 'stored'}}),
      () => ({ok: true, value: {state: 'expired', token: new Uint8Array(16)}}),
    ];
    for (const answer of answers) refused(await Idempotency.reserve(answering(answer), facts, context()), 'idempotency/store_failed');
    for (const [error, reason] of [['unavailable', 'store_unavailable'], ['indeterminate', 'store_indeterminate'], ['timeout', 'store_timeout'], ['full', 'store_full'], ['failure', 'store_failed']])
      refused(await Idempotency.reserve(answering(() => ({ok: false, error})), facts, context()), `idempotency/${reason}`);
    assert.equal(events.length, answers.length + 5);
    assert.ok(events.every(event => event.outcome === 'error'));
    assert.deepEqual([...new Set(events.slice(0, answers.length).map(event => event.reason))], ['idempotency/store_failed']);
    assert.doesNotMatch(JSON.stringify(events), /canary/);
  } finally {handle.detach();}
  for (const store of [null, {}, {reserve: () => {}}, {...answering(() => {}), extra: 1}, Object.create(answering(() => {}))])
    refused(await Idempotency.reserve(store, facts, context()), 'idempotency/invalid_store');
  refused(await Idempotency.reserve(answering(() => {}), {...facts}, context()), 'idempotency/invalid_record');
  refused(await Idempotency.reserve(answering(() => {}), facts, {} as api.Context), 'idempotency/invalid_options');
});

test('a store without tokens receives the record again at completion', async t => {
  const facts = await record(await verified(await ed25519(t)));
  let completed: readonly unknown[] = [];
  const store = {...answering(() => ({ok: true, value: {state: 'reserved'}})), store: (given: unknown, response: Uint8Array) => {
    completed = [given, hex(response)];
    return {ok: true, value: 'stored'};
  }};
  const held = reservation(await Idempotency.reserve(store, facts, context()));
  assert.equal(held, facts);
  const response = {status: 201, headers: [['content-type', 'text/plain']], body: bytes('accepted')};
  assert.equal(value(await Idempotency.store(store, held, response, {allowHeaders: ['content-type']}, context())), 'stored');
  assert.deepEqual(completed, [facts, fixedResponse]);
  // The library's stores always issue a token, so a record completes nothing there.
  assert.equal(value(await Idempotency.store(timed().store, facts, accepted, {allowHeaders: []}, context())), 'not_reserved');
});

test('JSON, inspection and telemetry of stored state show no request or response data', async t => {
  const {store} = timed(), events: Outcome[] = [], secret = 'canary-7';
  const facts = await record(await verified(await ed25519(t), secret, secret), {namespace: secret, principal: secret});
  const handle = value(api.Telemetry.attach((event: api.TelemetryEvent) => {if ('reason' in event) events.push(event);}));
  try {
    const held = reservation(await Idempotency.reserve(store, facts, context()));
    assert.ok(api.isIdempotencyReservation(held));
    value(await Idempotency.store(store, held, {status: 200, headers: [['content-type', secret]], body: secret}, {allowHeaders: ['content-type']}, context()));
    const answer = value(await Idempotency.reserve(store, facts, context()));
    assert.ok(answer.state === 'stored');
    assert.deepEqual(answer.response.body, bytes(secret));
    answer.response.body.fill(0);
    assert.deepEqual(answer.response.body, bytes(secret));
    assert.deepEqual(events.map(event => [event.event, event.outcome, event.reason]),
      [['idempotencyReserve', 'reserved', null], ['idempotencyStore', 'stored', null], ['idempotencyReserve', 'stored', null]]);
    for (const shown of [facts, held, answer, events]) for (const text of [JSON.stringify(shown), inspect(shown, {depth: 9})])
      for (const hidden of [secret, hex(bytes(secret)), hex(held.token), hex(facts.fingerprint), 'Uint8Array']) assert.equal(text.toUpperCase().includes(hidden.toUpperCase()), false, text);
  } finally {handle.detach();}
});
