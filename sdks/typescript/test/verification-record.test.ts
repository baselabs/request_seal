import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {importRecordKey} from '../src/public_key.ts';
import {decoded, verifyCase, type Bytes} from './support/corpus-verify.ts';
import {context, custodian, ed25519, generated, message, now, refused, text, value, type Cleanup, type Queries} from './support/custody.ts';
import {crawl, directory, keys, trusting} from './support/directory.ts';

const root = new URL('../../../', import.meta.url);
const source = (file: string) => readFileSync(new URL(file, root), 'utf8');
const cases = 'corpus/cases/verification_record/';
const {VerificationRecord} = api;
type Json = Record<string, unknown>;
type RecordCase = Readonly<{surface: string; inputs: Readonly<{record: Bytes}>; expected: Readonly<{valid?: boolean; rule_id?: string; bytes?: Bytes}>}>;
type Envelope = Readonly<{digest: string; record: Json}>;

const invalid = (result: api.Result<unknown>, name?: string) => refused(result, 'verification_record/invalid_record', name);
const notAccepted = (result: api.Result<unknown>, name?: string) => refused(result, 'verification_record/not_accepted', name);
const load = (name: string) => JSON.parse(source(`${cases}${name}.json`)) as RecordCase;
const parsed = (bytes: Uint8Array) => JSON.parse(Buffer.from(bytes).toString()) as Envelope;
/** Members in the order of RFC 8785. */
function sorted(input: unknown): unknown {
  if (Array.isArray(input)) return input.map(sorted);
  if (typeof input !== 'object' || input === null) return input;
  return Object.fromEntries(Object.entries(input).sort(([a], [b]) => a < b ? -1 : 1).map(([name, member]) => [name, sorted(member)]));
}
/** The bytes of a changed record under a digest that matches it, so only the change can refuse. */
async function sealed(record: Json): Promise<Uint8Array<ArrayBuffer>> {
  return new TextEncoder().encode(JSON.stringify({digest: value(await VerificationRecord.digest(record)), record: sorted(record)}));
}
/** The Ed25519 request of RFC 9421 Appendix B.2.6, and the record that the corpus expects for it. */
async function published(t: Cleanup) {
  const c = await verifyCase(t, source, `${cases}capture-ed25519.json`);
  return {...c, bytes: decoded(c.expected.bytes!)};
}
const accepting = (key: unknown, changes: object = {}) => value(api.Policy.create({
  algorithms: ['ed25519'], components: '("@method")', keyResolver: () => api.ok({algorithm: 'ed25519', key}),
  freshness: 'not_evaluated', content: 'not_required', replay: 'not_required', ...changes,
}));
const signedBy = async (handle: api.KeyHandle) =>
  value(await api.sign(await message(), {label: 'sig', algorithm: 'ed25519', signatureInput: '("@method");created=1700000000'}, handle));
const encoded = async (verification: unknown, options: api.VerificationRecordOptions = {}) =>
  value(await VerificationRecord.encode(value(await VerificationRecord.fromVerification(verification, options))));

const names = readdirSync(new URL(cases, root)).map(file => file.slice(0, -5)).sort();
test('every record case of the corpus runs', () => {assert.equal(names.length, 35);});
for (const name of names) test(`corpus case verification_record/${name}`, async t => {
  const {surface, inputs, expected} = load(name);
  if (surface === 'verification_record.reverify/v1') {
    const bytes = decoded(inputs.record), result = await VerificationRecord.reverify(bytes), record = await VerificationRecord.decode(bytes);
    if (expected.rule_id) {refused(result, expected.rule_id); refused(record, expected.rule_id); return;}
    assert.equal(value(result), true);
    assert.deepEqual(value(await VerificationRecord.encode(value(record))), bytes);
    return;
  }
  assert.equal(surface, 'verification_record.capture/v1');
  // No public import makes a PSS-only key with restrictions, so this case reads the key from the expected record.
  const key = name === 'capture-restricted-rsa-pss' ? value(await importRecordKey(parsed(decoded(expected.bytes!)).record.key as Json)) : undefined;
  const c = await verifyCase(t, source, `${cases}${name}.json`, key);
  const result = await api.verify(c.message, c.policy(), {label: c.label, capture: true});
  if (expected.rule_id) {
    refused(result, expected.rule_id);
    refused(await api.verify(c.message, c.policy({deny: value(api.DenySet.create([]))}), {label: c.label, capture: true}), expected.rule_id);
    return;
  }
  const record = value(await VerificationRecord.fromVerification(value(result)));
  assert.deepEqual(value(await VerificationRecord.encode(record)), decoded(expected.bytes!));
  assert.equal(value(await VerificationRecord.reverify(record)), true);
});

test('verification keeps nothing without capture and shows nothing with it', async t => {
  const c = await published(t), policy = c.policy(), events: api.TelemetryEvent[] = [];
  const telemetry = value(api.Telemetry.attach((event: api.TelemetryEvent) => {events.push(event);}));
  t.after(() => telemetry.detach());
  const run = (options: object) => api.verify(c.message, policy, {label: c.label, ...options});
  const plain = value(await run({})), captured = value(await run({capture: true})), declined = value(await run({capture: false}));
  notAccepted(await VerificationRecord.fromVerification(plain));
  notAccepted(await VerificationRecord.fromVerification(declined));
  const record = value(await VerificationRecord.fromVerification(captured));
  const views: readonly ((verification: unknown) => string)[] = [
    verification => JSON.stringify(verification), verification => inspect(verification, {depth: 9, showHidden: true}),
    verification => Buffer.from(value(api.serializeVerification(verification))).toString(),
  ];
  for (const view of views) assert.equal(view(captured), view(plain));
  assert.deepEqual(Reflect.ownKeys(captured), Reflect.ownKeys(plain));

  assert.ok(api.isVerificationRecord(record) && Object.isFrozen(record));
  assert.equal(api.isVerificationRecord({...record}), false);
  assert.equal(JSON.stringify(record), '{"kind":"VerificationRecord"}');
  const {base, signature, thumbprint} = parsed(c.bytes).record as Readonly<Record<string, string>>;
  const kept = [base!, signature!, thumbprint!, Buffer.from(signature!, 'base64url').toString('base64')];
  for (const shown of [inspect(record, {depth: 9, showHidden: true}), JSON.stringify(events), JSON.stringify(captured)])
    assert.deepEqual(kept.filter(secret => shown.includes(secret)), []);
  assert.ok(events.length > 0);

  for (const capture of ['yes', 1, null, undefined, {}]) refused(await run({capture}), 'core/input.invalid_options');
  const quorum = value(api.Quorum.create({
    mode: 'all', unit: 'key', slots: [{id: 'only', required: true, policy}], unexpected: 'ignore', invalid: 'ignore', replay: 'not_required',
  }));
  value(await api.verifyQuorum(c.message, quorum, {}));
  refused(await api.verifyQuorum(c.message, quorum, {capture: true}), 'core/input.invalid_options');
});

test('only a branded and captured verification makes a record', async t => {
  const c = await published(t), result = await api.verify(c.message, c.policy(), {label: c.label, capture: true}), captured = value(result);
  for (const bad of [null, undefined, {}, 'record', result, {...captured}, Object.create(captured)]) notAccepted(await VerificationRecord.fromVerification(bad));
  value(await VerificationRecord.fromVerification(captured, {}));
  for (const bad of [null, [], {other: true}, {directory: undefined}, {directory: null}, {directory: {origin: 'https://example.com', fetchedAt: 1}}])
    notAccepted(await VerificationRecord.fromVerification(captured, bad as unknown as api.VerificationRecordOptions));
});

test('independent records round trip and refuse a change of one bit in every byte', async () => {
  for (const vector of [load('reverify-extension').inputs.record, load('capture-ed25519').expected.bytes!, load('capture-restricted-rsa-pss').expected.bytes!]) {
    const bytes = decoded(vector), record = value(await VerificationRecord.decode(bytes));
    assert.deepEqual(value(await VerificationRecord.encode(record)), bytes);
    assert.equal(value(await VerificationRecord.reverify(record)), true);
    for (let i = 0; i < bytes.length; i++) {
      const changed = new Uint8Array(bytes);
      changed[i] = changed[i]! ^ 1;
      invalid(await VerificationRecord.decode(changed), `byte ${i}`);
    }
  }
});

test('a new digest does not hide a changed relation', async t => {
  const {bytes} = await published(t), {record} = parsed(bytes), other = await keys(), covered = record.covered as string[], key = record.key as Json;
  assert.deepEqual(await sealed(record), bytes, 'the unchanged record seals to its own bytes');
  const signature = new Uint8Array(Buffer.from(record.signature as string, 'base64url'));
  signature[0] = signature[0]! ^ 1;
  const base = Buffer.from(record.base as string, 'base64url').toString();
  const changes: Readonly<Record<string, Json>> = {
    key: {key: other.jwk}, 'key and thumbprint': {key: other.jwk, thumbprint: other.kid}, thumbprint: {thumbprint: other.kid},
    'signing-only key': {key: {...key, key_ops: ['sign']}}, 'private member': {key: {...key, d: 'A'.repeat(43)}},
    'shorter covered list': {covered: covered.slice(1)}, 'reordered covered list': {covered: [...covered].reverse()}, 'bare covered names': {covered: covered.map(name => name.slice(1, -1))},
    algorithm: {algorithm: 'rsa-pss-sha512'}, 'symmetric algorithm': {algorithm: 'hmac-sha256'}, 'unknown algorithm': {algorithm: ['jws', 'none']},
    signature: {signature: Buffer.from(signature).toString('base64url')}, 'empty signature': {signature: ''},
    base: {base: Buffer.from(base.replace('"@path": /foo', '"@path": /bar')).toString('base64url')},
    version: {version: 2}, outcome: {outcome: 'refused'}, profile: {profile: {name: 'rfc9421', revision: 'RFC9422'}}, directory: {directory: {origin: 'https://example.com'}},
    'unknown member': {extra: null},
  };
  assert.ok(base.includes('"@path": /foo'));
  for (const [name, change] of Object.entries(changes)) invalid(await VerificationRecord.decode(await sealed({...record, ...change})), name);
  const {outcome: _outcome, ...missing} = record;
  invalid(await VerificationRecord.decode(await sealed(missing)), 'missing member');
});

test('directory facts keep their exact spelling and a normalized origin', async t => {
  const {record} = parsed((await published(t)).bytes);
  const located = (origin: unknown, fetched_at: unknown = 0) => sealed({...record, directory: {origin, fetched_at}});
  const bytes = await located('https://example.com'), spelled = Buffer.from(bytes).toString(), zero = '"fetched_at":0,';
  value(await VerificationRecord.decode(bytes));
  assert.ok(spelled.includes(zero));
  // These numbers equal the recorded one, so the digest still matches and only the spelling differs.
  for (const number of ['-0', '0.0', '0e0', '00']) invalid(await VerificationRecord.decode(text(spelled.replace(zero, `"fetched_at":${number},`))), number);
  for (const origin of ['https://example.com:8443', 'https://192.0.2.1', 'https://[2001:db8::1]', 'https://[2001:db8::1]:8443', 'https://xn--bcher-kva.example'])
    value(await VerificationRecord.decode(await located(origin)));
  for (const origin of ['https://example.com/path', 'https://example.com/', 'https://example.com:65536', 'https://example.com:443', 'https://example.com:', 'https://EXAMPLE.com', 'https://example.com.',
    'https://user@example.com', 'http://example.com', 'https://', 'https://[example]', 'https://exa mple.com', 'example.com', null, 1])
    invalid(await VerificationRecord.decode(await located(origin)), String(origin));
  for (const time of [-1, null, '0']) invalid(await VerificationRecord.decode(await located('https://example.com', time)), String(time));
});

test('the decoder refuses malformed and oversized input', async t => {
  const {bytes} = await published(t), wire = Buffer.from(bytes).toString(), {digest, record} = parsed(bytes), decodedRecord = value(await VerificationRecord.decode(bytes));
  for (const bad of [false, null, '', wire, [...bytes], new Uint8Array(), text('{}'), text('{"digest":"","record":{"version":1.0}}'), text('['.repeat(9) + ']'.repeat(9)),
    text('[' + '[],'.repeat(1024) + '[]]'), new Uint8Array(2_097_153).fill(0x20), text(wire + ' '), text(' ' + wire), text(wire.slice(0, -1)),
    text(JSON.stringify({record: sorted(record), digest})), text(wire.replace('"version":1', '"version":1,"version":1')), new Uint8Array([0xef, 0xbb, 0xbf, ...bytes])])
    invalid(await VerificationRecord.decode(bad));
  for (const bad of [{}, null, wire, Object.create(decodedRecord)]) {
    invalid(await VerificationRecord.encode(bad));
    invalid(await VerificationRecord.reverify(bad));
  }
});

test('a record owns its bytes', async t => {
  const c = await published(t), captured = value(await api.verify(c.message, c.policy(), {label: c.label, capture: true}));
  const record = value(await VerificationRecord.fromVerification(captured)), first = value(await VerificationRecord.encode(record));
  first.fill(0);
  assert.deepEqual(value(await VerificationRecord.encode(record)), c.bytes);
  const input = new Uint8Array(c.bytes), pending = VerificationRecord.decode(input);
  input.fill(0);
  assert.deepEqual(value(await VerificationRecord.encode(value(await pending))), c.bytes);
});

test('a PSS-only or restricted key keeps its restrictions, and decoding enforces them', async t => {
  const {record} = parsed(decoded(load('capture-restricted-rsa-pss').expected.bytes!)), key = record.key as Json;
  const pssOnly = value(await importRecordKey(key));
  for (const exported of [pssOnly.jwk(), pssOnly.spki(), pssOnly.pem()]) assert.equal(exported.ok, false, 'public exports cannot carry both facts');
  for (const change of [{key_ops: ['sign']}, {use: 'enc'}, {alg: 'PS256'}, {kty: 'RSA'}])
    invalid(await VerificationRecord.decode(await sealed({...record, key: {...key, ...change}})), JSON.stringify(change));
  value(await VerificationRecord.decode(await sealed({...record, key: {spki: key.spki}})));

  const pair = await keys(), handle = value(await api.Custody.local('ed25519', pair.secret.export({format: 'jwk'})));
  t.after(() => handle.release());
  const limited = {...pair.jwk, use: 'sig', key_ops: ['verify']}, imported = value(await api.PublicKey.import(limited));
  const captured = value(await api.verify(await signedBy(handle), accepting(imported), {label: 'sig', capture: true}));
  const kept = parsed(await encoded(captured)).record;
  assert.deepEqual(kept.key, sorted(limited));
  invalid(await VerificationRecord.decode(await sealed({...kept, key: {...limited, key_ops: ['sign']}})));
});

test('a record holds 256 components and a signature base of about 800 KiB', async t => {
  const handle = await ed25519(t)(), key = value(await handle.publicKey());
  for (const [count, size] of [[256, 5], [13, 63_000]] as const) {
    const fields = Array.from({length: count}, (_, i) => `x-field-${i + 1}`);
    const request = value(await api.Message.request('GET', 'https://example.test/', fields.map(name => [name, 'v'.repeat(size)]), ''));
    const signed = value(await api.sign(request, {label: 'sig', algorithm: 'ed25519', signatureInput: `(${fields.map(name => `"${name}"`).join(' ')})`}, handle));
    const bytes = await encoded(value(await api.verify(signed, accepting(key, {components: '()'}), {label: 'sig', capture: true})));
    assert.equal((parsed(bytes).record.covered as unknown[]).length, count);
    assert.ok(bytes.length > count * size);
    assert.equal(value(await VerificationRecord.reverify(bytes)), true);
  }
});

test('a handle is recorded through the exact key that it stated', async t => {
  const held = await generated(t, 'ed25519'), thumbprint = value(await value(await held.publicKey()).thumbprint());
  const otherKey = value(await (await generated(t, 'ed25519')).publicKey()), signed = await signedBy(held), empty = value(api.DenySet.create([])), calls: string[] = [];
  const run = (handle: api.KeyHandle, changes: object = {}) => api.verify(signed, accepting(handle, changes), {label: 'sig', capture: true});
  const observed = (queries: Queries, change: Partial<api.Custodian> = {}) => value(api.createKeyHandle('ed25519', custodian(() => held, queries, calls, change)));
  // This custodian states its own key in `binding` and another one in `publicKey`.
  const stated = observed('binding', {publicKey: async () => {calls.push('publicKey'); return api.ok(otherKey);}});
  const handles: readonly (readonly [api.KeyHandle, readonly string[]])[] = [[held, []], [observed('none'), ['publicKey', 'verify']], [stated, ['binding', 'verify']]];
  for (const deny of [null, empty]) for (const [handle, asked] of handles) {
    calls.length = 0;
    const captured = value(await run(handle, {deny}));
    assert.deepEqual(calls, asked);
    assert.equal(parsed(await encoded(captured)).record.thumbprint, thumbprint);
  }
  refused(await run(held, {deny: value(api.DenySet.create([thumbprint]))}), 'core/key.key_denied');
  // A wrapper passes the question to the custodian behind it.
  await encoded(value(await run(value(api.createKeyHandle('ed25519', observed('none'))))));

  const unreadable = observed('none', {publicKey: async () => {throw new Error('private');}});
  refused(await run(unreadable), 'core/input.invalid_options');
  refused(await run(unreadable, {deny: empty}), 'core/key.key_fingerprint_unknown');
  const unnamed = observed('binding', {binding: async () => api.ok({algorithm: 'ed25519' as const, issuedFor: null, publicKey: null})});
  refused(await run(unnamed), 'core/crypto.verifier_failed');
  refused(await run(unnamed, {deny: empty}), 'core/key.key_fingerprint_unknown');
  refused(await run(observed('signingAssignment')), 'core/crypto.verifier_failed');
  refused(await run(observed('none', {publicKey: async () => api.ok(otherKey)})), 'core/crypto.invalid_signature');
});

test('a record keeps the origin and time of a discovery result for the same key', async t => {
  const a = await keys(), c = await keys(), handle = value(await api.Custody.local('ed25519', c.secret.export({format: 'jwk'})));
  t.after(() => handle.release());
  const served = async (at: number) => value(await directory([a, c], [a], at)), found = async (from: api.KeySet, kid: string) => value(await from.lookup(kid, ['ed25519'], from.fetchedAt));
  const first = await served(now), resolution = await found(first, c.kid), facts = {fetched_at: now, origin: 'https://crawler.example'};
  const captured = value(await api.verify(await signedBy(handle), accepting(c.key), {label: 'sig', capture: true}));
  assert.equal(parsed(await encoded(captured)).record.directory, null);
  assert.deepEqual(parsed(await encoded(captured, {directory: resolution})).record.directory, facts);
  notAccepted(await VerificationRecord.fromVerification(captured, {directory: await found(first, a.kid)}), 'another key');
  notAccepted(await VerificationRecord.fromVerification(captured, {directory: {...resolution}}), 'an unbranded copy');

  // Web Bot Auth states the same facts itself.
  const request = await crawl(t, c, 'crawl'), store = value(api.createMemoryStore({maxEntries: 8}));
  const replay = {scope: 'key', identifier: 'nonce', namespace: text('crawler'), store, timeoutMs: 5000};
  const verify = (changes: object = {}, options: object = {capture: true}) => api.WebBotAuth.verify(request, trusting(() => api.ok(first), changes), options);
  const verified = value(await verify()), entry = verified.signatures.agent!, bytes = await encoded(entry);
  assert.deepEqual(parsed(bytes).record.directory, facts);
  assert.deepEqual(parsed(bytes).record.profile, {name: 'web_bot_auth', revision: 'draft-ietf-webbotauth-httpsig-protocol-00'});
  assert.equal(value(await VerificationRecord.reverify(bytes)), true);
  assert.deepEqual(await encoded(entry, {directory: resolution}), bytes);
  notAccepted(await VerificationRecord.fromVerification(entry, {directory: await found(await served(now + 1), c.kid)}), 'another fetch time');
  notAccepted(await VerificationRecord.fromVerification(verified), 'the envelope');
  notAccepted(await VerificationRecord.fromVerification(value(await verify({}, {})).signatures.agent), 'no capture');
  for (const capture of ['yes', null, undefined]) refused(await verify({}, {capture}), 'core/input.invalid_options');

  // The final result carries the evidence, and making a record spends no pending claim.
  const waiting = value(await verify({replay: {...replay, spend: 'caller'}}));
  assert.deepEqual(await encoded(waiting.signatures.agent), bytes);
  assert.ok(api.isReplayPending(waiting.replay));
  value(await api.Replay.spend(waiting.replay));
  refused(await verify({replay}), 'core/replay.replayed');
  assert.deepEqual(await encoded(value(await verify({replay: {...replay, namespace: text('second')}})).signatures.agent), bytes);

  const fallback = trusting(() => api.ok(null), {unresolved: {heldKeys: () => api.ok({algorithm: 'ed25519', key: c.key})}});
  const held = value(await api.WebBotAuth.verify(request, fallback, {capture: true})).signatures.agent!;
  assert.equal(held.principal.kind, 'key');
  assert.equal(parsed(await encoded(held)).record.directory, null);
  notAccepted(await VerificationRecord.fromVerification(held, {directory: resolution}), 'a held key has no directory');
});

test('an extension profile is recorded with its own revision', async t => {
  const c = await published(t), [inputs, signatures] = value(api.Profile.dictionaries(c.message, 16)), selected = inputs.find(([label]) => label === c.label)!;
  const run = (stamp: object, options: unknown = {capture: true}) => api.Profile.verifyLabel(c.message, c.policy(), c.label, selected[1], signatures[c.label], stamp, options);
  const profile = {
    '😀': '\x0f literal \\u000F\n', '\ue000': false, name: ['example', 'request'], source: 'édition',
    enabled: true, fallback: null, lower: -999_999_999_999_999, upper: 999_999_999_999_999,
  };
  assert.deepEqual(await encoded(value(await run(profile))), decoded(load('reverify-extension').inputs.record));
  const {source: edition, fallback: _fallback, ...rest} = profile, {name} = profile;
  const stamps: readonly (readonly [object, unknown])[] = [
    [profile, edition], [rest, 'RFC9421'], [{...rest, source: edition, revision: -999_999_999_999_999}, -999_999_999_999_999],
    [{name, source: edition, revision: null}, null], [{name, source: edition, revision: false}, false], [{name, source: null}, null],
  ];
  for (const [stamp, revision] of stamps) {
    const bytes = await encoded(value(await run(stamp)));
    assert.equal((parsed(bytes).record.profile as Json).revision, revision);
    assert.equal(value(await VerificationRecord.reverify(bytes)), true);
  }
  notAccepted(await VerificationRecord.fromVerification(value(await run(profile, {}))));
  for (const options of [{capture: 'yes'}, {capture: undefined}, {other: true}, null]) refused(await run(profile, options), 'core/input.invalid_options');
});

test('recorded profiles follow the rules of the record format', async t => {
  const {record} = parsed((await published(t)).bytes), extension = (profile: object) => sealed({...record, profile: {name: ['example', 'request'], revision: null, ...profile}});
  const members = (count: number) => Object.fromEntries(Array.from({length: count}, (_, i) => [`m${i}`, i]));
  const accepted: readonly object[] = [{}, members(7), {text: 'é'.repeat(510)}, {name: ['é'.repeat(510), 'request']}, {note: '\uffff'}];
  for (const profile of accepted) value(await VerificationRecord.decode(await extension(profile)));
  const bad: readonly object[] = [
    members(8), {text: 'é'.repeat(510) + 'a'}, {name: ['é'.repeat(511), 'request']}, {name: ['request_seal', 'request']}, {name: ['example']}, {name: 'example'},
    {nested: {}}, {list: []}, {upper: 1_000_000_000_000_000},
  ];
  for (const profile of bad) invalid(await VerificationRecord.decode(await extension(profile)), JSON.stringify(profile).slice(0, 60));
});

test('digest uses RFC 8785 order, escapes and integers, and refuses every other value', async () => {
  const digest = (data: unknown) => VerificationRecord.digest(data);
  assert.equal(value(await digest({minimum: -9_007_199_254_740_991, maximum: 9_007_199_254_740_991, '😀': '\b\t\n\f\r\0\x0f/"', '\ue000': '\\u000F'})), 'fTwfdYi5BdVWbFSrLN_ecauuuaAv41Am7iXoYLfjhZg');
  assert.equal(value(await digest({})), 'RBNvo1WzZ4oRRq0W9-hknpT7T8If536DEMBg9hyq_4o');
  assert.equal(value(await digest({zero: -0})), value(await digest({zero: 0})));
  assert.equal(value(await digest(Object.assign(Object.create(null), {b: '\uffff', a: [1, null, true]}))), value(await digest({a: [1, null, true], b: '\uffff'})));
  value(await digest({many: Array.from({length: 70_000}, (_, i) => i)}));
  const nested = (levels: number) => {
    let data: object = {};
    for (let i = 1; i < levels; i++) data = {data};
    return data;
  };
  value(await digest(nested(32)));
  const sparse: unknown[] = [];
  sparse[1] = 1;
  let reads = 0;
  const circular: Json = {};
  circular.self = circular;
  const bad: readonly unknown[] = [
    9_007_199_254_740_992, 1.5, NaN, Infinity, 1n, '\ud800', '\udc00a', undefined, () => 1, Symbol('a'), new Date(0), new Map(), new Uint8Array(1), sparse, circular,
    Object.assign([1], {extra: 1}), {[Symbol('a')]: 1}, {'\ud800': 1}, {get a() {reads++; return 1;}}, Object.defineProperty({}, 'hidden', {value: 1, enumerable: false}), nested(40),
  ];
  for (const member of bad) invalid(await digest({value: member}));
  for (const data of [null, undefined, [], 'text', 1, new Date(0)]) invalid(await digest(data));
  assert.equal(reads, 0);
});

test('a stored record needs no message and no live key', async t => {
  const handle = await ed25519(t)(), bytes = await encoded(value(await api.verify(await signedBy(handle), accepting(handle), {label: 'sig', capture: true})));
  value(await handle.release());
  refused(await handle.verify('ed25519', new Uint8Array(64), text('a'), context()), 'custody/key_not_found');
  assert.equal(value(await VerificationRecord.reverify(bytes)), true);
});
