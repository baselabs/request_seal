import assert from 'node:assert/strict';
import test from 'node:test';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {decodeAttempts, decodeContents, encodeAttempts, encodeContents} from '../src/journal/entry.ts';
import {components, context, ed25519, fieldsOf, now, refused, request, signed, target, value, type Choices, type Fields, type Signer} from './support/stored-state.ts';

const {Journal} = api;
const key = 'order-7';
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex').toUpperCase();
const unhex = (text: string) => new Uint8Array(Buffer.from(text, 'hex'));
const bytes = (text: string) => new Uint8Array(Buffer.from(text, 'latin1'));
const options = {namespace: 'shipments', operationKey: key, retainUntil: now + 120, now};
const memory = (maxEntries = 4) => value(api.createJournalMemoryStore({maxEntries}));
const plain: Fields = [['content-type', 'text/plain']];

async function entryOf(body: string | Uint8Array = 'parcel', changes: Choices = {}, fields: Fields = plain): Promise<api.JournalEntry> {
  return value(await Journal.entry(await request(body, fields, null), {...options, ...changes}));
}
async function recorded(store: api.JournalStore, body = 'parcel', changes: Choices = {}): Promise<api.JournalEntry> {
  const entry = await entryOf(body, changes);
  assert.equal(value(await Journal.record(store, entry, context())), 'recorded');
  return entry;
}
async function loaded(store: unknown): Promise<api.JournalEntry> {
  const entry = value(await Journal.load(store, 'shipments', key, context()));
  assert.ok(entry !== 'not_found');
  return entry;
}
/** Sign the rebuilt request with an operation key, a digest and optional further fields. */
const signer = (owner: Signer, {extra = [], covered = components, operationKey = key, digest = ['sha-256'], spec = {}}: Readonly<{
  extra?: Fields; covered?: string; operationKey?: string; digest?: readonly string[] | null; spec?: Choices;
}> = {}) => async (rebuilt: api.Message) => {
  const message = value(await api.Message.request('POST', target, [...fieldsOf(rebuilt), ['idempotency-key', operationKey], ...extra], rebuilt.body.bytes, {digest}));
  return api.ok(await signed(message, owner, {components: covered, keyid: 'key-1', ...spec}));
};
const reissue = (store: unknown, choices: Choices) => Journal.reissue(store, 'shipments', key, choices, context());
async function reissued(store: unknown, choices: Choices): Promise<api.Message> {
  const message = value(await reissue(store, choices));
  assert.ok(message !== 'not_found');
  return message;
}
const send = (store: unknown, entry: unknown, message: unknown, changes: Choices = {}) => Journal.sent(store, entry, message, {now, ...changes}, context());
const classify = (store: unknown, entry: unknown, number: unknown, outcome: unknown) => Journal.outcome(store, entry, number, outcome, context());
/** The public members of an entry as a plain object, with chosen changes. */
const copied = (entry: api.JournalEntry, changes: Choices = {}) => ({...entry, ...changes});
/** A store that loads one value and refuses everything else. */
const loading = (answer: unknown) => {
  const other = () => ({ok: false, error: 'failure'});
  return {record: other, load: () => ({ok: true, value: answer}), sent: other, outcome: other, sweep: other};
};

test('reissue requires fresh parameters, the same intent and covered additions', async t => {
  const owner = await ed25519(t), store = memory(), entry = await recorded(store);
  assert.deepEqual(entry.fields, plain);
  const extra: Fields = [['x-delivery', 'fast']];
  const cases: readonly (readonly [boolean, Parameters<typeof signer>[1]])[] = [
    [true, {}],
    [true, {extra, covered: '("@method" "@target-uri" "content-digest" "idempotency-key" "x-delivery")'}],
    [false, {extra}],
    [false, {covered: '("@method" "@target-uri" "content-digest")'}],
    [false, {covered: '("@method" "@path" "content-digest" "idempotency-key")'}],
    [false, {operationKey: 'another-order'}],
    [false, {extra: [['idempotency-key', key]]}],
    [false, {extra: [['content-length', '7']], covered: '("@method" "@target-uri" "content-digest" "idempotency-key" "content-length")'}],
    [false, {extra: [['content-digest', 'sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:']], digest: null}],
    [false, {spec: {nonce: null}}],
  ];
  for (const [index, [allowed, choices]] of cases.entries()) {
    const result = await reissue(store, {sign: signer(owner, choices)});
    if (allowed) assert.ok(value(result) !== 'not_found');
    else refused(result, 'journal/signing_failed', `case ${index}`);
  }
  const sign = signer(owner), attach: Fields = [['Authorization', 'Bearer example']];
  const attached = await reissued(store, {sign, attach}), another = await reissued(store, {sign, attach});
  assert.equal(attached.fields[1]?.name, 'Authorization');
  assert.notDeepEqual(fieldsOf(attached), fieldsOf(another));
  const altered = async (rebuilt: api.Message) =>
    sign(value(api.Message.create({...rebuilt, fields: rebuilt.fields.map(({name}) => ({name, value: bytes('text/html'), section: 'headers'}))})));
  const twice = async (rebuilt: api.Message) => api.ok(await signed(value(await sign(rebuilt)), owner, {label: 'second'}));
  const unchanged = async (rebuilt: api.Message) => api.ok(rebuilt);
  const moved = async (rebuilt: api.Message) => sign(value(api.Message.create({...rebuilt, fields: [...rebuilt.fields].reverse()})));
  for (const [name, choice] of [['altered', altered], ['twice', twice], ['unsigned', unchanged]] as const)
    refused(await reissue(store, {sign: choice, attach}), 'journal/signing_failed', name);
  refused(await reissue(store, {sign: moved, attach}), 'journal/signing_failed', 'reordered');
});

test('the signer is called once and any other answer is a signing failure', async t => {
  const owner = await ed25519(t), store = memory();
  await recorded(store);
  const answers: readonly (() => unknown)[] = [
    () => {throw new Error('canary');}, () => Promise.reject(new Error('canary')), () => undefined, () => api.ok('signed'),
    async () => value(await signer(owner)(value(await api.Message.request('POST', target, plain, 'parcel')))),
    () => ({ok: false, error: 'canary'}),
  ];
  for (const answer of answers) {
    let calls = 0;
    refused(await reissue(store, {sign: () => {calls++; return answer();}}), 'journal/signing_failed');
    assert.equal(calls, 1);
  }
});

test('an answered attempt refuses reissue before signing and refuses another send', async t => {
  const store = memory(), entry = await recorded(store), sign = signer(await ed25519(t));
  const message = await reissued(store, {sign});
  assert.equal(value(await send(store, entry, message)), 1);
  refused(await classify(store, entry, 0, 'answered'), 'journal/invalid_outcome');
  refused(await classify(store, entry, 65, 'answered'), 'journal/invalid_outcome');
  refused(await classify(store, entry, 1, 'done'), 'journal/invalid_outcome');
  assert.equal(value(await classify(store, entry, 2, 'answered')), 'not_found');
  assert.equal(value(await classify(store, entry, 1, 'answered')), 'classified');
  assert.equal(value(await classify(store, entry, 1, 'refused')), 'already_classified');
  let calls = 0;
  refused(await reissue(store, {sign: (rebuilt: api.Message) => {calls++; return sign(rebuilt);}}), 'journal/already_answered');
  assert.equal(calls, 0);
  refused(await send(store, entry, message), 'journal/already_answered');
});

test('the sixty-fifth attempt is refused and earlier outcomes stay', async t => {
  const store = memory(), entry = await recorded(store), message = await reissued(store, {sign: signer(await ed25519(t))});
  for (let number = 1; number <= 64; number++) assert.equal(value(await send(store, entry, message)), number);
  assert.equal(value(await classify(store, entry, 1, 'unknown')), 'classified');
  refused(await send(store, entry, message), 'journal/store_full');
  const {attempts} = await loaded(store);
  assert.deepEqual([attempts.length, attempts[0]?.outcome, attempts[63]?.number, attempts[63]?.outcome], [64, 'unknown', 64, null]);
});

test('two concurrent sends get the numbers 1 and 2', async t => {
  const store = memory(), entry = await recorded(store), message = await reissued(store, {sign: signer(await ed25519(t))});
  assert.deepEqual((await Promise.all([send(store, entry, message), send(store, entry, message)])).map(result => value(result)).sort(), [1, 2]);
});

test('a signer pin checks the key ID and the public key until an explicit rotation', async t => {
  const owner = await ed25519(t), alternate = await ed25519(t), store = memory();
  const pin = {keyid: 'key-1', thumbprint: value(await owner.key.thumbprint())};
  const entry = await recorded(store, 'parcel', {signer: pin});
  assert.deepEqual(entry.signer, pin);
  const signerKey = {algorithm: 'ed25519', key: owner.key}, sign = signer(owner);
  await reissued(store, {sign, signerKey});
  refused(await reissue(store, {sign}), 'journal/invalid_options');
  refused(await reissue(store, {sign: signer(alternate), signerKey}), 'journal/signer_mismatch');
  refused(await reissue(store, {sign: signer(owner, {spec: {keyid: 'key-2'}}), signerKey}), 'journal/signer_mismatch');
  const alternateKey = {algorithm: 'ed25519', key: alternate.key};
  refused(await reissue(store, {sign: signer(alternate), signerKey: alternateKey}), 'journal/signer_mismatch');
  const rotation = {keyid: 'key-1', thumbprint: value(await alternate.key.thumbprint())};
  await reissued(store, {sign: signer(alternate), signerKey: alternateKey, rotation});
  // A rotation replaces every pinned member with a different pin.
  for (const wrong of [pin, {keyid: 'key-2'}, {thumbprint: rotation.thumbprint}, {}, null, {keyid: 1}])
    refused(await reissue(store, {sign: signer(alternate), signerKey: alternateKey, rotation: wrong}), 'journal/invalid_options');
  assert.deepEqual(copied(await loaded(store)), copied(entry));
  const open = memory();
  await recorded(open);
  refused(await reissue(open, {sign, rotation}), 'journal/invalid_options');
});

test('a stale entry cannot write after a sweep or forget and a replacement', async t => {
  const store = memory(), sign = signer(await ed25519(t));
  const removals: readonly (() => Promise<api.Result<unknown>>)[] = [
    () => Journal.sweep(store, options.retainUntil, context()),
    () => Journal.forget(store, 'shipments', key, context()),
  ];
  for (const [index, remove] of removals.entries()) {
    const first = await recorded(store), original = await reissued(store, {sign});
    assert.equal(value(await send(store, first, original)), 1);
    assert.equal(value(await Journal.sweep(store, options.retainUntil - 1, context())), 0);
    assert.equal(value(await remove()), index === 0 ? 1 : 'forgotten');
    assert.equal(value(await Journal.load(store, 'shipments', key, context())), 'not_found');
    assert.equal(value(await reissue(store, {sign})), 'not_found');
    const replacement = await recorded(store, 'replacement');
    assert.equal(value(await send(store, first, original)), 'not_found');
    assert.deepEqual(copied(await loaded(store)), copied(replacement));
    assert.equal(value(await send(store, replacement, await reissued(store, {sign}))), 1);
    assert.equal(value(await classify(store, first, 1, 'answered')), 'not_found');
    assert.deepEqual((await loaded(store)).attempts.map(attempt => attempt.outcome), [null]);
    assert.equal(value(await Journal.forget(store, 'shipments', key, context())), 'forgotten');
    assert.equal(value(await Journal.forget(store, 'shipments', key, context())), 'forgotten');
  }
});

const sendDigest = '9D724ED972795053B98A68D8D68DEDD154498A3DC1022DD0571F530A55F18084';
test('entry and send digests equal an independent HMAC and framing vector', async t => {
  const store = memory(), entry = await recorded(store);
  assert.equal(hex(entry.digest), '18DE4C82B916F464A7F6E51F5BF56E546F746910D681771971727E7DD16B5123');
  // The HMAC and the length-prefixed SHA-256 were derived with Python's hmac and hashlib.
  const handle = value(await api.Custody.local('hmac-sha256', {hmac: bytes('x'.repeat(32))}));
  t.after(() => handle.release());
  const signatureInput = `${components};created=1760000000;expires=1760000060;nonce="external-vector";keyid="key-1"`;
  const credential: Fields = [['Authorization', 'Bearer example']];
  for (const attached of [[], credential]) {
    const message = await request('parcel', [...plain, ...attached, ['idempotency-key', key]]);
    const result = value(await api.sign(message, {label: 'sig', algorithm: 'hmac-sha256', signatureInput}, handle));
    assert.equal(Buffer.from(result.fields.at(-1)!.value).toString('latin1'), 'sig=:yqLHvt4eg6oTICVwyg54jK5HB7tUIHJAczZ62M/BK+Q=:');
    value(await send(store, entry, result));
  }
  assert.deepEqual((await loaded(store)).attempts.map(({number, digest, sentAt, outcome}) => [number, hex(digest), sentAt, outcome]),
    [[1, sendDigest, now, null], [2, sendDigest, now, null]]);
});

const contentBytes = '00000004504F53540000001F68747470733A2F2F6170692E6578616D706C652E746573742F6F726465727300000001310000000C636F6E74656E742D747970650000000A746578742F706C61696E0000000670617263656C';
const pinBytes = '00000038000000056B65792D310000002B6B50724B5F716D7856576159564139777742463649756F3376567A7A37547848435477584279677253346B';
const attemptBytes = '00000001310000000131000000209D724ED972795053B98A68D8D68DEDD154498A3DC1022DD0571F530A55F180840000000A3137363030303030303000000007756E6B6E6F776E';
test('stored contents and attempts have fixed bytes and refuse broken framing', async () => {
  const entry = await entryOf();
  assert.equal(hex(encodeContents(entry)), contentBytes);
  const pin = {keyid: 'key-1', thumbprint: 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k'}, pinned = await entryOf('parcel', {signer: pin});
  assert.equal(hex(pinned.digest), 'DA62DD5F75150A2A1C1DEB52FFDF92EFFC2009957FFFBC6C2E93228B029CE2C6');
  assert.equal(hex(encodeContents(pinned)), contentBytes + pinBytes);
  assert.deepEqual(decodeContents(unhex(contentBytes + pinBytes))?.signer, pin);
  const attempts = decodeAttempts(unhex(attemptBytes));
  assert.ok(attempts);
  assert.deepEqual(attempts.map(({number, digest, sentAt, outcome}) => [number, hex(digest), sentAt, outcome]), [[1, sendDigest, now, 'unknown']]);
  assert.equal(hex(encodeAttempts(attempts)), attemptBytes);
  assert.deepEqual(decodeAttempts(unhex('0000000130')), []);
  for (const broken of ['', '0000000131', attemptBytes + '00', attemptBytes.slice(0, -2), attemptBytes.replace('0000000131000000013100', '0000000131000000013200'), '00000002363500'])
    assert.equal(decodeAttempts(unhex(broken)), undefined, broken);
  for (const broken of ['', contentBytes + '00', contentBytes.slice(0, -2), contentBytes + pinBytes + '00', contentBytes + '00000008' + '00'.repeat(8)])
    assert.equal(decodeContents(unhex(broken)), undefined, broken);
});

test('entry refuses options, messages and disagreeing fields in order', async () => {
  const message = await request('parcel', plain), response = value(await api.Message.response(200, [], ''));
  const many = Array.from({length: 65}, (_, index) => `x-${index}`);
  for (const changes of [
    {namespace: ''}, {namespace: 'n'.repeat(257)}, {namespace: 7}, {operationKey: ''}, {operationKey: new Uint8Array(257)}, {retainUntil: now}, {retainUntil: 253_402_300_800},
    {now: -1}, {now: 1.5}, {credentialFields: 'x'}, {credentialFields: ['X-Token']}, {credentialFields: ['signature']}, {credentialFields: many}, {unknown: 1},
    {signer: {}}, {signer: {keyid: ''}}, {signer: {keyid: 'k'.repeat(1025)}}, {signer: {thumbprint: 'short'}}, {signer: {thumbprint: 'A'.repeat(42) + 'B'}}, {signer: {keyid: 'k', extra: 1}},
  ]) refused(await Journal.entry(response, {...options, ...changes}), 'journal/invalid_options', JSON.stringify(Object.keys(changes)));
  refused(await Journal.entry(message, {...options, get now() {return now;}}), 'journal/invalid_options');
  const altered = (changes: Choices) => value(api.Message.create({...message, ...changes}));
  for (const [name, given] of [
    ['response', response], ['unbranded', {...message}], ['scheme', altered({scheme: 'ftp'})], ['origin unknown', altered({scheme: null, authority: null})],
    ['absolute form', altered({targetForm: 'absolute', rawTarget: target})], ['trailers', altered({trailers: [{name: 'x-end', value: '1', section: 'trailers'}]})],
    ['no body', altered({body: {state: 'unavailable'}})], ['large body', altered({body: {state: 'retained', bytes: new Uint8Array(1_048_577), maxBytes: 1_048_577}})],
  ] as const) refused(await Journal.entry(given, options), 'journal/invalid_message', name);
  value(await Journal.entry(altered({trailers: []}), options));
  const refusedFields = async (reason: string, fields: Fields, changes: Choices = {}) =>
    refused(await Journal.entry(await request('parcel', fields, null), {...options, ...changes}), `journal/${reason}`, reason);
  for (const name of ['Authorization', 'cookie', 'Proxy-Authorization']) await refusedFields('credential_field', [[name, 'x'], ['content-length', '1']]);
  await refusedFields('credential_field', [['X-Token', 'x']], {credentialFields: ['x-token']});
  await refusedFields('limit', Array.from({length: 257}, () => ['x', ''] as const));
  value(await Journal.entry(await request('parcel', Array.from({length: 256}, () => ['x', ''] as const), null), options));
  const method = async (name: string) => Journal.entry(value(await api.Message.request(name, target, [], '')), options);
  value(await method('M'.repeat(64)));
  refused(await method('M'.repeat(65)), 'journal/limit');
  for (const length of ['7', '06', '6, 6']) await refusedFields('invalid_entry', [['content-length', length]]);
  await refusedFields('invalid_entry', [['content-length', '6'], ['content-length', '6']]);
  const zeros = 'sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:';
  await refusedFields('digest_conflict', [['content-digest', zeros], ['idempotency-key', 'other']]);
  await refusedFields('digest_conflict', [['content-digest', zeros], ['content-digest', zeros]]);
  await refusedFields('operation_key_mismatch', [['idempotency-key', 'other']]);
  await refusedFields('operation_key_mismatch', [['idempotency-key', key], ['idempotency-key', key]]);
  const agreed = await request('parcel', [['content-length', '6'], ['Idempotency-Key', key]]);
  assert.deepEqual(value(await Journal.entry(agreed, options)).fields.map(([name]) => name), ['content-length', 'Idempotency-Key', 'content-digest']);
});

test('an entry drops signatures, owns its input and has a body of at most 1 MiB', async t => {
  const message = await signed(await request('parcel'), await ed25519(t)), namespace = bytes('shipments');
  const entry = value(await Journal.entry(message, {...options, operationKey: '"create-1"', namespace}));
  assert.deepEqual(entry.fields.map(([name]) => name), ['idempotency-key', 'content-digest']);
  namespace.fill(0);
  for (const copy of [entry.namespace, entry.operationKey, entry.digest, entry.body]) copy.fill(0);
  assert.deepEqual([entry.namespace, entry.operationKey, entry.body], [bytes('shipments'), bytes('"create-1"'), bytes('parcel')]);
  assert.equal(api.isJournalEntry(entry), true);
  assert.equal(api.isJournalEntry(copied(entry)), false);
  const store = memory(), large = await entryOf(new Uint8Array(1_048_576));
  assert.equal(value(await Journal.record(store, large, context())), 'recorded');
  assert.equal((await loaded(store)).body.length, 1_048_576);
});

/** Append fields named `x` until all names and values have `size` bytes. */
function padded(message: api.Message, size: number): api.Message {
  const fields: unknown[] = [...message.fields];
  let rest = size - message.fields.reduce((sum, field) => sum + field.name.length + field.value.length, 0);
  while (rest > 0) {
    const length = Math.min(rest, 65_537);
    fields.push({name: 'x', value: 'a'.repeat(length - 1), section: 'headers'});
    rest -= length;
  }
  return value(api.Message.create({...message, fields}));
}
test('an entry leaves room for the largest signature', async t => {
  const original = await request('first'), owner = await ed25519(t), store = memory(1);
  // One largest field value, a label, its punctuation and 1,024 signature bytes in base64, with both field names.
  const space = 65_536 + 256 + 3 + 1368 + 'Signature-InputSignature'.length, choices = {...options, operationKey: '"create-1"'};
  const atLimit = padded(original, 1_048_576 - space);
  const entry = value(await Journal.entry(atLimit, choices));
  for (const size of [1_048_576 - space + 1, 1_048_576]) refused(await Journal.entry(padded(original, size), choices), 'journal/limit');
  value(await Journal.record(store, entry, context()));
  const sign = async (rebuilt: api.Message) => api.ok(await signed(rebuilt, owner));
  const message = value(await Journal.reissue(store, 'shipments', '"create-1"', {sign}, context()));
  assert.ok(message !== 'not_found');
  assert.deepEqual(fieldsOf(message).slice(0, atLimit.fields.length), fieldsOf(atLimit));
  const attach = [['Authorization', 'Bearer example']];
  refused(await Journal.reissue(store, 'shipments', '"create-1"', {sign, attach}, context()), 'journal/limit');
});

test('load recomputes the intent and does not cover the retention end or attempts', async t => {
  const store = memory(), owner = await ed25519(t), entry = await recorded(store, 'parcel', {signer: {keyid: 'key-1'}});
  await send(store, entry, await reissued(store, {sign: signer(owner)}));
  const current = await loaded(store), attempt = current.attempts[0];
  assert.ok(attempt);
  assert.deepEqual(copied(await loaded(loading(copied(current)))), copied(current));
  const member = {number: 1, digest: attempt.digest, sentAt: now + 1, outcome: 'refused'};
  const changed = await loaded(loading(copied(current, {retainUntil: now + 500, attempts: [member]})));
  assert.equal(changed.retainUntil, now + 500);
  assert.deepEqual(changed.attempts.map(({sentAt, outcome}) => [sentAt, outcome]), [[now + 1, 'refused']]);

  const sparse: unknown[] = [];
  sparse.length = 1;
  const corrupt: readonly unknown[] = [
    'corrupt', null, {}, copied(current, {extra: 1}), copied(current, {method: 'PUT'}), copied(current, {target: target + '/8'}), copied(current, {target: 'ftp://api.example.test/orders'}),
    copied(current, {body: bytes('other')}), copied(current, {fields: []}), copied(current, {fields: sparse}), copied(current, {fields: [['content-type']]}),
    copied(current, {fields: [...plain, ['authorization', 'x']]}), copied(current, {fields: [...plain, ['signature', 'x']]}), copied(current, {signer: null}), copied(current, {signer: {keyid: 'key-2'}}),
    copied(current, {digest: new Uint8Array(32)}), copied(current, {digest: new Uint8Array(31)}), copied(current, {namespace: bytes('other')}), copied(current, {operationKey: bytes('other')}),
    copied(current, {retainUntil: -1}), copied(current, {attempts: sparse}), copied(current, {attempts: [{...member, number: 2}]}), copied(current, {attempts: [{...member, outcome: 'done'}]}),
    copied(current, {attempts: [{...member, digest: new Uint8Array(31)}]}), copied(current, {attempts: null}),
  ];
  for (const [index, answer] of corrupt.entries()) {
    refused(await Journal.load(loading(answer), 'shipments', key, context()), 'journal/journal_corrupt', `load ${index}`);
    let calls = 0;
    refused(await reissue(loading(answer), {sign: () => {calls++;}}), 'journal/journal_corrupt', `reissue ${index}`);
    assert.equal(calls, 0);
  }
});

test('sent accepts reordered fields and refuses a different or unsigned request', async t => {
  const store = memory(), fields: Fields = [...plain, ['x-repeat', 'a'], ['x-repeat', 'a']], owner = await ed25519(t);
  const entry = await entryOf('parcel', {}, fields);
  value(await Journal.record(store, entry, context()));
  const message = await reissued(store, {sign: signer(owner)});
  const altered = (changes: Choices) => value(api.Message.create({...message, ...changes}));
  const transported = altered({fields: [...message.fields].reverse().map(field => ({name: field.name.toUpperCase(), value: field.value, section: 'headers'}))});
  assert.equal(value(await send(store, entry, transported)), 1);
  const without = (name: string) => {
    const at = message.fields.findIndex(field => field.name === name);
    return altered({fields: message.fields.filter((_, index) => index !== at)});
  };
  for (const [name, given] of [
    ['unbranded', {...message}], ['missing repeat', without('x-repeat')], ['one dictionary', without('Signature')], ['other method', altered({method: 'PUT'})],
    ['other target', altered({rawTarget: '/other'})], ['other body', altered({body: {state: 'retained', bytes: 'other'}})], ['unsigned', await request('parcel', fields, null)],
  ] as const) refused(await send(store, entry, given), 'journal/invalid_message', name);
  for (const changes of [{now: -1}, {credentialFields: ['signature']}, {extra: 1}]) refused(await send(store, {}, {}, changes), 'journal/invalid_options');
  refused(await send(store, copied(entry), {}), 'journal/invalid_entry');
  refused(await send({}, entry, message), 'journal/invalid_store');
  assert.equal((await loaded(store)).attempts.length, 1);
});

test('reissue validates every option before it loads', async t => {
  const sign = signer(await ed25519(t)), publicKey = (await ed25519(t)).key;
  let loads = 0;
  const store = {...loading('corrupt'), load: () => {loads++; return {ok: true, value: 'not_found'};}};
  const many = Array.from({length: 65}, () => ['authorization', 'x']);
  for (const choices of [
    null, {}, {sign: 1}, {sign, extra: 1}, {sign, attach: null}, {sign, attach: many}, {sign, attach: [['x-token', 'x']]}, {sign, attach: [['authorization', 'a\nb']]},
    {sign, attach: [['authorization']]}, {sign, credentialFields: ['signature-input']}, {sign, signerKey: {}}, {sign, signerKey: {algorithm: 'none', key: publicKey}},
    {sign, signerKey: {algorithm: 'ed25519', key: {}}}, {sign, rotation: {}}, {sign, fieldSchemas: null}, {get sign() {return sign;}},
  ]) refused(await Journal.reissue(store, 'shipments', key, choices, context()), 'journal/invalid_options');
  refused(await Journal.reissue(store, '', key, {sign}, context()), 'journal/invalid_options');
  refused(await Journal.reissue(store, 'shipments', key, {sign}, {} as api.Context), 'journal/invalid_options');
  assert.equal(loads, 0);
  assert.equal(value(await reissue(store, {sign, credentialFields: ['x-token'], attach: [['X-Token', 'x']]})), 'not_found');
  assert.equal(loads, 1);
});

test('stores are bounded ports and a late or undeclared answer is never a success', async t => {
  const store = memory(1), entry = await recorded(store), message = await reissued(store, {sign: signer(await ed25519(t))});
  const second = value(await Journal.entry(await request('parcel', plain, null), {...options, operationKey: 'order-8'}));
  refused(await Journal.record(store, second, context()), 'journal/store_full');
  for (const choices of [undefined, {}, {maxEntries: 0}, {maxEntries: 1.5}, {maxEntries: 10_000_001}, {maxEntries: 1, extra: 1}])
    refused(api.createJournalMemoryStore(choices), 'journal/invalid_options');
  for (const entries of [{}, copied(entry), await loaded(store).then(async current => {value(await send(store, current, message)); return loaded(store);})])
    refused(await Journal.record(store, entries, context()), 'journal/invalid_entry');
  const call = {
    record: (port: unknown, limit = 10_000) => Journal.record(port, entry, context(limit)),
    load: (port: unknown, limit = 10_000) => Journal.load(port, 'shipments', key, context(limit)),
    sent: (port: unknown, limit = 10_000) => Journal.sent(port, entry, message, {now}, context(limit)),
    outcome: (port: unknown, limit = 10_000) => Journal.outcome(port, entry, 1, 'unknown', context(limit)),
    sweep: (port: unknown, limit = 10_000) => Journal.sweep(port, now, context(limit)),
    forget: (port: unknown, limit = 10_000) => Journal.forget(port, 'shipments', key, context(limit)),
  };
  for (const [name, operation] of Object.entries(call)) {
    const answering = (answer: () => unknown) => ({...store, [name]: answer});
    for (const answer of [() => {throw new Error('canary');}, () => Promise.reject(new Error('canary')), () => 'recorded', () => ({ok: false, error: 'canary'}), () => ({ok: false, error: 'already_recorded'})])
      refused(await operation(answering(answer)), 'journal/store_failed', name);
    if (name !== 'load') refused(await operation(answering(() => ({ok: true, value: 'canary'}))), 'journal/store_failed', name);
    for (const [error, reason] of [['unavailable', 'store_unavailable'], ['indeterminate', 'store_indeterminate'], ['timeout', 'store_timeout'], ['full', 'store_full'], ['failure', 'store_failed']])
      refused(await operation(answering(() => ({ok: false, error}))), `journal/${reason}`, name);
    refused(await operation(answering(() => new Promise(() => {})), 30), 'journal/store_timeout', name);
    for (const port of [null, {}, {...store, [name]: 1}, {...store, extra: 1}, Object.create(store)]) refused(await operation(port), 'journal/invalid_store', name);
  }
  const {forget, ...permanent} = store;
  assert.equal(typeof forget, 'function');
  refused(await Journal.forget(permanent, 'shipments', key, context()), 'journal/invalid_store');
  assert.equal((await loaded(permanent)).attempts.length, 1);
  for (const number of [0, 65, 1.5]) refused(await Journal.sent({...store, sent: () => ({ok: true, value: number})}, entry, message, {now}, context()), 'journal/store_failed');
  // The write happened, but its answer came after the deadline.
  let deliver = () => {};
  const late = new Promise<void>(resolve => {deliver = resolve;});
  const slow = {...store, sent: async (...given: Parameters<api.JournalStore['sent']>) => {
    const answer = await store.sent(...given);
    await late;
    return answer;
  }};
  refused(await Journal.sent(slow, entry, message, {now}, context(50)), 'journal/store_timeout');
  deliver();
  assert.equal((await loaded(store)).attempts.length, 2);
});

test('JSON and inspection of entries and attempts show no request data', async t => {
  const store = memory(), secret = 'canary-7', owner = await ed25519(t);
  const fields: Fields = [['x-note', secret]];
  const entry = value(await Journal.entry(await request(secret, fields, null), {...options, namespace: secret, signer: {keyid: 'key-1'}}));
  value(await Journal.record(store, entry, context()));
  const message = value(await Journal.reissue(store, secret, key, {sign: signer(owner)}, context()));
  value(await send(store, entry, message));
  const current = value(await Journal.load(store, secret, key, context()));
  assert.ok(current !== 'not_found');
  assert.deepEqual(current.body, bytes(secret));
  assert.deepEqual(JSON.parse(JSON.stringify(current)), {retainUntil: options.retainUntil});
  assert.deepEqual(JSON.parse(JSON.stringify(current.attempts)), [{number: 1, sentAt: now, outcome: null}]);
  const attempt = current.attempts[0];
  assert.ok(attempt);
  for (const shown of [entry, current, current.attempts]) for (const text of [JSON.stringify(shown), inspect(shown, {depth: 9})])
    for (const hidden of [secret, hex(bytes(secret)), hex(current.digest), hex(attempt.digest), key, 'key-1', 'Uint8Array']) assert.equal(text.toUpperCase().includes(hidden.toUpperCase()), false, text);
});
