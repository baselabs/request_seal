import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {context, custodian, generated, refused, text, value, type Cleanup} from './support/custody.ts';
import {jweMembers} from './support/jose-policy.ts';
import {b64, flipped, segment, unb64} from './support/jose-tokens.ts';

// A key service behind the custodian interface, and what a caller can learn from it. Each custodian uses a real key.
const {JWE, createKeyHandle} = api;
const failed = 'jose/crypto.decryption_failed', signer = 'jose/crypto.signer_failed', broken = 'custody/custodian_failure', resolver = 'jose/key.key_resolver_failed';
const payload = text('sealed'), KW = {jwe: 'A256KW'} as const;
const random = (size: number): Uint8Array<ArrayBuffer> => crypto.getRandomValues(new Uint8Array(size));
const pause = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms));
const pairs = (alg: string, enc = 'A256GCM') => [['alg', alg], ['enc', enc]];
const policy = (alg: string, answer: (request: Readonly<{algorithm: string}>) => unknown, changes: object = {}) => ({
  algorithms: [alg], encryption: ['A128GCM', 'A256GCM'], max_plaintext: 1024, timeout: 5000, ...jweMembers(), key_resolver: answer, ...changes,
});
const opening = (token: string, alg: string, key: unknown) => JWE.decrypt(token, policy(alg, () => api.ok({algorithm: alg, key})));
const forgedTag = (token: string) => segment(token, 4, b64(flipped(unb64(token.split('.')[4]!))));
type Service = Required<Pick<api.KeyManagementCustodian, 'wrap' | 'unwrap'>>;
/** The methods that every custodian of a JWE key needs. */
const common = (owner: api.KeyHandle): api.KeyManagementCustodian => ({publicKey: c => owner.publicKey(c), identity: c => owner.identity(c), release: async () => api.ok(true as const)});
const through = (owner: api.KeyHandle, methods: Partial<Service>, capabilities: api.KeyHandle['capabilities']): api.KeyHandle =>
  value(createKeyHandle(KW, {...common(owner), ...methods}, capabilities));
/** Whether the capability still decrypts. A released one has no key. */
const live = async (key: api.UnwrappedKey): Promise<string> => {
  const result = await key.decrypt(new Uint8Array(16), {iv: new Uint8Array(12)}, context());
  return result.ok ? 'decrypted' : result.error.reason;
};

test('a custodian needs only the methods of the capabilities that it grants', async t => {
  const owner = await generated(t, KW), wrap: Service['wrap'] = (...args) => owner.wrap(...args), unwrap: Service['unwrap'] = (...args) => owner.unwrap(...args);
  const wraps = through(owner, {wrap}, ['wrap']), unwraps = through(owner, {unwrap}, ['unwrap']), token = value(await JWE.encrypt(pairs('A256KW'), payload, wraps));
  assert.deepEqual(value(await opening(token, 'A256KW', unwraps)).plaintext, payload);
  assert.deepEqual(value(createKeyHandle(KW, {...common(owner), wrap, unwrap})).capabilities, ['wrap', 'unwrap']);
  for (const [methods, capabilities] of [[{wrap}, ['unwrap']], [{unwrap}, ['wrap']], [{wrap}, undefined], [{unwrap}, undefined], [{wrap, unwrap}, []], [{wrap, unwrap}, ['wrap', 'wrap']], [{wrap, unwrap}, ['sign']]] as const)
    refused(createKeyHandle(KW, {...common(owner), ...methods}, capabilities), 'custody/invalid_handle', JSON.stringify(capabilities));
  refused(createKeyHandle(KW, {...common(owner), wrap: 'text', unwrap} as unknown as api.Custodian), 'custody/invalid_handle');
  refused(createKeyHandle({jwe: 'ECDH-ES'}, {...common(owner), wrap, unwrap}, ['wrap']), 'custody/invalid_handle');
  refused(createKeyHandle(KW, {...common(owner), wrap, unwrap}, undefined, {issuedFor: 'release'}), 'custody/invalid_handle');
  // A signing custodian keeps its required methods.
  const signing = await generated(t, 'ed25519'), {sign: _sign, ...incomplete} = custodian(() => signing, 'none');
  refused(createKeyHandle('ed25519', incomplete as api.Custodian), 'custody/invalid_handle');
});

test('a wrap answer has exactly its wrapped bytes and empty params', async t => {
  const owner = await generated(t, KW), cek = random(32), right = value(await owner.wrap(KW, cek, context())), bytes = right.encrypted_key;
  const answering = (answer: unknown) => through(owner, {wrap: (async () => answer) as unknown as Service['wrap']}, ['wrap']);
  assert.deepEqual(value(await answering(api.ok({encrypted_key: bytes, params: {}})).wrap(KW, cek, context())).encrypted_key, bytes);
  for (const answer of [
    undefined, null, {ok: true}, api.ok(bytes), api.ok({encrypted_key: bytes}), api.ok({params: {}}), api.ok({encrypted_key: bytes, params: {}, extra: 1}), api.ok({encrypted_key: bytes, params: {iv: bytes}}),
    api.ok({encrypted_key: bytes, params: null}), api.ok({encrypted_key: 'text', params: {}}), ...[0, 16, 23, 25, 32, 39, 41, 48].map(size => api.ok({encrypted_key: random(size), params: {}})),
  ]) {
    refused(await answering(answer).wrap(KW, cek, context()), broken);
    refused(await JWE.encrypt(pairs('A256KW'), payload, answering(answer)), signer);
  }
  const throwing = through(owner, {wrap: () => {throw new Error('private marker');}}, ['wrap']);
  refused(await throwing.wrap(KW, cek, context()), broken);
  refused(await JWE.encrypt(pairs('A256KW'), payload, throwing), signer);
  // Custody accepts both widths of a wrapped key. The message accepts only the width of its content key.
  const other = answering(api.ok({encrypted_key: bytes, params: {}}));
  assert.equal(value(await other.wrap(KW, random(16), context())).encrypted_key.length, 40);
  refused(await JWE.encrypt(pairs('A256KW', 'A128GCM'), payload, other), failed);
});

test('neither side of a wrap shares an array with the other', async t => {
  const owner = await generated(t, KW);
  let kept: Uint8Array<ArrayBuffer> | undefined, answered: Uint8Array<ArrayBuffer> | undefined;
  const handle = through(owner, {wrap: async (algorithm, contentKey, c) => {
    kept = contentKey;
    const result = value(await owner.wrap(algorithm, contentKey, c));
    contentKey.fill(255);
    answered = new Uint8Array(result.encrypted_key);
    setTimeout(() => answered?.fill(0), 0);
    return api.ok({encrypted_key: answered, params: {}});
  }}, ['wrap']);
  const cek = random(32), copy = new Uint8Array(cek), wrapped = value(await handle.wrap(KW, cek, context()));
  await pause(20);
  assert.deepEqual(cek, copy, 'the custodian changed only its copy');
  assert.deepEqual([...new Set(kept)], [0], 'the copy is overwritten after the call');
  assert.deepEqual([...new Set(answered)], [0]);
  value(await owner.unwrap(KW, wrapped.encrypted_key, context()));
  assert.deepEqual(value(await opening(value(await JWE.encrypt(pairs('A256KW'), payload, handle)), 'A256KW', owner)).plaintext, payload);
});

test('a late wrap ends the encryption at its deadline', async t => {
  const owner = await generated(t, KW), handle = through(owner, {wrap: async (algorithm, contentKey, c) => {await pause(400); return owner.wrap(algorithm, contentKey, c);}}, ['wrap']);
  refused(await JWE.encrypt(pairs('A256KW'), payload, handle, {timeout: 100}), 'jose/crypto.deadline_exceeded');
  refused(await handle.wrap(KW, random(32), context(100)), 'custody/deadline_exceeded');
  await pause(450);
});

test('a key service receives the agreement values and can answer raw bytes', async t => {
  const algorithm = {jwe: 'ECDH-ES+A128KW'} as const, owner = await generated(t, algorithm, {curve: 'X25519'}), requests: api.UnwrapRequest[] = [];
  const service = value(createKeyHandle(algorithm, {...common(owner), unwrap: (selected, ek, c, request) => {requests.push(request); return owner.unwrap(selected, ek, c, request);}}));
  const front = value(createKeyHandle(algorithm, service)), key = value(await service.publicKey());
  const token = value(await JWE.encrypt([...pairs('ECDH-ES+A128KW'), ['apu', b64('Alice')]], payload, key));
  for (const handle of [service, front]) assert.deepEqual(value(await opening(token, 'ECDH-ES+A128KW', handle)).plaintext, payload);
  for (const {length, params} of requests) {
    assert.ok(params && 'epk' in params && Object.isFrozen(params));
    assert.deepEqual(Object.keys(params).sort(), ['algorithm_id', 'apu', 'apv', 'epk', 'key_bits']);
    assert.deepEqual([length, params.key_bits, params.algorithm_id, params.apu, params.apv.length], [256, 128, 'ECDH-ES+A128KW', text('Alice'), 0]);
  }
  assert.equal(requests.length, 2);
  // Algorithms without header values state none.
  const plain: api.UnwrapRequest[] = [], kw = await generated(t, KW), cek = random(16), {encrypted_key} = value(await kw.wrap(KW, cek, context()));
  const raw = value(createKeyHandle(KW, through(kw, {unwrap: async (_algorithm, _ek, _c, request) => {plain.push(request); return api.ok(cek);}}, ['unwrap']), ['unwrap']));
  const opened = value(await raw.unwrap(KW, encrypted_key, context(), {length: 128}));
  assert.deepEqual(plain, [{length: 128}]);
  assert.deepEqual([opened.length, api.isUnwrappedKey(opened), await live(opened)], [128, true, 'decryption_failed']);
  refused(await raw.unwrap(KW, encrypted_key, context(), {length: 256}), 'custody/decryption_failed', 'the custodian answered another width');
  assert.ok(cek.some(byte => byte !== 0), 'the custodian keeps its own array');
});

test('an unwrap answer of another kind is a custodian failure', async t => {
  const owner = await generated(t, KW), {encrypted_key} = value(await owner.wrap(KW, random(32), context()));
  for (const answer of [undefined, null, {ok: true}, api.ok(null), api.ok('text'), api.ok({length: 256}), api.ok(new ArrayBuffer(32)), api.ok({decrypt: () => api.ok(payload), length: 256, release: () => api.ok(true)})])
    refused(await through(owner, {unwrap: (async () => answer) as unknown as Service['unwrap']}, ['unwrap']).unwrap(KW, encrypted_key, context()), broken);
  refused(await through(owner, {unwrap: () => {throw new Error('private marker');}}, ['unwrap']).unwrap(KW, encrypted_key, context()), broken);
});

test('a key that is released during an unwrap delivers nothing', async t => {
  const owner = await generated(t, KW), token = value(await JWE.encrypt(pairs('A256KW'), payload, owner)), ek = unb64(token.split('.')[1]!), produced: api.UnwrappedKey[] = [];
  const waiting = (raw: boolean) => {
    let started!: () => void, proceed!: () => void;
    const running = new Promise<void>(done => {started = done;}), gate = new Promise<void>(done => {proceed = done;});
    const handle = through(owner, {unwrap: async (algorithm, wrapped, c, request) => {
      started();
      await gate;
      if (raw) return api.ok(random(32));
      const result = await owner.unwrap(algorithm, wrapped, c, request);
      if (result.ok) produced.push(result.value);
      return result;
    }}, ['unwrap']);
    return {handle, running, proceed};
  };
  for (const raw of [false, true]) {
    const direct = waiting(raw), pending = direct.handle.unwrap(KW, ek, context());
    await direct.running;
    value(await direct.handle.release());
    direct.proceed();
    refused(await pending, 'custody/key_not_found');
    const message = waiting(raw), result = opening(token, 'A256KW', message.handle);
    await message.running;
    value(await message.handle.release());
    message.proceed();
    refused(await result, failed);
  }
  assert.deepEqual(await Promise.all(produced.map(live)), ['key_not_found', 'key_not_found']);
});

test('a resolver answers exactly an algorithm and a handle', async t => {
  const owner = await generated(t, KW), token = value(await JWE.encrypt(pairs('A256KW'), payload, owner)), unwrap = (ek: unknown, c: api.Context) => owner.unwrap(KW, ek, c);
  const open = (answer: unknown) => JWE.decrypt(token, policy('A256KW', () => answer));
  value(await open(api.ok({algorithm: 'A256KW', key: owner})));
  const altered: unknown = {...owner, extra: true};
  for (const answer of [
    api.ok({algorithm: 'A256KW', key: owner, extra: true}), api.ok({algorithm: 'A256KW', key: altered}), api.ok({algorithm: 'A256KW', unwrap}), api.ok({algorithm: 'A256KW', key: owner, unwrap}),
    api.ok({algorithm: 'A256KW', key: unwrap}), api.ok({algorithm: 'A256KW'}), api.ok({key: owner}), api.ok(owner), api.ok(null), null, undefined,
  ]) refused(await open(answer), resolver);
  for (const member of [{key: owner}, {unwrap}, {key: null}]) refused(await open(api.ok({algorithm: 'A128KW', ...member})), 'jose/key.algorithm_mismatch', 'the algorithm is checked first');
});

test('one policy can name all ten algorithms', async t => {
  const names = ['RSA-OAEP', 'RSA-OAEP-256', 'A128KW', 'A256KW', 'A128GCMKW', 'A256GCMKW', 'dir', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'];
  const kw = await generated(t, KW), agrees = await generated(t, {jwe: 'ECDH-ES'}, {curve: 'P-256'}), all = {algorithms: names};
  const keys: Readonly<Record<string, api.KeyHandle>> = {'A256KW': kw, 'ECDH-ES': agrees};
  for (const [alg, recipient] of [['A256KW', kw], ['ECDH-ES', value(await agrees.publicKey())]] as const) {
    const token = value(await JWE.encrypt(pairs(alg), payload, recipient));
    assert.deepEqual(value(await JWE.decrypt(token, policy(alg, ({algorithm}) => api.ok({algorithm, key: keys[algorithm]}), all))).plaintext, payload);
    // Both algorithms are permitted, and the handle of the other one gives the error of a forged tag.
    const swapped = policy(alg, ({algorithm}) => api.ok({algorithm, key: algorithm === 'A256KW' ? agrees : kw}), all);
    assert.deepEqual(await JWE.decrypt(token, swapped), await opening(forgedTag(token), alg, keys[alg]));
  }
  for (const algorithms of [[...names, 'A256KW'], [...names, 'A192KW'], []]) refused(await JWE.decrypt('token', policy('A256KW', () => null, {algorithms})), 'jose/input.invalid_policy');
});

for (const jwe of ['RSA-OAEP', 'RSA-OAEP-256']) test(`an empty ${jwe} plaintext has the error of a forged tag`, {timeout: 60_000}, async t => {
  const owner = await generated(t, {jwe}, {bits: 2048, timeoutMs: 30_000}), key = value(await owner.publicKey()), hash = jwe === 'RSA-OAEP' ? 'SHA-1' : 'SHA-256';
  const recipient = await crypto.subtle.importKey('spki', value(key.spki()), {name: 'RSA-OAEP', hash}, false, ['encrypt']);
  const empty = new Uint8Array(await crypto.subtle.encrypt({name: 'RSA-OAEP'}, recipient, new Uint8Array()));
  refused(await owner.unwrap({jwe}, empty, context()), 'custody/decryption_failed');
  refused(await owner.unwrap({jwe}, new Uint8Array(), context()), 'custody/decryption_failed');
  refused(await owner.unwrap({jwe}, empty, context(), {params: {iv: random(12)}}), 'custody/invalid_data');
  refused(await owner.wrap({jwe}, random(32), context()), 'custody/unsupported_operation');
  const token = value(await JWE.encrypt(pairs(jwe), payload, key)), expected = await opening(forgedTag(token), jwe, owner);
  assert.deepEqual(value(await opening(token, jwe, owner)).plaintext, payload);
  refused(expected, failed);
  assert.deepEqual(await opening(segment(token, 1, b64(empty)), jwe, owner), expected);
});

test('no key or content-key byte appears in a handle, a result, an error or an event', async t => {
  const kek = random(32), cek = random(32), secret = random(32), events: unknown[] = [];
  const forms = [kek, cek, secret].flatMap(bytes => [Buffer.from(bytes).toString('hex'), Buffer.from(bytes).toString('base64'), b64(bytes), [...bytes].join(), [...bytes].join(', ')]);
  const marker = b64(secret);
  const shown = (item: unknown) => [JSON.stringify(item) ?? '', inspect(item, {depth: 8, showHidden: true, maxArrayLength: null, maxStringLength: null, compact: true, breakLength: Infinity})];
  const hides = (item: unknown, name: string) => {for (const view of shown(item)) for (const form of forms) assert.ok(!view.includes(form), name);};
  // The check itself sees each form of a secret that is not confined.
  for (const bytes of [kek, cek, secret]) assert.ok(shown([b64(bytes)]).some(view => forms.some(form => view.includes(form))));
  const subscription = value(api.Telemetry.attach((event: api.TelemetryEvent) => {events.push(event);}));
  try {
    const owner = value(await api.Custody.local(KW, {aes: kek}));
    t.after(() => owner.release());
    const wrapped = value(await owner.wrap(KW, cek, context())), unwrapped = value(await owner.unwrap(KW, wrapped.encrypted_key, context()));
    const throwing = through(owner, {wrap: () => {throw new Error(marker);}, unwrap: async () => {throw new Error(marker);}}, ['wrap', 'unwrap']);
    const answering = through(owner, {unwrap: async () => api.ok(cek)}, ['unwrap']), token = value(await JWE.encrypt(pairs('A256KW'), payload, owner));
    const items: Readonly<Record<string, unknown>> = {
      handle: owner, identity: value(await owner.identity()), wrapped, unwrapped, raw: value(await answering.unwrap(KW, wrapped.encrypted_key, context())), throwing,
      'wrap error': await throwing.wrap(KW, cek, context()), 'unwrap error': await throwing.unwrap(KW, wrapped.encrypted_key, context()),
      'encryption error': await JWE.encrypt(pairs('A256KW'), payload, throwing), 'decryption error': await opening(token, 'A256KW', throwing), 'wrong key': await opening(token, 'A256KW', answering),
      'bad key': await api.Custody.local({jwe: 'A128KW'}, {aes: kek}), 'bad JWK': await api.Custody.local({jwe: 'A128KW'}, {kty: 'oct', k: b64(kek)}), opened: value(await opening(token, 'A256KW', owner)),
    };
    for (const [name, item] of Object.entries(items)) hides(item, name);
    assert.ok(events.length >= 8);
    hides(events, 'telemetry');
    assert.ok(!shown(items.opened).some(view => view.includes(b64(payload)) || view.includes('sealed')), 'a result shows no plaintext');
  } finally {subscription.detach();}
});
