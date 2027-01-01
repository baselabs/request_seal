import test from 'node:test';
import assert from 'node:assert/strict';
import * as api from '../src/index.ts';
import {context, custodian, generated, refused, text, value, type Cleanup} from './support/custody.ts';
import {jweMembers} from './support/jose-policy.ts';
import {b64, flipped, segment, unb64, withHeader, type Members} from './support/jose-tokens.ts';

// Symmetric JWE keys in custody: AES key wrap, AES-GCM key wrap and direct keys (RFC 7518 Sections 4.4, 4.5 and 4.7).
const {Custody, JWE} = api;
const failed = 'jose/crypto.decryption_failed', invalid = 'custody/invalid_data', options = 'custody/invalid_options';
const ciphers = ['A128GCM', 'A256GCM'] as const, payload = text('sealed');
const random = (size: number): Uint8Array<ArrayBuffer> => crypto.getRandomValues(new Uint8Array(size));
const contentBytes = (enc: string) => enc === 'A128GCM' ? 16 : 32, bitsOf = (bytes: Uint8Array) => bytes.length === 16 ? 128 : 256;
/** The raw material that each symmetric algorithm accepts, from fresh bytes. */
const wrapping = [['A128KW', 16], ['A256KW', 32]] as const, opens = [['A128GCMKW', 16], ['A256GCMKW', 32], ['dir', 16], ['dir', 32]] as const;
const material = (alg: string, bytes: Uint8Array) => alg === 'dir' ? {cek: bytes} : {aes: bytes};

async function held(t: Cleanup, jwe: string, key: unknown, changes: object = {}): Promise<api.KeyHandle> {
  const handle = value(await Custody.local({jwe}, key, changes));
  t.after(() => handle.release());
  return handle;
}
async function seal(key: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>, iv: Uint8Array<ArrayBuffer>, additionalData = new Uint8Array()) {
  const imported = await crypto.subtle.importKey('raw', key, {name: 'AES-GCM'}, false, ['encrypt']);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData}, imported, data));
  return {ciphertext: sealed.slice(0, -16), tag: sealed.slice(-16)};
}
/** Require that the unwrapped key is exactly this content key, by opening what the content key sealed. */
async function opensAs(key: api.UnwrappedKey, cek: Uint8Array<ArrayBuffer>): Promise<void> {
  const iv = random(12), {ciphertext, tag} = await seal(cek, payload, iv);
  assert.equal(key.length, bitsOf(cek));
  assert.deepEqual(value(await key.decrypt(new Uint8Array([...ciphertext, ...tag]), {iv}, context())), payload);
  value(await key.release());
}
/** A GCMKW or direct message from Web Crypto. The library has no encryption for either. */
async function foreign(alg: string, enc: string, key: Uint8Array<ArrayBuffer>): Promise<string> {
  const cek = alg === 'dir' ? key : random(contentBytes(enc)), iv = random(12), header: Members = {alg, enc};
  let ek = new Uint8Array();
  if (alg !== 'dir') {
    const wrapIv = random(12), wrapped = await seal(key, cek, wrapIv);
    ek = wrapped.ciphertext;
    Object.assign(header, {iv: b64(wrapIv), tag: b64(wrapped.tag)});
  }
  const head = b64(JSON.stringify(header)), {ciphertext, tag} = await seal(cek, payload, iv, text(head));
  return [head, b64(ek), b64(iv), b64(ciphertext), b64(tag)].join('.');
}
const opening = (token: string, alg: string, enc: string, key: unknown, answer: () => unknown = () => api.ok({algorithm: alg, key})) => JWE.decrypt(token, {
  algorithms: [alg], encryption: [enc], max_plaintext: 1024, timeout: 5000, ...jweMembers(), key_resolver: answer,
});
const encrypting = (alg: string, enc: string, recipient: unknown) => JWE.encrypt([['alg', alg], ['enc', enc]], payload, recipient);

for (const [alg, size] of wrapping) for (const enc of ciphers) test(`${alg} wraps, unwraps and carries a ${enc} message`, async t => {
  const handle = await held(t, alg, {aes: random(size)}), cek = random(contentBytes(enc));
  assert.deepEqual(handle.capabilities, ['wrap', 'unwrap']);
  const wrapped = value(await handle.wrap({jwe: alg}, cek, context()));
  assert.deepEqual(Object.keys(wrapped), ['encrypted_key', 'params']);
  assert.deepEqual([wrapped.encrypted_key.length, {...wrapped.params}, Object.isFrozen(wrapped)], [cek.length + 8, {}, true]);
  await opensAs(value(await handle.unwrap({jwe: alg}, wrapped.encrypted_key, context(), {length: bitsOf(cek)})), cek);
  await opensAs(value(await handle.unwrap({jwe: alg}, wrapped.encrypted_key, context(), {length: bitsOf(cek), params: {}})), cek);
  const token = value(await encrypting(alg, enc, handle));
  assert.equal(unb64(token.split('.')[1]!).length, cek.length + 8);
  assert.deepEqual(value(await opening(token, alg, enc, handle)).plaintext, payload);
  value(await handle.release());
  value(await handle.release());
  refused(await handle.wrap({jwe: alg}, cek, context()), 'custody/key_not_found');
  refused(await encrypting(alg, enc, handle), 'jose/crypto.signer_failed');
});

test('a wrapped key that is changed, foreign or of another width fails in custody and in a message', async t => {
  for (const [alg, size] of wrapping) for (const enc of ciphers) {
    const kek = random(size), handle = await held(t, alg, {aes: kek}), cek = random(contentBytes(enc)), {encrypted_key: right} = value(await handle.wrap({jwe: alg}, cek, context()));
    const gone = await held(t, alg, {aes: kek}), other = await generated(t, {jwe: alg}), length = bitsOf(cek);
    await gone.release();
    const unwrap = (bytes: Uint8Array, key = handle) => key.unwrap({jwe: alg}, bytes, context(), {length});
    const widths = [0, 1, 8, 16, right.length - 8, right.length - 1, right.length + 1, right.length + 8];
    for (const bytes of [flipped(right), ...widths.map(width => width < right.length ? right.slice(0, width) : new Uint8Array([...right, ...new Uint8Array(width - right.length)]))])
      refused(await unwrap(bytes), 'custody/decryption_failed', `${alg} ${bytes.length}`);
    refused(await unwrap(right, other), 'custody/decryption_failed', 'another KEK');
    refused(await handle.unwrap({jwe: alg}, right, context(), {length: length === 128 ? 256 : 128}), 'custody/decryption_failed', 'another content key width');
    refused(await unwrap(right, gone), 'custody/key_not_found');
    refused(await handle.unwrap({jwe: alg === 'A128KW' ? 'A256KW' : 'A128KW'}, right, context(), {length}), 'custody/key_mismatch');

    const token = value(await encrypting(alg, enc, handle)), ek = unb64(token.split('.')[1]!), forged = segment(token, 4, b64(flipped(unb64(token.split('.')[4]!))));
    const expected = await opening(forged, alg, enc, handle);
    refused(expected, failed);
    for (const key of [other, gone, await generated(t, {jwe: alg === 'A128KW' ? 'A256KW' : 'A128KW'})]) assert.deepEqual(await opening(token, alg, enc, key), expected);
    assert.deepEqual(await opening(segment(token, 1, b64(flipped(ek))), alg, enc, handle), expected);
    // A whole wrapped key for the other cipher is a width that this cipher cannot have.
    let resolved = 0;
    for (const width of [0, 23, 24, 25, 32, 39, 40, 41].filter(width => width !== ek.length))
      assert.deepEqual(await opening(segment(token, 1, b64(new Uint8Array(width))), alg, enc, handle, () => {resolved++; return null;}), expected, `${alg} ${width}`);
    assert.equal(resolved, 0);
  }
});

test('each symmetric algorithm takes key bytes of its own form and width', async () => {
  for (const [alg, size] of [...wrapping, ['A128GCMKW', 16], ['A256GCMKW', 32]] as const) {
    for (const width of [0, 15, 16, 17, 24, 31, 32, 33].filter(width => width !== size)) {
      refused(await Custody.local({jwe: alg}, {aes: random(width)}), 'custody/invalid_key', `${alg} ${width}`);
      if (width) refused(await Custody.local({jwe: alg}, {kty: 'oct', k: b64(random(width))}), 'custody/invalid_key', `${alg} JWK ${width}`);
    }
    for (const wrong of [{hmac: random(32)}, {cek: random(size)}]) refused(await Custody.local({jwe: alg}, wrong), 'custody/key_mismatch');
    for (const wrong of [{aes: random(size), extra: true}, {aes: 'text'}]) refused(await Custody.local({jwe: alg}, wrong), 'custody/invalid_key');
  }
  for (const width of [0, 15, 17, 24, 31, 33]) refused(await Custody.local({jwe: 'dir'}, {cek: random(width)}), 'custody/invalid_key', `dir ${width}`);
  refused(await Custody.local({jwe: 'dir'}, {aes: random(16)}), 'custody/key_mismatch');
  refused(await Custody.local({jwe: 'ECDH-ES'}, {aes: random(16)}), 'custody/key_mismatch');
  refused(await Custody.local('hmac-sha256', {aes: random(32)}), 'custody/key_mismatch');
});

test('wrap takes exactly 16 or 32 bytes, and unwrap has bounded inputs', async t => {
  const handle = await generated(t, {jwe: 'A256KW'}), wrap = (key: unknown) => handle.wrap({jwe: 'A256KW'}, key, context());
  for (const width of [0, 1, 8, 15, 17, 24, 31, 33, 40]) refused(await wrap(random(width)), invalid, String(width));
  for (const wrong of ['0123456789abcdef', null, undefined, new ArrayBuffer(16), new Uint16Array(8), [...random(16)]]) refused(await wrap(wrong), invalid);
  refused(await handle.wrap({jwe: 'A128KW'}, random(16), context()), 'custody/key_mismatch');
  refused(await handle.wrap({jwe: 'A256KW'}, random(16), {} as api.Context), options);
  const unwrap = (key: unknown, changes: unknown = {}) => handle.unwrap({jwe: 'A256KW'}, key, context(), changes);
  for (const wrong of [null, 'text', new Uint8Array(1025)]) refused(await unwrap(wrong), invalid);
  refused(await unwrap(new Uint8Array(1024)), 'custody/decryption_failed');
  for (const wrong of [{length: 192}, {length: '256'}, {extra: true}, null]) refused(await unwrap(new Uint8Array(40), wrong), options);
  const {encrypted_key} = value(await wrap(random(32)));
  value(await unwrap(encrypted_key));
});

test('the header values of an unwrap are closed for each algorithm and checked before the custodian', async t => {
  const calls: string[] = [], iv = random(12), tag = random(16);
  const counted = (owner: api.KeyHandle) => value(api.createKeyHandle(owner.algorithm, custodian(() => owner, 'none', [], {
    unwrap: (...args) => {calls.push('unwrap'); return owner.unwrap(...args);},
  }), ['unwrap']));
  for (const [alg, size] of [...wrapping, ['dir', 32]] as const) {
    const handle = counted(await held(t, alg, material(alg, random(size))));
    for (const params of [{iv}, {iv, tag}, {alg}, null, [], 'text']) refused(await handle.unwrap({jwe: alg}, new Uint8Array(40), context(), {params}), invalid, `${alg} ${JSON.stringify(params)}`);
  }
  for (const [alg, size] of [['A128GCMKW', 16], ['A256GCMKW', 32]] as const) {
    const handle = counted(await held(t, alg, {aes: random(size)}));
    for (const params of [undefined, null, {}, {iv}, {tag}, {iv: '', tag: ''}, {iv, tag, extra: true}, {iv: random(11), tag}, {iv: random(13), tag}, {iv, tag: random(15)}, {iv, tag: random(17)}])
      refused(await handle.unwrap({jwe: alg}, new Uint8Array(32), context(), {params}), invalid, `${alg} ${JSON.stringify(params)}`);
  }
  assert.deepEqual(calls, []);
  // An empty encrypted key is a question for custody. Only a direct key has one.
  for (const [alg, size] of [...wrapping, ...opens] as const) {
    const key = random(size), handle = counted(await held(t, alg, material(alg, key))), params = alg.endsWith('GCMKW') ? {params: {iv, tag}} : {};
    const result = await handle.unwrap({jwe: alg}, new Uint8Array(), context(), {length: bitsOf(key), ...params});
    if (alg === 'dir') await opensAs(value(result), key); else refused(result, 'custody/decryption_failed', alg);
  }
  assert.equal(calls.length, 6);
  const direct = await held(t, 'dir', {cek: random(32)});
  refused(await direct.unwrap({jwe: 'dir'}, new Uint8Array(1), context()), 'custody/decryption_failed');
  refused(await direct.unwrap({jwe: 'dir'}, new Uint8Array(), context(), {length: 128}), 'custody/decryption_failed');
});

test('capabilities are a nonempty set of what the algorithm has', async t => {
  for (const [alg, size] of opens) {
    const key = material(alg, random(size));
    for (const capabilities of [['wrap'], ['unwrap', 'wrap'], [], null]) refused(await Custody.local({jwe: alg}, key, {capabilities}), options, alg);
    assert.deepEqual((await held(t, alg, key, {capabilities: ['unwrap']})).capabilities, ['unwrap']);
    refused(await (await held(t, alg, key)).wrap({jwe: alg}, random(16), context()), 'custody/unsupported_operation');
  }
  for (const capabilities of [[], ['wrap', 'wrap'], ['sign'], ['unwrap', 'sign'], ['mac'], 'wrap']) refused(await Custody.local({jwe: 'A256KW'}, {aes: random(32)}, {capabilities}), options);
  for (const capabilities of [['wrap'], ['unwrap'], ['wrap', 'unwrap']]) assert.deepEqual((await held(t, 'A256KW', {aes: random(32)}, {capabilities})).capabilities, capabilities);
});

test('a handle with one half of AES key wrap cannot do the other in a message', async t => {
  const key = {aes: random(32)}, wraps = await held(t, 'A256KW', key, {capabilities: ['wrap']}), unwraps = await held(t, 'A256KW', key, {capabilities: ['unwrap']});
  const token = value(await encrypting('A256KW', 'A256GCM', wraps));
  assert.deepEqual(value(await opening(token, 'A256KW', 'A256GCM', unwraps)).plaintext, payload);
  refused(await opening(token, 'A256KW', 'A256GCM', wraps), failed);
  refused(await encrypting('A256KW', 'A256GCM', unwraps), 'jose/crypto.signer_failed');
  refused(await wraps.unwrap({jwe: 'A256KW'}, new Uint8Array(40), context()), 'custody/unsupported_operation');
  refused(await unwraps.wrap({jwe: 'A256KW'}, random(32), context()), 'custody/unsupported_operation');
});

test('a symmetric JWK is bound to its algorithm, and its operations narrow the handle', async t => {
  for (const [alg, size] of [...wrapping, ...opens] as const) {
    const jwk = {kty: 'oct', k: b64(random(size)), alg, use: 'enc'}, both = alg.endsWith('KW') && !alg.endsWith('GCMKW');
    const load = async (changes: object, choice: object = {}) => Custody.local({jwe: alg}, {...jwk, ...changes}, choice);
    assert.deepEqual((await held(t, alg, jwk)).capabilities, both ? ['wrap', 'unwrap'] : ['unwrap']);
    for (const op of ['decrypt', 'unwrapKey']) assert.deepEqual((await held(t, alg, {...jwk, key_ops: [op]})).capabilities, ['unwrap']);
    for (const op of ['encrypt', 'wrapKey']) {
      if (!both) {refused(await load({key_ops: [op]}), 'custody/key_mismatch', `${alg} ${op}`); continue;}
      assert.deepEqual((await held(t, alg, {...jwk, key_ops: [op]})).capabilities, ['wrap']);
      refused(await load({key_ops: [op]}, {capabilities: ['unwrap']}), options, 'more than the JWK allows');
      refused(await load({key_ops: ['unwrapKey']}, {capabilities: ['wrap']}), options);
    }
    refused(await load({use: 'sig'}), 'custody/key_mismatch');
    refused(await load({alg: 'A192KW'}), 'custody/key_mismatch');
    refused(await load({use: undefined}), 'custody/invalid_key');
    refused(await load({key_ops: ['unwrapKey', 'unwrapKey']}), 'custody/invalid_key');
  }
});

test('a symmetric key states no public key, and key purposes do not apply', async t => {
  const empty = value(api.DenySet.create([]));
  for (const [alg, size] of [...wrapping, ...opens] as const) {
    const key = material(alg, random(size)), handle = await held(t, alg, key), load = (changes: object) => Custody.local({jwe: alg}, key, changes);
    assert.equal(value(await handle.identity()).kind, 'unknown');
    refused(await handle.publicKey(), 'custody/no_public_key');
    refused(await load({deny: empty}), 'custody/key_fingerprint_unknown');
    refused(await load({expectedThumbprint: b64(random(32))}), 'custody/key_fingerprint_unknown');
    for (const changes of [{equivalence: random(32)}, {issuedFor: 'release'}]) refused(await load(changes), options);
  }
  refused(await JWE.encrypt([['alg', 'A256KW'], ['enc', 'A256GCM']], payload, await generated(t, {jwe: 'A256KW'}), {deny: empty}), 'jose/input.key_fingerprint_unknown');
});

test('GCM key wrap and direct keys encrypt nothing, whatever the recipient is', async t => {
  let called = false;
  const callback = () => {called = true; throw new Error('must not run');};
  for (const [alg, size] of opens) for (const recipient of [callback, await held(t, alg, material(alg, random(size))), null])
    refused(await encrypting(alg, 'A256GCM', recipient), 'jose/input.algorithm_not_permitted', alg);
  for (const [alg] of wrapping) refused(await encrypting(alg, 'A256GCM', callback), 'jose/input.invalid_options');
  assert.equal(called, false);
  const rsa = await generated(t, {jwe: 'RSA-OAEP-256'}, {bits: 2048});
  refused(await encrypting('RSA-OAEP-256', 'A256GCM', rsa), 'jose/key.algorithm_mismatch');
  refused(await encrypting('A128KW', 'A256GCM', await generated(t, {jwe: 'A256KW'})), 'jose/key.algorithm_mismatch');
  refused(await encrypting('A256KW', 'A256GCM', value(await rsa.publicKey())), 'jose/key.algorithm_mismatch');
});

for (const [alg, size] of opens) for (const enc of ciphers) {
  if (alg === 'dir' && size !== contentBytes(enc)) continue;
  test(`a ${alg} message with ${enc} from Web Crypto opens in custody`, async t => {
    const key = random(size), handle = await held(t, alg, material(alg, key)), token = await foreign(alg, enc, key);
    assert.deepEqual(value(await opening(token, alg, enc, handle)).plaintext, payload);
    const expected = await opening(segment(token, 4, b64(flipped(unb64(token.split('.')[4]!)))), alg, enc, handle);
    refused(expected, failed);
    assert.deepEqual(await opening(token, alg, enc, await held(t, alg, material(alg, random(size)))), expected, 'another key');
    if (alg === 'dir') {
      assert.deepEqual(await opening(segment(token, 1, b64(random(1))), alg, enc, handle), expected, 'an encrypted key beside a direct key');
      assert.deepEqual(await opening(token, alg, enc, await held(t, alg, {cek: random(48 - size)})), expected, 'a direct key for the other cipher');
      return;
    }
    const ek = unb64(token.split('.')[1]!), changed = (name: string, change: (bytes: Uint8Array) => Uint8Array) =>
      withHeader(token, h => ({...h, [name]: b64(change(unb64(String(h[name]))))}));
    for (const input of [segment(token, 1, b64(flipped(ek))), changed('iv', flipped), changed('tag', flipped)]) assert.deepEqual(await opening(input, alg, enc, handle), expected);
    let resolved = 0;
    const counted = (input: string) => opening(input, alg, enc, handle, () => {resolved++; return null;});
    for (const width of [0, ek.length - 1, ek.length + 1, ek.length + 8]) assert.deepEqual(await counted(segment(token, 1, b64(new Uint8Array(width)))), expected);
    for (const [name, rule] of [['iv', 'jose/input.invalid_iv'], ['tag', 'jose/input.invalid_tag']] as const) {
      refused(await counted(changed(name, bytes => bytes.slice(1))), rule);
      refused(await counted(changed(name, bytes => new Uint8Array([...bytes, 0]))), rule);
    }
    assert.equal(resolved, 0);
  });
}

test('wrap reports one event with its outcome, and unwrap reports none', async t => {
  const handle = await generated(t, {jwe: 'A256KW'}), unwraps = value(api.createKeyHandle({jwe: 'A256KW'}, handle, ['unwrap'])), cek = random(32);
  const seen: unknown[] = [];
  const subscription = value(api.Telemetry.attach((event: api.TelemetryEvent) => {
    const {durationMs, ...facts} = event as api.TelemetryEvent & {durationMs: number};
    assert.ok(Object.isFrozen(event) && durationMs >= 0);
    seen.push(facts);
  }));
  const observed = async (work: () => Promise<unknown>) => {seen.length = 0; await work(); return [...seen];};
  const succeeded = {event: 'custodyWrap', outcome: 'ok'}, refusedWrap = {event: 'custodyWrap', outcome: 'failed'};
  try {
    const {encrypted_key} = value(await handle.wrap({jwe: 'A256KW'}, cek, context()));
    assert.deepEqual(await observed(() => handle.wrap({jwe: 'A256KW'}, cek, context())), [succeeded]);
    assert.deepEqual(await observed(() => unwraps.wrap({jwe: 'A256KW'}, cek, context())), [refusedWrap]);
    assert.deepEqual(await observed(() => handle.wrap({jwe: 'A256KW'}, random(8), context())), [refusedWrap]);
    assert.deepEqual(await observed(() => encrypting('A256KW', 'A256GCM', handle)), [succeeded]);
    assert.deepEqual(await observed(() => encrypting('A256KW', 'A256GCM', value(api.createKeyHandle({jwe: 'A256KW'}, handle)))), [succeeded], 'a handle in front of a handle reports once');
    assert.deepEqual(await observed(() => encrypting('A256KW', 'A256GCM', unwraps)), [refusedWrap]);
    assert.deepEqual(await observed(() => encrypting('A128KW', 'A256GCM', handle)), [], 'no custody ran');
    for (const bytes of [encrypted_key, new Uint8Array(40)]) assert.deepEqual(await observed(() => handle.unwrap({jwe: 'A256KW'}, bytes, context())), [{event: 'custodyUnwrap', items: 1}]);
  } finally {subscription.detach();}
});
