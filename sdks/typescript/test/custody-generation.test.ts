import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createPublicKey, type KeyObject} from 'node:crypto';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {context, generated, refused, text, value} from './support/custody.ts';
import {jweMembers} from './support/jose-policy.ts';

const data = text('generated inside custody');
const rsa = ['rsa-pss-sha512', 'rsa-v1_5-sha256', 'RS256', 'PS256', 'PS384', 'PS512'];
const signing = [...value(api.Crypto.algorithms()), ...['RS256', 'PS256', 'PS384', 'PS512', 'HS256', 'ES256', 'ES384', 'EdDSA'].map(jws => ({jws}))];
const nameOf = (algorithm: unknown) => typeof algorithm === 'string' ? algorithm : Object.values(algorithm as Record<string, string>)[0]!;
const publicObject = async (handle: api.KeyHandle): Promise<KeyObject> => createPublicKey(value(value(await handle.publicKey()).pem()));

for (const algorithm of signing) test(`a generated ${typeof algorithm === 'string' ? 'HTTP' : 'JWS'} ${nameOf(algorithm)} key signs and grants only what was asked`, {timeout: 60_000}, async t => {
  const size = rsa.includes(nameOf(algorithm)) ? {bits: 2048, timeoutMs: 30_000} : {};
  const handle = await generated(t, algorithm, {...size, capabilities: ['sign']});
  assert.deepEqual(handle.algorithm, algorithm);
  assert.deepEqual(handle.capabilities, ['sign']);
  const signature = value(await handle.sign(algorithm, data, context()));
  refused(await handle.verify(algorithm, signature, data, context()), 'custody/unsupported_operation');
  if (nameOf(algorithm) === 'hmac-sha256' || nameOf(algorithm) === 'HS256') {
    assert.equal(signature.length, 32);
    refused(await handle.publicKey(), 'custody/no_public_key');
    assert.equal(value(await handle.identity()).kind, 'unknown');
    return;
  }
  const key = value(await handle.publicKey());
  assert.equal(value(await api.Crypto.verify(algorithm, key, signature, data)), true);
  refused(await api.Crypto.verify(algorithm, key, signature, text('changed')), 'crypto/invalid_signature');
  assert.equal(value(await handle.confirm(key, context())), true);
});

// One test for each size and algorithm: a 4096-bit key can take many seconds on a busy machine.
for (const bits of [2048, 3072, 4096]) for (const algorithm of ['rsa-v1_5-sha256', {jwe: 'RSA-OAEP'}, {jwe: 'RSA-OAEP-256'}])
  test(`a generated ${bits}-bit ${nameOf(algorithm)} key has its size and exponent 65537 and works`, {timeout: 120_000}, async t => {
    const handle = await generated(t, algorithm, {bits, timeoutMs: 100_000}), key = await publicObject(handle);
    assert.deepEqual([key.asymmetricKeyDetails?.modulusLength, key.asymmetricKeyDetails?.publicExponent], [bits, 65537n]);
    if (typeof algorithm === 'string') {
      const signature = value(await handle.sign(algorithm, data, context()));
      assert.equal(signature.length, bits / 8);
      assert.equal(value(await api.Crypto.verify(algorithm, value(await handle.publicKey()), signature, data)), true);
      return;
    }
    assert.deepEqual(handle.capabilities, ['unwrap']);
    const spki = new Uint8Array(key.export({type: 'spki', format: 'der'})), hash = nameOf(algorithm) === 'RSA-OAEP' ? 'SHA-1' : 'SHA-256';
    const recipient = await crypto.subtle.importKey('spki', spki, {name: 'RSA-OAEP', hash}, false, ['encrypt']);
    const cek = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(12));
    // Some WebKit builds drop the leading zero bytes of a decrypted key.
    cek[0] = 1;
    const wrapped = new Uint8Array(await crypto.subtle.encrypt({name: 'RSA-OAEP'}, recipient, cek));
    const content = await crypto.subtle.importKey('raw', cek, {name: 'AES-GCM'}, false, ['encrypt']);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, content, data));
    const unwrapped = value(await handle.unwrap(algorithm, wrapped, context(), {length: 256}));
    assert.deepEqual(value(await unwrapped.decrypt(ciphertext, {iv}, context())), data);
    value(await unwrapped.release());
    wrapped[0]! ^= 1;
    refused(await handle.unwrap(algorithm, wrapped, context(), {length: 256}), 'custody/decryption_failed');
  });

for (const jwe of ['A128KW', 'A256KW']) test(`a generated ${jwe} key wraps and unwraps, and its capabilities can be narrowed`, async t => {
  const algorithm = {jwe}, both = await generated(t, algorithm), cek = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(12));
  assert.deepEqual(both.capabilities, ['wrap', 'unwrap']);
  assert.equal(value(await both.identity()).kind, 'unknown');
  refused(await both.publicKey(), 'custody/no_public_key');
  const {encrypted_key} = value(await both.wrap(algorithm, cek, context()));
  const content = await crypto.subtle.importKey('raw', cek, {name: 'AES-GCM'}, false, ['encrypt']);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, content, data));
  const opened = value(await both.unwrap(algorithm, encrypted_key, context(), {length: 256}));
  assert.deepEqual(value(await opened.decrypt(sealed, {iv}, context())), data);
  value(await opened.release());
  refused(await (await generated(t, algorithm)).unwrap(algorithm, encrypted_key, context()), 'custody/decryption_failed', 'each key is new');
  const wraps = await generated(t, algorithm, {capabilities: ['wrap']}), unwraps = await generated(t, algorithm, {capabilities: ['unwrap']});
  assert.deepEqual([wraps.capabilities, unwraps.capabilities], [['wrap'], ['unwrap']]);
  value(await wraps.wrap(algorithm, cek, context()));
  refused(await wraps.unwrap(algorithm, encrypted_key, context()), 'custody/unsupported_operation');
  refused(await unwraps.wrap(algorithm, cek, context()), 'custody/unsupported_operation');
});

for (const curve of ['P-256', 'P-384', 'X25519']) for (const jwe of ['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW']) test(`a generated ${jwe} key on ${curve} states its public key and decrypts`, async t => {
  const handle = await generated(t, {jwe}, {curve}), key = value(await handle.publicKey()), thumbprint = value(await key.thumbprint());
  assert.deepEqual(handle.capabilities, ['unwrap']);
  assert.equal(value(key.jwk()).crv, curve);
  assert.deepEqual(value(await handle.binding()), {algorithm: {jwe}, operationFamily: 'jwe', issuedFor: null, thumbprint});
  assert.equal(value(api.KeyIdentity.same(value(await handle.identity()), value(api.KeyIdentity.fromPublic(key)))), true);
  const token = value(await api.JWE.encrypt([['alg', jwe], ['enc', 'A256GCM']], data, key));
  const opened = value(await api.JWE.decrypt(token, {
    algorithms: [jwe], encryption: ['A256GCM'], max_plaintext: 1024, timeout: 5000, ...jweMembers(), key_resolver: () => api.ok({algorithm: jwe, key: handle}),
  }));
  assert.deepEqual(opened.plaintext, data);
  assert.notEqual(value(await value(await (await generated(t, {jwe}, {curve})).publicKey()).thumbprint()), thumbprint);
});

test('generation refuses unknown, misplaced, missing and invalid options', async () => {
  for (const options of [{curve: 'P-256'}, {bits: 2048}, {bits: undefined}, {timeoutMs: 0}, {timeoutMs: 300_001}, {timeoutMs: Infinity}, {unknown: true}, {capabilities: []},
    {capabilities: ['sign', 'sign']}, {capabilities: ['derive']}, {capabilities: ['mac']}, {capabilities: ['unwrap']}, {capabilities: null}, {capabilities: undefined}, {format: 'jwk'}, null, []])
    refused(await api.Custody.generate('ed25519', options), 'custody/invalid_options');
  for (const options of [{}, {bits: 1024}, {bits: 8192}, {bits: '2048'}, {bits: 2048, curve: 'P-256'}]) {
    refused(await api.Custody.generate('rsa-pss-sha512', options), 'custody/invalid_options');
    refused(await api.Custody.generate({jwe: 'RSA-OAEP'}, options), 'custody/invalid_options');
  }
  for (const capabilities of [['sign'], ['wrap'], ['unwrap', 'unwrap'], ['mac']]) refused(await api.Custody.generate({jwe: 'RSA-OAEP'}, {bits: 2048, capabilities}), 'custody/invalid_options');
  refused(await api.Custody.generate({jwe: 'RSA-OAEP'}, {bits: 2048, issuedFor: 'build'}), 'custody/invalid_options');
  for (const capabilities of [['mac', 'sign'], ['mac', 'mac']]) refused(await api.Custody.generate('hmac-sha256', {capabilities}), 'custody/invalid_options');
  for (const jwe of ['A128KW', 'A256KW']) for (const options of [{bits: 256}, {curve: 'P-256'}, {bits: 128, curve: 'X25519'}, {issuedFor: 'build'}, {capabilities: []}, {capabilities: ['sign']},
    {capabilities: ['wrap', 'wrap']}, {capabilities: ['mac']}]) refused(await api.Custody.generate({jwe}, options), 'custody/invalid_options');
  for (const jwe of ['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW']) for (const options of [{}, {curve: undefined}, {curve: 'P-521'}, {curve: 'Ed25519'}, {curve: 'p-256'}, {bits: 2048},
    {bits: 2048, curve: 'P-256'}, {curve: 'P-256', capabilities: ['wrap']}, {curve: 'X25519', issuedFor: 'build'}]) refused(await api.Custody.generate({jwe}, options), 'custody/invalid_options');
  // The algorithm is refused first: these options are right for no algorithm.
  for (const algorithm of [{jwe: 'A128GCMKW'}, {jwe: 'A256GCMKW'}, {jwe: 'dir'}, {derive: 'hkdf-sha256'}, 'none', undefined]) for (const options of [{}, {unknown: true}])
    refused(await api.Custody.generate(algorithm, options), 'custody/unsupported_algorithm');
  refused(await api.Custody.generate('rsa-pss-sha512', {bits: 4096, timeoutMs: 1}), 'custody/deadline_exceeded');
});

test('each generated key is new, and its handle and errors show no key material', async t => {
  const first = await generated(t, 'ed25519'), second = await generated(t, 'ed25519'), secret = await generated(t, 'hmac-sha256');
  assert.notEqual(value(await value(await first.publicKey()).thumbprint()), value(await value(await second.publicKey()).thumbprint()));
  assert.notDeepEqual(value(await secret.sign('hmac-sha256', data, context())), value(await (await generated(t, 'hmac-sha256')).sign('hmac-sha256', data, context())));
  for (const handle of [first, secret]) {
    assert.deepEqual(JSON.parse(JSON.stringify(handle)), {kind: 'KeyHandle', algorithm: handle.algorithm, capabilities: ['sign', 'verify']});
    assert.doesNotMatch(inspect(handle, {depth: 8, showHidden: true}), /CryptoKey|private/i);
  }
});

test('the engine creates each key non-extractable, and only public keys are exported', {timeout: 60_000}, () => {
  const prefix = 'deno' in process.versions ? ['run', '--allow-read'] : 'bun' in process.versions ? ['run'] : ['--experimental-strip-types', '--no-warnings'];
  const run = spawnSync(process.execPath, [...prefix, 'test/support/custody-generate-trace.ts'], {encoding: 'utf8', timeout: 50_000});
  assert.equal(run.error, undefined, String(run.error));
  assert.equal(run.status, 0, run.stdout + run.stderr);
});

test('capabilities are separate from the engine usages of an HMAC key', async t => {
  const salt = crypto.getRandomValues(new Uint8Array(32)), verifier = await generated(t, {jws: 'HS256'}, {capabilities: ['verify']});
  const tag = value(await verifier.saltedIdentity(salt));
  assert.equal(tag.kind, 'symmetric');
  assert.equal(value(api.KeyIdentity.same(tag, value(await verifier.saltedIdentity(salt)))), true);
  refused(await verifier.sign({jws: 'HS256'}, data, context()), 'custody/unsupported_operation');
  refused(await verifier.verify({jws: 'HS256'}, new Uint8Array(32), data, context()), 'custody/invalid_signature');
  const mac = await generated(t, 'hmac-sha256', {capabilities: ['mac']});
  assert.equal(value(await mac.mac('ledger operation v1', [data], context())).length, 32);
  refused(await mac.sign('hmac-sha256', data, context()), 'custody/unsupported_operation');
  refused(await mac.verify('hmac-sha256', new Uint8Array(32), data, context()), 'custody/unsupported_operation');
  refused(await mac.saltedIdentity(salt), 'custody/unsupported_operation');
  refused(await verifier.mac('ledger operation v1', [data], context()), 'custody/unsupported_operation');
});
