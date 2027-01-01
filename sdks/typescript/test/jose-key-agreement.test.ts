import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPrivateKey, type webcrypto} from 'node:crypto';
import {readFileSync} from 'node:fs';
import * as api from '../src/index.ts';
import {context, custodian, generated, refused, text, value, type Cleanup} from './support/custody.ts';
import {jweMembers, jwsMembers} from './support/jose-policy.ts';
import {b64, flipped, headerOf, segment, signed, signer, unb64, utf8, withHeader, without, type Members} from './support/jose-tokens.ts';

// ECDH-ES with real keys: RFC 7518 Section 4.6, and RFC 8037 Section 3.2 for X25519.
const root = new URL('../../../', import.meta.url);
const source = (file: string) => readFileSync(new URL(file, root), 'utf8');
const {JWE, PublicKey} = api;
const algorithms = ['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'] as const, curves = ['P-256', 'P-384', 'X25519'] as const, ciphers = ['A128GCM', 'A256GCM'] as const;
const failed = 'jose/crypto.decryption_failed', mismatch = 'jose/key.algorithm_mismatch', malformed = 'jose/input.invalid_header';
const payload = text('sealed');
const contentBytes = (enc: string) => enc === 'A128GCM' ? 16 : 32;

/** One new key pair: its private JWK with only the members of its type, and its public key. */
async function pair(curve: string) {
  const parameters: {name: string; namedCurve?: string} = curve === 'X25519' ? {name: curve} : {name: 'ECDH', namedCurve: curve};
  const keys = await crypto.subtle.generateKey(parameters as webcrypto.AlgorithmIdentifier, true, ['deriveBits']) as webcrypto.CryptoKeyPair;
  const {kty, crv, x, y, d} = await crypto.subtle.exportKey('jwk', keys.privateKey);
  const shared: Members = y === undefined ? {kty, crv, x} : {kty, crv, x, y}, jwk: Members = {...shared, d};
  return {jwk, shared, privateKey: keys.privateKey, key: value(await PublicKey.import(shared))};
}
async function held(t: Cleanup, jwe: string, material: unknown, options: object = {}): Promise<api.KeyHandle> {
  const handle = value(await api.Custody.local({jwe}, material, options));
  t.after(() => handle.release());
  return handle;
}
const pairs = (alg: string, enc: string, members: Members = {}): [string, unknown][] => [['alg', alg], ['enc', enc], ...Object.entries(members)];
const opening = (token: string, alg: string, enc: string, answer: () => unknown) => JWE.decrypt(token, {
  algorithms: [alg], encryption: [enc], max_plaintext: 1024, timeout: 5000, ...jweMembers('kid', 'typ', 'cty'), key_resolver: answer,
});
const through = (alg: string, key: unknown) => () => api.ok({algorithm: alg, key});

for (const curve of curves) for (const alg of algorithms) for (const enc of ciphers)
  test(`${alg} on ${curve} with ${enc} encrypts to a public key and decrypts in custody`, async t => {
    const {jwk, key} = await pair(curve), handle = await held(t, alg, jwk);
    assert.deepEqual(handle.capabilities, ['unwrap']);
    assert.deepEqual(value(value(await handle.publicKey()).jwk()), value(key.jwk()));
    const header = pairs(alg, enc, {apu: b64('Alice'), apv: b64('Bob'), kid: 'public-example'});
    const denied = value(api.DenySet.create([value(await key.thumbprint())])), allowed = value(api.DenySet.create([]));
    refused(await JWE.encrypt(header, payload, key, {deny: denied}), 'jose/input.key_denied');
    const first = value(await JWE.encrypt(header, payload, key, {deny: allowed})), second = value(await JWE.encrypt(header, payload, key));
    for (const token of [first, second]) {
      const sent = headerOf(token);
      assert.deepEqual(Object.keys(sent), ['alg', 'enc', 'apu', 'apv', 'kid', 'epk']);
      assert.deepEqual(Object.keys(sent.epk as Members).sort(), curve === 'X25519' ? ['crv', 'kty', 'x'] : ['crv', 'kty', 'x', 'y']);
      assert.equal(unb64(token.split('.')[1]!).length, alg === 'ECDH-ES' ? 0 : contentBytes(enc) + 8);
      assert.deepEqual(value(await opening(token, alg, enc, through(alg, handle))).plaintext, payload);
    }
    assert.notDeepEqual(headerOf(first).epk, headerOf(second).epk, 'each message has its own ephemeral key');
    // The KDF binds both parties, so a changed one gives another key.
    const other = withHeader(first, h => ({...h, apu: b64('Mallory')}));
    refused(await opening(other, alg, enc, through(alg, handle)), failed);
  });

/** What custody receives for one token, in the closed form of the public method. */
function agreement(token: string, alg: string, enc: string) {
  return {
    epk: headerOf(token).epk, apu: new Uint8Array(), apv: new Uint8Array(), algorithm_id: alg === 'ECDH-ES' ? enc : alg,
    key_bits: alg === 'ECDH-ES+A128KW' || alg === 'ECDH-ES' && enc === 'A128GCM' ? 128 : 256,
  };
}

test('unwrap takes the agreement values, and the width of the agreed key differs from the content key', async t => {
  for (const alg of algorithms) for (const enc of ciphers) {
    const {jwk, key} = await pair('P-256'), handle = await held(t, alg, jwk), token = value(await JWE.encrypt(pairs(alg, enc), payload, key));
    const [head, ek, iv, ciphertext, tag] = token.split('.') as [string, string, string, string, string];
    const length = enc === 'A128GCM' ? 128 : 256;
    const opened = value(await handle.unwrap({jwe: alg}, unb64(ek), context(), {length, params: agreement(token, alg, enc)}));
    assert.equal(opened.length, length);
    const sealed = new Uint8Array(Buffer.concat([unb64(ciphertext), unb64(tag)]));
    assert.deepEqual(value(await opened.decrypt(sealed, {iv: unb64(iv), additionalData: utf8(head)}, context())), payload);
    value(await opened.release());
  }
});

test('the agreement values are a closed object that is checked before the custodian', async t => {
  const {jwk, key} = await pair('P-256'), handle = await held(t, 'ECDH-ES', jwk), token = value(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM'), payload, key));
  let calls = 0;
  const front = value(api.createKeyHandle({jwe: 'ECDH-ES'}, custodian(() => handle, 'none', [], {
    unwrap: (...args) => {calls++; return handle.unwrap(...args);},
  })));
  const right = agreement(token, 'ECDH-ES', 'A128GCM'), epk = right.epk as Members, empty = new Uint8Array();
  for (const params of [
    undefined, null, {}, {...right, extra: true}, without(right, 'apu'), without(right, 'epk'), {...right, key_bits: 192}, {...right, key_bits: 256}, {...right, algorithm_id: 'wrong'},
    {...right, algorithm_id: 'A256GCM'}, {...right, algorithm_id: 'ECDH-ES'}, {...right, apu: 'Alice'}, {...right, apu: new Uint8Array(1025)}, {...right, apv: new Uint8Array(1025)},
    {...right, apu: text('same'), apv: text('same')}, {...right, epk: {...epk, x: b64(new Uint8Array(32)), y: b64(new Uint8Array(32))}}, {...right, epk: {...epk, d: 'AA'}}, {...right, epk: key},
  ]) refused(await front.unwrap({jwe: 'ECDH-ES'}, empty, context(), {length: 128, params}), 'custody/invalid_data', JSON.stringify(params));
  assert.equal(calls, 0);
  value(await front.unwrap({jwe: 'ECDH-ES'}, empty, context(), {length: 128, params: right}));
  assert.equal(calls, 1);
});

test('only a public key can receive an agreement', async t => {
  const {jwk} = await pair('P-256');
  let called = false;
  const callback = () => {called = true; throw new Error('must not run');};
  for (const alg of algorithms) for (const recipient of [callback, await held(t, alg, jwk), jwk, null, undefined])
    refused(await JWE.encrypt(pairs(alg, 'A256GCM'), payload, recipient), 'jose/input.invalid_options');
  assert.equal(called, false);
});

test('a caller cannot supply the ephemeral key', async () => {
  const {key} = await pair('P-256'), {epk} = headerOf(value(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM'), payload, key)));
  for (const own of [{}, epk]) refused(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM', {epk: own}), payload, key), 'jose/input.duplicate_member');
});

test('the restrictions of a recipient key are kept', async t => {
  const {shared} = await pair('P-256'), ed = value(await (await generated(t, 'ed25519')).publicKey());
  const encrypt = async (jwk: unknown) => JWE.encrypt(pairs('ECDH-ES', 'A128GCM'), payload, value(await PublicKey.import(jwk)));
  refused(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM'), payload, ed), mismatch);
  for (const restriction of [{alg: 'ECDH-ES+A128KW'}, {use: 'sig'}, {key_ops: ['verify']}, {key_ops: ['encrypt']}]) refused(await encrypt({...shared, ...restriction}), mismatch, JSON.stringify(restriction));
  value(await encrypt({...shared, alg: 'ECDH-ES', use: 'enc', key_ops: ['deriveBits']}));
  for (const alg of ['RSA-OAEP-256', 'A256KW']) refused(await JWE.encrypt(pairs(alg, 'A128GCM'), payload, value(await PublicKey.import(shared))), mismatch);
});

test('an X25519 key signs nothing', async () => {
  const author = signer(), token = signed(author, {alg: 'EdDSA'}, 'message'), {key, shared} = await pair('X25519');
  const policy = (answer: api.PublicKey, changes: object = {}) => ({
    algorithms: ['EdDSA'], timeout: 5000, ...jwsMembers(), key_resolver: () => api.ok({algorithm: 'EdDSA', key: answer}), ...changes,
  });
  value(await api.JWS.verify(token, policy(value(await PublicKey.import(author.jwk)))));
  refused(await api.JWS.verify(token, policy(key)), mismatch);
  refused(await api.JWS.verify(token, policy(key, {deny: value(api.DenySet.create([value(await key.thumbprint())]))})), mismatch, 'the type is refused before the deny set');
  refused(await api.Crypto.verify('ed25519', key, new Uint8Array(64), payload), 'crypto/key_mismatch');
  refused(await api.Custody.local('ed25519', {...shared, d: b64(new Uint8Array(32).fill(1))}), 'custody/key_mismatch');
});

test('an X25519 public key has only its JWK form', async () => {
  const {key, shared, jwk} = await pair('X25519'), {kty, crv, x} = shared as {kty: string; crv: string; x: string};
  assert.deepEqual({...value(key.jwk())}, {kty, crv, x});
  assert.equal(value(await key.thumbprint()), createHash('sha256').update(JSON.stringify({crv, kty, x})).digest('base64url'));
  for (const size of [0, 31, 33]) refused(await PublicKey.import({kty, crv, x: b64(new Uint8Array(size))}), 'crypto/invalid_key');
  refused(await PublicKey.import(jwk), 'crypto/invalid_key');
  // RFC 8410 Section 4: the SPKI form of the same key.
  const spki = new Uint8Array(Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), unb64(x)]));
  refused(await PublicKey.import(spki, 'spki'), 'crypto/invalid_key');
  refused(key.spki(), 'crypto/unsupported_format');
  refused(key.pem(), 'crypto/unsupported_format');
});

test('another spelling of an X25519 key cannot pass a deny set', async () => {
  const {shared, jwk, key} = await pair('X25519'), masked = unb64(shared.x as string);
  const deny = value(api.DenySet.create([value(await key.thumbprint())]));
  // RFC 7748 Section 5 ignores the highest bit, so an engine reads the same key from both strings.
  masked[31]! |= 128;
  const respelled = {...shared, x: b64(masked)};
  refused(await PublicKey.import(respelled), 'crypto/invalid_key');
  refused(await api.Custody.local({jwe: 'ECDH-ES'}, {...jwk, x: respelled.x}, {deny}), 'custody/invalid_key');
  refused(await api.Custody.local({jwe: 'ECDH-ES'}, jwk, {deny}), 'custody/key_denied');
});

test('a private JWK grants unwrap only under its own restrictions', async t => {
  for (const curve of curves) for (const alg of algorithms) {
    const {jwk} = await pair(curve), other = await pair(curve), restricted: Members = {...jwk, alg, use: 'enc', key_ops: ['deriveKey']};
    const load = (material: unknown, options: object = {}) => api.Custody.local({jwe: alg}, material, options);
    assert.deepEqual((await held(t, alg, restricted)).capabilities, ['unwrap']);
    refused(await load({...restricted, key_ops: ['encrypt']}), 'custody/key_mismatch');
    refused(await load({...restricted, key_ops: ['sign', 'deriveKey']}), 'custody/invalid_key');
    refused(await load({...restricted, use: 'sig'}), 'custody/key_mismatch');
    refused(await load({...restricted, alg: 'A128KW'}), 'custody/key_mismatch');
    for (const capabilities of [['wrap'], ['unwrap', 'wrap'], []]) refused(await load(jwk, {capabilities}), 'custody/invalid_options');
    refused(await load({...jwk, d: b64(new Uint8Array(1))}), 'custody/invalid_key');
    refused(await load({...jwk, d: other.jwk.d}), 'custody/invalid_key', 'the halves belong to different keys');
    for (const options of [{equivalence: text('identity')}, {issuedFor: 'release'}]) refused(await load(jwk, options), 'custody/invalid_options');
  }
});

test('EC keys also load from PKCS8 and PEM, and X25519 keys do not', async t => {
  for (const curve of ['P-256', 'P-384']) {
    const {key, privateKey} = await pair(curve), der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey));
    const pem = createPrivateKey({key: Buffer.from(der), format: 'der', type: 'pkcs8'}).export({type: 'pkcs8', format: 'pem'}).toString();
    const token = value(await JWE.encrypt(pairs('ECDH-ES', 'A256GCM'), payload, key));
    for (const material of [der, pem]) assert.deepEqual(value(await opening(token, 'ECDH-ES', 'A256GCM', through('ECDH-ES', await held(t, 'ECDH-ES', material)))).plaintext, payload);
  }
  const {privateKey} = await pair('X25519');
  refused(await api.Custody.local({jwe: 'ECDH-ES'}, new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey))), 'custody/unsupported_format');
});

test('an agreement key states its public key to thumbprint and deny checks', async t => {
  for (const curve of curves) {
    const {jwk, key} = await pair(curve), thumbprint = value(await key.thumbprint()), other = value(await (await pair(curve)).key.thumbprint());
    const handle = await held(t, 'ECDH-ES', jwk, {expectedThumbprint: thumbprint, deny: value(api.DenySet.create([other]))});
    assert.equal(value(await handle.binding()).thumbprint, thumbprint);
    assert.equal(value(api.KeyIdentity.same(value(await handle.identity()), value(api.KeyIdentity.fromPublic(key)))), true);
    refused(await api.Custody.local({jwe: 'ECDH-ES'}, jwk, {expectedThumbprint: other}), 'custody/key_mismatch');
    refused(await api.Custody.local({jwe: 'ECDH-ES'}, jwk, {deny: value(api.DenySet.create([thumbprint]))}), 'custody/key_denied');
  }
});

test('each party holds at most 1,024 bytes, and two parties differ', async t => {
  const {jwk, key} = await pair('P-256'), handle = await held(t, 'ECDH-ES', jwk), of = (size: number) => b64(new Uint8Array(size).fill(120));
  for (const name of ['apu', 'apv']) {
    const token = value(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM', {[name]: of(1024)}), payload, key));
    assert.deepEqual(value(await opening(token, 'ECDH-ES', 'A128GCM', through('ECDH-ES', handle))).plaintext, payload);
    for (const wrong of [of(1025), '*', 7]) refused(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM', {[name]: wrong}), payload, key), malformed);
  }
  for (const same of [b64('same'), '']) refused(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM', {apu: same, apv: same}), payload, key), malformed);
});

/** The published P-384 message of RFC 7520 Section 5.4. */
type Published = Readonly<{input: Readonly<{key: Members; plaintext: string; alg: string}>; output: Readonly<{compact: string}>}>;
const published = (name: string): Published => JSON.parse(source(`corpus/sources/rfc7520/${name}.json`)) as Published;
const agreed = published('5_4.key_agreement_with_key_wrapping_using_ecdh-es_and_aes-keywrap_with_aes-gcm');

test('a malformed ephemeral key or party is refused before the resolver', async t => {
  const handle = await held(t, 'ECDH-ES+A128KW', agreed.input.key), token = agreed.output.compact;
  let calls = 0;
  const open = (input: string) => opening(input, 'ECDH-ES+A128KW', 'A128GCM', () => {calls++; return api.ok({algorithm: 'ECDH-ES+A128KW', key: handle});});
  assert.deepEqual(value(await open(token)).plaintext, utf8(agreed.input.plaintext));
  assert.equal(calls, 1);
  const epk = headerOf(token).epk as {x: string; y: string}, zeros = (size: number) => b64(new Uint8Array(size));
  // FIPS 186-4 Appendix D.1.2.4: the prime of P-384, which is one more than the largest coordinate.
  const prime = b64(new Uint8Array(Buffer.from('f'.repeat(63) + 'effffffff' + '0'.repeat(16) + 'f'.repeat(8), 'hex')));
  assert.equal(unb64(prime).length, 48);
  const keys: Readonly<Record<string, unknown>> = {
    'private member': {...epk, d: 'AA'}, 'extra member': {...epk, kid: 'extra'}, 'other curve': {...epk, crv: 'P-521'}, 'curve of another width': {...epk, crv: 'P-256'},
    'short coordinate': {...epk, x: zeros(47)}, 'long coordinate': {...epk, y: zeros(49)}, 'coordinate at the prime': {...epk, x: prime}, 'off the curve': {...epk, x: zeros(48), y: zeros(48)},
    'changed point': {...epk, y: epk.x}, 'empty coordinates': {...epk, x: '', y: ''}, 'missing coordinate': without(epk, 'y'), 'X25519 of 31 bytes': {kty: 'OKP', crv: 'X25519', x: zeros(31)},
    'X25519 as EC': {kty: 'EC', crv: 'X25519', x: zeros(32)}, 'X25519 with y': {kty: 'OKP', crv: 'X25519', x: zeros(32), y: zeros(32)}, 'Ed25519': {kty: 'OKP', crv: 'Ed25519', x: zeros(32)},
    text: 'epk', null: null, list: [epk],
  };
  for (const [name, own] of Object.entries(keys)) refused(await open(withHeader(token, h => ({...h, epk: own}))), malformed, name);
  refused(await open(withHeader(token, h => without(h, 'epk'))), malformed, 'no epk');
  for (const own of [{...epk, x: `${epk.x}=`}, {...epk, y: '*'}, {kty: 'OKP', crv: 'X25519', x: `${'A'.repeat(42)}B`}])
    refused(await open(withHeader(token, h => ({...h, epk: own}))), 'jose/input.invalid_base64', 'a coordinate that is not canonical');
  const long = b64('x'.repeat(1025));
  for (const parties of [{apu: '*'}, {apv: '*'}, {apu: long}, {apv: long}, {apu: b64('same'), apv: b64('same')}, {apu: '', apv: ''}])
    refused(await open(withHeader(token, h => ({...h, ...parties}))), malformed, Object.keys(parties).join());
  assert.equal(calls, 1, 'no malformed token reached the resolver');
});

test('the members of one algorithm are unexpected under another', async t => {
  const kw = await generated(t, {jwe: 'A128KW'}), {jwk, key} = await pair('P-256'), agrees = await held(t, 'ECDH-ES', jwk);
  const wrapped = value(await JWE.encrypt(pairs('A128KW', 'A128GCM'), payload, kw)), token = value(await JWE.encrypt(pairs('ECDH-ES', 'A128GCM'), payload, key));
  for (const extra of [{epk: headerOf(token).epk}, {apu: b64('Alice')}, {apv: b64('Bob')}, {iv: b64(new Uint8Array(12))}])
    refused(await opening(withHeader(wrapped, h => ({...h, ...extra})), 'A128KW', 'A128GCM', through('A128KW', kw)), 'jose/input.unexpected_member', Object.keys(extra).join());
  refused(await opening(withHeader(token, h => ({...h, iv: b64(new Uint8Array(12))})), 'ECDH-ES', 'A128GCM', through('ECDH-ES', agrees)), 'jose/input.unexpected_member');
});

test('the published CBC messages are refused before the resolver', async () => {
  for (const name of ['5_5.key_agreement_using_ecdh-es_with_aes-cbc-hmac-sha2', '5_7.key_wrap_using_aes-gcm_keywrap_with_aes-cbc-hmac-sha2']) {
    const {input, output} = published(name);
    refused(await opening(output.compact, input.alg, 'A128GCM', () => assert.fail('must not resolve')), 'jose/input.algorithm_not_permitted');
  }
});

test('an encrypted key of an impossible width asks no resolver', async () => {
  const {key} = await pair('P-256');
  let calls = 0;
  for (const alg of algorithms) for (const enc of ciphers) {
    const token = value(await JWE.encrypt(pairs(alg, enc), payload, key)), right = alg === 'ECDH-ES' ? 0 : contentBytes(enc) + 8;
    for (const size of [0, 1, 8, 23, 24, 25, 32, 39, 40, 41, 48].filter(other => other !== right))
      refused(await opening(segment(token, 1, b64(new Uint8Array(size))), alg, enc, () => {calls++; return null;}), failed, `${alg} ${size}`);
  }
  assert.equal(calls, 0);
});

// The u-coordinates of small order on Curve25519, where RFC 7748 Section 6.1 gives an all-zero secret. The last two are not reduced.
const smallOrder = [
  '00'.repeat(32), `01${'00'.repeat(31)}`, 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800', '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  `ec${'ff'.repeat(30)}7f`, `ed${'ff'.repeat(30)}7f`, `ee${'ff'.repeat(30)}7f`,
].map(hex => ({kty: 'OKP', crv: 'X25519', x: b64(new Uint8Array(Buffer.from(hex, 'hex')))}));

test('a zero X25519 secret is refused in both directions', async t => {
  for (const alg of algorithms) {
    const {jwk, key} = await pair('X25519'), handle = await held(t, alg, jwk), token = value(await JWE.encrypt(pairs(alg, 'A128GCM'), payload, key));
    for (const [index, epk] of smallOrder.entries()) {
      if (index < smallOrder.length - 2) refused(await JWE.encrypt(pairs(alg, 'A128GCM'), payload, value(await PublicKey.import(epk))), failed, `encrypt ${epk.x}`);
      else refused(await PublicKey.import(epk), 'crypto/invalid_key');
      refused(await opening(withHeader(token, h => ({...h, epk})), alg, 'A128GCM', through(alg, handle)), failed, `decrypt ${epk.x}`);
    }
    assert.deepEqual(value(await opening(token, alg, 'A128GCM', through(alg, handle))).plaintext, payload);
  }
});

test('every agreement, unwrap and content failure gives the same error', async t => {
  for (const alg of algorithms) {
    const {jwk, key} = await pair('P-256'), handle = await held(t, alg, jwk), token = value(await JWE.encrypt(pairs(alg, 'A128GCM'), payload, key)), ek = unb64(token.split('.')[1]!);
    const forged = segment(token, 4, b64(flipped(unb64(token.split('.')[4]!)))), gone = await held(t, alg, jwk);
    await gone.release();
    const otherKey = headerOf(value(await JWE.encrypt(pairs(alg, 'A128GCM'), payload, key))).epk;
    const attempts: Record<string, [string, api.KeyHandle]> = {
      'forged tag': [forged, handle], 'wrong private key': [token, await held(t, alg, (await pair('P-256')).jwk)], 'P-384 key': [token, await held(t, alg, (await pair('P-384')).jwk)],
      'X25519 key': [token, await held(t, alg, (await pair('X25519')).jwk)], 'another ephemeral key': [withHeader(token, h => ({...h, epk: otherKey})), handle],
      'released key': [token, gone], 'key of another algorithm': [token, await held(t, alg === 'ECDH-ES' ? 'ECDH-ES+A128KW' : 'ECDH-ES', jwk)],
      'long encrypted key': [segment(token, 1, b64(new Uint8Array(ek.length + 8))), handle],
    };
    if (ek.length) attempts['changed encrypted key'] = [segment(token, 1, b64(flipped(ek))), handle];
    const expected = await opening(forged, alg, 'A128GCM', through(alg, handle));
    refused(expected, failed);
    for (const [name, [input, key]] of Object.entries(attempts)) assert.deepEqual(await opening(input, alg, 'A128GCM', through(alg, key)), expected, `${alg}: ${name}`);
  }
});

test('a narrowed handle in front of an agreement key still decrypts', async t => {
  const {jwk, key} = await pair('X25519'), handle = await held(t, 'ECDH-ES+A256KW', jwk), front = value(api.createKeyHandle({jwe: 'ECDH-ES+A256KW'}, handle, ['unwrap']));
  const token = value(await JWE.encrypt(pairs('ECDH-ES+A256KW', 'A256GCM', {apu: b64('Alice')}), payload, key));
  assert.deepEqual(value(await opening(token, 'ECDH-ES+A256KW', 'A256GCM', through('ECDH-ES+A256KW', front))).plaintext, payload);
  assert.equal(value(await front.binding()).thumbprint, value(await key.thumbprint()));
  refused(api.createKeyHandle({jwe: 'ECDH-ES+A256KW'}, handle, ['wrap']), 'custody/invalid_handle');
});
