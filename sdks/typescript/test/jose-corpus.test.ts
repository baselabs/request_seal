import test from 'node:test';
import assert from 'node:assert/strict';
import {createECDH, type webcrypto} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import * as api from '../src/index.ts';
import {resolveAlgorithm, type Spec} from '../src/crypto/algorithm.ts';
import {agreementKey, type AgreementCurve} from '../src/crypto/curve.ts';
import {derivePrivateKey, privateContainer, type Kem} from '../src/crypto/derivation.ts';
import {agreedIdentity, agreeTo, concatKdf, recover, sharedSecret, wrapBytes, wrappingKey, type Target} from '../src/crypto/key-management.ts';
import {publicMembers, symmetricWidth, type Jwk} from '../src/custody/jwk.ts';
import {joseError} from '../src/errors/types.ts';
import {parse} from '../src/jose/header.ts';
import {recipientParameters} from '../src/jose/jwe.ts';
import {value, type Cleanup} from './support/custody.ts';

// The JOSE, key-management and key-derivation cases of the shared corpus, read from the repository. The last test
// counts them, so that no surface is left out unseen.
const root = new URL('../../../', import.meta.url);
const source = (file: string) => readFileSync(new URL(file, root), 'utf8');
const {JWE, JWS, PublicKey, decodeJoseObject} = api;
type Json = Record<string, unknown>;
type Case = Readonly<{surface: string; class: string; inputs: Json; policy?: Json; expected: Json}>;
type Outcome = Readonly<{result: api.Result<unknown>; facts?: Json}>;

const isObject = (input: unknown): input is Json => typeof input === 'object' && input !== null && !Array.isArray(input);
const only = (input: Json, name: string): boolean => Object.keys(input).join() === name;
/** Replace each `{"int": "7"}` by its number, at every depth. */
function json(input: unknown): unknown {
  if (Array.isArray(input)) return input.map(json);
  if (!isObject(input)) return input;
  return only(input, 'int') ? Number(input.int) : Object.fromEntries(Object.entries(input).map(([name, member]) => [name, json(member)]));
}
/** Follow a reference, and decode a byte value. */
function load(input: unknown): unknown {
  if (!isObject(input)) return input;
  if (only(input, 'b64')) return new Uint8Array(Buffer.from(String(input.b64), 'base64url'));
  if (!only(input, 'ref')) return input;
  const {file, pointer} = input.ref as {file: string; pointer: string};
  return pointer.split('/').slice(1).reduce<unknown>((current, part) => (current as Json)[part], JSON.parse(source(`corpus/${file}`)));
}
const pairs = (input: unknown): Json => Object.fromEntries((input as {pairs: [string, unknown][]}).pairs.map(([name, member]) => [name, json(member)]));
const b64 = (bytes: Uint8Array) => ({b64: Buffer.from(bytes).toString('base64url')});
const publicKey = async (jwk: unknown) => value(await PublicKey.import(publicMembers(jwk as Json)));
async function local(t: Cleanup, algorithm: unknown, jwk: unknown): Promise<api.KeyHandle> {
  const handle = value(await api.Custody.local({jws: algorithm}, jwk));
  t.after(() => handle.release());
  return handle;
}

/** The older cases predate member policies. They permit the members that the reference runner permits. */
const older = {expected: {}, permitted: ['kid', 'typ', 'cty', 'x5c', 'n', 'a', 's', 'x', 'padding'], embedded_key: 'refuse'};
async function olderPolicy(t: Cleanup, policy: Json, jwk: unknown) {
  return {
    algorithms: policy.algorithms, timeout: policy.timeout === undefined ? 5000 : json(policy.timeout), protected: older,
    key_resolver: async ({algorithm}: {algorithm: string}) => api.ok({algorithm, key: algorithm === 'HS256' ? await local(t, algorithm, jwk) : await publicKey(jwk)}),
  };
}
async function nativePolicy(t: Cleanup, policy: Json, {resolver, key}: Json) {
  const {embedded_key, expected, permitted} = policy.protected as Json;
  const handle = resolver === 'handle' ? await local(t, 'RS256', load({ref: {file: 'sources/rfc7515/rfc7515.json', pointer: '/A.2/key'}})) : undefined;
  const answer = async (embedded: unknown): Promise<unknown> => {
    if (resolver === 'embedded') return 'embedded';
    if (resolver === 'public') return embedded ?? await publicKey(load(key));
    if (resolver === 'handle') return handle;
    if (resolver === 'closure') return () => api.ok(true);
    assert.equal(resolver, 'null', 'known resolver');
    return null;
  };
  return {
    algorithms: policy.algorithms, timeout: json(policy.timeout), protected: {expected: pairs(expected), permitted, embedded_key},
    key_resolver: async (request: {algorithm: string; embedded_key?: unknown}) => api.ok({algorithm: request.algorithm, key: await answer(request.embedded_key)}),
  };
}
const verified = (result: api.Result<{payload: Uint8Array}>): Outcome =>
  result.ok ? {result, facts: {valid: true, payload: b64(result.value.payload)}} : {result};

const surfaces: Readonly<Record<string, (t: Cleanup, c: Case) => Promise<Outcome>>> = {
  'jose.decode_object/v1': async (_t, {inputs}) => {
    const result = decodeJoseObject(load(inputs.bytes), {max_bytes: json(inputs.max_bytes)});
    return result.ok ? {result, facts: {object: JSON.parse(JSON.stringify(result.value))}} : {result};
  },
  'jws.sign': async (t, {class: kind, inputs, policy = {}}) => {
    const jwk = load(inputs.key), [algorithm] = policy.algorithms as string[], handle = await local(t, algorithm, jwk);
    const result = await JWS.signProtected(load(inputs.protected), load(inputs.payload), handle);
    if (!result.ok) return {result};
    if (kind === 'byte_exact') return {result, facts: {bytes: b64(Buffer.from(result.value))}};
    return verified(await JWS.verify(result.value, await olderPolicy(t, policy, jwk)));
  },
  'jws.verify': async (t, {inputs, policy = {}}) =>
    verified(await JWS.verify(load(inputs.compact), policy.protected ? await nativePolicy(t, policy, inputs) : await olderPolicy(t, policy, load(inputs.key)))),
  'jws.verify_detached/v1': async (t, {inputs, policy = {}}) =>
    verified(await JWS.verifyDetached(load(inputs.compact), load(inputs.payload), await olderPolicy(t, policy, load(inputs.key)))),
  'jws.verify_quorum/v1': async (_t, {inputs, policy = {}}) => {
    const signers: Json = {};
    for (const [kid, pin] of Object.entries(inputs.signers as Record<string, Json>)) signers[kid] = {algorithm: pin.algorithm, key: await publicKey(load(pin.key))};
    const result = await JWS.verifyQuorum((inputs.tokens as unknown[]).map(load), {
      signers, mode: json(policy.mode), timeout: json(policy.timeout), protected: {expected: {}, permitted: [], embedded_key: 'refuse'},
    });
    return result.ok ? {result, facts: {payload: b64(result.value.payload), signer_thumbprints: result.value.signer_thumbprints}} : {result};
  },
  'jwe.protected/v1': async (_t, {inputs}) => {
    const {expected, permitted} = inputs.policy as Json;
    const result = await JWE.decrypt(inputs.token, {
      algorithms: ['RSA-OAEP-256', 'RSA-OAEP', 'A128GCMKW', 'A256GCMKW', 'dir'], encryption: ['A128GCM', 'A256GCM'],
      max_plaintext: 1_048_576, timeout: 30_000, resolve_timeout: 10_000, unwrap_timeout: 10_000,
      protected: {expected: pairs(expected), permitted}, key_resolver: () => ({ok: false}),
    });
    // The case tests admission only. An unknown key is past every admission check.
    const admitted = !result.ok && (result.error.reason === 'unknown_key' || result.error.reason === 'decryption_failed');
    return admitted ? {result: api.ok(true), facts: {accepted: true}} : {result};
  },
};

// The key-management vectors test single steps, with keys that no public operation takes: 24-byte key data and a
// content key for AES-CBC. These steps are the library's own functions. They throw plain errors.
const specOf = (jwe: unknown): Spec => value(resolveAlgorithm({jwe}, true));
const hex = (input: unknown) => new Uint8Array(Buffer.from(String(input), 'hex'));
const unb64 = (input: unknown) => new Uint8Array(Buffer.from(String(input), 'base64url'));
const data = (input: unknown) => load(input) as Uint8Array<ArrayBuffer>;
/** A recovered key that a test can read, of any width. The library recovers into a non-extractable AES-GCM key. */
const READABLE: Target = {algorithm: {name: 'HMAC', hash: 'SHA-256'}, extractable: true, usages: ['sign']};
const raw = async (key: CryptoKey) => new Uint8Array(await crypto.subtle.exportKey('raw', key));
/** Report a failed step under the one rule that JWE decryption gives it. */
async function step(work: () => Promise<Uint8Array<ArrayBuffer>>): Promise<api.Result<Uint8Array<ArrayBuffer>>> {
  try {
    return api.ok(await work());
  } catch (error) {
    return api.err(api.isRequestSealError(error) ? error : joseError('decryption_failed', 'crypto'));
  }
}
/** Custody refuses a key of the wrong width when the handle is made. The corpus states that refusal for the algorithm. */
async function wrongWidth(algorithm: string, key: Uint8Array): Promise<api.Result<never> | undefined> {
  if (symmetricWidth(specOf(algorithm), key.length)) return undefined;
  const handle = await api.Custody.local({jwe: algorithm}, {aes: key});
  assert.equal(handle.ok ? 'accepted' : api.ruleId(handle.error), 'custody/invalid_key');
  return api.err(joseError('algorithm_mismatch', 'key'));
}
const agreementParameters = (crv: string): {name: string; namedCurve?: string} => crv === 'X25519' ? {name: crv} : {name: 'ECDH', namedCurve: crv};
/** Import a private scalar. Web Crypto needs the public half too, which another implementation computes. */
async function agreementPrivate(crv: AgreementCurve, scalar: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (crv === 'X25519') {
    const der = new Uint8Array(Buffer.concat([hex('302e020100300506032b656e04220420'), scalar]));
    return crypto.subtle.importKey('pkcs8', der, agreementParameters(crv), true, ['deriveBits']);
  }
  const ecdh = createECDH(crv === 'P-256' ? 'prime256v1' : 'secp384r1');
  ecdh.setPrivateKey(scalar);
  const point = ecdh.getPublicKey(), width = (point.length - 1) / 2, part = (from: number) => point.subarray(from, from + width).toString('base64url');
  const jwk = {kty: 'EC', crv, x: part(1), y: part(1 + width), d: Buffer.from(scalar).toString('base64url')};
  return crypto.subtle.importKey('jwk', jwk, agreementParameters(crv), true, ['deriveBits']);
}
/** Read a public key through the check that the library makes on an `epk`. */
function agreed(jwk: unknown): Jwk {
  const key = agreementKey(publicMembers(jwk as Jwk));
  if (typeof key === 'string') throw new Error(`Refused public key: ${key}`);
  return key;
}
const x25519 = (bytes: Uint8Array) => ({kty: 'OKP', crv: 'X25519', x: Buffer.from(bytes).toString('base64url')});
const jwkOf = (input: unknown): Json => isObject(input) && only(input, 'pairs') ? pairs(input) : load(input) as Json;
type Sender = Readonly<{spec: Spec; enc: string; recipient: Jwk; scalar: Uint8Array<ArrayBuffer>; apu?: Uint8Array<ArrayBuffer>; apv?: Uint8Array<ArrayBuffer>; cek?: Uint8Array<ArrayBuffer> | undefined}>;
/** Make the sender's half of an agreement with a published ephemeral key. */
async function agreement({spec, enc, recipient, scalar, apu = new Uint8Array(), apv = new Uint8Array(), cek}: Sender) {
  const key = await agreementPrivate(recipient.crv as AgreementCurve, scalar), epk = agreed(await crypto.subtle.exportKey('jwk', key));
  const derivation = {apu, apv, ...agreedIdentity(spec, enc, enc === 'A128GCM' ? 128 : 256)};
  const made = await agreeTo(spec, recipient, derivation, {key, epk}, () => {
    assert.ok(cek, 'the vector names its content key');
    return new Uint8Array(cek);
  });
  return {...made, params: {epk, ...derivation}};
}

const keyManagement: typeof surfaces = {
  'jwe.decrypt': async (t, {inputs, policy = {}}) => {
    const [algorithm] = policy.algorithms as string[], jwk = load(inputs.key) as Json;
    // The published direct key names its content cipher in `alg`, so its bytes make the handle.
    const handle = value(await api.Custody.local({jwe: algorithm}, algorithm === 'dir' ? {cek: unb64(jwk.k)} : jwk));
    t.after(() => handle.release());
    const result = await JWE.decrypt(load(inputs.compact), {
      algorithms: policy.algorithms, encryption: policy.encryption, max_plaintext: json(policy.max_plaintext ?? 1_048_576), timeout: json(policy.timeout ?? 5000),
      resolve_timeout: 2000, unwrap_timeout: 2000, protected: {expected: {}, permitted: ['kid', 'typ', 'cty', 'x5c']},
      key_resolver: () => api.ok({algorithm, key: handle}),
    });
    return result.ok ? {result, facts: {valid: true, payload: b64(result.value.plaintext)}} : {result};
  },
  'key_management.aes_kw/v1': async (_t, {inputs}) => {
    const algorithm = String(inputs.alg), kek = data(inputs.kek), wraps = inputs.operation === 'wrap';
    assert.ok(wraps || inputs.operation === 'unwrap', 'known operation');
    const refused = await wrongWidth(algorithm, kek);
    if (refused) return {result: refused};
    const result = await step(async () => wraps
      ? wrapBytes(await wrappingKey(kek, 'wrapKey'), data(inputs.key_data))
      : raw(await recover(specOf(algorithm), await wrappingKey(kek, 'unwrapKey'), data(inputs.wrapped), 256, null, READABLE)));
    return result.ok ? {result, facts: {[wraps ? 'wrapped' : 'key_data']: b64(result.value)}} : {result};
  },
  'key_management.ecdh_kdf/v1': async (_t, {inputs}) => {
    const key_bits = json(inputs.keydatalen) as 128 | 256;
    const result = await step(() => concatKdf(data(inputs.z), {algorithm_id: String(inputs.algorithm_id), apu: data(inputs.apu), apv: data(inputs.apv), key_bits}));
    return result.ok ? {result, facts: {output: b64(result.value)}} : {result};
  },
  'key_management.agree/v1': async (_t, {inputs}) => {
    const spec = specOf(inputs.alg), held = jwkOf(inputs.recipient_private);
    const made = await agreement({
      spec, enc: String(inputs.enc), recipient: agreed(jwkOf(inputs.recipient)), scalar: data(inputs.ephemeral_private),
      apu: data(inputs.apu), apv: data(inputs.apv), cek: inputs.cek ? data(inputs.cek) : undefined,
    });
    // The recipient's private key gives the same content key.
    const jwk = {...publicMembers(held), d: held.d} as {kty?: string};
    const key = await crypto.subtle.importKey('jwk', jwk, agreementParameters(String(held.crv)), false, ['deriveBits']);
    assert.deepEqual(await raw(await recover(spec, key, made.encryptedKey, 256, made.params, READABLE)), made.contentKey);
    const epk = {pairs: Object.entries(made.params.epk).sort(([a], [b]) => a < b ? -1 : 1)};
    return {result: api.ok(true), facts: {cek: b64(made.contentKey), encrypted_key: b64(made.encryptedKey), epk}};
  },
};

const KEMS: Readonly<Record<number, AgreementCurve>> = {16: 'P-256', 17: 'P-384', 32: 'X25519'};
/** The public members of a key in the order of the corpus. */
const publicPairs = (jwk: object) => ({pairs: Object.entries(jwk).sort(([a], [b]) => a < b ? -1 : 1).map(([name, member]) => [name, member as unknown])});
type NativeKey = Readonly<{algorithm: {name: string}; capabilities: string[]; material: {format: string; value: unknown}; state: string}>;
async function nativeKey(t: Cleanup, {algorithm, capabilities, material, state}: NativeKey): Promise<api.KeyHandle> {
  assert.ok(['raw', 'jwk'].includes(material.format) && ['live', 'released'].includes(state), 'known key');
  const held = material.format === 'raw' ? {aes: data(material.value)} : pairs(material.value);
  const handle = value(await api.Custody.local({jwe: algorithm.name}, held, {capabilities}));
  t.after(() => handle.release());
  if (state === 'released') value(await handle.release());
  return handle;
}
const derived: typeof surfaces = {
  'hpke.derive_key_pair/v1': async (_t, {inputs}) => {
    const kem = json(inputs.kem_id) as Kem, curve = KEMS[kem];
    assert.ok(curve, 'known KEM');
    const sk = await derivePrivateKey(kem, data(inputs.ikm));
    const key = await crypto.subtle.importKey('pkcs8', privateContainer(curve, sk), agreementParameters(curve), true, ['deriveBits']);
    const {x, y} = await crypto.subtle.exportKey('jwk', key), point = Buffer.concat([unb64(x), ...(y ? [unb64(y)] : [])]);
    return {result: api.ok(true), facts: {sk: b64(sk), pk: b64(y ? Buffer.concat([Uint8Array.of(4), point]) : point)}};
  },
  'custody.derive/v1': async (t, {inputs}) => {
    const {algorithm: {kind, name}, curve} = inputs.target as {algorithm: {kind: string; name: string}; curve: string | null};
    assert.ok(kind === 'http' || kind === 'jwe', 'known algorithm kind');
    const target = kind === 'http' ? name : {jwe: name}, options = curve === null ? {} : {curve};
    const parent = value(await api.Custody.local({derive: 'hkdf-sha256'}, {ikm: data(inputs.parent_ikm)}));
    t.after(() => parent.release());
    const child = value(await api.Custody.derive(parent, target, data(inputs.domain), options));
    t.after(() => child.release());
    const probe = inputs.probe as Json | undefined, context = value(api.withDeadline());
    if (probe?.message) return {result: api.ok(true), facts: {tag: b64(value(await child.sign(target, data(probe.message), context)))}};
    if (probe?.cek) return {result: api.ok(true), facts: {wrapped: b64(value(await child.wrap(target, data(probe.cek), context)).encrypted_key)}};
    return {result: api.ok(true), facts: {public_key: publicPairs(value(value(await child.publicKey()).jwk()))}};
  },
  'jwe.decrypt_many/v1': async (t, {inputs}) => {
    const items = inputs.items as Readonly<{token: string; expected: unknown}>[], handles = new Map<string, api.KeyHandle>();
    for (const [name, key] of Object.entries(inputs.keys as Record<string, NativeKey>)) handles.set(name, await nativeKey(t, key));
    // A resolver sees a header and no position. Equal headers must therefore have equal outcomes.
    const outcomes = new Map<string, {left: number; outcome: unknown}>();
    for (const {index, outcome} of inputs.resolver as Readonly<{index: unknown; outcome: unknown}>[]) {
      const header = JSON.stringify(value(parse(items[json(index) as number]!.token.split('.')[0]))), same = outcomes.get(header);
      if (same) assert.deepEqual(same.outcome, outcome);
      outcomes.set(header, {left: (same?.left ?? 0) + 1, outcome});
    }
    const result = await JWE.decryptMany(items.map(({token, expected}) => ({token, expected: pairs(expected)})), {
      algorithms: ['RSA-OAEP', 'RSA-OAEP-256', 'A128KW', 'A256KW', 'A128GCMKW', 'A256GCMKW', 'dir', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'],
      encryption: ['A128GCM', 'A256GCM'], max_plaintext: 1_048_576, timeout: 30_000, resolve_timeout: 10_000, unwrap_timeout: 10_000,
      max_tokens: 10_000, max_total_input: 67_108_864, max_total_plaintext: 67_108_864, protected: {permitted: []},
      key_resolver: ({algorithm, header}: {algorithm: string; header: unknown}) => {
        const planned = outcomes.get(JSON.stringify(header));
        assert.ok(planned && planned.left-- > 0, 'expected resolver call');
        if (planned.outcome === 'raise') throw new Error('The corpus resolver fails');
        return planned.outcome === 'error' ? {ok: false} : api.ok({algorithm, key: handles.get(String((planned.outcome as Json).key))});
      },
    });
    assert.deepEqual([...outcomes.values()].map(({left}) => left), [...outcomes].map(() => 0), 'each resolver ran');
    if (!result.ok) return {result};
    return {result, facts: {results: result.value.map((item, index) =>
      item.ok ? {index, plaintext: b64(item.value.plaintext)} : {index, rule_id: api.ruleId(item.error)})}};
  },
};

type Override = Readonly<{outcome: 'reject'; rule_id: string}> | Readonly<{outcome: 'not_applicable'; reason: string}>;
type Batch = Readonly<{surface: string; batch: Readonly<{file: string; item_format: string; count: unknown; not_applicable: unknown}>; overrides?: Readonly<Record<string, Override>>}>;
/** One published item: its result, and what a valid one produces. */
type Item = Readonly<{result: api.Result<Uint8Array>; expected: Uint8Array}>;
const gcmKey = (key: Uint8Array<ArrayBuffer>) => crypto.subtle.importKey('raw', key, {name: 'AES-GCM'}, false, ['unwrapKey', 'decrypt']);
async function sharedX25519(v: Json): Promise<Item> {
  // The vectors include values that are not reduced. An `epk` can hold one, and `PublicKey` refuses it.
  return {expected: hex(v.shared), result: await step(async () =>
    sharedSecret(await agreementPrivate('X25519', hex(v.private)), agreed(x25519(hex(v.public)))))};
}
const formats: Readonly<Record<string, (item: Json, group: Json) => Promise<Item>>> = {
  'wycheproof-aes-gcm/1': async (v, group) => {
    assert.equal(v.aad, '', 'AES-GCM key wrapping has no additional data');
    const algorithm = group.keySize === 256 ? 'A256GCMKW' : 'A128GCMKW', kek = hex(v.key), expected = hex(v.msg);
    const refused = await wrongWidth(algorithm, kek);
    if (refused) return {result: refused, expected};
    const member = (bytes: unknown) => api.encodeBase64Url(hex(bytes));
    return {expected, result: await step(async () => {
      const {params} = recipientParameters(specOf(algorithm), 'A256GCM', [['alg', algorithm], ['enc', 'A256GCM'], ['iv', member(v.iv)], ['tag', member(v.tag)]]);
      const key = await gcmKey(kek);
      // Web Crypto has no empty key, so an empty message is opened as data. It is never a content key.
      if (expected.length === 0) return new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: hex(v.iv)}, key, hex(String(v.ct) + String(v.tag))));
      return raw(await recover(specOf(algorithm), key, hex(v.ct), 256, params, READABLE));
    })};
  },
  'wycheproof-rsa-oaep/1': async (v, group) => {
    assert.deepEqual([v.label, group.sha, group.mgfSha], ['', 'SHA-256', 'SHA-256']);
    const expected = hex(v.msg), key = await crypto.subtle.importKey(
      'jwk', group.privateKeyJwk as webcrypto.JsonWebKey, {name: 'RSA-OAEP', hash: 'SHA-256'}, false, ['unwrapKey', 'decrypt']);
    return {expected, result: await step(async () => expected.length === 0
      ? new Uint8Array(await crypto.subtle.decrypt({name: 'RSA-OAEP'}, key, hex(v.ct)))
      : raw(await recover(specOf('RSA-OAEP-256'), key, hex(v.ct), 256, null, READABLE)))};
  },
  'wycheproof-aes-kw/1': async (v, group) => ({expected: hex(v.msg), result: await step(async () =>
    raw(await recover(specOf(group.keySize === 128 ? 'A128KW' : 'A256KW'), await wrappingKey(hex(v.key), 'unwrapKey'), hex(v.ct), 256, null, READABLE)))}),
  'wycheproof-ecdh/1': async (v, group) => ({expected: hex(v.shared), result: await step(async () => {
    const crv = group.curve === 'secp256r1' ? 'P-256' : 'P-384', width = crv === 'P-256' ? 32 : 48;
    const peer = value(value(await PublicKey.import(hex(v.public), 'spki')).jwk());
    assert.equal(peer.crv, crv);
    // Some published scalars have a sign byte, and some are short.
    const digits = String(v.private).replace(/^(?:00)+/, '');
    return sharedSecret(await agreementPrivate(crv, hex(digits.padStart(width * 2, '0'))), agreed(peer));
  })}),
  'wycheproof-x25519/1': sharedX25519,
  'rfc7748-x25519/1': sharedX25519,
  'rfc8037-epk/1': async v => {
    const made = await agreement({
      spec: specOf('ECDH-ES+A128KW'), enc: 'A128GCM', recipient: agreed(x25519(hex(v.public))), scalar: hex(v.private), cek: new Uint8Array(16),
    });
    assert.deepEqual({...made.params.epk}, v.epk);
    return sharedX25519(v);
  },
  'rfc7520-gcmkw/1': async v => {
    const {alg, key} = v.input as {alg: string; key: Json}, {iv, tag, encrypted_key} = v.encrypting_key as Json;
    const params = {iv: unb64(iv), tag: unb64(tag)};
    return {
      result: await step(async () => raw(await recover(specOf(alg), await gcmKey(unb64(key.k)), unb64(encrypted_key), 256, params, READABLE))),
      expected: unb64((v.generated as Json).cek),
    };
  },
};
/** Run every item against its published verdict, or against the corpus override that replaces it. */
async function runBatch({batch, overrides = {}}: Batch): Promise<void> {
  const published = JSON.parse(source(`corpus/${batch.file}`)) as Json | Json[], run = formats[batch.item_format];
  assert.ok(run, `known item format ${batch.item_format}`);
  const items: Readonly<{group: Json; item: Json}>[] = Array.isArray(published) ? published.map(item => ({group: {}, item}))
    : Array.isArray(published.testGroups) ? (published.testGroups as Json[]).flatMap(group => (group.tests as Json[]).map(item => ({group, item})))
    : [{group: {}, item: {...published, result: 'valid'}}];
  assert.equal(items.length, json(batch.count));
  const used = new Set<string>();
  let skipped = 0;
  for (const {group, item} of items) {
    const name = String(item.tcId ?? item.name ?? ''), override = Object.hasOwn(overrides, name) ? overrides[name] : undefined;
    if (override) used.add(name);
    if (override?.outcome === 'not_applicable') {skipped++; continue;}
    const {result, expected} = await run(item, group), at = `${batch.file} ${name}`;
    if (override) assert.equal(result.ok ? 'accepted' : api.ruleId(result.error), override.rule_id, at);
    else if (item.result === 'invalid') assert.equal(result.ok, false, at);
    else assert.equal(result.ok ? Buffer.from(result.value).toString('hex') : api.ruleId(result.error), Buffer.from(expected).toString('hex'), at);
  }
  assert.equal(skipped, json(batch.not_applicable));
  assert.equal(used.size, Object.keys(overrides).length, 'every override names an item');
}

const seen = new Map<string, number>(), batches = new Map<string, number>(), left = new Map<string, number>();
const count = (counts: Map<string, number>, name: string) => counts.set(name, (counts.get(name) ?? 0) + 1);
for (const directory of ['jose', 'jws', 'jwe', 'key_management', 'hpke', 'custody']) for (const name of readdirSync(new URL(`corpus/cases/${directory}/`, root)).sort()) {
  if (!name.endsWith('.json')) continue;
  const c = JSON.parse(source(`corpus/cases/${directory}/${name}`)) as Case | Batch, run = surfaces[c.surface] ?? keyManagement[c.surface] ?? derived[c.surface];
  if (!run) {count(left, c.surface); continue;}
  count(seen, c.surface);
  if ('batch' in c) {
    count(batches, c.batch.item_format);
    test(`corpus batch ${directory}/${name.slice(0, -5)}`, {timeout: 120_000}, () => runBatch(c));
    continue;
  }
  test(`corpus case ${directory}/${name.slice(0, -5)}`, async t => {
    const {result, facts} = await run(t, c);
    if (c.expected.rule_id !== undefined) assert.equal(result.ok ? 'accepted' : api.ruleId(result.error), c.expected.rule_id);
    else {
      assert.ok(result.ok, JSON.stringify(result));
      assert.deepEqual(facts, json(c.expected));
    }
  });
}
test('the corpus runner covers every JOSE and key-derivation surface', () => {
  assert.deepEqual(Object.fromEntries(seen), {
    'jose.decode_object/v1': 19, 'jws.sign': 5, 'jws.verify': 48, 'jws.verify_detached/v1': 2, 'jws.verify_quorum/v1': 4, 'jwe.protected/v1': 26,
    'jwe.decrypt': 46, 'key_management.aes_kw/v1': 13, 'key_management.agree/v1': 16, 'key_management.ecdh_kdf/v1': 1,
    'jwe.decrypt_many/v1': 2, 'custody.derive/v1': 7, 'hpke.derive_key_pair/v1': 7,
  });
  assert.deepEqual(Object.fromEntries(batches), Object.fromEntries(Object.keys(formats).map(format => [format, format === 'wycheproof-ecdh/1' ? 2 : 1])));
  // `custody-corpus.test.ts` runs the other custody surfaces.
  const elsewhere = ['custody.admission_commitment/v1', 'custody.mac/v1', 'custody.purpose/v1', 'custody.seed_check/v1'];
  assert.deepEqual([...left.keys()].filter(surface => !elsewhere.includes(surface)), []);
});
