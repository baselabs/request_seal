import assert from 'node:assert/strict';
import {createECDH} from 'node:crypto';
import type {AnyKeyHandle} from '../../src/key_handle.ts';
import * as api from '../../src/index.ts';
import {resolveAlgorithm, type Spec} from '../../src/crypto/algorithm.ts';
import {agreementKey, type AgreementCurve} from '../../src/crypto/curve.ts';
import {derivePrivateKey, privateContainer, type Kem} from '../../src/crypto/derivation.ts';
import {agreedIdentity, agreeTo, concatKdf, recover, sharedSecret, wrapBytes, wrappingKey, type Target} from '../../src/crypto/key-management.ts';
import {publicMembers, publicMetadata, symmetricWidth, type Jwk} from '../../src/custody/jwk.ts';
import {joseError} from '../../src/errors/types.ts';
import {parse} from '../../src/jose/header.ts';
import {decoded, resolve} from './wire.ts';
import type {BatchCheck, BatchItem} from './batch.ts';
import type {CorpusCase, CorpusResources, Surface} from './loader.ts';

type Cleanup = Readonly<{after: (release: () => unknown) => void}>;
function value<T>(result: api.Result<T>): T {
  if (!result.ok) throw result.error;
  return result.value;
}

const {JWE, JWS, PublicKey, decodeJoseObject} = api;
type Json = Record<string, unknown>;
type Outcome = Readonly<{result: api.Result<unknown>; facts?: Json}>;
type Run = (cleanup: Cleanup, manifest: CorpusCase, resources: CorpusResources) => Promise<Outcome>;
const isObject = (input: unknown): input is Json => typeof input === 'object' && input !== null && !Array.isArray(input);
const only = (input: Json, name: string): boolean => Object.keys(input).join() === name;
const pairs = (input: unknown, resources: CorpusResources): Json => Object.fromEntries(decoded(input, resources));
const b64 = (bytes: Uint8Array) => ({b64: api.encodeBase64Url(bytes)});
const publicKey = async (jwk: unknown) => value(await PublicKey.import(publicMetadata(jwk as Json)));
async function local(t: Cleanup, algorithm: unknown, jwk: unknown): Promise<AnyKeyHandle> {
  const imported = algorithm === 'Ed25519' ? await api.Custody.ed25519.local(jwk) : await api.Custody.local({jws: algorithm}, jwk);
  const handle = value<AnyKeyHandle>(imported);
  t.after(() => handle.release());
  return handle;
}

const older = {expected: {}, permitted: ['kid', 'typ', 'cty', 'x5c', 'n', 'a', 's', 'x', 'padding'], embedded_key: 'refuse'};
function olderPolicy(t: Cleanup, policy: Json, jwk: unknown, resources: CorpusResources) {
  return {
    algorithms: policy.algorithms, timeout: policy.timeout === undefined ? 5000 : decoded(policy.timeout, resources), protected: older,
    key_resolver: async ({algorithm}: {algorithm: string}) => api.ok({algorithm, key: algorithm === 'HS256' ? await local(t, algorithm, jwk) : await publicKey(jwk)}),
  };
}
async function nativePolicy(t: Cleanup, policy: Json, {resolver, key}: Json, resources: CorpusResources) {
  const {embedded_key, expected, permitted} = policy.protected as Json;
  const handle = resolver === 'handle' ? await local(t, 'RS256', resolve({ref: {file: 'sources/rfc7515/rfc7515.json', pointer: '/A.2/key'}}, resources)) : undefined;
  const answer = async (embedded: unknown): Promise<unknown> => {
    if (resolver === 'embedded') return 'embedded';
    if (resolver === 'public') return embedded ?? await publicKey(resolve(key, resources));
    if (resolver === 'handle') return handle;
    if (resolver === 'closure') return () => api.ok(true);
    assert.equal(resolver, 'null', 'known resolver');
    return null;
  };
  return {
    algorithms: policy.algorithms, timeout: decoded(policy.timeout, resources), protected: {expected: pairs(expected, resources), permitted, embedded_key},
    key_resolver: async (request: {algorithm: string; embedded_key?: unknown}) => api.ok({algorithm: request.algorithm, key: await answer(request.embedded_key)}),
  };
}
function taggedNumbers(input: unknown): unknown {
  if (Array.isArray(input)) return input.map(taggedNumbers);
  if (isObject(input)) return Object.fromEntries(Object.entries(input).map(([name, value]) => [name, taggedNumbers(value)]));
  return typeof input === 'number' ? {int: String(input)} : input;
}
const verified = (result: api.Result<{payload: Uint8Array}>): Outcome =>
  result.ok ? {result, facts: {valid: true, payload: b64(result.value.payload)}} : {result};

const surfaces: Readonly<Record<string, Run>> = {
  'jose.decode_object/v1': async (_t, {inputs}, resources) => {
    const result = decodeJoseObject(decoded(inputs.bytes, resources), {max_bytes: decoded(inputs.max_bytes, resources)});
    return result.ok ? {result, facts: {object: taggedNumbers(result.value)}} : {result};
  },
  'jws.verify': async (t, {inputs, policy = {}}, resources) => {
    assert.ok(['compact,resolver', 'compact,key,resolver'].includes(Object.keys(inputs).sort().join()));
    return verified(await JWS.verify(decoded(inputs.compact, resources), await nativePolicy(t, policy, inputs, resources)));
  },
  'jws.verify_detached/v1': async (t, {inputs, policy = {}}, resources) =>
    verified(await JWS.verifyDetached(decoded(inputs.compact, resources), decoded(inputs.payload, resources), olderPolicy(t, policy, resolve(inputs.key, resources), resources))),
  'jws.verify_quorum/v1': async (_t, {inputs, policy = {}}, resources) => {
    const signers: Json = {};
    for (const [kid, pin] of Object.entries(inputs.signers as Record<string, Json>)) signers[kid] = {algorithm: pin.algorithm, key: await publicKey(resolve(pin.key, resources))};
    const result = await JWS.verifyQuorum((inputs.tokens as unknown[]).map(token => decoded(token, resources)), {
      signers, mode: decoded(policy.mode, resources), timeout: decoded(policy.timeout, resources), protected: {expected: {}, permitted: [], embedded_key: 'refuse'},
    });
    return result.ok ? {result, facts: {payload: b64(result.value.payload), signer_thumbprints: result.value.signer_thumbprints}} : {result};
  },
  'jwe.protected/v1': async (_t, {inputs}, resources) => {
    const {expected, permitted} = inputs.policy as Json;
    let resolved = false;
    const result = await JWE.decrypt(inputs.token, {
      algorithms: ['RSA-OAEP-256', 'RSA-OAEP', 'A128GCMKW', 'A256GCMKW', 'dir'], encryption: ['A128GCM', 'A256GCM'],
      max_plaintext: 1_048_576, timeout: 30_000, resolve_timeout: 10_000, unwrap_timeout: 10_000,
      protected: {expected: pairs(expected, resources), permitted}, key_resolver: () => {resolved = true; return {ok: false};},
    });
    // The case tests admission only. An unknown key is past every admission check.
    const admitted = resolved && !result.ok && result.error.reason === 'unknown_key';
    return admitted ? {result: api.ok(true), facts: {accepted: true}} : {result};
  },
};

// The key-management vectors test single steps, with keys that no public operation takes: 24-byte key data and a
// content key for AES-CBC. These steps are the library's own functions. They throw plain errors.
const specOf = (jwe: unknown): Spec => value(resolveAlgorithm({jwe}, true));
function hex(input: unknown): Uint8Array<ArrayBuffer> {
  if (typeof input !== 'string' || !/^(?:[0-9a-f]{2})*$/i.test(input)) throw new Error('Invalid hexadecimal bytes');
  return new Uint8Array(Buffer.from(input, 'hex'));
}
const unb64 = (input: unknown) => new Uint8Array(Buffer.from(String(input), 'base64url'));
function data(input: unknown, resources: CorpusResources): Uint8Array<ArrayBuffer> {
  const bytes: unknown = decoded(input, resources);
  if (!(bytes instanceof Uint8Array)) throw new Error('Invalid bytes');
  return new Uint8Array(bytes);
}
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
  if (handle.ok) await handle.value.release();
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
const jwkOf = (input: unknown, resources: CorpusResources): Json => isObject(input) && only(input, 'pairs') ? pairs(input, resources) : resolve(input, resources) as Json;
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
  'key_management.aes_kw/v1': async (t, {inputs}, resources) => {
    const algorithm = String(inputs.alg), kek = data(inputs.kek, resources), wraps = inputs.operation === 'wrap';
    assert.ok(wraps || inputs.operation === 'unwrap', 'known operation');
    const refused = await wrongWidth(algorithm, kek);
    if (refused) return {result: refused};
    if (wraps) {
      const bytes = data(inputs.key_data, resources);
      if (bytes.length === 16 || bytes.length === 32) {
        const handle = value(await api.Custody.local({jwe: algorithm}, {aes: kek}));
        t.after(() => handle.release());
        const result = await handle.wrap({jwe: algorithm}, bytes, value(api.withDeadline()));
        return result.ok ? {result, facts: {wrapped: b64(result.value.encrypted_key)}} : {result};
      }
      // RFC 3394 §4.5 wraps 24 bytes. The public handle only wraps 16- and 32-byte JWE content keys.
      const result = await step(async () => wrapBytes(await wrappingKey(kek, 'wrapKey'), bytes));
      return result.ok ? {result, facts: {wrapped: b64(result.value)}} : {result};
    }
    // The public handle confines the recovered content key. RFC 3394 compares its raw bytes.
    const result = await step(async () => raw(await recover(specOf(algorithm), await wrappingKey(kek, 'unwrapKey'), data(inputs.wrapped, resources), 256, null, READABLE)));
    return result.ok ? {result, facts: {key_data: b64(result.value)}} : {result};
  },
  'key_management.ecdh_kdf/v1': async (_t, {inputs}, resources) => {
    const key_bits = decoded(inputs.keydatalen, resources) as 128 | 256;
    const result = await step(() => concatKdf(data(inputs.z, resources), {algorithm_id: String(inputs.algorithm_id), apu: data(inputs.apu, resources), apv: data(inputs.apv, resources), key_bits}));
    return result.ok ? {result, facts: {output: b64(result.value)}} : {result};
  },
  'key_management.agree/v1': async (_t, {inputs}, resources) => {
    const spec = specOf(inputs.alg), held = jwkOf(inputs.recipient_private, resources);
    const made = await agreement({
      spec, enc: String(inputs.enc), recipient: agreed(jwkOf(inputs.recipient, resources)), scalar: data(inputs.ephemeral_private, resources),
      apu: data(inputs.apu, resources), apv: data(inputs.apv, resources), cek: inputs.cek ? data(inputs.cek, resources) : undefined,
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
async function nativeKey(t: Cleanup, {algorithm, capabilities, material, state}: NativeKey, resources: CorpusResources): Promise<api.KeyHandle> {
  assert.ok(['raw', 'jwk'].includes(material.format) && ['live', 'released'].includes(state), 'known key');
  const held = material.format === 'raw' ? {aes: data(material.value, resources)} : pairs(material.value, resources);
  const handle = value(await api.Custody.local({jwe: algorithm.name}, held, {capabilities}));
  t.after(() => handle.release());
  if (state === 'released') value(await handle.release());
  return handle;
}
const derived: typeof surfaces = {
  'hpke.derive_key_pair/v1': async (_t, {inputs}, resources) => {
    const kem = decoded(inputs.kem_id, resources) as Kem, curve = KEMS[kem];
    assert.ok(curve, 'known KEM');
    const sk = await derivePrivateKey(kem, data(inputs.ikm, resources));
    const key = await crypto.subtle.importKey('pkcs8', privateContainer(curve, sk), agreementParameters(curve), true, ['deriveBits']);
    const {x, y} = await crypto.subtle.exportKey('jwk', key), point = Buffer.concat([unb64(x), ...(y ? [unb64(y)] : [])]);
    return {result: api.ok(true), facts: {sk: b64(sk), pk: b64(y ? Buffer.concat([Uint8Array.of(4), point]) : point)}};
  },
  'custody.derive/v1': async (t, {inputs}, resources) => {
    const {algorithm: {kind, name}, curve} = inputs.target as {algorithm: {kind: string; name: string}; curve: string | null};
    assert.ok(kind === 'http' || kind === 'jwe', 'known algorithm kind');
    const target = kind === 'http' ? name : {jwe: name}, options = curve === null ? {} : {curve};
    const parent = value(await api.Custody.local({derive: 'hkdf-sha256'}, {ikm: data(inputs.parent_ikm, resources)}));
    t.after(() => parent.release());
    const child = value(await api.Custody.derive(parent, target, data(inputs.domain, resources), options));
    t.after(() => child.release());
    const probe = inputs.probe as Json | undefined, context = value(api.withDeadline());
    if (probe?.message) return {result: api.ok(true), facts: {tag: b64(value(await child.sign(target, data(probe.message, resources), context)))}};
    if (probe?.cek) return {result: api.ok(true), facts: {wrapped: b64(value(await child.wrap(target, data(probe.cek, resources), context)).encrypted_key)}};
    return {result: api.ok(true), facts: {public_key: publicPairs(value(value(await child.publicKey()).jwk()))}};
  },
  'jwe.decrypt_many/v1': async (t, {inputs}, resources) => {
    const items = inputs.items as Readonly<{token: string; expected: unknown}>[], handles = new Map<string, api.KeyHandle>();
    for (const [name, key] of Object.entries(inputs.keys as Record<string, NativeKey>)) handles.set(name, await nativeKey(t, key, resources));
    // A resolver sees a header and no position. Equal headers must therefore have equal outcomes.
    const outcomes = new Map<string, {left: number; outcome: unknown}>();
    for (const {index, outcome} of inputs.resolver as Readonly<{index: unknown; outcome: unknown}>[]) {
      const header = JSON.stringify(value(parse(items[decoded(index, resources) as number]!.token.split('.')[0]))), same = outcomes.get(header);
      if (same) assert.deepEqual(same.outcome, outcome);
      outcomes.set(header, {left: (same?.left ?? 0) + 1, outcome});
    }
    let unexpectedResolver = false;
    const result = await JWE.decryptMany(items.map(({token, expected}) => ({token, expected: pairs(expected, resources)})), {
      algorithms: ['RSA-OAEP', 'RSA-OAEP-256', 'A128KW', 'A256KW', 'A128GCMKW', 'A256GCMKW', 'dir', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'],
      encryption: ['A128GCM', 'A256GCM'], max_plaintext: 1_048_576, timeout: 30_000, resolve_timeout: 10_000, unwrap_timeout: 10_000,
      max_tokens: 10_000, max_total_input: 67_108_864, max_total_plaintext: 67_108_864, protected: {permitted: []},
      key_resolver: ({algorithm, header}: {algorithm: string; header: unknown}) => {
        const planned = outcomes.get(JSON.stringify(header));
        if (!planned || planned.left <= 0) {
          unexpectedResolver = true;
          throw new Error('Unexpected resolver call');
        }
        planned.left--;
        if (planned.outcome === 'raise') throw new Error('The corpus resolver fails');
        return planned.outcome === 'error' ? {ok: false} : api.ok({algorithm, key: handles.get(String((planned.outcome as Json).key))});
      },
    });
    assert.equal(unexpectedResolver, false);
    assert.deepEqual([...outcomes.values()].map(({left}) => left), [...outcomes].map(() => 0), 'each resolver ran');
    if (!result.ok) return {result};
    return {result, facts: {results: result.value.map((item, index) =>
      item.ok ? {index: {int: String(index)}, plaintext: b64(item.value.plaintext)} : {index: {int: String(index)}, rule_id: api.ruleId(item.error)})}};
  },
};

/** One published item: its result, and what a valid one produces. */
type Item = Readonly<{result: api.Result<Uint8Array>; expected: Uint8Array}>;
const gcmKey = (key: Uint8Array<ArrayBuffer>) => crypto.subtle.importKey('raw', key, {name: 'AES-GCM'}, false, ['unwrapKey']);
async function sharedX25519(v: Json): Promise<Item> {
  // The vectors include values that are not reduced. An `epk` can hold one, and `PublicKey` refuses it.
  return {expected: hex(v.shared), result: await step(async () =>
    sharedSecret(await agreementPrivate('X25519', hex(v.private)), agreed(x25519(hex(v.public)))))};
}
const formats: Readonly<Record<string, (item: Json, group: Json) => Promise<Item>>> = {
  'wycheproof-aes-kw/1': async (v, group) => ({expected: hex(v.msg), result: await step(async () =>
    raw(await recover(specOf(group.keySize === 128 ? 'A128KW' : 'A256KW'), await wrappingKey(hex(v.key), 'unwrapKey'), hex(v.ct), 256, null, READABLE)))}),
  'wycheproof-ecdh/1': async (v, group) => ({expected: hex(v.shared), result: await step(async () => {
    const crv = group.curve === 'secp256r1' ? 'P-256' : 'P-384', width = crv === 'P-256' ? 32 : 48;
    const imported = await PublicKey.import(hex(v.public), 'spki');
    if (!imported.ok) throw joseError('decryption_failed', 'crypto');
    const peer = value(imported.value.jwk());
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

/** The numbered values read from published JSON preserve lexemes until the adapter uses them. */
function sourceNumbers(input: unknown): unknown {
  if (Array.isArray(input)) return input.map(sourceNumbers);
  if (!isObject(input)) return input;
  if (input.kind === 'number' && typeof input.lexeme === 'string') return Number(input.lexeme);
  return Object.fromEntries(Object.entries(input).map(([key, value]) => [key, sourceNumbers(value)]));
}
export const extraJoseFormats = Object.keys(formats);
export async function extraJoseBatch(item: BatchItem, manifest: Record<string, any>): Promise<BatchCheck> {
  const override = manifest.overrides?.[item.id];
  const expected = override?.outcome === 'reject' ? {rule_id: override.rule_id} : item.value.result ?? 'valid';
  try {
    const run = formats[manifest.batch.item_format];
    if (!run) throw new Error('Unknown format');
    const {result, expected: bytes} = await run(sourceNumbers(item.value) as Json, sourceNumbers(item.parent ?? {}) as Json);
    const actual = result.ok ? 'valid' : {rule_id: api.ruleId(result.error)};
    const ok = override?.outcome === 'reject' ? !result.ok && api.ruleId(result.error) === override.rule_id
      : expected === 'invalid' ? !result.ok
      : (expected === 'valid' || expected === 'acceptable') && result.ok && Buffer.from(result.value).equals(bytes);
    return {ok, expected, actual};
  } catch {
    return {ok: false, expected, actual: 'unexpected_item_shape'};
  }
}

export function extraJoseSurface(name: string): Surface {
  const run = surfaces[name] ?? keyManagement[name] ?? derived[name];
  if (!run) throw new Error('Unknown JOSE surface');
  return async (manifest, resources) => {
    const cleanup: (() => unknown)[] = [];
    try {
      const {result, facts} = await run({after: release => cleanup.push(release)}, manifest, resources);
      if (!result.ok) return result;
      if (!facts) return {ok: false, loaderReason: 'invalid_manifest'};
      if (facts.valid === true) {
        const {valid: _valid, ...rest} = facts;
        return api.ok({valid: true, facts: rest});
      }
      return api.ok({facts});
    } catch (error) {
      return api.isRequestSealError(error) ? api.err(error) : {ok: false, loaderReason: 'invalid_manifest'};
    } finally {
      for (const release of cleanup.reverse()) await release();
    }
  };
}
