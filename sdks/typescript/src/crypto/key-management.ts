// JWE key management over Web Crypto: RSA-OAEP, AES key wrap, AES-GCM key wrap and ECDH-ES (RFC 7518 Section 4,
// RFC 8037 Section 3.2). Local custody and encryption share these functions. They throw on every failure, and
// their callers report it. A recovered content key goes straight into the engine and is never JavaScript bytes.
import {snapshotData} from '../brand.ts';
import {publicMembers, type Jwk} from '../custody/jwk.ts';
import {encodeUtf8} from '../runtime.ts';
import {importParameters, type Spec} from './algorithm.ts';
import {agreementKey, type AgreementCurve} from './curve.ts';
import {binaryByteLength, boundedBinary} from './primitive.ts';
import * as subtle from './subtle.ts';
/** What an ECDH-ES unwrap needs beside the encrypted key. */
export type KeyAgreementParams = Readonly<{
  /** The sender's ephemeral public key as a JWK with exactly the public members of its type. */
  epk: Readonly<Record<string, unknown>>;
  /** The `enc` value for direct agreement, otherwise the `alg` value. */
  algorithm_id: string;
  /** PartyUInfo, empty when the header has no `apu`. */
  apu: Uint8Array<ArrayBuffer>;
  /** PartyVInfo, empty when the header has no `apv`. */
  apv: Uint8Array<ArrayBuffer>;
  /** The width of the agreed key. With AES key wrap it can differ from the content key's. */
  key_bits: 128 | 256;
}>;
/** The inputs of the Concat KDF beside the shared secret. */
export type Derivation = Omit<KeyAgreementParams, 'epk'>;
/** What an AES-GCM key unwrap needs beside the encrypted key. */
export type GcmKeyWrapParams = Readonly<{
  /** The 12-byte initialization vector. */
  iv: Uint8Array<ArrayBuffer>;
  /** The 16-byte authentication tag. */
  tag: Uint8Array<ArrayBuffer>;
}>;
/** The values that an unwrap takes from a JWE header. RSA-OAEP, AES key wrap and `dir` have none. */
export type UnwrapParams = GcmKeyWrapParams | KeyAgreementParams;
/** The Web Crypto usages of the keys that custody holds. */
export type KeyUse = 'encrypt' | 'decrypt' | 'sign' | 'verify' | 'wrapKey' | 'unwrapKey' | 'deriveBits';
/** Where a recovered key goes. Only a non-extractable content decryption key leaves the library. */
export type Target = Readonly<{
  algorithm: Readonly<{name: string; hash?: string; length?: number}>;
  extractable: boolean;
  usages: readonly KeyUse[];
}>;
const PARTY_MAX_BYTES = 1024;
const AES_KW = Object.freeze({name: 'AES-KW'});
const hidden = () => new Error('Key management failed');
function ensure(value: unknown): asserts value {
  if (!value) throw hidden();
}
const contentTarget = (length: number): Target => ({algorithm: {name: 'AES-GCM', length}, extractable: false, usages: ['decrypt']});
/** Whether two party values can stand together. Two empty values mean that both are absent. */
export function partiesAllowed(apu: Uint8Array, apv: Uint8Array): boolean {
  return apu.length <= PARTY_MAX_BYTES && apv.length <= PARTY_MAX_BYTES &&
    (apu.length === 0 || apu.length !== apv.length || apu.some((byte, i) => byte !== apv[i]));
}
/** The KDF identity and width of the agreed key for an algorithm and its content key width. */
export function agreedIdentity(spec: Spec, encryption: string, length: 128 | 256): Pick<Derivation, 'algorithm_id' | 'key_bits'> {
  return spec.width === 0
    ? {algorithm_id: encryption, key_bits: length}
    : {algorithm_id: spec.jose, key_bits: spec.width === 16 ? 128 : 256};
}
/** Copy a byte field of exactly `size` bytes, or of at most `size` when `exact` is false. */
function field(input: unknown, size: number, exact = true): Uint8Array<ArrayBuffer> | undefined {
  if (!boundedBinary(input, size) || exact && binaryByteLength(input) !== size) return undefined;
  return new Uint8Array(input);
}
/**
 * Read the closed `params` object of an unwrap. Null means that the algorithm has none, and
 * undefined marks a missing, extra or wrong field.
 */
export function unwrapParams(spec: Spec, input: unknown, length: 128 | 256): UnwrapParams | null | undefined {
  if (spec.family === 'gcmkw') {
    const read = snapshotData(input, ['iv', 'tag']);
    if (!read.ok) return undefined;
    const iv = field(read.value.iv, 12), tag = field(read.value.tag, 16);
    return iv && tag ? Object.freeze({iv, tag}) : undefined;
  }
  if (spec.family !== 'ecdh') return input === undefined || snapshotData(input, []).ok ? null : undefined;
  const read = snapshotData(input, ['epk', 'apu', 'apv', 'algorithm_id', 'key_bits']);
  if (!read.ok) return undefined;
  const apu = field(read.value.apu, PARTY_MAX_BYTES, false), apv = field(read.value.apv, PARTY_MAX_BYTES, false);
  const identity = agreedIdentity(spec, length === 128 ? 'A128GCM' : 'A256GCM', length);
  if (!apu || !apv || !partiesAllowed(apu, apv) ||
    read.value.algorithm_id !== identity.algorithm_id || read.value.key_bits !== identity.key_bits) return undefined;
  const epk = agreementKey(read.value.epk);
  return typeof epk === 'string' ? undefined : Object.freeze({epk, apu, apv, ...identity});
}
/** RFC 7518 Section 4.6.2. One SHA-256 round covers every agreed key of up to 256 bits. */
export async function concatKdf(secret: Uint8Array, {algorithm_id, apu, apv, key_bits}: Derivation): Promise<Uint8Array<ArrayBuffer>> {
  const fields = [encodeUtf8(algorithm_id), apu, apv];
  const input = new Uint8Array(4 + secret.length + fields.reduce((n, bytes) => n + 4 + bytes.length, 0) + 4);
  const view = new DataView(input.buffer);
  view.setUint32(0, 1);
  input.set(secret, 4);
  let at = 4 + secret.length;
  for (const bytes of fields) {
    view.setUint32(at, bytes.length);
    input.set(bytes, at + 4);
    at += 4 + bytes.length;
  }
  view.setUint32(at, key_bits);
  try {
    const digest = new Uint8Array(await subtle.digest('SHA-256', input)), key = digest.slice(0, key_bits / 8);
    digest.fill(0);
    return key;
  } finally {
    input.fill(0);
  }
}
/** The curve of an agreement key. Web Crypto names X25519 in the algorithm itself. */
function curveOf(key: CryptoKey): string | undefined {
  const {name, namedCurve} = key.algorithm as {name: string; namedCurve?: string};
  return name === 'X25519' ? name : namedCurve;
}
function agreementParameters(curve: string): {name: string; namedCurve?: string} {
  return curve === 'X25519' ? {name: curve} : {name: 'ECDH', namedCurve: curve};
}
/** Agree with a checked public key. The caller overwrites the result. */
export async function sharedSecret(key: CryptoKey, peer: Jwk): Promise<Uint8Array<ArrayBuffer>> {
  const curve = curveOf(key);
  ensure(curve !== undefined && curve === peer.crv);
  const other = await subtle.importKey('jwk', publicMembers(peer) as {kty?: string}, agreementParameters(curve), false, []);
  const secret = new Uint8Array(await subtle.deriveBits(
    {name: key.algorithm.name, public: other}, key, curve === 'P-384' ? 384 : 256));
  // RFC 8037 Section 6.1: an all-zero X25519 secret comes from a low-order point. Each byte is read.
  let bits = 0;
  for (const byte of secret) bits |= byte;
  ensure(curve !== 'X25519' || bits !== 0);
  return secret;
}
/** The key that both parties derive from their agreement. The caller overwrites the result. */
async function agreedKey(key: CryptoKey, peer: Jwk, derivation: Derivation): Promise<Uint8Array<ArrayBuffer>> {
  const secret = await sharedSecret(key, peer);
  try {
    return await concatKdf(secret, derivation);
  } finally {
    secret.fill(0);
  }
}
/** RFC 3394 key wrap. An HMAC key carries the bytes, because `wrapKey` takes a key and HMAC allows each length. */
export async function wrapBytes(kek: CryptoKey, bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const copy = new Uint8Array(bytes);
  try {
    const carrier = await subtle.importKey('raw', copy, {name: 'HMAC', hash: 'SHA-256'}, true, ['sign']);
    return new Uint8Array(await subtle.wrapKey('raw', carrier, kek, AES_KW));
  } finally {
    copy.fill(0);
  }
}
/** Import the bytes of an AES key-wrapping key for one operation. */
export function wrappingKey(bytes: Uint8Array<ArrayBuffer>, usage: 'wrapKey' | 'unwrapKey'): Promise<CryptoKey> {
  return subtle.importKey('raw', bytes, AES_KW, false, [usage]);
}
/** Encrypt a content key to an RSA public key. */
export async function rsaEncrypt(spec: Spec, recipient: Jwk, cek: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const key = await subtle.importKey('jwk', publicMembers(recipient) as {kty?: string}, importParameters(spec), false, ['encrypt']);
  return new Uint8Array(await subtle.encrypt({name: spec.name}, key, cek));
}
/** An ephemeral agreement key and its public members. */
export type Ephemeral = Readonly<{key: CryptoKey; epk: Jwk}>;
/** Generate the one-time key of a sender on the recipient's curve. */
export async function ephemeralKey(curve: AgreementCurve): Promise<Ephemeral> {
  const created = await subtle.generateKey(agreementParameters(curve) as Parameters<typeof subtle.generateKey>[0], false, ['deriveBits']);
  ensure('privateKey' in created);
  return {key: created.privateKey, epk: publicMembers(await subtle.exportKey('jwk', created.publicKey) as Jwk)};
}
/** A content key and its encrypted form. The caller overwrites the content key. */
export type Agreed = Readonly<{contentKey: Uint8Array<ArrayBuffer>; encryptedKey: Uint8Array<ArrayBuffer>}>;
/** Agree a content key with a recipient, or wrap `cek` under the agreed key when the algorithm has AES key wrap. */
export async function agreeTo(
  spec: Spec, recipient: Jwk, derivation: Derivation, ephemeral: Ephemeral, cek: () => Uint8Array<ArrayBuffer>,
): Promise<Agreed> {
  const agreed = await agreedKey(ephemeral.key, recipient, derivation);
  if (spec.width === 0) return {contentKey: agreed, encryptedKey: new Uint8Array()};
  let kek: CryptoKey;
  try {
    kek = await wrappingKey(agreed, 'wrapKey');
  } finally {
    agreed.fill(0);
  }
  const contentKey = cek();
  try {
    return {contentKey, encryptedKey: await wrapBytes(kek, contentKey)};
  } catch (e) {
    contentKey.fill(0);
    throw e;
  }
}
async function openInto(
  key: CryptoKey, wrapped: Uint8Array<ArrayBuffer>, how: {name: string; iv?: Uint8Array<ArrayBuffer>; tagLength?: number}, to: Target,
): Promise<CryptoKey> {
  return subtle.unwrapKey('raw', wrapped, key, how, to.algorithm, to.extractable, [...to.usages]);
}
/** RFC 3394 Section 2.2.2: the shortest wrapped key has three 64-bit blocks. */
async function openWrapped(kek: CryptoKey, wrapped: Uint8Array<ArrayBuffer>, target: Target): Promise<CryptoKey> {
  ensure(wrapped.length >= 24 && wrapped.length % 8 === 0);
  return openInto(kek, wrapped, AES_KW, target);
}
/**
 * Recover the key in `wrapped` into `target`, by default a content decryption key of `length` bits.
 * `key` is the private, shared or direct key of custody.
 */
export async function recover(
  spec: Spec, key: CryptoKey, wrapped: Uint8Array<ArrayBuffer>, length: number, params: UnwrapParams | null, target = contentTarget(length),
): Promise<CryptoKey> {
  const recovered = await recoverInto(spec, key, wrapped, params, target);
  const actual = (recovered.algorithm as {name: string; length?: number}).length;
  ensure(target.algorithm.name !== 'AES-GCM' || actual === length);
  return recovered;
}
async function recoverInto(
  spec: Spec, key: CryptoKey, wrapped: Uint8Array<ArrayBuffer>, params: UnwrapParams | null, target: Target,
): Promise<CryptoKey> {
  switch (spec.family) {
    case 'rsa':
      ensure(wrapped.length === Math.ceil((key.algorithm as {name: string; modulusLength: number}).modulusLength / 8));
      return openInto(key, wrapped, {name: spec.name}, target);
    case 'kw':
      return openWrapped(key, wrapped, target);
    case 'gcmkw': {
      ensure(params && 'iv' in params);
      const sealed = new Uint8Array(wrapped.length + params.tag.length);
      sealed.set(wrapped);
      sealed.set(params.tag, wrapped.length);
      return openInto(key, sealed, {name: spec.name, iv: params.iv, tagLength: 128}, target);
    }
    case 'dir':
      ensure(wrapped.length === 0);
      return key;
    case 'ecdh': {
      ensure(params && 'epk' in params);
      const agreed = await agreedKey(key, params.epk, params);
      try {
        if (spec.width !== 0) return await openWrapped(await wrappingKey(agreed, 'unwrapKey'), wrapped, target);
        ensure(wrapped.length === 0);
        return await subtle.importKey('raw', agreed, target.algorithm, target.extractable, [...target.usages]);
      } finally {
        agreed.fill(0);
      }
    }
    default:
      throw hidden();
  }
}
