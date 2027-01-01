// Keys derived from a root key over Web Crypto: HKDF-SHA256 (RFC 5869) with the library's own framing, then
// DeriveKeyPair (RFC 9180 Section 7.1.3) for an agreement key. The root is a non-extractable engine key. The
// callers overwrite every returned byte array.
import {concat} from '../custody/der.ts';
import {custodyError} from '../errors/types.ts';
import {encodeUtf8} from '../runtime.ts';
import {CURVE_ORDERS, type Spec} from './algorithm.ts';
import type {AgreementCurve} from './curve.ts';
import * as subtle from './subtle.ts';
const PREFIX = encodeUtf8('request-seal/derive/v1');
const HPKE = encodeUtf8('HPKE-v1');
/** The framing name and the width in bytes of one kind of derived key. */
type Family = Readonly<{name: string; width: number}>;
/** The KEM identifiers of RFC 9180 Section 7.1. */
export type Kem = 0x0010 | 0x0011 | 0x0020;
const kems: Readonly<Record<AgreementCurve, Kem>> = Object.freeze({'P-256': 0x0010, 'P-384': 0x0011, X25519: 0x0020});
const agreements: Readonly<Record<AgreementCurve, Family>> = Object.freeze({
  'P-256': Object.freeze({name: 'p256-dhkem', width: 32}),
  'P-384': Object.freeze({name: 'p384-dhkem', width: 48}),
  X25519: Object.freeze({name: 'x25519-dhkem', width: 32}),
});
const families: Readonly<Record<string, Family>> = Object.freeze({
  ed25519: Object.freeze({name: 'ed25519-seed', width: 32}),
  'hmac-sha256': Object.freeze({name: 'hmac-sha256-key', width: 32}),
  'jwe:A128KW': Object.freeze({name: 'aes128-key', width: 16}),
  'jwe:A256KW': Object.freeze({name: 'aes256-key', width: 32}),
});
/** The family of a derived key, or undefined for an algorithm that has none. An agreement key needs its curve. */
function familyFor({family, id}: Spec, curve: AgreementCurve | null): Family | undefined {
  if (family === 'ecdh') return curve === null ? undefined : agreements[curve];
  return Object.hasOwn(families, id) ? families[id] : undefined;
}
/** Whether a key of this algorithm can be derived. */
export function derivable(spec: Spec): boolean {
  return spec.family === 'ecdh' || Object.hasOwn(families, spec.id);
}
const twoBytes = (value: number): Uint8Array => Uint8Array.of(value >> 8, value & 255);
const framed = (bytes: Uint8Array): Uint8Array => concat(twoBytes(bytes.length), bytes);
async function hkdf(key: CryptoKey, hash: string, salt: Uint8Array<ArrayBuffer>, info: Uint8Array<ArrayBuffer>, width: number): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle.deriveBits({name: 'HKDF', hash, salt, info}, key, width * 8));
}
/** Whether a big-endian scalar is from 1 to one less than the order. It reads every byte, and makes no number of them. */
function validScalar(bytes: Uint8Array, order: bigint): boolean {
  let borrow = 0, any = 0, rest = order;
  for (let i = bytes.length - 1; i >= 0; i--) {
    const byte = bytes[i]!;
    borrow = byte - Number(rest & 255n) - borrow < 0 ? 1 : 0;
    any |= byte;
    rest >>= 8n;
  }
  return borrow === 1 && any !== 0;
}
/**
 * The private half of DeriveKeyPair, RFC 9180 Section 7.1.3. An empty salt makes HKDF-Extract the LabeledExtract of
 * the labeled input, so one derivation gives each candidate. A P curve has up to 256 candidates.
 */
export async function derivePrivateKey(kem: Kem, ikm: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const hash = kem === 0x0011 ? 'SHA-384' : 'SHA-256', width = kem === 0x0011 ? 48 : 32;
  const suite = concat(encodeUtf8('KEM'), twoBytes(kem)), labeled = concat(HPKE, suite, encodeUtf8('dkp_prk'), ikm);
  let key: CryptoKey;
  try {
    key = await subtle.importKey('raw', labeled, {name: 'HKDF'}, false, ['deriveBits']);
  } finally {
    labeled.fill(0);
  }
  const expand = (label: string, context: Uint8Array) =>
    hkdf(key, hash, new Uint8Array(), concat(twoBytes(width), HPKE, suite, encodeUtf8(label), context), width);
  if (kem === 0x0020) return expand('sk', new Uint8Array());
  const order = CURVE_ORDERS[kem === 0x0010 ? 'P-256' : 'P-384']!;
  for (let counter = 0; counter <= 255; counter++) {
    const candidate = await expand('candidate', Uint8Array.of(counter));
    if (validScalar(candidate, order)) return candidate;
    candidate.fill(0);
  }
  throw custodyError('invalid_key');
}
/** Derive the secret, the seed or the private scalar of one key. The domain separates the keys of one family. */
export async function deriveMaterial(root: CryptoKey, spec: Spec, curve: AgreementCurve | null, domain: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const family = familyFor(spec, curve);
  if (!family) throw custodyError('unsupported_algorithm');
  const info = concat(PREFIX, framed(encodeUtf8(family.name)), framed(domain));
  const derived = await hkdf(root, 'SHA-256', PREFIX, info, family.width);
  if (spec.family !== 'ecdh' || curve === null) return derived;
  try {
    return await derivePrivateKey(kems[curve], derived);
  } finally {
    derived.fill(0);
  }
}
const fromHex = (text: string): Uint8Array => Uint8Array.from(text.match(/../g)!, byte => parseInt(byte, 16));
// PrivateKeyInfo (RFC 5208) up to the private bytes: RFC 8410 for the Edwards and Montgomery curves, and RFC 5915
// without its optional public key for the P curves.
const containers: Readonly<Record<AgreementCurve | 'Ed25519', Uint8Array>> = Object.freeze({
  Ed25519: fromHex('302e020100300506032b657004220420'),
  X25519: fromHex('302e020100300506032b656e04220420'),
  'P-256': fromHex('3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420'),
  'P-384': fromHex('304e020100301006072a8648ce3d020106052b81040022043730350201010430'),
});
/** PKCS8 of a seed or a scalar without its public half, which the engine computes. */
export function privateContainer(curve: AgreementCurve | 'Ed25519', bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return concat(containers[curve], bytes);
}
