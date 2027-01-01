import {signs, type CustodyAlgorithm, type Spec} from '../crypto/algorithm.ts';
import * as subtle from '../crypto/subtle.ts';
import {decodeBase64Url} from '../bytes.ts';
import {denyOption, screened, thumbprintId, type DenySet} from '../deny_set.ts';
import type {Reason} from '../errors/parity.ts';
import {compact, headerValue, parse} from '../jose/header.ts';
import {PublicKey} from '../public_key.ts';
import {sameBytes} from '../replay/frame.ts';
import type {Result} from '../result.ts';
import {decodeUtf8, encodeUtf8} from '../runtime.ts';
import {parseSignatureBase} from '../signature-base/index.ts';
import {parameters} from '../signature-fields.ts';

/** The protocol a key's algorithm belongs to. */
export type OperationFamily = 'http' | 'jws' | 'jwe' | 'derive';
/** What a caller signs: raw bytes, an HTTP signature base, or a compact JWS signing input. */
export type SigningOperation = 'raw' | 'http' | 'jws';
/** The bounds and the exact use that a handle passes with each key operation. */
export type CustodyRequest = Readonly<{
  /** The largest input the handle passes on. */
  maxBytes: number;
  /** The purpose the caller asked for. Null asks for an unassigned key. */
  issuedFor: string | null;
  /** The requested protocol. `confirm` marks the handle's own key confirmation challenge. */
  operation: SigningOperation | 'confirm';
  /** A copy of the SHA-256 digest the caller declared for the input, when there is one. */
  declaredDigest?: Uint8Array<ArrayBuffer>;
}>;
/** The algorithm and purpose that a custodian retains for its key. */
export type SigningAssignment = Readonly<{
  /** The key's exact algorithm. */
  algorithm: CustodyAlgorithm;
  /** The key's purpose, or null for an unassigned key. */
  issuedFor: string | null;
}>;
/** One consistent reading of a custodian's algorithm, purpose, and public key. */
export type CustodyBinding = SigningAssignment & Readonly<{
  /** The public half of the same key, or null when the key has none to give. */
  publicKey: PublicKey | null;
}>;

/** Custody that can be released while a callback, a store, or a key is still working. */
export class Lifetime {
  #ended = false;
  readonly #waiting = new Set<() => void>();
  get ended(): boolean {return this.#ended;}
  end(): void {
    this.#ended = true;
    for (const stop of this.#waiting) stop();
    this.#waiting.clear();
  }
  /** Wait for work or for the release, whichever is first. The release gives undefined and does not stop the work. */
  until<T>(work: Promise<T>): Promise<T | undefined> {
    return new Promise((resolve, reject) => {
      const stop = () => resolve(undefined);
      if (this.#ended) stop();
      else this.#waiting.add(stop);
      work.then(value => {this.#waiting.delete(stop); resolve(value);}, error => {this.#waiting.delete(stop); reject(error);});
    });
  }
}

/** Run at most `size` tasks at once, in the order in which they come. */
export function lanes(size: number): <T>(work: () => Promise<T>) => Promise<T> {
  const waiting: (() => void)[] = [];
  let active = 0, next = 0;
  return async work => {
    if (active < size) active++;
    else await new Promise<void>(resolve => {waiting.push(resolve);});
    try {
      return await work();
    } finally {
      // A finished task gives its place to the next one. The index keeps a long queue linear.
      const start = waiting[next];
      if (start) {next++; start();} else active--;
    }
  };
}

const CONFIRMATION = encodeUtf8('request-seal custody confirmation v1\0');
const CHALLENGE_BYTES = 32;
/** A fresh confirmation input. Two calls never return the same bytes. */
export function confirmationChallenge(): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(CONFIRMATION.length + CHALLENGE_BYTES);
  bytes.set(CONFIRMATION);
  bytes.set(subtle.random(new Uint8Array(CHALLENGE_BYTES)), CONFIRMATION.length);
  return bytes;
}
function isConfirmation(bytes: Uint8Array): boolean {
  return bytes.length === CONFIRMATION.length + CHALLENGE_BYTES && sameBytes(bytes.subarray(0, CONFIRMATION.length), CONFIRMATION);
}
/** The same public components without the restrictions of their JWK or key type. */
export async function unrestricted(key: PublicKey): Promise<Result<PublicKey>> {
  const components = key.identityBytes();
  return components.ok ? PublicKey.import(JSON.parse(decodeUtf8(components.value)), 'jwk') : components;
}

type Admission = Readonly<{deny: DenySet | null; expected: string | null}>;
/** Check the `deny` and `expectedThumbprint` options of a new handle. Undefined marks a bad value. */
export function admissionOptions(options: Readonly<{deny?: unknown; expectedThumbprint?: unknown}>): Admission | undefined {
  const deny = denyOption(options);
  const expected: unknown = Object.hasOwn(options, 'expectedThumbprint') ? options.expectedThumbprint : null;
  if (deny === undefined || Object.hasOwn(options, 'expectedThumbprint') && !thumbprintId(expected)) return undefined;
  return Object.freeze({deny, expected: thumbprintId(expected) ? expected : null});
}
/** Why a new handle cannot use this key. A symmetric key has no public half to compare. */
export async function refusedKey(key: PublicKey | null, {deny, expected}: Admission): Promise<Reason<'custody'> | undefined> {
  const denial = await screened(deny, key);
  if (denial || expected === null) return denial;
  if (key === null) return 'key_fingerprint_unknown';
  const actual = await key.thumbprint();
  return actual.ok && actual.value === expected ? undefined : 'key_mismatch';
}
export function familyOf(spec: Spec): OperationFamily {
  if (!signs(spec)) return spec.unwrap ? 'jwe' : 'derive';
  return spec.id.startsWith('jws:') ? 'jws' : 'http';
}
/** Compare a request with the retained assignment. Undefined permits the use. */
export function refusedUse(spec: Spec, assigned: string | null, request: CustodyRequest, gated: boolean): Reason<'custody'> | undefined {
  if (request.issuedFor !== assigned) return 'issued_for_mismatch';
  if (request.operation === 'confirm') return gated ? 'unsupported_operation' : undefined;
  if (assigned === null && !gated) return undefined;
  return request.operation === familyOf(spec) ? undefined : 'unsupported_operation';
}
/** Whether the bytes are an input of the key's own protocol that names no other algorithm. */
export function protocolInput(bytes: Uint8Array, spec: Spec, action: 'sign' | 'verify'): boolean {
  if (familyOf(spec) === 'http') {
    const base = parseSignatureBase(bytes);
    if (!base.ok) return false;
    const {alg} = parameters(base.value.innerList);
    return alg === undefined || alg === spec.id;
  }
  const parts = compact(bytes, 2);
  if (!parts.ok) return false;
  const [protectedPart, payload] = parts.value;
  const header = parse(protectedPart);
  return header.ok && headerValue(header.value, 'alg') === spec.jose &&
    (payload !== '' || action === 'verify') && decodeBase64Url(payload).ok;
}
/** Whether an ungated key may use these bytes under the request. */
export function permittedInput(bytes: Uint8Array, spec: Spec, assigned: string | null, request: CustodyRequest, action: 'sign' | 'verify'): boolean {
  if (request.operation === 'confirm') return isConfirmation(bytes);
  return assigned === null || protocolInput(bytes, spec, action);
}
export async function sha256(bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle.digest('SHA-256', new Uint8Array(bytes)));
}
/** Whether the bytes have the digest the caller declared, if it declared one. */
export async function digestMatches(bytes: Uint8Array, {declaredDigest}: CustodyRequest): Promise<boolean> {
  return declaredDigest === undefined || sameBytes(await sha256(bytes), declaredDigest);
}
