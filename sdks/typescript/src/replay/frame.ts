import {concat, decodeKey, publicSpki} from '../custody/der.ts';
import {snapshotJwk} from '../custody/jwk.ts';
import {decodeBase64Url} from '../bytes.ts';
import {KEY_IDENTITY_MAX_BYTES, PROFILE_MAX_ATOM_CODE_POINTS, PROFILE_MAX_VALUE_BYTES, SF_MAX_INTEGER, SIGNATURE_MAX_BYTES} from '../constants.ts';
import {unsigned} from '../crypto/primitive.ts';
import {boundedText, inner, signatureSchema} from '../signature-fields.ts';
import {serialize, type InnerList} from '../structured-fields/index.ts';
import {decodeUtf8, decodeUtf8Fatal, encodeUtf8} from '../runtime.ts';

export const FRAMED_DOMAIN = 'request-seal replay framed v1';
export const FRAMED_MAX_BYTES = 1536;
/** Package names the library keeps for itself; an extension profile cannot use them. */
export const RESERVED_PACKAGES: ReadonlySet<string> = new Set(['request_seal', 'request-seal', 'rfc9421', 'web_bot_auth', 'web-bot-auth']);
const domain = encodeUtf8(FRAMED_DOMAIN);
const MAX_OPERATION_ID_BYTES = 1024;

/** A four-byte big-endian byte count followed by the bytes. */
export function prefixed(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const count = new Uint8Array(4);
  new DataView(count.buffer).setUint32(0, bytes.length);
  return concat(count, bytes);
}
/** Trusted purposes are names: Elixir stores them as atoms other than nil, true and false. */
export function validPurpose(value: unknown): value is string | null {
  return value === null || typeof value === 'string' &&
    boundedText(value, PROFILE_MAX_ATOM_CODE_POINTS) && !['nil', 'true', 'false'].includes(value);
}
/** Canonical wire identifiers of an inner list, in order. */
export function wireIdentifiers(input: InnerList): readonly string[] | null {
  const wires: string[] = [];
  for (const item of input.value) {
    const wire = serialize(item, {schema: {...signatureSchema, type: 'item'}});
    if (!wire.ok) return null;
    wires.push(decodeUtf8(wire.value));
  }
  return wires;
}
/** Every identifier is canonical, distinct, and covers something other than a signature field. */
export function operationComponents(ids: readonly unknown[]): ids is readonly string[] {
  if (!ids.every((id): id is string => typeof id === 'string' && id.length >= 3 && id.length <= MAX_OPERATION_ID_BYTES)) return false;
  const input = inner('(' + ids.join(' ') + ')');
  if (!input.ok || input.value.parameters.length > 0) return false;
  const wires = wireIdentifiers(input.value);
  return wires !== null && wires.length === ids.length && wires.every((wire, i) => wire === ids[i]) &&
    ids.every(id => !['"signature"', '"signature-input"'].some(name => id === name || id.startsWith(name + ';')));
}

/** Reads length-prefixed fields; undefined marks a missing, oversized or truncated field. */
export class Reader {
  readonly #bytes: Uint8Array;
  #at: number;
  constructor(bytes: Uint8Array, at = 0) {this.#bytes = bytes; this.#at = at;}
  get done(): boolean {return this.#at === this.#bytes.length;}
  next(max: number): Uint8Array | undefined {
    const start = this.#at + 4;
    if (start > this.#bytes.length) return undefined;
    const size = new DataView(this.#bytes.buffer, this.#bytes.byteOffset + this.#at, 4).getUint32(0);
    if (size > max || size > this.#bytes.length - start) return undefined;
    this.#at = start + size;
    return this.#bytes.subarray(start, start + size);
  }
  /** All remaining fields, or undefined when one is malformed or there are more than `max`. */
  all(max: number): Uint8Array[] | undefined {
    const fields: Uint8Array[] = [];
    while (!this.done) {
      const field = fields.length < max ? this.next(FRAMED_MAX_BYTES) : undefined;
      if (!field) return undefined;
      fields.push(field);
    }
    return fields;
  }
}
export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
function text(bytes: Uint8Array): string | null {
  try {return decodeUtf8Fatal(bytes);} catch {return null;}
}
/** The fields that follow a frame's name, or undefined when the frame has another name. */
function named(bytes: Uint8Array, name: string): Reader | undefined {
  const prefix = encodeUtf8(name);
  return bytes.length >= prefix.length && sameBytes(bytes.subarray(0, prefix.length), prefix) ? new Reader(bytes, prefix.length) : undefined;
}
const isText = (bytes: Uint8Array, value: string) => sameBytes(bytes, encodeUtf8(value));
const scopeValue = (bytes: Uint8Array) => bytes.length >= 1 && bytes.length <= KEY_IDENTITY_MAX_BYTES;
function atom(bytes: Uint8Array): string | null {
  const value = text(bytes);
  return value !== null && boundedText(value, PROFILE_MAX_ATOM_CODE_POINTS) ? value : null;
}
function profileMember(bytes: Uint8Array): boolean {
  const value = bytes.subarray(1);
  switch (bytes[0]) {
    case 0: return value.length === 0;
    case 1: {const name = atom(value); return name !== null && name !== 'nil';}
    case 2: return value.length <= PROFILE_MAX_VALUE_BYTES;
    case 3: {
      const digits = value.length <= 16 ? text(value) : null;
      return digits !== null && /^(?:0|-?[1-9][0-9]*)$/.test(digits) && Math.abs(Number(digits)) <= SF_MAX_INTEGER;
    }
    default: return false;
  }
}
function profileFrame(bytes: Uint8Array): boolean {
  if (isText(bytes, 'rfc9421')) return true;
  const web = named(bytes, 'web_bot_auth');
  if (web) {
    const revision = web.next(PROFILE_MAX_VALUE_BYTES);
    return revision !== undefined && revision.length > 0 && web.done;
  }
  const fields = named(bytes, 'extension')?.all(4);
  if (fields?.length !== 4) return false;
  const [packageName, kind, profileKind, revision] = fields as [Uint8Array, Uint8Array, Uint8Array, Uint8Array];
  const name = atom(packageName);
  return name !== null && !RESERVED_PACKAGES.has(name) && atom(kind) !== null && profileMember(profileKind) && profileMember(revision);
}
function mod(value: bigint, p: bigint): bigint {const r = value % p; return r < 0n ? r + p : r;}
// SEC 1 Section 3.2.2.1: the point satisfies y^2 = x^3 - 3x + b on the curves of FIPS 186-4 Appendix D.1.2.
const curves = Object.freeze({
  'P-256': Object.freeze({
    p: (1n << 256n) - (1n << 224n) + (1n << 192n) + (1n << 96n) - 1n,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  }),
  'P-384': Object.freeze({
    p: (1n << 384n) - (1n << 128n) - (1n << 96n) + (1n << 32n) - 1n,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  }),
});
function onCurve(jwk: Readonly<Record<string, unknown>>): boolean {
  const x = decodeBase64Url(jwk.x), y = decodeBase64Url(jwk.y);
  if (!x.ok || !y.ok) return false;
  const {p, b} = curves[jwk.crv as keyof typeof curves];
  const px = unsigned(x.value), py = unsigned(y.value);
  return px < p && py < p && mod(py * py - (px * px * px - 3n * px + b), p) === 0n;
}
/** The canonical SPKI bytes of a supported public key without the RSA-PSS restriction. */
function canonicalSpki(bytes: Uint8Array): boolean {
  const decoded = decodeKey(bytes, 'spki');
  if (!decoded.ok) return false;
  decoded.value.der.fill(0);
  if (decoded.value.privateKey || decoded.value.pssOnly) return false;
  const jwk = snapshotJwk(decoded.value.jwk, false);
  if (!jwk.ok || jwk.value.kty === 'EC' && !onCurve(jwk.value)) return false;
  const der = publicSpki(jwk.value);
  return der.ok && sameBytes(der.value, bytes);
}
/** Byte order: the first differing byte decides, then the shorter value comes first. */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const length = Math.min(a.length, b.length);
  for (let at = 0; at < length; at++)
    if (a[at] !== b[at]) return a[at]! - b[at]!;
  return a.length - b.length;
}
function ordered(fields: readonly Uint8Array[]): boolean {
  return fields.every((field, i) => i === 0 || compareBytes(fields[i - 1]!, field) <= 0);
}
function scopeFrame(bytes: Uint8Array): boolean {
  if (isText(bytes, 'namespace')) return true;
  // The plural name comes first because the singular one is its prefix.
  const principals = named(bytes, 'principals');
  if (principals) {
    const fields = principals.all(16);
    return fields !== undefined && fields.length > 0 && fields.every(scopeValue) && ordered(fields);
  }
  const principal = named(bytes, 'principal')?.all(1);
  if (principal) return principal.length === 1 && scopeValue(principal[0]!);
  const credential = named(bytes, 'credential')?.all(2);
  if (credential) {
    const [purpose, id] = credential;
    if (!purpose || !id || !scopeValue(id)) return false;
    if (purpose[0] === 0) return purpose.length === 1;
    return purpose[0] === 1 && validPurpose(text(purpose.subarray(1)) ?? undefined);
  }
  const key = named(bytes, 'key')?.all(3);
  if (!key) return false;
  const [kind, value, tag] = key;
  if (!kind || !value) return false;
  if (isText(kind, 'public')) return !tag && canonicalSpki(value);
  // A salted identity carries its 32-byte salt and 32-byte tag.
  return isText(kind, 'symmetric') && (tag ? value.length === 32 && tag.length === 32 : scopeValue(value));
}
function identityFrame(bytes: Uint8Array): boolean {
  const nonce = named(bytes, 'nonce');
  if (nonce) {
    const value = nonce.next(SIGNATURE_MAX_BYTES);
    return value !== undefined && value.length > 0 && nonce.done;
  }
  const fields = named(bytes, 'operation')?.all(128);
  if (!fields || fields.length === 0 || fields.length % 2 !== 0) return false;
  return operationComponents(fields.filter((_, i) => i % 2 === 0).map(text));
}
/** Whether the bytes are a complete library frame that carries exactly this namespace. */
export function isFramedKey(bytes: Uint8Array, namespace: Uint8Array): boolean {
  if (bytes.length > FRAMED_MAX_BYTES || bytes.length < domain.length || !sameBytes(bytes.subarray(0, domain.length), domain)) return false;
  const reader = new Reader(bytes, domain.length);
  const carried = reader.next(KEY_IDENTITY_MAX_BYTES);
  if (!carried || !sameBytes(carried, namespace)) return false;
  const profile = reader.next(FRAMED_MAX_BYTES);
  if (!profile || !profileFrame(profile)) return false;
  const scope = reader.next(FRAMED_MAX_BYTES);
  if (!scope || !scopeFrame(scope)) return false;
  const identity = reader.next(FRAMED_MAX_BYTES);
  return identity !== undefined && reader.done && identityFrame(identity);
}
