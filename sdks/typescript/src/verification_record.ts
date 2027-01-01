import {denoInspection, snapshotOptions} from './brand.ts';
import {decodeBase64UrlWithin, encodeBase64Url} from './bytes.ts';
import {CLOCK_MAX_SECONDS, KEY_MAX_BYTES, SF_MAX_INTEGER, SIGNATURE_BASE_MAX_BYTES, SIGNATURE_MAX_BYTES} from './constants.ts';
import {resolveAlgorithm, type SigningAlgorithm} from './crypto/algorithm.ts';
import {boundedBinary} from './crypto/primitive.ts';
import * as subtle from './crypto/subtle.ts';
import {parseAddress} from './discovery/address.ts';
import {isResolution, type Resolution} from './discovery/body.ts';
import {verificationRecordError} from './errors/types.ts';
import {decodeJson, type JsonNode} from './json.ts';
import {importRecordKey, recordKey, verifyPublicKey} from './public_key.ts';
import {RESERVED_PACKAGES, sameBytes} from './replay/frame.ts';
import {err, ok, type Result} from './result.ts';
import {encodeUtf8} from './runtime.ts';
import {parseSignatureBase} from './signature-base/index.ts';
import {boundedText, parameters} from './signature-fields.ts';
import {isVerification, verificationEvidence, type Verification} from './verification.ts';

const MAX_BYTES = 2_097_152;
const MAX_DEPTH = 8;
const MAX_CONTAINERS = 1024;
const MAX_MEMBERS = 16;
const MAX_ITEMS = 256;
const MAX_ORIGIN_BYTES = 8192;
const MAX_SELECTOR_BYTES = 1020;
const MAX_DIGEST_DEPTH = 32;
type Data = Readonly<Record<string, unknown>>;

function refuse(): never {
  throw new TypeError('Invalid record');
}
function ensure(value: unknown): asserts value {
  if (!value) refuse();
}
const invalid = <T>() => err<T>(verificationRecordError('invalid_record'));
const notAccepted = <T>() => err<T>(verificationRecordError('not_accepted'));

function isObject(value: unknown): value is Data {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
/** The own enumerable data property, or a refusal for an accessor, a hole, or a hidden member. */
function member(value: object, name: string | symbol): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  ensure(typeof name === 'string' && descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
  return descriptor.value;
}
/** RFC 8785 text. An unsupported value refuses; nothing is coerced. */
function canonical(value: unknown, depth = 0): string {
  ensure(depth <= MAX_DIGEST_DEPTH);
  if (value === null || typeof value === 'boolean') return String(value);
  if (typeof value === 'number') {
    ensure(Number.isSafeInteger(value));
    return String(value); // Negative zero becomes "0", as RFC 8785 Section 3.2.2.3 requires.
  }
  if (typeof value === 'string') {
    ensure(boundedText(value, Infinity));
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    ensure(Object.getPrototypeOf(value) === Array.prototype);
    const length: number = value.length;
    // Every own key is an index or `length`, so a sparse or extended array refuses.
    ensure(Reflect.ownKeys(value).length === length + 1);
    const items: string[] = [];
    for (let i = 0; i < length; i++) items.push(canonical(member(value, String(i)), depth + 1));
    return '[' + items.join(',') + ']';
  }
  ensure(isObject(value));
  const names = Reflect.ownKeys(value);
  ensure(names.every((name) => typeof name === 'string'));
  // The default order compares UTF-16 code units, as RFC 8785 Section 3.2.3 requires.
  const members = (names as string[]).sort().map((name) =>
    canonical(name, depth + 1) + ':' + canonical(member(value, name), depth + 1));
  return '{' + members.join(',') + '}';
}
async function sha256(text: string): Promise<string> {
  return encodeBase64Url(new Uint8Array(await subtle.digest('SHA-256', encodeUtf8(text))));
}
function encoded(value: unknown, maximum: number): Uint8Array<ArrayBuffer> {
  const bytes = decodeBase64UrlWithin(value, Math.floor((maximum * 4 + 2) / 3));
  ensure(bytes.ok && bytes.value.length > 0);
  return bytes.value;
}
function closed(value: unknown, names: readonly string[]): Data {
  ensure(isObject(value) && Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name)));
  return value;
}

/** Nesting and container counts, before the JSON decoder allocates anything for them. */
function bounded(bytes: Uint8Array): boolean {
  let depth = 0, containers = 0, quoted = false;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i]!;
    if (quoted && byte === 0x5c) i++;
    else if (byte === 0x22) quoted = !quoted;
    else if (!quoted && (byte === 0x7b || byte === 0x5b)) {
      if (depth++ >= MAX_DEPTH || containers++ >= MAX_CONTAINERS) return false;
    } else if (!quoted && (byte === 0x7d || byte === 0x5d)) {
      if (depth-- <= 0) return false;
    }
  }
  return depth === 0 && !quoted;
}
/** Plain values of a decoded tree. Only integers are numbers in a record. */
function plain(node: JsonNode): unknown {
  if (node === null || typeof node !== 'object') return node;
  if (node.kind === 'number') {
    ensure(node.lexeme.length <= 17 && /^-?[0-9]+$/.test(node.lexeme));
    return Number(node.lexeme);
  }
  if (node.kind === 'array') return Object.freeze(node.items.map(plain));
  const out = Object.create(null) as Record<string, unknown>;
  for (const [name, value] of node.pairs) out[name] = plain(value);
  return Object.freeze(out);
}

function selectorText(value: unknown): value is string {
  return typeof value === 'string' && value.length <= MAX_SELECTOR_BYTES && encodeUtf8(value).length <= MAX_SELECTOR_BYTES;
}
function selectorValue(value: unknown): boolean {
  return value === null || typeof value === 'boolean' || selectorText(value) ||
    typeof value === 'number' && Number.isInteger(value) && Math.abs(value) <= SF_MAX_INTEGER;
}
/** A record's own profile rules, which are wider than those of a live profile stamp. */
function validProfile(value: unknown): boolean {
  if (!isObject(value) || !Object.hasOwn(value, 'name') || !Object.hasOwn(value, 'revision')) return false;
  const {name, revision} = value, names = Object.keys(value);
  if (name === 'rfc9421') return names.length === 2 && revision === 'RFC9421';
  if (name === 'web_bot_auth')
    return names.length === 2 && typeof revision === 'string' && /^[\x20-\x7e]{1,256}$/.test(revision);
  return Array.isArray(name) && name.length === 2 && name.every(selectorText) && !RESERVED_PACKAGES.has(name[0] as string) &&
    names.length <= 9 && names.every((key) => selectorText(key) && (key === 'name' || selectorValue(value[key])));
}
/** A normalized HTTPS origin: lowercase, no final dot, and no default port. */
function validOrigin(value: unknown): boolean {
  if (typeof value !== 'string' || value.length > MAX_ORIGIN_BYTES) return false;
  const parts = /^https:\/\/(?:\[([0-9a-f:.]+)\]|[a-z0-9._~!$&'()*+,;=%-]*[a-z0-9_~!$&'()*+,;=%-])(?::([1-9][0-9]{0,4}))?$/.exec(value);
  if (!parts) return false;
  const [, address, port] = parts;
  return (address === undefined || parseAddress(address)?.family === 6) &&
    (port === undefined || port !== '443' && Number(port) <= 65_535);
}
function validDirectory(value: unknown): boolean {
  if (value === null) return true;
  if (!isObject(value) || Object.keys(value).length !== 2 || !Object.hasOwn(value, 'origin')) return false;
  const time = value.fetched_at;
  return typeof time === 'number' && Number.isInteger(time) && time >= 0 && time <= CLOCK_MAX_SECONDS && validOrigin(value.origin);
}
function algorithmFrom(value: unknown): SigningAlgorithm {
  const selected: unknown = Array.isArray(value) && value.length === 2 && value[0] === 'jws' && typeof value[1] === 'string'
    ? {jws: value[1]} : value;
  ensure(resolveAlgorithm(selected).ok);
  return selected as SigningAlgorithm;
}

/** Every relation of a version 1 record. Returns its canonical envelope, or throws. */
async function checked(input: unknown, digest: unknown): Promise<Uint8Array<ArrayBuffer>> {
  const data = closed(input, ['algorithm', 'base', 'covered', 'directory', 'key', 'outcome', 'profile', 'signature', 'thumbprint', 'version']);
  ensure(data.version === 1 && data.outcome === 'accepted' && validProfile(data.profile) && validDirectory(data.directory));
  const text = canonical(data);
  ensure(digest === await sha256(text));
  const wireKey = data.key;
  ensure(isObject(wireKey));
  if (Object.hasOwn(wireKey, 'spki')) encoded(wireKey.spki, KEY_MAX_BYTES);
  const key = await importRecordKey(wireKey);
  ensure(key.ok && canonical(recordKey(key.value)) === canonical(wireKey));
  const thumbprint = await key.value.thumbprint();
  ensure(thumbprint.ok && thumbprint.value === data.thumbprint);
  const base = encoded(data.base, SIGNATURE_BASE_MAX_BYTES), signature = encoded(data.signature, SIGNATURE_MAX_BYTES);
  const parsed = parseSignatureBase(base);
  ensure(parsed.ok && canonical(parsed.value.components.map(([id]) => id)) === canonical(data.covered));
  const algorithm = algorithmFrom(data.algorithm), stated = parameters(parsed.value.innerList).alg;
  ensure(stated === undefined || stated === algorithm);
  const bytes = encodeUtf8('{"digest":' + JSON.stringify(digest) + ',"record":' + text + '}');
  ensure(bytes.length <= MAX_BYTES);
  ensure((await verifyPublicKey(key.value, algorithm, signature, base, SIGNATURE_BASE_MAX_BYTES)).ok);
  return bytes;
}

function directoryFacts(origin: string, fetchedAt: number): Data {
  return Object.freeze({fetched_at: fetchedAt, origin});
}
/** Where the key came from: the agent principal's facts, a caller's Resolution, or both when they agree. */
function directory(verification: Verification, thumbprint: string, options: Readonly<{directory?: unknown}>): Data | null {
  const {principal} = verification, given = Object.hasOwn(options, 'directory');
  let established: Data | null = null;
  if (typeof principal === 'object') {
    if (principal.kind === 'key') {
      ensure(!given);
      return null;
    }
    if (principal.kind === 'agent') {
      ensure(principal.thumbprint === thumbprint);
      established = directoryFacts(principal.origin, principal.provenance.fetchedAt);
    }
  }
  if (!given) return established;
  const resolution = options.directory;
  ensure(isResolution(resolution) && resolution.thumbprint === thumbprint);
  const supplied = directoryFacts(resolution.origin, resolution.fetchedAt);
  ensure(established === null || canonical(established) === canonical(supplied));
  return supplied;
}
function profileFacts(profile: Verification['profile']): Data {
  const out = Object.assign(Object.create(null), profile) as Record<string, unknown>;
  if (!Object.hasOwn(out, 'revision')) out.revision = Object.hasOwn(out, 'source') ? out.source : 'RFC9421';
  return Object.freeze(out);
}

const branded = new WeakSet<object>();
const token = Object.freeze({});
let contents!: (record: VerificationRecord) => readonly [data: Data, digest: string];
/** Check the private brand of a verification record. */
export function isVerificationRecord(value: unknown): value is VerificationRecord {
  return typeof value === 'object' && value !== null && branded.has(value);
}
/** Choices when a record is made. */
export type VerificationRecordOptions = Readonly<{
  /** The discovery result that supplied the key. The record keeps its origin and fetch time. */
  directory?: Resolution;
}>;
/**
 * The public key, signed bytes, and signature of one accepted HTTP signature.
 *
 * A record proves that the signature is valid for the key that the record holds. It is not an
 * authorization, and it does not prove that the key is trusted now. Someone who can replace both a
 * record and its digest can make another consistent record with another key. The signed bytes can
 * contain sensitive values, so a record's JSON and inspection do not show them.
 */
export class VerificationRecord {
  readonly #data: Data;
  readonly #digest: string;
  static {
    contents = (record) => [record.#data, record.#digest];
  }
  private constructor(t: object, data: Data, digest: string) {
    if (t !== token) throw new TypeError('Invalid verification record construction');
    this.#data = data;
    this.#digest = digest;
    branded.add(this);
    Object.freeze(this);
  }
  /**
   * Make a record from one accepted signature that was verified with `capture: true`.
   *
   * For Web Bot Auth, pass one entry of `signatures`. An agent principal already supplies the
   * directory facts, and a given `directory` must agree with them. A held-key principal refuses one.
   *
   * @returns The record, or `verification_record/not_accepted`.
   */
  static async fromVerification(verification: unknown, options: VerificationRecordOptions = {}): Promise<Result<VerificationRecord>> {
    try {
      const choices = snapshotOptions(options, ['directory']);
      ensure(choices.ok && isVerification(verification));
      const evidence = verificationEvidence(verification);
      ensure(evidence);
      const thumbprint = await evidence.key.thumbprint(), parsed = parseSignatureBase(evidence.base);
      ensure(thumbprint.ok && parsed.ok);
      const {algorithm} = verification.signature;
      const data: Data = Object.freeze({
        algorithm: typeof algorithm === 'string' ? algorithm : Object.freeze(['jws', algorithm.jws]),
        base: encodeBase64Url(evidence.base),
        covered: Object.freeze(parsed.value.components.map(([id]) => id)),
        directory: directory(verification, thumbprint.value, choices.value),
        key: recordKey(evidence.key),
        outcome: 'accepted',
        profile: profileFacts(verification.profile),
        signature: encodeBase64Url(evidence.signature),
        thumbprint: thumbprint.value,
        version: 1,
      });
      const digest = await sha256(canonical(data));
      await checked(data, digest);
      return ok(new VerificationRecord(token, data, digest));
    } catch {
      return notAccepted();
    }
  }
  /** Encode a record as canonical version 1 JSON, after checking its digest and signature again. */
  static async encode(record: unknown): Promise<Result<Uint8Array<ArrayBuffer>>> {
    try {
      ensure(isVerificationRecord(record));
      return ok(await checked(...contents(record)));
    } catch {
      return invalid();
    }
  }
  /**
   * Decode exact version 1 bytes, at most 2 MiB, and check every relation and the signature.
   *
   * @returns The record, or `verification_record/invalid_record` without further detail.
   */
  static async decode(bytes: unknown): Promise<Result<VerificationRecord>> {
    try {
      ensure(boundedBinary(bytes, MAX_BYTES));
      const owned = new Uint8Array(bytes);
      ensure(bounded(owned));
      const decoded = decodeJson(owned, {
        maxBytes: MAX_BYTES, maxDepth: MAX_DEPTH, maxMembers: MAX_MEMBERS, maxArrayLength: MAX_ITEMS, maxStringBytes: MAX_BYTES,
        rejectDuplicates: true, acceptNoncharacters: true,
      });
      ensure(decoded.ok);
      const {digest, record} = closed(plain(decoded.value.node), ['digest', 'record']);
      ensure(typeof digest === 'string' && isObject(record) && sameBytes(await checked(record, digest), owned));
      return ok(new VerificationRecord(token, record, digest));
    } catch {
      return invalid();
    }
  }
  /**
   * Check a record, or its encoded bytes, again without the message and without a network call.
   *
   * This does not check current trust in the key, freshness, replay, or the message content.
   */
  static async reverify(record: unknown): Promise<Result<true>> {
    const result = isVerificationRecord(record) ? await VerificationRecord.encode(record) : await VerificationRecord.decode(record);
    return result.ok ? ok(true) : result;
  }
  /**
   * The unpadded Base64url SHA-256 of an object in RFC 8785 canonical JSON.
   *
   * Members are null, booleans, safe integers, well-formed strings, arrays, and plain objects, at
   * most 32 levels deep. Any other value is `verification_record/invalid_record`. A digest alone
   * does not verify a signature.
   */
  static async digest(data: unknown): Promise<Result<string>> {
    try {
      ensure(isObject(data));
      return ok(await sha256(canonical(data)));
    } catch {
      return invalid();
    }
  }
  /** Return an inspection view without the key, the signed bytes, or the signature. */
  toJSON(): Readonly<{kind: 'VerificationRecord'}> {
    return Object.freeze({kind: 'VerificationRecord'});
  }
  [Symbol.for('nodejs.util.inspect.custom')](): unknown {
    return this.toJSON();
  }
  [Symbol.for('Deno.customInspect')](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
Object.freeze(VerificationRecord.prototype);
Object.freeze(VerificationRecord);
