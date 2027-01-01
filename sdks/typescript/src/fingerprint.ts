import {snapshotOptions} from './brand.ts';
import {byteString} from './bytes.ts';
import {fingerprintError} from './errors/types.ts';
import {ok, err, type Result} from './result.ts';
import {encodeUtf8} from './runtime.ts';

const maxFieldBytes = 1_048_576;
const maxFields = 256;
const maxWidth4 = 0xff_ffff;
const maxStreamBytes = 1_099_511_627_776;
const maxStreamFields = 1_048_576;
// The shared TypedArray getter also works when Uint8Array allocations are instrumented.
const lengthOf = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint16Array.prototype), 'length')!.get!;
const sha256 = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
const prefix64 = encodeUtf8('\0request-seal fingerprint 64 v1\0');
/** Labels the library keeps for its own inputs. */
const reserved = encodeUtf8('request-seal ');
const invalid = () => err(fingerprintError('invalid_input'));

/** A SHA-256 session whose independent clone starts with the same input prefix. */
export type FingerprintHashSession = Readonly<{
  /** Append bytes without retaining them. */
  update: (chunk: Uint8Array) => void;
  /** Return the 32-byte digest. The session is not used again. */
  finish: () => Uint8Array;
  /** Return a new independent session with the same input so far. */
  clone: () => FingerprintHashSession;
}>;
/** A caller-owned incremental SHA-256 capability. */
export type FingerprintHasher = Readonly<{
  /** Start an empty SHA-256 session. */
  create: () => FingerprintHashSession;
}>;
/** An opaque, immutable incremental fingerprint state. */
export type FingerprintState = Readonly<{length: 4 | 8}>;

type State = {hash: FingerprintHashSession; bytesLeft: number; fieldsLeft: number; hasField: boolean};
const states = new WeakMap<FingerprintState, State>();
const sessions = new WeakSet<object>();

function ownedState(length: 4 | 8, data: State): FingerprintState {
  const state = Object.freeze({length});
  states.set(state, data);
  return state;
}

function domainBytes(domain: unknown): Uint8Array<ArrayBuffer> | undefined {
  const size = typeof domain === 'string' ? domain.length : domain instanceof Uint8Array ? lengthOf.call(domain) : 0;
  if (size < 1 || size > 64) return undefined;
  const bytes = byteString(domain);
  return bytes.ok && bytes.value.every(byte => byte >= 32 && byte <= 126) ? bytes.value : undefined;
}

function framedLength(count: number, width: 4 | 8): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(width);
  const view = new DataView(bytes.buffer);
  if (width === 4) view.setUint32(0, count);
  else view.setBigUint64(0, BigInt(count));
  return bytes;
}

/** Copy 1 to 256 binary fields whose bytes total at most `maxTotal`. Undefined refuses the list. */
export function copyFields(fields: unknown, maxTotal = Infinity): Uint8Array<ArrayBuffer>[] | undefined {
  if (!Array.isArray(fields)) return undefined;
  const count = fields.length;
  if (count < 1 || count > maxFields) return undefined;
  const selected: Uint8Array<ArrayBuffer>[] = [];
  let remaining = maxTotal;
  for (let i = 0; i < count; i++) {
    const field: unknown = fields[i];
    if (!(field instanceof Uint8Array) || lengthOf.call(field) > maxFieldBytes) return undefined;
    // A view over shared storage or a resizable buffer is copied before framing.
    const bytes = new Uint8Array(field);
    remaining -= bytes.length;
    if (bytes.length > maxFieldBytes || remaining < 0) return undefined;
    selected.push(bytes);
  }
  return selected;
}
/** The prefix, then a four-byte big-endian byte count and the bytes of each field. */
function framed(prefix: Uint8Array, fields: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const input = new Uint8Array(fields.reduce((size, field) => size + 4 + field.length, prefix.length));
  input.set(prefix);
  let offset = prefix.length;
  const view = new DataView(input.buffer);
  for (const field of fields) {
    view.setUint32(offset, field.length);
    input.set(field, offset + 4);
    offset += 4 + field.length;
  }
  return input;
}

async function digest(domain: unknown, fields: unknown): Promise<Result<Uint8Array<ArrayBuffer>>> {
  try {
    const prefix = domainBytes(domain), selected = copyFields(fields);
    if (!prefix || !selected) return invalid();
    return ok(new Uint8Array(await sha256('SHA-256', framed(prefix, selected))));
  } catch {return invalid();}
}

/** The bytes of a framed MAC label, or undefined when it could be read as another input of the key. */
export function macLabel(label: unknown): Uint8Array<ArrayBuffer> | undefined {
  const bytes = domainBytes(label);
  // JWS input has no space, and every signature base starts with a quote.
  if (!bytes || !bytes.includes(32) || bytes[0] === 34 || reserved.every((byte, i) => bytes[i] === byte)) return undefined;
  return bytes;
}
/** The exact HMAC input of one framed MAC. */
export function macInput(label: unknown, fields: unknown): Uint8Array<ArrayBuffer> | undefined {
  const prefix = macLabel(label), selected = copyFields(fields, maxFieldBytes);
  if (!prefix || !selected) return undefined;
  const input = framed(prefix, selected);
  for (const field of selected) field.fill(0);
  return input;
}

function session(input: unknown): FingerprintHashSession {
  if (!input || typeof input !== 'object' || sessions.has(input)) throw new TypeError();
  const snapshot = snapshotOptions(input, ['update', 'finish', 'clone']);
  if (!snapshot.ok) throw new TypeError();
  const {update, finish, clone} = snapshot.value;
  if (typeof update !== 'function' || typeof finish !== 'function' || typeof clone !== 'function') throw new TypeError();
  sessions.add(input);
  return {update: update.bind(input), finish: finish.bind(input), clone: clone.bind(input)};
}

function init(domain: unknown, options: unknown = {}): Result<FingerprintState> {
  try {
    const prefix = domainBytes(domain);
    const snapshot = snapshotOptions(options, ['length', 'maxBytes', 'maxFields', 'hasher']);
    if (!prefix || !snapshot.ok) return invalid();
    const {value} = snapshot;
    const width = Object.hasOwn(value, 'length') ? value.length : 4;
    const byteLimit = Object.hasOwn(value, 'maxBytes') ? value.maxBytes : 1_073_741_824;
    const fieldLimit = Object.hasOwn(value, 'maxFields') ? value.maxFields : 65_536;
    if ((width !== 4 && width !== 8) || typeof byteLimit !== 'number' || !Number.isSafeInteger(byteLimit) || byteLimit < 0 || byteLimit > maxStreamBytes ||
      typeof fieldLimit !== 'number' || !Number.isSafeInteger(fieldLimit) || fieldLimit < 1 || fieldLimit > maxStreamFields) return invalid();
    const hasher = snapshotOptions(value.hasher, ['create']);
    if (!hasher.ok || typeof hasher.value.create !== 'function') return invalid();
    const hash = session(Reflect.apply(hasher.value.create, value.hasher, []));
    if (width === 8) {
      hash.update(prefix64.slice());
      hash.update(Uint8Array.of(prefix.length));
    }
    hash.update(prefix);
    return ok(ownedState(width, {hash, bytesLeft: byteLimit, fieldsLeft: fieldLimit, hasField: false}));
  } catch {return invalid();}
}

function update(input: unknown, field: unknown, options: unknown = {}): Result<FingerprintState> {
  try {
    const state = input as FingerprintState;
    const data = states.get(state);
    if (!data || data.fieldsLeft === 0 || !snapshotOptions(options, []).ok) return invalid();
    let parts = field;
    if (field instanceof Uint8Array) {
      const length: number = lengthOf.call(field);
      parts = [length, length === 0 ? [] : [field]];
    }
    if (!Array.isArray(parts) || parts.length !== 2) return invalid();
    const [count, chunks]: readonly unknown[] = parts;
    if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0 || count > data.bytesLeft ||
      (state.length === 4 && count > maxWidth4)) return invalid();
    const hash = session(data.hash.clone());
    hash.update(framedLength(count, state.length));
    let remaining = count;
    for (const chunk of chunks as Iterable<unknown>) {
      if (!(chunk instanceof Uint8Array)) return invalid();
      const size: number = lengthOf.call(chunk);
      if (size === 0 || size > remaining) return invalid();
      const bytes = new Uint8Array(chunk);
      if (bytes.length !== size) return invalid();
      hash.update(bytes);
      remaining -= size;
    }
    if (remaining !== 0) return invalid();
    return ok(ownedState(state.length, {hash, bytesLeft: data.bytesLeft - count, fieldsLeft: data.fieldsLeft - 1, hasField: true}));
  } catch {return invalid();}
}

function finish(input: unknown): Result<Uint8Array<ArrayBuffer>> {
  try {
    const data = states.get(input as FingerprintState);
    if (!data?.hasField) return invalid();
    const digest = session(data.hash.clone()).finish();
    return digest instanceof Uint8Array && lengthOf.call(digest) === 32 ? ok(new Uint8Array(digest)) : invalid();
  } catch {return invalid();}
}

/** Domain-separated, length-prefixed SHA-256 over an ordered list of fields. */
export const Fingerprint = Object.freeze({
  /** Hash up to 256 fields in one operation using WebCrypto. */
  digest,
  /** Start a stream with a clone-capable SHA-256 provider. */
  init,
  /** Append a binary or a pair of announced length and iterable of chunks. */
  update,
  /** Finalize a snapshot and keep its state available for further use. */
  finish,
});
