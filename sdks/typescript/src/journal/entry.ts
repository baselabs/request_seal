import {snapshotData, snapshotList, snapshotOptions, viewed} from '../brand.ts';
import {decodeBase64Url} from '../bytes.ts';
import {MESSAGE_MAX_FIELD_BYTES, MESSAGE_MAX_URL_BYTES} from '../constants.ts';
import {concat} from '../custody/der.ts';
import {Fingerprint} from '../fingerprint.ts';
import {token} from '../message/index.ts';
import {validSeconds} from '../replay/claim.ts';
import {identifierBytes} from '../replay/commitment.ts';
import {prefixed, Reader} from '../replay/frame.ts';
import {encodeUtf8} from '../runtime.ts';
import {byteText} from '../signature-base/index.ts';
import {framedFields, framedInteger, httpBytes, httpField, ownedBytes, readField, readInteger, STORED_BODY_MAX_BYTES, textBytes, type TextField} from '../stored-state.ts';

/** How one send attempt ended: the receiver answered it, refused it without processing, or its fate is unknown. */
export type JournalOutcome = 'answered' | 'refused' | 'unknown';
/** One recorded send of an entry. */
export type JournalAttempt = Readonly<{
  /** 1 to 64, in the order of the sends. */
  number: number;
  /** The SHA-256 digest of the signed request without its credential fields. */
  digest: Uint8Array;
  /** When the attempt was recorded, in Unix seconds. */
  sentAt: number;
  /** Null until `Journal.outcome` classifies the attempt. */
  outcome: JournalOutcome | null;
}>;
/** The signer that every attempt of an entry must use: a key ID, an RFC 7638 public-key thumbprint, or both. */
export type JournalSigner = Readonly<{keyid?: string; thumbprint?: string}>;
/** A recorded request and its send attempts. Each read of a byte member returns a copy. */
export type JournalEntry = Readonly<{
  /** The operation namespace: 1 to 256 bytes. */
  namespace: Uint8Array;
  /** The operation key: 1 to 256 bytes. */
  operationKey: Uint8Array;
  /** The SHA-256 digest of the request, operation key and signer pin. */
  digest: Uint8Array;
  method: string;
  /** The absolute target URI as recorded. */
  target: string;
  /** The ordered fields. A value has one UTF-16 unit for each byte. */
  fields: readonly (readonly [name: string, value: string])[];
  body: Uint8Array;
  /** When the stored row may be swept, in Unix seconds. */
  retainUntil: number;
  signer: JournalSigner | null;
  attempts: readonly JournalAttempt[];
}>;
/** The stored request without its key, digest, retention and attempts. */
export type Contents = Readonly<Pick<JournalEntry, 'method' | 'target' | 'body' | 'signer'> & {fields: readonly TextField[]}>;

const DOMAIN = 'request-seal journal v1';
const MAX_METHOD_BYTES = 64;
const MAX_NAME_BYTES = 256;
const MAX_BLOB_BYTES = 1_048_576;
const MAX_KEYID_BYTES = 1024;
const THUMBPRINT_BYTES = 43;
const DIGEST_BYTES = 32;
export const MAX_FIELDS = 256;
export const MAX_ATTEMPTS = 64;
const outcomes: readonly JournalOutcome[] = ['answered', 'refused', 'unknown'];

const entries = new WeakSet<object>();
/** Check the private brand of an entry from `Journal.entry` or `Journal.load`. */
export function isJournalEntry(value: unknown): value is JournalEntry {
  return typeof value === 'object' && value !== null && entries.has(value);
}
export const isOutcome = (value: unknown): value is JournalOutcome => outcomes.some(outcome => outcome === value);
export const attemptNumber = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= MAX_ATTEMPTS;
export const methodName = (value: unknown): value is string => token(value, MAX_METHOD_BYTES);

const digestValue = (value: unknown): Uint8Array<ArrayBuffer> | undefined => {
  const bytes = ownedBytes(value, DIGEST_BYTES);
  return bytes?.length === DIGEST_BYTES ? bytes : undefined;
};
function thumbprint(value: unknown): value is string {
  const bytes = typeof value === 'string' && value.length === THUMBPRINT_BYTES ? decodeBase64Url(value) : undefined;
  return bytes?.ok === true && bytes.value.length === DIGEST_BYTES;
}
/** Copy a signer pin of one or two members. */
export function signerPin(input: unknown): JournalSigner | undefined {
  const r = snapshotData(input, ['keyid', 'thumbprint']);
  if (!r.ok || Object.keys(r.value).length === 0) return undefined;
  const a = r.value, pin: {keyid?: string; thumbprint?: string} = {};
  if (Object.hasOwn(a, 'keyid')) {
    const bytes = httpBytes(a.keyid, MAX_KEYID_BYTES);
    if (!bytes || bytes.length === 0) return undefined;
    pin.keyid = byteText(bytes);
  }
  if (Object.hasOwn(a, 'thumbprint')) {
    if (!thumbprint(a.thumbprint)) return undefined;
    pin.thumbprint = a.thumbprint;
  }
  return Object.freeze(pin);
}
const signerBlock = ({keyid = '', thumbprint = ''}: JournalSigner) =>
  concat(prefixed(textBytes(keyid)), prefixed(textBytes(thumbprint)));

/** Frame ordered fields into one digest part of at most 1 MiB. */
export function fieldBlock(fields: readonly TextField[]): Uint8Array<ArrayBuffer> | undefined {
  const size = fields.reduce((sum, [name, value]) => sum + 8 + name.length + value.length, 0);
  return size <= MAX_BLOB_BYTES ? concat(...framedFields(fields)) : undefined;
}
/** The intent digest, or undefined when a part exceeds its limit. */
export async function intentDigest(operationKey: Uint8Array, {method, target, fields, body, signer}: Contents): Promise<Uint8Array | undefined> {
  const block = fieldBlock(fields);
  if (!block) return undefined;
  const parts = [textBytes(method), textBytes(target), operationKey, block, body, ...(signer ? [signerBlock(signer)] : [])];
  const digest = await Fingerprint.digest(DOMAIN, parts);
  return digest.ok ? digest.value : undefined;
}
export function encodeContents({method, target, fields, body, signer}: Contents): Uint8Array<ArrayBuffer> {
  return concat(prefixed(textBytes(method)), prefixed(textBytes(target)), framedInteger(fields.length), ...framedFields(fields),
    prefixed(body), ...(signer ? [prefixed(signerBlock(signer))] : []));
}
/** An absent signer is null. Undefined marks broken framing. */
function readSigner(reader: Reader): JournalSigner | null | undefined {
  if (reader.done) return null;
  const block = reader.next(MAX_KEYID_BYTES + THUMBPRINT_BYTES + 8);
  if (!block || !reader.done) return undefined;
  const inner = new Reader(block), keyid = inner.next(MAX_KEYID_BYTES), print = inner.next(THUMBPRINT_BYTES);
  if (!keyid || !print || !inner.done) return undefined;
  return signerPin({...(keyid.length > 0 ? {keyid} : {}), ...(print.length > 0 ? {thumbprint: byteText(print)} : {})});
}
export function decodeContents(bytes: Uint8Array): Contents | undefined {
  const reader = new Reader(bytes);
  const method = reader.next(MAX_METHOD_BYTES), target = reader.next(MESSAGE_MAX_URL_BYTES), count = readInteger(reader, 3);
  if (!method || !target || count === undefined || count > MAX_FIELDS) return undefined;
  const fields: TextField[] = [];
  let budget = MAX_BLOB_BYTES;
  for (let i = 0; i < count; i++) {
    const pair = readField(reader, MAX_NAME_BYTES, MESSAGE_MAX_FIELD_BYTES), field = pair && httpField(pair[0], pair[1]);
    if (!field) return undefined;
    budget -= 8 + field[0].length + field[1].length;
    if (budget < 0) return undefined;
    fields.push(field);
  }
  const body = reader.next(STORED_BODY_MAX_BYTES), signer = body ? readSigner(reader) : undefined;
  return body && signer !== undefined ? {method: byteText(method), target: byteText(target), fields, body: new Uint8Array(body), signer} : undefined;
}

export const encodeAttempts = (attempts: readonly JournalAttempt[]): Uint8Array<ArrayBuffer> =>
  concat(framedInteger(attempts.length), ...attempts.flatMap(({number, digest, sentAt, outcome}) =>
    [framedInteger(number), prefixed(digest), framedInteger(sentAt), prefixed(encodeUtf8(outcome ?? ''))]));
export function decodeAttempts(bytes: Uint8Array): readonly JournalAttempt[] | undefined {
  const reader = new Reader(bytes), count = readInteger(reader, 2);
  if (count === undefined || count > MAX_ATTEMPTS) return undefined;
  const attempts: JournalAttempt[] = [];
  for (let expected = 1; expected <= count; expected++) {
    const number = readInteger(reader, 2), digest = reader.next(DIGEST_BYTES), sentAt = readInteger(reader, 12), ending = reader.next(8);
    if (number !== expected || digest?.length !== DIGEST_BYTES || !validSeconds(sentAt) || !ending) return undefined;
    const outcome = ending.length === 0 ? null : byteText(ending);
    if (outcome !== null && !isOutcome(outcome)) return undefined;
    attempts.push(createAttempt({number, digest, sentAt, outcome}));
  }
  return reader.done ? attempts : undefined;
}
/** Own one attempt. Its JSON and inspection omit the digest. */
export function createAttempt({number, digest, sentAt, outcome}: JournalAttempt): JournalAttempt {
  const bytes = new Uint8Array(digest);
  return viewed({number, get digest() {return new Uint8Array(bytes);}, sentAt, outcome}, () => Object.freeze({number, sentAt, outcome}));
}
/** Add a send, unless an attempt was answered or all numbers are used. */
export function appendAttempt(attempts: readonly JournalAttempt[], digest: Uint8Array, sentAt: number): readonly JournalAttempt[] | 'already_answered' | 'full' {
  if (attempts.some(attempt => attempt.outcome === 'answered')) return 'already_answered';
  return attempts.length >= MAX_ATTEMPTS ? 'full' : [...attempts, createAttempt({number: attempts.length + 1, digest, sentAt, outcome: null})];
}
/** Classify an attempt that has no outcome yet. */
export function classifyAttempt(attempts: readonly JournalAttempt[], number: number, outcome: JournalOutcome): readonly JournalAttempt[] | 'already_classified' | 'not_found' {
  const attempt = attempts[number - 1];
  if (!attempt) return 'not_found';
  if (attempt.outcome !== null) return 'already_classified';
  return attempts.map(current => current === attempt ? createAttempt({...attempt, digest: attempt.digest, outcome}) : current);
}

/** Own a validated entry. Its JSON and inspection show only the retention end. */
export function createEntry(input: JournalEntry): JournalEntry {
  const {method, target, retainUntil, signer} = input;
  const namespace = new Uint8Array(input.namespace), operationKey = new Uint8Array(input.operationKey);
  const digest = new Uint8Array(input.digest), body = new Uint8Array(input.body);
  const entry = viewed({
    get namespace() {return new Uint8Array(namespace);},
    get operationKey() {return new Uint8Array(operationKey);},
    get digest() {return new Uint8Array(digest);},
    method,
    target,
    fields: Object.freeze(input.fields.map(([name, value]) => Object.freeze([name, value] as const))),
    get body() {return new Uint8Array(body);},
    retainUntil,
    signer,
    attempts: Object.freeze([...input.attempts]),
  }, () => Object.freeze({retainUntil}));
  entries.add(entry);
  return entry;
}
function loadedAttempts(input: unknown): readonly JournalAttempt[] | undefined {
  const items = snapshotList(input, MAX_ATTEMPTS);
  const attempts: JournalAttempt[] = [];
  for (const item of items ?? []) {
    // A branded attempt has more own members than a plain one, so read the public members by name.
    if (typeof item !== 'object' || item === null) return undefined;
    const {number, digest, sentAt, outcome} = item as Partial<Record<keyof JournalAttempt, unknown>>;
    const bytes = digestValue(digest);
    if (!attemptNumber(number) || number !== attempts.length + 1 || !bytes || !validSeconds(sentAt) || outcome !== null && !isOutcome(outcome)) return undefined;
    attempts.push(createAttempt({number, digest: bytes, sentAt, outcome}));
  }
  return items && attempts;
}
const members = ['namespace', 'operationKey', 'digest', 'method', 'target', 'fields', 'body', 'retainUntil', 'signer', 'attempts'] as const;
/** Copy and bound the entry that a store loaded. The caller still checks its digest. */
export function loadedEntry(input: unknown): JournalEntry | undefined {
  if (isJournalEntry(input)) return input;
  const r = snapshotOptions(input, members);
  if (!r.ok) return undefined;
  const a = r.value, {method, target, retainUntil} = a;
  const namespace = ownedBytes(a.namespace, 256), operationKey = ownedBytes(a.operationKey, 256), digest = digestValue(a.digest);
  const pairs = snapshotList(a.fields, MAX_FIELDS), body = ownedBytes(a.body, STORED_BODY_MAX_BYTES);
  const signer = a.signer === null ? null : signerPin(a.signer), attempts = loadedAttempts(a.attempts);
  if (!namespace || !operationKey || !identifierBytes(namespace) || !identifierBytes(operationKey) || !digest || !pairs || !body ||
    signer === undefined || !attempts || !methodName(method) || !validSeconds(retainUntil) ||
    typeof target !== 'string' || target.length < 1 || target.length > MESSAGE_MAX_URL_BYTES) return undefined;
  const fields: TextField[] = [];
  for (const item of pairs) {
    const pair = snapshotList(item, 2), field = pair?.length === 2 ? httpField(pair[0], pair[1]) : undefined;
    if (!field) return undefined;
    fields.push(field);
  }
  return {namespace, operationKey, digest, method, target, fields, body, retainUntil, signer, attempts};
}
