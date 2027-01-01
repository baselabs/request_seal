import {MESSAGE_MAX_FIELD_BYTES, MESSAGE_MAX_FIELDS_BYTES, MESSAGE_MAX_OCCURRENCES, MESSAGE_MAX_TOKEN_BYTES, SIGNATURE_MAX_BYTES} from '../constants.ts';
import {checkDigest} from '../digest.ts';
import {isMessage, Message, type Message as HttpMessage} from '../message/index.ts';
import {sameBytes} from '../replay/frame.ts';
import {byteText} from '../signature-base/index.ts';
import {STORED_BODY_MAX_BYTES, textBytes, type TextField} from '../stored-state.ts';
import {intentDigest, type Contents, type JournalEntry} from './entry.ts';

export const signatureFields: readonly string[] = ['signature-input', 'signature'];
export const credentialFields: readonly string[] = ['authorization', 'cookie', 'proxy-authorization'];
/** Both dictionaries around one signature of the largest size: its field names, its input, its label and its base64. */
const SIGNATURE_BYTES = 'signature-input'.length + 'signature'.length + MESSAGE_MAX_FIELD_BYTES +
  MESSAGE_MAX_TOKEN_BYTES + 3 + 4 * Math.ceil(SIGNATURE_MAX_BYTES / 3);

/** The recorded form of a complete origin-form request. */
export type Request = Readonly<{message: HttpMessage; method: string; target: string; fields: readonly TextField[]; body: Uint8Array}>;
/** Read a request the journal can rebuild: a known origin, no trailers, and a whole body of at most 1 MiB. */
export function readRequest(message: unknown): Request | undefined {
  if (!isMessage(message) || message.kind !== 'request' || message.targetForm !== 'origin') return undefined;
  const {method, rawTarget, scheme, authority, trailers} = message, body = message.body.bytes;
  if (method === null || rawTarget === null || scheme === null || authority === null || !body || body.length > STORED_BODY_MAX_BYTES ||
    trailers !== 'unavailable' && trailers.length > 0) return undefined;
  return {
    message, method, body, target: `${scheme}://${authority}${rawTarget}`,
    fields: message.fields.map(field => [field.name, byteText(field.value)] as const),
  };
}
/** Build the request again from its recorded parts, or undefined when Message would change them. */
export async function rebuild(method: string, target: string, fields: readonly TextField[], body: Uint8Array): Promise<Request | undefined> {
  const message = await Message.request(method, target, fields.map(([name, value]) => [name, value]), body);
  const request = message.ok ? readRequest(message.value) : undefined;
  return request?.method === method && request.target === target ? request : undefined;
}

export const named = ([name]: TextField, names: readonly string[]): boolean => names.includes(name.toLowerCase());
const occurrences = (fields: readonly TextField[], name: string): readonly string[] =>
  fields.filter(field => named(field, [name])).map(([, value]) => value);
/** Whether the fields leave room for one signature in a Message. */
export function signingSpace(fields: readonly TextField[]): boolean {
  return fields.length <= MESSAGE_MAX_OCCURRENCES - 2 &&
    fields.reduce((sum, [name, value]) => sum + name.length + value.length, SIGNATURE_BYTES) <= MESSAGE_MAX_FIELDS_BYTES;
}
/** Whether `Content-Length` is absent or states the body's size once. */
export function lengthMatches(fields: readonly TextField[], body: Uint8Array): boolean {
  const values = occurrences(fields, 'content-length');
  return values.length === 0 || values.length === 1 && values[0] === body.length.toString();
}
/** Whether `Idempotency-Key` occurs once with the operation key's bytes, or is absent when that is allowed. */
export function keyMatches(fields: readonly TextField[], operationKey: Uint8Array, optional: boolean): boolean {
  const [value, ...more] = occurrences(fields, 'idempotency-key');
  return value === undefined ? optional : more.length === 0 && sameBytes(textBytes(value), operationKey);
}
/** Whether `Content-Digest` occurs once and matches the body, or is absent when that is allowed. */
export async function digestMatches(message: HttpMessage, fields: readonly TextField[], optional: boolean): Promise<boolean> {
  const count = occurrences(fields, 'content-digest').length;
  return count === 0 ? optional : count === 1 && (await checkDigest(message, 'content', {section: 'headers'})).ok;
}
/** Whether a loaded entry holds a valid request whose digest is the stored digest. */
export async function intentMatches(entry: JournalEntry): Promise<boolean> {
  const {method, target, fields, body, signer, operationKey} = entry, contents: Contents = {method, target, fields, body, signer};
  if (!signingSpace(fields) || fields.some(field => named(field, [...signatureFields, ...credentialFields])) ||
    !keyMatches(fields, operationKey, true) || !lengthMatches(fields, body)) return false;
  const request = await rebuild(method, target, fields, body);
  if (!request || !await digestMatches(request.message, fields, true)) return false;
  const digest = await intentDigest(operationKey, contents);
  return digest !== undefined && sameBytes(digest, entry.digest);
}
/** Whether a signed request has the method, target and body of an entry. */
export function sameRequest(request: Request, entry: JournalEntry): boolean {
  return request.method === entry.method && request.target === entry.target && sameBytes(request.body, entry.body);
}
/** Whether every recorded field is present, in any order and name casing. */
export function coversFields(request: Request, fields: readonly TextField[]): boolean {
  const line = ([name, value]: TextField) => `${name.toLowerCase()}:${value}`;
  const present = new Map<string, number>();
  for (const field of request.fields) present.set(line(field), (present.get(line(field)) ?? 0) + 1);
  return fields.every(field => {
    const count = present.get(line(field)) ?? 0;
    present.set(line(field), count - 1);
    return count > 0;
  });
}
