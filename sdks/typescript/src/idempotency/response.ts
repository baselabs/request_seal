import {snapshotData, snapshotList, viewed} from '../brand.ts';
import {concat} from '../custody/der.ts';
import {prefixed, Reader, sameBytes} from '../replay/frame.ts';
import {framedFields, framedInteger, httpBytes, httpField, readField, readInteger, STORED_BODY_MAX_BYTES, type TextField} from '../stored-state.ts';

const MAX_HEADERS = 64;
const MAX_NAME_BYTES = 256;
const MAX_VALUE_BYTES = 4096;
/** Fields that frame, authenticate or describe one delivery. They are never stored. */
const excluded: ReadonlySet<string> = new Set([
  'authentication-info', 'authorization', 'connection', 'content-digest', 'content-length', 'cookie', 'date', 'keep-alive',
  'proxy-authenticate', 'proxy-authentication-info', 'proxy-authorization', 'proxy-connection', 'repr-digest', 'set-cookie',
  'set-cookie2', 'signature', 'signature-input', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'www-authenticate',
]);

/** A response kept for a retry: its final status, its allowed headers and its whole body. */
export type StoredResponse = Readonly<{
  status: number;
  /** Lowercase names with their values. A value has one UTF-16 unit for each byte. */
  headers: readonly (readonly [name: string, value: string])[];
  /** The complete body. Each read returns a copy. */
  body: Uint8Array;
}>;
type Response = Readonly<{status: number; headers: readonly TextField[]; body: Uint8Array}>;

/** A lowercase HTTP field name of at most 256 bytes. */
export const fieldName = (name: unknown): name is string =>
  typeof name === 'string' && name === name.toLowerCase() && httpField(name, '') !== undefined;
function header(name: unknown, value: unknown): TextField | undefined {
  return fieldName(name) ? httpField(name, value, MAX_VALUE_BYTES) : undefined;
}
/** Names that `Connection` nominates. The Kelvin sign is the one non-ASCII character whose lowercase form is an ASCII letter. */
function nominated(headers: readonly TextField[]): ReadonlySet<string> {
  return new Set(headers.filter(([name]) => name === 'connection').flatMap(([, value]) =>
    value.split(',').map(name => name.replace(/^[ \t]+|[ \t]+$/g, '').replaceAll('\u00e2\u0084\u00aa', 'k').toLowerCase())));
}
/** The response as stored, or undefined when it cannot be repeated to a client. */
function eligible(response: Response, allowed: ReadonlySet<string> | 'all'): Response | undefined {
  const {status, headers, body} = response;
  if (status < 200 || status > 599 || [206, 304, 401, 407].includes(status)) return undefined;
  if ((status === 204 || status === 205) && body.length > 0) return undefined;
  const hop = nominated(headers);
  return {
    status,
    headers: headers.filter(([name]) => (allowed === 'all' || allowed.has(name)) && !excluded.has(name) && !hop.has(name)),
    body,
  };
}
const encode = ({status, headers, body}: Response): Uint8Array<ArrayBuffer> =>
  concat(framedInteger(status), framedInteger(headers.length), ...framedFields(headers), prefixed(body));

/** Validate a caller's response and encode it with only the allowed headers. */
export function encodeResponse(input: unknown, allowed: ReadonlySet<string>): Uint8Array<ArrayBuffer> | undefined {
  const r = snapshotData(input, ['status', 'headers', 'body']);
  if (!r.ok || Object.keys(r.value).length !== 3) return undefined;
  const {status} = r.value, pairs = snapshotList(r.value.headers, MAX_HEADERS);
  const body = httpBytes(r.value.body, STORED_BODY_MAX_BYTES);
  if (typeof status !== 'number' || !Number.isInteger(status) || !pairs || !body) return undefined;
  const headers: TextField[] = [];
  for (const entry of pairs) {
    const pair = snapshotList(entry, 2);
    const field = pair?.length === 2 ? header(pair[0], pair[1]) : undefined;
    if (!field) return undefined;
    headers.push(field);
  }
  const response = eligible({status, headers, body}, allowed);
  return response && encode(response);
}
/** Decode stored bytes. Well-framed bytes that this version would not store are a legacy response. */
export function decodeResponse(bytes: Uint8Array): StoredResponse | 'invalid_response' | 'legacy_response' {
  const reader = new Reader(bytes);
  const status = readInteger(reader, 3), count = readInteger(reader, 2);
  if (status === undefined || status < 100 || status > 599 || count === undefined || count > MAX_HEADERS) return 'invalid_response';
  const headers: TextField[] = [];
  for (let i = 0; i < count; i++) {
    const field = readField(reader, MAX_NAME_BYTES, MAX_VALUE_BYTES);
    if (!field || !fieldName(field[0])) return 'invalid_response';
    headers.push(field);
  }
  const content = reader.next(STORED_BODY_MAX_BYTES);
  if (!content || !reader.done) return 'invalid_response';
  const body = new Uint8Array(content);
  const current = headers.every(([name, value]) => header(name, value)) ? eligible({status, headers, body}, 'all') : undefined;
  if (!current || !sameBytes(encode(current), bytes)) return 'legacy_response';
  return viewed({
    status,
    headers: Object.freeze(headers.map(pair => Object.freeze(pair))),
    get body() {return new Uint8Array(body);},
  }, () => Object.freeze({status}));
}
