import {snapshotData, snapshotList} from '../brand.ts';
import {isContext, type Context} from '../context.ts';
import {CLOCK_MAX_SECONDS} from '../constants.ts';
import {systemClock} from '../discovery/support.ts';
import {idempotencyError, type IdempotencyError} from '../errors/types.ts';
import type {Reason} from '../errors/parity.ts';
import {Fingerprint} from '../fingerprint.ts';
import {isMessage, type Message} from '../message/index.ts';
import {fieldSchemas, isPolicy} from '../policy.ts';
import {validSeconds} from '../replay/claim.ts';
import {identifierBytes} from '../replay/commitment.ts';
import {wireIdentifiers} from '../replay/frame.ts';
import {namedInput} from '../replay/key.ts';
import {ok, type Result} from '../result.ts';
import {components} from '../signature-base/index.ts';
import {STORED_BODY_MAX_BYTES, textBytes} from '../stored-state.ts';
import {callStore, storeReasons, type StoreFailure} from '../store-port.ts';
import type {Item, Schema} from '../structured-fields/index.ts';
import {span} from '../telemetry.ts';
import {isVerification, type Verification} from '../verification.ts';
import {verify} from '../verify.ts';
import {createRecord, createReservation, isIdempotencyRecord, isIdempotencyReservation, type IdempotencyRecord, type IdempotencyReservation} from './record.ts';
import {decodeResponse, encodeResponse, fieldName, type StoredResponse} from './response.ts';
import {admission, failures, idempotencyStore, type IdempotencyStore} from './store.ts';

const DOMAIN = 'request-seal idempotency v1';
const MAX_LEASE_SECONDS = 300;
const MAX_KEY_BYTES = 256;
const MAX_ALLOWED_HEADERS = 64;

/** What the store decided about a request. Each state is a normal outcome, not an error. */
export type IdempotencyReserveResult =
  | Readonly<{
      /** This caller holds the lease and can run the operation. */
      state: 'reserved';
      /** Pass it to `Idempotency.store`. It is the record itself when a caller-owned store issues no token. */
      reservation: IdempotencyReservation | IdempotencyRecord;
    }>
  | Readonly<{
      /** The operation completed before. */
      state: 'stored';
      response: StoredResponse;
    }>
  | Readonly<{
      /** Another attempt holds the lease, the key belongs to a different request, or the lease can no longer begin. */
      state: 'in_progress' | 'conflict' | 'expired';
    }>;

type Failure = Readonly<{ok: false; error: IdempotencyError}>;
const fail = (reason: Reason<'idempotency'>): Failure => Object.freeze({ok: false, error: idempotencyError(reason)});
const storeFailed = (failure: StoreFailure): Failure => fail(storeReasons[failure]);

type RecordOptions = Readonly<{
  namespace: Uint8Array;
  principal: Uint8Array;
  now: number;
  lease: number;
  retention: number;
  field: string;
  schemas: Readonly<Record<string, Schema>>;
}>;
const recordKeys = ['namespace', 'principal', 'now', 'lease', 'retention', 'field', 'fieldSchemas'] as const;
const seconds = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
function recordOptions(a: Readonly<Partial<Record<(typeof recordKeys)[number], unknown>>>): RecordOptions | undefined {
  const namespace = identifierBytes(a.namespace), principal = identifierBytes(a.principal);
  const now = Object.hasOwn(a, 'now') ? a.now : systemClock();
  const lease = Object.hasOwn(a, 'lease') ? a.lease : 30, retention = a.retention;
  const field = Object.hasOwn(a, 'field') ? a.field : 'idempotency-key';
  const schemas = fieldSchemas(Object.hasOwn(a, 'fieldSchemas') ? a.fieldSchemas : {});
  if (!namespace || !principal || !fieldName(field) || !schemas.ok) return undefined;
  if (!seconds(now) || !seconds(lease) || !seconds(retention)) return undefined;
  if (lease < 1 || lease > MAX_LEASE_SECONDS || retention < lease || now + retention > CLOCK_MAX_SECONDS) return undefined;
  return {namespace, principal, now, lease, retention, field, schemas: schemas.value};
}

/** The retained body of a request this library can bind, or the refusal. */
function requestBody(message: unknown): Readonly<{request: Message; body: Uint8Array}> | Failure {
  if (!isMessage(message) || message.kind !== 'request') return fail('invalid_message');
  const body = message.body.bytes;
  return body && body.length <= STORED_BODY_MAX_BYTES ? {request: message, body} : fail('body_unavailable');
}
const occurrences = (message: Message, name: string): readonly Uint8Array[] =>
  message.fields.filter(field => field.name.toLowerCase() === name).map(field => field.value);
const whitespace = (byte: number | undefined) => byte === 32 || byte === 9;
const plain = (value: Uint8Array) => value.length > 0 && !whitespace(value[0]) && !whitespace(value.at(-1));
function keyBytes(message: Message, field: string): Uint8Array | Failure {
  const [value, ...more] = occurrences(message, field);
  if (!value) return fail('missing_idempotency_key');
  if (more.length > 0) return fail('ambiguous_idempotency_key');
  return value.length <= MAX_KEY_BYTES && plain(value) ? value : fail('invalid_idempotency_key');
}
function digestBytes(message: Message): Uint8Array | Failure {
  const [value, ...more] = occurrences(message, 'content-digest');
  return value && more.length === 0 && plain(value) ? value : fail('content_not_checked');
}
/** The derived line of each component that the verified signature covers. */
function coveredLines(message: Message, verification: Verification, schemas: RecordOptions['schemas']): ReadonlyMap<string, string> | undefined {
  const input = namedInput(message, verification.label);
  const covered = wireIdentifiers({
    kind: 'inner_list',
    value: verification.signature.covered.map(([name, parameters]): Item => ({kind: 'item', value: {kind: 'string', value: name}, parameters})),
    parameters: [],
  });
  const parts = input && covered ? components(message, input, {fieldSchemas: schemas}) : undefined;
  return parts?.ok ? new Map(parts.value.components.filter(([id]) => covered?.includes(id))) : undefined;
}

async function derive(message: unknown, verification: unknown, options: RecordOptions): Promise<Result<IdempotencyRecord>> {
  const received = requestBody(message);
  if ('error' in received) return received;
  const {request, body} = received;
  const lines = isVerification(verification) ? coveredLines(request, verification, options.schemas) : undefined;
  if (!lines || !isVerification(verification)) return fail('invalid_verification');
  const method = lines.get('"@method"'), target = lines.get('"@target-uri"');
  if (method === undefined) return fail('method_not_covered');
  if (target === undefined) return fail('target_not_covered');
  const {content} = verification;
  if (!lines.has('"content-digest"') || content === 'not_required' || content.kind !== 'content-digest' || content.checked.length === 0)
    return fail('content_not_checked');
  const digest = digestBytes(request);
  if (!(digest instanceof Uint8Array)) return digest;
  if (!lines.has(`"${options.field}"`)) return fail('missing_idempotency_key');
  const key = keyBytes(request, options.field);
  if (!(key instanceof Uint8Array)) return key;
  const fingerprint = await Fingerprint.digest(DOMAIN, [textBytes(method), textBytes(target), digest, body]);
  if (!fingerprint.ok) return fail('body_unavailable');
  const {namespace, principal, now, lease, retention} = options;
  return ok(createRecord({
    namespace, principal, key, fingerprint: fingerprint.value, now, inProgressUntil: now + lease, retainUntil: now + retention,
  }));
}

/** Why a policy cannot protect stored responses, or null when it can. */
function policyRefusal(policy: unknown, field: string): 'invalid_policy' | 'invalid_options' | null {
  if (!isPolicy(policy)) return 'invalid_policy';
  const {replay, content} = policy;
  if (replay === 'not_required' || replay.identifier !== 'nonce') return 'invalid_policy';
  if (content === 'not_required' || content.kind !== 'content' || content.section !== 'headers') return 'invalid_policy';
  const covered = wireIdentifiers(policy.components);
  const required = ['"@method"', '"@target-uri"', '"content-digest"', `"${field}"`];
  if (!covered || !required.every(id => covered.includes(id))) return 'invalid_policy';
  return replay.spend === 'caller' ? 'invalid_options' : null;
}

/**
 * Verify a request and derive the record that finds its stored response.
 *
 * The options, policy, message, key and digest are checked before verification can spend the nonce.
 * The policy must require nonce replay, a content digest in the headers, and plain coverage of
 * `"@method"`, `"@target-uri"`, `"content-digest"` and the key field.
 *
 * @param message - The branded request Message.
 * @param policy - A branded Policy. `spend: "caller"` is refused.
 * @param label - The signature label to verify.
 * @param options - The options of `Idempotency.facts` except `fieldSchemas`, which come from the
 *   policy, and an optional verification `context`.
 * @returns `ok(record)`, an `idempotency` error, or the error that `verify` returned.
 */
async function prepare(message: unknown, policy: unknown, label: unknown, options: unknown): Promise<Result<IdempotencyRecord>> {
  try {
    const r = snapshotData(options, [...recordKeys, 'context']);
    if (!r.ok || Object.hasOwn(r.value, 'context') && !isContext(r.value.context)) return fail('invalid_options');
    const selected = recordOptions(r.value);
    if (!selected) return fail('invalid_options');
    const refusal = policyRefusal(policy, selected.field);
    if (refusal || !isPolicy(policy)) return fail(refusal ?? 'invalid_policy');
    const received = requestBody(message);
    if ('error' in received) return received;
    for (const value of [keyBytes(received.request, selected.field), digestBytes(received.request)])
      if (!(value instanceof Uint8Array)) return value;
    const verification = await verify(message, policy, {label, ...(isContext(r.value.context) ? {context: r.value.context} : {})});
    return verification.ok ? await derive(message, verification.value, {...selected, schemas: policy.fieldSchemas}) : verification;
  } catch {return fail('invalid_options');}
}

/**
 * Derive a record from a successful verification of this same request.
 *
 * It recomputes the covered components from the message and compares nothing else, so pass the
 * exact message you verified.
 *
 * @param message - The branded request Message that was verified.
 * @param verification - The branded Verification of that message.
 * @param options - `{namespace, principal, retention, lease?, now?, field?, fieldSchemas?}`.
 *   `namespace` and `principal` are trusted values of 1 to 256 bytes; strings are UTF-8.
 *   `retention` and `lease` are seconds: the lease is 1 to 300 and defaults to 30, and retention is
 *   at least the lease. `now` defaults to the system clock. `field` defaults to `"idempotency-key"`.
 * @returns `ok(record)`, or an `idempotency` error.
 */
async function facts(message: unknown, verification: unknown, options: unknown): Promise<Result<IdempotencyRecord>> {
  try {
    const r = snapshotData(options, recordKeys);
    const selected = r.ok ? recordOptions(r.value) : undefined;
    return selected ? await derive(message, verification, selected) : fail('invalid_options');
  } catch {return fail('invalid_options');}
}

async function reserveRecord(store: unknown, record: unknown, context: Context): Promise<Result<IdempotencyReserveResult>> {
  if (!isIdempotencyRecord(record)) return fail('invalid_record');
  if (!isContext(context)) return fail('invalid_options');
  const port = idempotencyStore(store);
  if (!port) return fail('invalid_store');
  const answer = await callStore(context, c => port.reserve(record, c), admission, failures);
  if (!answer.ok) return storeFailed(answer.error);
  const admitted = answer.value;
  if (admitted.state === 'reserved')
    return ok(Object.freeze({state: admitted.state, reservation: admitted.token ? createReservation(record, admitted.token) : record}));
  if (admitted.state !== 'stored') return ok(Object.freeze({state: admitted.state}));
  const response = decodeResponse(admitted.response);
  return typeof response === 'string' ? fail(response) : ok(Object.freeze({state: admitted.state, response}));
}
/**
 * Reserve a record before you run its operation.
 *
 * @param store - A memory or PostgreSQL store, or your own `IdempotencyStore`.
 * @param record - The record from `Idempotency.prepare` or `Idempotency.facts`.
 * @param context - The deadline of the store call. A late result is reported as
 *   `idempotency/store_timeout`, and the reservation may have committed.
 * @returns `ok` with one of the states of {@link IdempotencyReserveResult}, or an `idempotency` error.
 */
function reserve(store: unknown, record: unknown, context: Context): Promise<Result<IdempotencyReserveResult>> {
  return span('idempotencyReserve', () => reserveRecord(store, record, context),
    r => r.ok ? r.value.state : 'error', r => r.ok ? undefined : r.error);
}

function allowedHeaders(options: unknown): ReadonlySet<string> | undefined {
  const r = snapshotData(options, ['allowHeaders']);
  const names = r.ok ? snapshotList(r.value.allowHeaders, MAX_ALLOWED_HEADERS) : undefined;
  return names?.every(fieldName) ? new Set(names) : undefined;
}
async function storeResponse(store: unknown, reservation: unknown, response: unknown, options: unknown, context: Context): Promise<Result<'stored' | 'not_reserved'>> {
  const allowed = allowedHeaders(options);
  if (!allowed || !isContext(context)) return fail('invalid_options');
  if (!isIdempotencyReservation(reservation) && !isIdempotencyRecord(reservation)) return fail('invalid_record');
  const bytes = encodeResponse(response, allowed);
  if (!bytes) return fail('invalid_response');
  const port = idempotencyStore(store);
  if (!port) return fail('invalid_store');
  const answer = await callStore(context, c => port.store(reservation, bytes, c),
    value => value === 'stored' || value === 'not_reserved' ? value : undefined, failures);
  return answer.ok ? ok(answer.value) : storeFailed(answer.error);
}
/**
 * Keep the response of a completed operation for later retries.
 *
 * Only a current reservation completes, once, before its lease and retention end. Hop-by-hop,
 * credential, framing, digest and signature fields are dropped even when you allow them.
 *
 * @param store - The store that issued the reservation.
 * @param reservation - The `reservation` from `Idempotency.reserve`.
 * @param response - `{status, headers, body}`: a final status from 200 to 599 except 206, 304, 401
 *   and 407; at most 64 `[name, value]` pairs with lowercase names; and the whole body, at most
 *   1 MiB. Strings are ByteStrings.
 * @param options - `{allowHeaders}`: the lowercase names of the end-to-end headers to keep.
 * @param context - The deadline of the store call.
 * @returns `ok("stored")`, `ok("not_reserved")`, or an `idempotency` error.
 */
function store(store: unknown, reservation: unknown, response: unknown, options: unknown, context: Context): Promise<Result<'stored' | 'not_reserved'>> {
  return span('idempotencyStore', () => storeResponse(store, reservation, response, options, context),
    r => r.ok ? r.value : 'error', r => r.ok ? undefined : r.error);
}
/**
 * Remove rows whose retention ends at or before a trusted Unix time.
 *
 * @param store - The store to sweep.
 * @param now - The cutoff in Unix seconds. The memory store refuses one ahead of its clock.
 * @param context - The deadline of the store call.
 * @returns `ok(count)`, or an `idempotency` error.
 */
async function sweep(store: unknown, now: unknown, context: Context): Promise<Result<number>> {
  if (!validSeconds(now) || !isContext(context)) return fail('invalid_options');
  const port = idempotencyStore(store);
  if (!port) return fail('invalid_store');
  const answer = await callStore(context, c => port.sweep(now, c),
    value => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined, failures);
  return answer.ok ? ok(answer.value) : storeFailed(answer.error);
}

/** Return the stored response of a signed operation to a client that retries it. */
export const Idempotency = Object.freeze({
  /** Verify a request and derive its record. */
  prepare,
  /** Derive a record from a completed verification. */
  facts,
  /** Reserve a record before its operation runs. */
  reserve,
  /** Keep the response of a completed operation. */
  store,
  /** Remove rows whose retention has ended. */
  sweep,
});
export {isIdempotencyRecord, isIdempotencyReservation, type IdempotencyRecord, type IdempotencyReservation} from './record.ts';
export type {IdempotencyAdmission, IdempotencyStore} from './store.ts';
export type {StoredResponse} from './response.ts';
export {createIdempotencyMemoryStore} from './memory.ts';
