import {snapshotData} from '../brand.ts';
import {isContext, type Context} from '../context.ts';
import {systemClock} from '../discovery/support.ts';
import {journalError, type JournalError} from '../errors/types.ts';
import type {Reason} from '../errors/parity.ts';
import {Fingerprint} from '../fingerprint.ts';
import type {Message} from '../message/index.ts';
import {validSeconds} from '../replay/claim.ts';
import {identifierBytes} from '../replay/commitment.ts';
import {sameBytes} from '../replay/frame.ts';
import {ok, type Result} from '../result.ts';
import {pairedDictionaries} from '../signature-fields.ts';
import {textBytes} from '../stored-state.ts';
import {callStore, storeReasons, type StoreFailure} from '../store-port.ts';
import {attemptNumber, createEntry, fieldBlock, intentDigest, isJournalEntry, isOutcome, loadedEntry, MAX_FIELDS, methodName, signerPin, type JournalEntry} from './entry.ts';
import {acceptSigned, callSigner, credentialNames, pinMatches, selectPin, signingOptions} from './reissue.ts';
import {coversFields, digestMatches, intentMatches, keyMatches, lengthMatches, named, readRequest, rebuild, sameRequest, signatureFields, signingSpace} from './request.ts';
import {journalStore, type JournalKey, type JournalStore} from './store.ts';

const SEND_DOMAIN = 'request-seal send v1';
const failures = ['unavailable', 'indeterminate', 'timeout', 'full', 'failure'] as const satisfies readonly StoreFailure[];

type Failure = Readonly<{ok: false; error: JournalError}>;
const fail = (reason: Reason<'journal'>): Failure => Object.freeze({ok: false, error: journalError(reason)});
const storeFailed = (failure: StoreFailure): Failure => fail(storeReasons[failure]);
/** Accept one of the states that an operation declares. */
const oneOf = <T extends string>(...states: readonly T[]) => (value: unknown): T | undefined => states.find(state => state === value);
/** Input whose methods throw is refused like any other invalid input. */
async function total<T>(operation: () => Promise<Result<T>>): Promise<Result<T>> {
  try {return await operation();} catch {return fail('invalid_options');}
}
function keyOf(namespace: unknown, operationKey: unknown): JournalKey | undefined {
  const scope = identifierBytes(namespace), key = identifierBytes(operationKey);
  return scope && key ? {namespace: scope, operationKey: key} : undefined;
}
const reference = ({namespace, operationKey, digest}: JournalEntry) => ({namespace, operationKey, digest});

async function createdEntry(message: unknown, options: unknown): Promise<Result<JournalEntry>> {
  const r = snapshotData(options, ['namespace', 'operationKey', 'retainUntil', 'credentialFields', 'now', 'signer']);
  if (!r.ok) return fail('invalid_options');
  const a = r.value, {retainUntil} = a, key = keyOf(a.namespace, a.operationKey);
  const credentials = credentialNames(Object.hasOwn(a, 'credentialFields') ? a.credentialFields : []);
  const now = Object.hasOwn(a, 'now') ? a.now : systemClock();
  const signer = !Object.hasOwn(a, 'signer') || a.signer === null ? null : signerPin(a.signer);
  if (!credentials || !key || !validSeconds(now) || !validSeconds(retainUntil) || retainUntil <= now || signer === undefined) return fail('invalid_options');
  const request = readRequest(message);
  if (!request) return fail('invalid_message');
  const {method, target, body} = request, fields = request.fields.filter(field => !named(field, signatureFields));
  if (fields.some(field => named(field, credentials))) return fail('credential_field');
  if (!methodName(method) || fields.length > MAX_FIELDS || !signingSpace(fields)) return fail('limit');
  if (!lengthMatches(fields, body)) return fail('invalid_entry');
  if (!await digestMatches(request.message, fields, true)) return fail('digest_conflict');
  if (!keyMatches(fields, key.operationKey, true)) return fail('operation_key_mismatch');
  if (!await rebuild(method, target, fields, body)) return fail('invalid_message');
  const digest = await intentDigest(key.operationKey, {method, target, fields, body, signer});
  return digest ? ok(createEntry({...key, digest, method, target, fields, body, retainUntil, signer, attempts: []})) : fail('limit');
}
/**
 * Capture a request's method, exact target URI, ordered fields and whole body before you send it.
 *
 * Signature fields are left out. `Content-Digest`, `Content-Length` and `Idempotency-Key` are
 * optional, and a present one must agree with the body or the operation key.
 *
 * @param message - A branded origin-form request Message with a retained body of at most 1 MiB.
 * @param options - `{namespace, operationKey, retainUntil, now?, signer?, credentialFields?}`.
 *   `namespace` and `operationKey` have 1 to 256 bytes; strings are UTF-8. `retainUntil` is an
 *   exclusive end in Unix seconds, after `now`, which defaults to the system clock. `signer` pins
 *   a `{keyid, thumbprint}` of one or two members. `credentialFields` adds lowercase names to
 *   `authorization`, `cookie` and `proxy-authorization`, which an entry never holds.
 * @returns `ok(entry)`, or a `journal` error.
 */
function entry(message: unknown, options: unknown): Promise<Result<JournalEntry>> {
  return total(() => createdEntry(message, options));
}

/**
 * Keep an entry under its namespace and operation key before its first send.
 *
 * @param store - A memory or PostgreSQL store, or your own `JournalStore`.
 * @param entry - An entry without attempts.
 * @param context - The deadline of the store call. A late result is reported as
 *   `journal/store_timeout`, and the entry may have been recorded.
 * @returns `ok("recorded")`, `ok("already_recorded")` for the same request, `ok("conflict")` for
 *   a different one, or a `journal` error.
 */
async function record(store: unknown, entry: unknown, context: Context): Promise<Result<'recorded' | 'already_recorded' | 'conflict'>> {
  if (!isContext(context)) return fail('invalid_options');
  if (!isJournalEntry(entry) || entry.attempts.length > 0) return fail('invalid_entry');
  const port = journalStore(store);
  if (!port) return fail('invalid_store');
  const answer = await callStore(context, c => port.record(entry, c), oneOf('recorded', 'already_recorded', 'conflict'), failures);
  return answer.ok ? ok(answer.value) : storeFailed(answer.error);
}

async function loadEntry(store: unknown, key: JournalKey, context: Context): Promise<Result<JournalEntry | 'not_found'>> {
  const port = journalStore(store);
  if (!port) return fail('invalid_store');
  // The entry is checked below, so that a changed one is corrupt rather than a store failure.
  const answer = await callStore(context, c => port.load(key, c),
    value => value === 'not_found' ? value : Object.freeze({entry: value}), failures);
  if (!answer.ok) return storeFailed(answer.error);
  if (answer.value === 'not_found') return ok(answer.value);
  const found = loadedEntry(answer.value.entry);
  if (!found || !sameBytes(found.namespace, key.namespace) || !sameBytes(found.operationKey, key.operationKey) ||
    !await intentMatches(found)) return fail('journal_corrupt');
  return ok(createEntry(found));
}
/**
 * Load an entry and its attempts, and compute the digest of its request again.
 *
 * The digest covers the request, operation key and signer pin. It does not cover the retention end
 * or the attempts, so a change to those in the store is not detected.
 *
 * @param store - The store that holds the entry.
 * @param namespace - The namespace of the entry.
 * @param operationKey - The operation key of the entry.
 * @param context - The deadline of the store call.
 * @returns `ok(entry)`, `ok("not_found")`, or a `journal` error. A changed request or broken row
 *   is `journal/journal_corrupt`.
 */
function load(store: unknown, namespace: unknown, operationKey: unknown, context: Context): Promise<Result<JournalEntry | 'not_found'>> {
  return total<JournalEntry | 'not_found'>(async () => {
    const key = keyOf(namespace, operationKey);
    return isContext(context) && key ? loadEntry(store, key, context) : fail('invalid_options');
  });
}

async function sendDigest(entry: JournalEntry, signed: unknown, credentials: readonly string[]): Promise<Uint8Array | undefined> {
  const request = readRequest(signed);
  if (!request || !sameRequest(request, entry) || !coversFields(request, entry.fields)) return undefined;
  try {
    if (pairedDictionaries(request.message, 64)[0].size === 0) return undefined;
  } catch {return undefined;}
  const block = fieldBlock(request.fields.filter(field => !named(field, credentials)));
  const digest = block ? await Fingerprint.digest(SEND_DOMAIN, [textBytes(entry.method), textBytes(entry.target), block, entry.body]) : undefined;
  return digest?.ok ? digest.value : undefined;
}
/**
 * Record a signed send immediately before you dispatch it.
 *
 * The signed request must have the entry's method, target, body and field values. A transport may
 * reorder fields or change the case of their names. Credential fields are left out of the stored digest.
 *
 * @param store - The store that holds the entry.
 * @param entry - The entry from `Journal.entry` or `Journal.load`.
 * @param signed - The signed request Message.
 * @param options - `{now?, credentialFields?}`.
 * @param context - The deadline of the store call. After a timeout the attempt may be recorded.
 * @returns `ok(number)` from 1 to 64, `ok("not_found")`, or a `journal` error. An answered entry is
 *   `journal/already_answered`, and a 65th attempt is `journal/store_full`.
 */
function sent(store: unknown, entry: unknown, signed: unknown, options: unknown, context: Context): Promise<Result<number | 'not_found'>> {
  return total<number | 'not_found'>(async () => {
    const r = snapshotData(options, ['now', 'credentialFields']);
    if (!r.ok || !isContext(context)) return fail('invalid_options');
    const now = Object.hasOwn(r.value, 'now') ? r.value.now : systemClock();
    const credentials = credentialNames(Object.hasOwn(r.value, 'credentialFields') ? r.value.credentialFields : []);
    if (!credentials || !validSeconds(now)) return fail('invalid_options');
    if (!isJournalEntry(entry)) return fail('invalid_entry');
    const digest = await sendDigest(entry, signed, credentials);
    if (!digest) return fail('invalid_message');
    const port = journalStore(store);
    if (!port) return fail('invalid_store');
    const answer = await callStore(context, c => port.sent(reference(entry), Object.freeze({digest, sentAt: now}), c),
      value => value === 'not_found' || attemptNumber(value) ? value : undefined, [...failures, 'already_answered'] as const);
    if (answer.ok) return ok(answer.value);
    return answer.error === 'already_answered' ? fail(answer.error) : storeFailed(answer.error);
  });
}

/**
 * Classify a recorded attempt once. The first classification is kept.
 *
 * @param store - The store that holds the entry.
 * @param entry - The entry from `Journal.entry` or `Journal.load`.
 * @param number - The attempt number from `Journal.sent`.
 * @param outcome - `"answered"` closes the entry to further sends. `"refused"` means the receiver
 *   did not process the request. `"unknown"` means you cannot tell.
 * @param context - The deadline of the store call.
 * @returns `ok("classified")`, `ok("already_classified")`, `ok("not_found")`, or a `journal` error.
 */
async function outcome(store: unknown, entry: unknown, number: unknown, outcome: unknown, context: Context): Promise<Result<'classified' | 'already_classified' | 'not_found'>> {
  if (!isContext(context)) return fail('invalid_options');
  if (!isJournalEntry(entry)) return fail('invalid_entry');
  if (!attemptNumber(number) || !isOutcome(outcome)) return fail('invalid_outcome');
  const port = journalStore(store);
  if (!port) return fail('invalid_store');
  const answer = await callStore(context, c => port.outcome(reference(entry), number, outcome, c),
    oneOf('classified', 'already_classified', 'not_found'), failures);
  return answer.ok ? ok(answer.value) : storeFailed(answer.error);
}

/**
 * Load an entry and call your signer once for a new attempt.
 *
 * The signer receives the recorded request with the attached credentials. It must add one signature
 * with `created`, a later `expires` and a new `nonce`, and cover `"@method"`, `"@target-uri"`,
 * `"content-digest"`, `"idempotency-key"` and every field it appends. RequestSeal cannot tell
 * whether a nonce was used before, so draw it at random.
 *
 * @param store - The store that holds the entry.
 * @param namespace - The namespace of the entry.
 * @param operationKey - The operation key of the entry.
 * @param options - `{sign, attach?, credentialFields?, signerKey?, rotation?, fieldSchemas?}`.
 *   `sign` takes the Message and returns the Result of `signRequest`. `attach` holds at most 64
 *   credential `[name, value]` pairs. `signerKey` is the `{algorithm, key}` of a thumbprint pin.
 *   `rotation` replaces the entry's pin for this attempt with the same members and other values.
 * @param context - The deadline of the load. It does not limit the signer.
 * @returns `ok(message)`, `ok("not_found")`, or a `journal` error. An answered entry is refused
 *   before the signer runs.
 */
function reissue(store: unknown, namespace: unknown, operationKey: unknown, options: unknown, context: Context): Promise<Result<Message | 'not_found'>> {
  return total<Message | 'not_found'>(async () => {
    const signing = signingOptions(options), key = keyOf(namespace, operationKey);
    if (!signing || !isContext(context) || !key) return fail('invalid_options');
    const loaded = await loadEntry(store, key, context);
    if (!loaded.ok) return loaded;
    const entry = loaded.value;
    if (entry === 'not_found') return ok(entry);
    if (entry.attempts.some(attempt => attempt.outcome === 'answered')) return fail('already_answered');
    const pin = selectPin(entry.signer, signing);
    if (pin === undefined) return fail('invalid_options');
    const intended = [...entry.fields, ...signing.attach];
    if (!signingSpace(intended)) return fail('limit');
    const request = await rebuild(entry.method, entry.target, intended, entry.body);
    const signed = request ? await acceptSigned(await callSigner(signing.sign, request.message), entry, intended) : undefined;
    if (!signed) return fail('signing_failed');
    return await pinMatches(pin, signing, signed) ? ok(signed.message) : fail('signer_mismatch');
  });
}

/**
 * Remove entries whose retention ends at or before a trusted Unix time, whatever their attempts.
 *
 * @param store - The store to sweep.
 * @param now - The cutoff in Unix seconds.
 * @param context - The deadline of the store call.
 * @returns `ok(count)`, or a `journal` error.
 */
async function sweep(store: unknown, now: unknown, context: Context): Promise<Result<number>> {
  if (!validSeconds(now) || !isContext(context)) return fail('invalid_options');
  const port = journalStore(store);
  if (!port) return fail('invalid_store');
  const answer = await callStore(context, c => port.sweep(now, c),
    value => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined, failures);
  return answer.ok ? ok(answer.value) : storeFailed(answer.error);
}

/**
 * Remove one settled entry and its attempts.
 *
 * @param store - The store that holds the entry. A store without `forget` is refused.
 * @param namespace - The namespace of the entry.
 * @param operationKey - The operation key of the entry.
 * @param context - The deadline of the store call.
 * @returns `ok("forgotten")`, also when no entry exists, or a `journal` error.
 */
async function forget(store: unknown, namespace: unknown, operationKey: unknown, context: Context): Promise<Result<'forgotten'>> {
  const key = keyOf(namespace, operationKey);
  if (!isContext(context) || !key) return fail('invalid_options');
  const remove: JournalStore['forget'] = journalStore(store)?.forget;
  if (!remove) return fail('invalid_store');
  const answer = await callStore(context, c => remove(key, c), oneOf('forgotten'), failures);
  return answer.ok ? ok(answer.value) : storeFailed(answer.error);
}

/** Remember each request before it is sent, and sign it again after a crash or timeout. */
export const Journal = Object.freeze({
  /** Capture a request as an entry. */
  entry,
  /** Keep an entry before its first send. */
  record,
  /** Load an entry and check its digest. */
  load,
  /** Record a signed send before its dispatch. */
  sent,
  /** Classify an attempt once. */
  outcome,
  /** Sign the recorded request again. */
  reissue,
  /** Remove entries whose retention has ended. */
  sweep,
  /** Remove one settled entry. */
  forget,
});
export {isJournalEntry, type JournalAttempt, type JournalEntry, type JournalOutcome, type JournalSigner} from './entry.ts';
export type {JournalKey, JournalReference, JournalStore} from './store.ts';
export {createJournalMemoryStore} from './memory.ts';
