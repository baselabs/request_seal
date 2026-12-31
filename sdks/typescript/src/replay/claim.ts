import { snapshotOptions } from '../brand.ts';
import { CLOCK_MAX_SECONDS, KEY_IDENTITY_MAX_BYTES, FRESHNESS_MAX_SKEW_SECONDS, SF_MAX_INTEGER } from '../constants.ts';
import { coreError, replayError } from '../errors/types.ts';
import { ok, err, type Result } from '../result.ts';
import type { ReplayClaim } from '../replay-port.ts';
import { FRAMED_MAX_BYTES, isFramedKey } from './frame.ts';
const claims = new WeakSet<object>();
export function validSeconds(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= CLOCK_MAX_SECONDS;
}
/** Exact signed-64-bit lower bound; bigint preserves ends outside safe numbers. */
export function validRetention(value: unknown): value is number | bigint {
  return typeof value === 'bigint'
    ? value >= -9223372036854775808n && value <= BigInt(CLOCK_MAX_SECONDS)
    : typeof value === 'number' && Number.isSafeInteger(value) && value <= CLOCK_MAX_SECONDS;
}
// Read the actual typed-array byte length; subclasses may shadow length.
const arrayLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint16Array.prototype), 'length')!.get!;
const apply = Reflect.apply;
export function boundedReplayBytes(v: unknown, max = KEY_IDENTITY_MAX_BYTES): v is Uint8Array {
  if (!(v instanceof Uint8Array)) return false;
  const length: number = apply(arrayLength, v, []);
  return length >= 1 && length <= max;
};
/** Check the private brand of an atomic replay claim. */
export function isReplayClaim(value: unknown): value is ReplayClaim {
  return typeof value === 'object' && value !== null && claims.has(value);
}
/** Copy, validate, and brand a replay claim. */
export function createClaim(input: unknown): Result<ReplayClaim> {
  try {
    const r = snapshotOptions(input, ['namespace', 'key', 'retainUntil']);
    if (!r.ok || !boundedReplayBytes(r.value.namespace) || !boundedReplayBytes(r.value.key, FRAMED_MAX_BYTES) || !validRetention(r.value.retainUntil)) return err(replayError('invalid_claim'));
    const namespace = new Uint8Array(r.value.namespace), key = new Uint8Array(r.value.key), retainUntil = r.value.retainUntil;
    // Only a complete library frame for this namespace may be longer than a caller key.
    if (key.length > KEY_IDENTITY_MAX_BYTES && !isFramedKey(key, namespace)) return err(replayError('invalid_claim'));
    const claim = Object.freeze({get namespace() { return new Uint8Array(namespace); }, get key() { return new Uint8Array(key); }, retainUntil});
    claims.add(claim); return ok(claim);
  } catch { return err(replayError('invalid_claim')); }
}
/** Exclusive expiration, inclusive max age. Authenticate the window before deriving retention. */
export function retentionEnd(input: unknown): Result<number> {
  try {
    const r = snapshotOptions(input, ['created', 'expires', 'maxAge', 'skew']);
    if (!r.ok || Object.keys(r.value).length !== 4) return err(replayError('invalid_options'));
    const {created, expires, maxAge, skew} = r.value;
    const timestamp = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && Math.abs(v) <= SF_MAX_INTEGER;
    if (!(created === null || timestamp(created)) || !(expires === null || timestamp(expires)) || !(maxAge === null || validSeconds(maxAge) && maxAge > 0) || typeof skew !== 'number' || !Number.isInteger(skew) || skew < 0 || skew > FRESHNESS_MAX_SKEW_SECONDS || expires === null && maxAge === null || maxAge !== null && created === null) return err(replayError('invalid_options'));
    const end = Math.min(expires === null ? Infinity : expires + skew, maxAge === null ? Infinity : (created as number) + maxAge + skew + 1);
    return ok(end);
  } catch { return err(replayError('invalid_options')); }
}
/** Public claim retention caps the authenticated acceptance end. */
export function retainUntil(input: unknown): Result<number> {
  const r = retentionEnd(input);
  return r.ok && r.value > CLOCK_MAX_SECONDS ? err(coreError('retention_exceeded', 'replay')) : r;
}
type RetentionWindow = Readonly<{created: number | null; expires: number | null; maxAge: number | null; skew: number}>;
/** Policy bound for a library key: a later accepted copy of one use must still find its claim. */
function policyEnd({created, maxAge, skew}: RetentionWindow, lifetime: number | null): number {
  if (created === null || maxAge === null && lifetime === null) return CLOCK_MAX_SECONDS;
  return Math.min(
    maxAge === null ? Infinity : created + maxAge + skew + 1,
    lifetime === null ? Infinity : created + lifetime + skew,
  );
}
/** Retention of one claim over every authenticated window. Runs before key derivation.
 * A caller key ends with the signature, a library key with the policy bound or at the configured time.
 */
export function claimRetention(
  bound: 'signature' | 'policy' | number,
  windows: readonly RetentionWindow[],
  lifetime: number | null = null,
): Result<number> {
  let minimum = -Infinity;
  for (const {created, expires, maxAge, skew} of windows) {
    const end = retainUntil({created, expires, maxAge, skew});
    if (!end.ok) return end;
    minimum = Math.max(minimum, end.value);
  }
  if (bound === 'signature') return ok(minimum);
  if (typeof bound === 'number')
    return bound >= minimum ? ok(bound) : err(coreError('retention_exceeded', 'replay'));
  const end = Math.max(...windows.map(window => policyEnd(window, lifetime)));
  return end <= CLOCK_MAX_SECONDS ? ok(end) : err(coreError('retention_exceeded', 'replay'));
}
/** Injective byte encoding, also suitable for PostgreSQL decode($n,'hex'). */
export function hex(bytes: Uint8Array): string { return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''); }
export function claimRow(input: unknown): Result<readonly [string, string, string]> {
  if (!isReplayClaim(input)) return err(replayError('invalid_claim'));
  return ok(Object.freeze([hex(input.namespace), hex(input.key), input.retainUntil.toString()] as const));
}
/** Replay-claim construction and private-brand validation. */
export const Claim = Object.freeze({
  /** Copy, validate, and brand an atomic replay claim. */
  create: createClaim,
  /** Check the private brand of a replay claim. */
  valid: isReplayClaim});
