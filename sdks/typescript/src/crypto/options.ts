import {snapshotOptions} from '../brand.ts';
import {CRYPTO_MAX_BYTES_CEILING, CRYPTO_DEFAULT_MAX_BYTES} from '../constants.ts';
import {denyOption, type DenySet} from '../deny_set.ts';
import {cryptoError} from '../errors/types.ts';
import {err, ok, type Result} from '../result.ts';
/** The checked `maxBytes` of an options snapshot, or its default. */
export function snapshotLimit(options: Readonly<{maxBytes?: unknown}>): Result<number> {
  const value = Object.hasOwn(options, 'maxBytes')
    ? options.maxBytes : CRYPTO_DEFAULT_MAX_BYTES;
  return typeof value === 'number' && Number.isInteger(value) &&
    value >= 1 && value <= CRYPTO_MAX_BYTES_CEILING
    ? ok(value) : err(cryptoError('invalid_options'));
}
/** The byte bound and the deny set of one verification. */
export function screenedLimit(options: unknown): Result<Readonly<{maxBytes: number; deny: DenySet | null}>> {
  const snapshot = snapshotOptions(options, ['maxBytes', 'deny']);
  const maximum = snapshot.ok ? snapshotLimit(snapshot.value) : snapshot;
  const deny = snapshot.ok ? denyOption(snapshot.value) : undefined;
  return maximum.ok && deny !== undefined ? ok(Object.freeze({maxBytes: maximum.value, deny})) : err(cryptoError('invalid_options'));
}
/** Read caller-owned operation options once, before algorithm or key resolution. */
export function byteLimit(options: unknown): Result<number> {
  const snapshot = snapshotOptions(options, ['maxBytes']);
  return snapshot.ok ? snapshotLimit(snapshot.value) : err(cryptoError('invalid_options'));
}
