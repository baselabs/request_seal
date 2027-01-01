import {snapshotOptions} from '../brand.ts';
import {CRYPTO_MAX_BYTES_CEILING, CRYPTO_DEFAULT_MAX_BYTES} from '../constants.ts';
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
/** Read caller-owned operation options once, before algorithm or key resolution. */
export function byteLimit(options: unknown): Result<number> {
  const snapshot = snapshotOptions(options, ['maxBytes']);
  return snapshot.ok ? snapshotLimit(snapshot.value) : err(cryptoError('invalid_options'));
}
