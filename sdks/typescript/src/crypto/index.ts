import {byteLimit, screenedLimit} from './options.ts';
import {screened} from '../deny_set.ts';
import {CRYPTO_MAX_BYTES_CEILING, SIGNATURE_MAX_BYTES} from '../constants.ts';
import {err, ok, type Result} from '../result.ts';
import {cryptoError} from '../errors/types.ts';
import {isAnyKeyHandle, verifyHandle} from '../key_handle.ts';
import {isPublicKey, verifyPublicKey, bindPublicKey} from '../public_key.ts';
import {withDeadline} from '../context.ts';
import {resolveJoseAlgorithm, algorithms} from './algorithm.ts';
import {dataBytes, boundedData, boundedBinary, binaryByteLength} from './primitive.ts';
import {derToP1363, p1363ToDer} from './ecdsa.ts';
function normalize<T>(r: Result<T>): Result<T> {
  if (r.ok) return r;
  if (r.error.kind === 'custody' &&
      ['key_not_found', 'deadline_exceeded', 'custodian_failure', 'custodian_unavailable'].includes(r.error.reason)) return r;
  const reason = r.error.reason;
  return err(
    cryptoError(
      [
        'unsupported_algorithm',
        'unsupported_format',
        'invalid_key',
        'invalid_options',
        'key_mismatch',
        'invalid_data',
        'invalid_signature',
        'key_denied',
        'key_fingerprint_unknown',
      ].includes(reason)
        ? (reason as 'invalid_key')
        : 'invalid_key',
    ),
  );
}
/** Sign bounded bytes with a branded custody handle. */
export async function sign(
  algorithm: unknown,
  key: unknown,
  data: unknown,
  options: unknown = {},
): Promise<Result<Uint8Array<ArrayBuffer>>> {
  const maximum = byteLimit(options);
  if (!maximum.ok) return maximum;
  const spec = resolveJoseAlgorithm(algorithm);
  if (!spec.ok) return spec;
  if (!boundedData(data, maximum.value)) return err(cryptoError('invalid_data'));
  if (!isAnyKeyHandle(key)) return err(cryptoError('invalid_key'));
  const c = withDeadline();
  if (!c.ok) return err(cryptoError('invalid_key'));
  return normalize(await key.sign(algorithm, data, c.value, {maxBytes: maximum.value}));
}
/**
 * Verify a signature using a branded key or custody handle.
 *
 * Options are `maxBytes` and `deny`, a {@link DenySet} that refuses the key before the signature is
 * checked. A handle under a set must state its public key.
 */
export async function verify(
  algorithm: unknown,
  key: unknown,
  signature: unknown,
  data: unknown,
  options: unknown = {},
): Promise<Result<true>> {
  const limits = screenedLimit(options);
  if (!limits.ok) return limits;
  const {maxBytes, deny} = limits.value;
  const spec = resolveJoseAlgorithm(algorithm);
  if (!spec.ok) return spec;
  const bytes = dataBytes(data, maxBytes);
  if (!bytes.ok) return bytes;
  try {
    if (isPublicKey(key)) {
      const bound = bindPublicKey(key, algorithm);
      if (!bound.ok) return bound;
      const denial = await screened(deny, key);
      if (denial) return err(cryptoError(denial));
    } else if (isAnyKeyHandle(key)) {
      const bound = resolveJoseAlgorithm(key.algorithm);
      if (!bound.ok || bound.value.id !== spec.value.id)
        return err(cryptoError('key_mismatch'));
    } else return err(cryptoError('invalid_key'));
    if (
      !boundedBinary(signature, SIGNATURE_MAX_BYTES)
    )
      return err(cryptoError('invalid_signature'));
    if (isPublicKey(key))
      return await verifyPublicKey(key, algorithm, signature, bytes.value, maxBytes);
    const c = withDeadline();
    if (!c.ok) return c;
    return normalize(
      await verifyHandle(key, algorithm, signature, bytes.value, c.value, {maxBytes, deny}),
    );
  } catch {
    return err(cryptoError('invalid_signature'));
  } finally {
    bytes.value.fill(0);
  }
}
/** Return the fixed maximum cryptographic input byte limit. */
export function maxBytesCeiling(): number {return CRYPTO_MAX_BYTES_CEILING;}

/** Convert canonical DER and fixed-width P1363 ECDSA signatures for P-256 and P-384. */
function convertEcdsaSignature(
  curve: unknown,
  signature: unknown,
  from: unknown,
  to: unknown,
): Result<Uint8Array<ArrayBuffer>> {
  if (curve !== 'P-256' && curve !== 'P-384') return err(cryptoError('unsupported_algorithm'));
  const fromDer = from === 'der' && to === 'p1363';
  if (!fromDer && !(from === 'p1363' && to === 'der')) return err(cryptoError('invalid_options'));
  const width = curve === 'P-256' ? 32 : 48;
  const maximum = 2 * width + (fromDer ? 8 : 0);
  if (!boundedBinary(signature, maximum)) return err(cryptoError('invalid_signature'));
  try {
    // A length-tracking shared view can grow after the first bound check.
    const length = binaryByteLength(signature);
    if (length > maximum) return err(cryptoError('invalid_signature'));
    const bytes = new Uint8Array(length);
    bytes.set(signature);
    const result = fromDer ? derToP1363(curve, bytes, width) : p1363ToDer(curve, bytes, width);
    return result === undefined ? err(cryptoError('invalid_signature')) : ok(result);
  } catch {
    return err(cryptoError('invalid_signature'));
  }
}

/** Bounded cryptographic signing and verification operations. */
export const Crypto = Object.freeze({
  /** List supported HTTP signature algorithm tokens. */
  algorithms,
  /** Sign bounded bytes with a branded custody handle. */
  sign,
  /** Verify a signature using a branded key or custody handle. */
  verify,
  /** Return the fixed maximum cryptographic input byte limit. */
  maxBytesCeiling,
  /** Convert explicit `der` and `p1363` encodings without verifying the signature. */
  convertEcdsaSignature,
});
