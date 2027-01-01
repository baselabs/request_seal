import {snapshotData} from '../brand.ts';
import {decodeBase64Url} from '../bytes.ts';
import type {Jwk} from '../custody/jwk.ts';
import {unsigned} from './primitive.ts';
function mod(value: bigint, p: bigint): bigint {const r = value % p; return r < 0n ? r + p : r;}
// SEC 1 Section 3.2.2.1: the point satisfies y^2 = x^3 - 3x + b on the curves of FIPS 186-4 Appendix D.1.2.
const curves = Object.freeze({
  'P-256': Object.freeze({
    width: 32,
    p: (1n << 256n) - (1n << 224n) + (1n << 192n) + (1n << 96n) - 1n,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  }),
  'P-384': Object.freeze({
    width: 48,
    p: (1n << 384n) - (1n << 128n) - (1n << 96n) + (1n << 32n) - 1n,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  }),
});
const X25519_BYTES = 32;
/** Whether the decoded coordinates are a point on the named curve. */
function point(curve: keyof typeof curves, x: Uint8Array, y: Uint8Array): boolean {
  const {p, b} = curves[curve], px = unsigned(x), py = unsigned(y);
  return px < p && py < p && mod(py * py - (px * px * px - 3n * px + b), p) === 0n;
}
/** Whether an elliptic-curve JWK of a checked shape names a point on its curve. */
export function onCurve(jwk: Jwk): boolean {
  const x = decodeBase64Url(jwk.x), y = decodeBase64Url(jwk.y);
  return x.ok && y.ok && point(jwk.crv as keyof typeof curves, x.value, y.value);
}
/** The curves of ECDH-ES recipients. */
export type AgreementCurve = 'P-256' | 'P-384' | 'X25519';
/** Check the curve name of an ECDH-ES key. */
export function isAgreementCurve(value: unknown): value is AgreementCurve {
  return value === 'P-256' || value === 'P-384' || value === 'X25519';
}
/**
 * Read a peer's public agreement key: exactly the public members of its type, in RFC 7638 order.
 * `encoding` marks a coordinate that is not canonical Base64url, and `shape` every other fault.
 * The check is synchronous and imports nothing, so each engine gives the same answer.
 */
export function agreementKey(input: unknown): Jwk | 'encoding' | 'shape' {
  const read = snapshotData(input, ['kty', 'crv', 'x', 'y']);
  if (!read.ok) return 'shape';
  const {kty, crv} = read.value, elliptic = kty === 'EC';
  if (!isAgreementCurve(crv) || kty !== (crv === 'X25519' ? 'OKP' : 'EC') ||
    !Object.hasOwn(read.value, 'x') || Object.hasOwn(read.value, 'y') !== elliptic) return 'shape';
  const x = decodeBase64Url(read.value.x);
  if (!x.ok) return 'encoding';
  const key = Object.create(null) as Record<string, unknown>;
  Object.assign(key, {crv, kty, x: read.value.x});
  if (crv === 'X25519') return x.value.length === X25519_BYTES ? Object.freeze(key) : 'shape';
  const y = decodeBase64Url(read.value.y), {width} = curves[crv];
  if (!y.ok) return 'encoding';
  key.y = read.value.y;
  return x.value.length === width && y.value.length === width && point(crv, x.value, y.value) ? Object.freeze(key) : 'shape';
}
