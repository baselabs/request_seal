import {snapshotData} from '../brand.ts';
import {decodeBase64Url, unsigned} from '../bytes.ts';
import type {Jwk} from '../custody/jwk.ts';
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
type PointCurve = keyof typeof curves;

export function isPointCurve(curve: unknown): curve is PointCurve {
  return curve === 'P-256' || curve === 'P-384';
}
function rhs(x: bigint, b: bigint, p: bigint): bigint {
  return mod(x * x * x - 3n * x + b, p);
}
function rootMatches(y: bigint, square: bigint, p: bigint): boolean {
  return y < p && y * y % p === square;
}
/** Whether the decoded coordinates are a point on the named curve. */
function point(curve: PointCurve, x: Uint8Array, y: Uint8Array): boolean {
  const {p, b, width} = curves[curve];
  if (x.length !== width || y.length !== width) return false;
  const px = unsigned(x), py = unsigned(y);
  return px < p && rootMatches(py, rhs(px, b, p), p);
}
/** Whether an elliptic-curve JWK of a checked shape names a point on its curve. */
export function onCurve(jwk: Jwk): boolean {
  const x = decodeBase64Url(jwk.x), y = decodeBase64Url(jwk.y);
  return isPointCurve(jwk.crv) && x.ok && y.ok && point(jwk.crv, x.value, y.value);
}
/** Recover the requested y for a fixed-width public x under SEC 1 Section 2.3.4. */
export function expandPoint(
  curve: PointCurve, prefix: number | undefined, x: Uint8Array,
): Uint8Array<ArrayBuffer> | undefined {
  const {p, b, width} = curves[curve];
  if ((prefix !== 2 && prefix !== 3) || x.length !== width) return undefined;
  const px = unsigned(x);
  if (px >= p) return undefined;
  const square = rhs(px, b, p);
  let root = 1n, factor = square;
  // SEC 2 Sections 2.4.2 and 2.5.1 specify primes that are 3 mod 4 and cofactor one.
  for (let power = (p + 1n) / 4n; power > 0n; power >>= 1n) {
    if (power & 1n) root = root * factor % p;
    factor = factor * factor % p;
  }
  let y = Number(root & 1n) === prefix - 2 ? root : p - root;
  if (!rootMatches(y, square, p)) return undefined;
  const coordinate = new Uint8Array(width);
  for (let i = width - 1; i >= 0; i--, y >>= 8n) coordinate[i] = Number(y & 255n);
  return coordinate;
}
/** Encode validated public coordinates in the compressed SEC 1 form. */
export function compressPoint(x: Uint8Array, y: Uint8Array): Uint8Array<ArrayBuffer> {
  const point = new Uint8Array(x.length + 1);
  point[0] = 2 + (y[y.length - 1]! & 1);
  point.set(x, 1);
  return point;
}
/** The curves of ECDH-ES recipients. */
export type AgreementCurve = 'P-256' | 'P-384' | 'X25519';
/** Check the curve name of an ECDH-ES key. */
export function isAgreementCurve(value: unknown): value is AgreementCurve {
  return isPointCurve(value) || value === 'X25519';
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
  const y = decodeBase64Url(read.value.y);
  if (!y.ok) return 'encoding';
  key.y = read.value.y;
  return point(crv, x.value, y.value) ? Object.freeze(key) : 'shape';
}
