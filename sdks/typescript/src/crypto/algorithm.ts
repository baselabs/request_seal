import {snapshotOptions} from '../brand.ts';
import {ok, err, type Result} from '../result.ts';
import {cryptoError} from '../errors/types.ts';
/** Supported HTTP message signature algorithm tokens. */
export type HttpAlgorithm =
  | 'rsa-pss-sha512'
  | 'rsa-v1_5-sha256'
  | 'hmac-sha256'
  | 'ecdsa-p256-sha256'
  | 'ecdsa-p384-sha384'
  | 'ed25519';
/** JOSE signing names accepted by the legacy selector types. */
export type JwsAlgorithm =
  | 'RS256'
  | 'PS256'
  | 'PS384'
  | 'PS512'
  | 'HS256'
  | 'ES256'
  | 'ES384'
  | 'EdDSA';
/** An HTTP algorithm token or an explicit JWS algorithm selector. */
export type SigningAlgorithm = HttpAlgorithm | Readonly<{jws: JwsAlgorithm}>;
/** The explicit selector for the RFC 9864 JOSE name. */
export type Ed25519Selector = Readonly<{jws: 'Ed25519'}>;
/** A JOSE signing wire name, including the RFC 9864 name. */
export type JoseSigningAlgorithm = JwsAlgorithm | Ed25519Selector['jws'];
/** An explicit selector of a JWE key-management algorithm. */
export type UnwrapAlgorithm = Readonly<{jwe:
  | 'RSA-OAEP'
  | 'RSA-OAEP-256'
  | 'A128KW'
  | 'A256KW'
  | 'A128GCMKW'
  | 'A256GCMKW'
  | 'dir'
  | 'ECDH-ES'
  | 'ECDH-ES+A128KW'
  | 'ECDH-ES+A256KW'}>;
/** The selector of a root key, which only derives other keys. */
export type DerivationAlgorithm = Readonly<{derive: 'hkdf-sha256'}>;
type JweAlgorithm = UnwrapAlgorithm['jwe'];
/** The algorithm selector of a key in custody: signing, JWE key management, or key derivation. */
export type CustodyAlgorithm = SigningAlgorithm | UnwrapAlgorithm | DerivationAlgorithm;
export type HeldAlgorithm = CustodyAlgorithm | Ed25519Selector;
export type Spec = Readonly<{
  id: string;
  jose: string;
  family: 'rsa' | 'ec' | 'ed25519' | 'hmac' | 'ecdh' | 'kw' | 'gcmkw' | 'dir' | 'hkdf';
  name: string;
  hash?: string;
  curve?: string;
  /**
   * Signature bytes for a signing algorithm. For a JWE algorithm, the bytes of its AES key-wrapping
   * key, or zero when it wraps no key with AES.
   */
  width: number;
  salt?: number;
  unwrap: boolean;
}>;
const jws: Readonly<Record<JwsAlgorithm, Spec>> = Object.freeze({
  RS256: Object.freeze({
    id: 'jws:RS256',
    jose: 'RS256',
    family: 'rsa',
    name: 'RSASSA-PKCS1-v1_5',
    hash: 'SHA-256',
    width: 0,
    unwrap: false,
  }),
  PS256: Object.freeze({
    id: 'jws:PS256',
    jose: 'PS256',
    family: 'rsa',
    name: 'RSA-PSS',
    hash: 'SHA-256',
    width: 0,
    salt: 32,
    unwrap: false,
  }),
  PS384: Object.freeze({
    id: 'jws:PS384',
    jose: 'PS384',
    family: 'rsa',
    name: 'RSA-PSS',
    hash: 'SHA-384',
    width: 0,
    salt: 48,
    unwrap: false,
  }),
  PS512: Object.freeze({
    id: 'jws:PS512',
    jose: 'PS512',
    family: 'rsa',
    name: 'RSA-PSS',
    hash: 'SHA-512',
    width: 0,
    salt: 64,
    unwrap: false,
  }),
  HS256: Object.freeze({
    id: 'jws:HS256',
    jose: 'HS256',
    family: 'hmac',
    name: 'HMAC',
    hash: 'SHA-256',
    width: 32,
    unwrap: false,
  }),
  ES256: Object.freeze({
    id: 'jws:ES256',
    jose: 'ES256',
    family: 'ec',
    name: 'ECDSA',
    hash: 'SHA-256',
    curve: 'P-256',
    width: 64,
    unwrap: false,
  }),
  ES384: Object.freeze({
    id: 'jws:ES384',
    jose: 'ES384',
    family: 'ec',
    name: 'ECDSA',
    hash: 'SHA-384',
    curve: 'P-384',
    width: 96,
    unwrap: false,
  }),
  EdDSA: Object.freeze({
    id: 'jws:EdDSA',
    jose: 'EdDSA',
    family: 'ed25519',
    name: 'Ed25519',
    width: 64,
    unwrap: false,
  }),
});
const ed25519: Spec = Object.freeze({...jws.EdDSA, id: 'jws:Ed25519', jose: 'Ed25519'});
export const ED25519_SELECTOR: Ed25519Selector = Object.freeze({jws: 'Ed25519'});
export const LEGACY_JWS_ALGORITHMS: readonly string[] = Object.freeze(Object.keys(jws));
export const JWS_ALGORITHMS: readonly string[] = Object.freeze([...LEGACY_JWS_ALGORITHMS, ed25519.jose]);

export function isEd25519Selector(value: HeldAlgorithm): value is Ed25519Selector {
  return typeof value === 'object' && 'jws' in value && value.jws === 'Ed25519';
}
const management = (jose: JweAlgorithm, family: Spec['family'], name: string, width = 0, hash?: string): Spec =>
  Object.freeze({id: 'jwe:' + jose, jose, family, name, width, unwrap: true, ...(hash === undefined ? {} : {hash})});
const jwe: Readonly<Record<JweAlgorithm, Spec>> = Object.freeze({
  'RSA-OAEP-256': management('RSA-OAEP-256', 'rsa', 'RSA-OAEP', 0, 'SHA-256'),
  'RSA-OAEP': management('RSA-OAEP', 'rsa', 'RSA-OAEP', 0, 'SHA-1'),
  A128KW: management('A128KW', 'kw', 'AES-KW', 16),
  A256KW: management('A256KW', 'kw', 'AES-KW', 32),
  'ECDH-ES': management('ECDH-ES', 'ecdh', 'ECDH'),
  'ECDH-ES+A128KW': management('ECDH-ES+A128KW', 'ecdh', 'ECDH', 16),
  'ECDH-ES+A256KW': management('ECDH-ES+A256KW', 'ecdh', 'ECDH', 32),
  A128GCMKW: management('A128GCMKW', 'gcmkw', 'AES-GCM', 16),
  A256GCMKW: management('A256GCMKW', 'gcmkw', 'AES-GCM', 32),
  dir: management('dir', 'dir', 'AES-GCM'),
});
const derivation: Spec = Object.freeze({
  id: 'derive:hkdf-sha256', jose: 'hkdf-sha256', family: 'hkdf', name: 'HKDF', hash: 'SHA-256', width: 0, unwrap: false,
});
/** Whether a key of this algorithm signs. Any other key manages content keys or derives keys. */
export function signs({family, unwrap}: Spec): boolean {
  return !unwrap && family !== 'hkdf';
}
/** Every JWE algorithm that decryption accepts. */
export const JWE_ALGORITHMS: readonly string[] = Object.freeze(Object.keys(jwe));
/** The algorithms that encryption offers. AES-GCM key wrapping and `dir` only decrypt. */
export const JWE_ENCRYPTION_ALGORITHMS: readonly string[] = Object.freeze(
  Object.values(jwe).filter(({family}) => family !== 'gcmkw' && family !== 'dir').map(({jose}) => jose),
);
const http: Readonly<Record<HttpAlgorithm, JwsAlgorithm>> = Object.freeze({
  'rsa-pss-sha512': 'PS512',
  'rsa-v1_5-sha256': 'RS256',
  'hmac-sha256': 'HS256',
  'ecdsa-p256-sha256': 'ES256',
  'ecdsa-p384-sha384': 'ES384',
  ed25519: 'EdDSA',
});
export function algorithms(): Result<readonly HttpAlgorithm[]> {
  return ok(Object.freeze(Object.keys(http) as HttpAlgorithm[]));
}
/** The JOSE name for a source-asserted alg in either registry spelling; undefined outside both (PS256 and PS384 exist only as JOSE names). */
export function assertedJose(value: string): JwsAlgorithm | undefined {
  return Object.hasOwn(http, value)
    ? http[value as HttpAlgorithm]
    : Object.hasOwn(jws, value)
      ? (value as JwsAlgorithm)
      : undefined;
}
/** The JOSE name for either allowlist spelling; total over every validated selector. */
export function joseId(value: SigningAlgorithm): JwsAlgorithm {
  return typeof value === 'string' ? http[value] : value.jws;
}
export function resolveAlgorithm(
  value: unknown,
  allowUnwrap = false,
): Result<Spec> {
  return resolve(value, allowUnwrap, false);
}
/** Resolve a signing selector for JOSE or a signing primitive. */
export function resolveJoseAlgorithm(value: unknown, allowUnwrap = false): Result<Spec> {
  return resolve(value, allowUnwrap, true);
}
function resolve(value: unknown, allowUnwrap: boolean, allowEd25519: boolean): Result<Spec> {
  const invalid = () => err<Spec>(cryptoError('unsupported_algorithm'));
  try {
    if (typeof value === 'string')
      return Object.hasOwn(http, value)
        ? ok(Object.freeze({...jws[http[value as HttpAlgorithm]], id: value}))
        : invalid();
    const r = snapshotOptions(value, allowUnwrap ? ['jws', 'jwe'] : ['jws']);
    if (!r.ok || Object.keys(r.value).length !== 1) return invalid();
    const {jws: name, jwe: recipient} = r.value as {jws?: unknown; jwe?: unknown};
    if (allowEd25519 && name === ed25519.jose) return ok(ed25519);
    if (typeof name === 'string' && Object.hasOwn(jws, name))
      return ok(jws[name as JwsAlgorithm]);
    if (allowUnwrap && typeof recipient === 'string' && Object.hasOwn(jwe, recipient))
      return ok(jwe[recipient as JweAlgorithm]);
    return invalid();
  } catch {
    return invalid();
  }
}
/**
 * Resolve the algorithm of a key in custody. Only here is a derivation selector valid, because no signature,
 * token or public key has one.
 */
export function resolveCustodyAlgorithm(value: unknown, allowEd25519 = false): Result<Spec> {
  const r = snapshotOptions(value, ['derive']);
  if (!r.ok || !Object.hasOwn(r.value, 'derive')) return resolve(value, true, allowEd25519);
  return r.value.derive === derivation.jose ? ok(derivation) : err(cryptoError('unsupported_algorithm'));
}
export function selection(spec: Spec): CustodyAlgorithm {
  if (spec.family === 'hkdf') return Object.freeze({derive: 'hkdf-sha256'});
  if (spec.id.startsWith('jws:'))
    return Object.freeze({jws: spec.jose as JwsAlgorithm});
  if (spec.unwrap)
    return Object.freeze({jwe: spec.jose as UnwrapAlgorithm['jwe']});
  return spec.id as HttpAlgorithm;
}
export function heldSelection(spec: Spec): HeldAlgorithm {
  return spec.id === ed25519.id ? ED25519_SELECTOR : selection(spec);
}
/** Web Crypto's name for a key. ECDH algorithms accept three curves, so their key names its own. */
export function importParameters(spec: Spec, curve = spec.curve): {
  name: string;
  hash?: string;
  namedCurve?: string;
} {
  if (spec.family === 'rsa' || spec.family === 'hmac')
    return {name: spec.name, hash: spec.hash!};
  if (spec.family === 'ecdh')
    return curve === 'X25519' ? {name: 'X25519'} : {name: 'ECDH', namedCurve: curve!};
  if (spec.family === 'ec') return {name: 'ECDSA', namedCurve: spec.curve!};
  return {name: spec.name};
}
export function operationParameters(spec: Spec): {
  name: string;
  saltLength?: number;
  hash?: string;
} {
  if (spec.name === 'RSA-PSS') return {name: spec.name, saltLength: spec.salt!};
  if (spec.name === 'ECDSA') return {name: spec.name, hash: spec.hash!};
  return {name: spec.name};
}
export const CURVE_ORDERS: Readonly<Record<string, bigint>> = Object.freeze({
  'P-256': 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  'P-384':
    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
});
export const ED25519_ORDER =
  0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
