import {denoInspection} from './brand.ts';
import {byteLimit} from './crypto/options.ts';
import {CRYPTO_DEFAULT_MAX_BYTES} from './constants.ts';
import {encodeUtf8} from './runtime.ts';
import {ok, err, type Result} from './result.ts';
import {cryptoError} from './errors/types.ts';
import {decodeBase64Url, encodeBase64Url} from './bytes.ts';
import {
  resolveAlgorithm,
  resolveJoseAlgorithm,
  importParameters,
  type Spec,
} from './crypto/algorithm.ts';
import * as subtle from './crypto/subtle.ts';
import {boundedData, verifyKey} from './crypto/primitive.ts';
import {decodeKey, publicSpki, writePem} from './custody/der.ts';
import {
  snapshotJwk,
  publicMembers,
  publicMetadata,
  compatible,
  permitted,
  type Jwk,
} from './custody/jwk.ts';
const RESTRICTIONS = Object.freeze(['alg', 'use', 'key_ops'] as const);
const verifiers = new WeakMap<object, (algorithm: unknown, signature: unknown, data: unknown, maximum: number) => Promise<Result<true>>>();
const branded = new WeakSet<object>();
const token = Object.freeze({});
let recordForm!: (key: PublicKey) => Jwk;
let restricted!: (key: PublicKey, restrictions: Jwk) => Result<PublicKey>;
let rsaWidth!: (key: PublicKey) => number | undefined;
/** Check the private brand of a public key. */
export function isPublicKey(value: unknown): value is PublicKey {
  return typeof value === 'object' && value !== null && branded.has(value);
}
/** Public components only. Metadata restrictions survive every use and export. */
export class PublicKey {
  #jwk: Jwk;
  #pssOnly: boolean;
  #spki: Uint8Array<ArrayBuffer> | undefined;
  static {
    rsaWidth = key => {
      const {kty, n} = key.#jwk;
      return kty === 'RSA' && typeof n === 'string' ? Math.floor(n.length * 6 / 8) : undefined;
    };
    recordForm = (key) => {
      if (!key.#pssOnly || !key.#spki) return publicMetadata(key.#jwk);
      const out = Object.create(null) as Record<string, unknown>;
      out.spki = encodeBase64Url(key.#spki);
      for (const k of RESTRICTIONS) if (Object.hasOwn(key.#jwk, k)) out[k] = key.#jwk[k];
      return Object.freeze(out);
    };
    restricted = (key, restrictions) => {
      if (!key.#pssOnly) return err(cryptoError('invalid_key'));
      const jwk = snapshotJwk(
        Object.assign(Object.create(null), publicMembers(key.#jwk), restrictions),
        false,
      );
      return jwk.ok
        ? ok(new PublicKey(token, jwk.value, true, key.#spki))
        : err(cryptoError('invalid_key'));
    };
  }
  private constructor(
    t: object,
    jwk: Jwk,
    pssOnly: boolean,
    spki: Uint8Array<ArrayBuffer> | undefined,
  ) {
    if (t !== token) throw new TypeError('Invalid public key construction');
    this.#jwk = jwk;
    this.#pssOnly = pssOnly;
    this.#spki = spki && new Uint8Array(spki);
    verifiers.set(this, this.#verify.bind(this));
    branded.add(this);
    Object.freeze(this);
  }
  /**
   * Import public JWK, PEM, or SPKI material without discarding metadata restrictions.
   * Ed25519 encodings must decompress under RFC 8032 Section 5.1.3 as well as
   * being canonical and outside the small-order blocklist, in every format. An X25519 key has only
   * the JWK form of RFC 8037, and its `x` must be the reduced value of RFC 7748 Section 5.
   */
  static async import(
    material: unknown,
    format: 'jwk' | 'pem' | 'spki' | 'der' = 'jwk',
  ): Promise<Result<PublicKey>> {
    try {
      let jwk: Jwk,
        pssOnly = false;
      if (format === 'jwk') {
        const r = snapshotJwk(material, false);
        if (!r.ok) return err(cryptoError('invalid_key'));
        jwk = r.value;
      } else if (format === 'pem' || format === 'spki' || format === 'der') {
        const r = decodeKey(material, format === 'der' ? 'spki' : format);
        if (!r.ok) return err(cryptoError('invalid_key'));
        try {
          if (r.value.privateKey) return err(cryptoError('invalid_key'));
          jwk = r.value.jwk;
          pssOnly = r.value.pssOnly;
        } finally {
          r.value.der.fill(0);
        }
        const checked = snapshotJwk(jwk, false);
        if (!checked.ok) return err(cryptoError('invalid_key'));
        jwk = checked.value;
      } else return err(cryptoError('unsupported_format'));
      // Each reduced u-coordinate is an X25519 key (RFC 7748 Section 5), so there is no point to check.
      if (jwk.crv === 'X25519') return ok(new PublicKey(token, jwk, false, undefined));
      const der = publicSpki(jwk, pssOnly);
      if (!der.ok) return err(cryptoError('invalid_key'));
      // Runtime point validation supplements the owned structural checks.
      const selector =
        jwk.kty === 'RSA'
          ? 'rsa-pss-sha512'
          : jwk.kty === 'EC'
            ? jwk.crv === 'P-256'
              ? 'ecdsa-p256-sha256'
              : 'ecdsa-p384-sha384'
            : 'ed25519';
      const resolved = resolveAlgorithm(selector);
      if (!resolved.ok) return resolved;
      await subtle.importKey(
        'jwk',
        publicMembers(jwk) as {kty?: string},
        importParameters(resolved.value),
        false,
        ['verify'],
      );
      return ok(new PublicKey(token, jwk, pssOnly, der.value));
    } catch {
      return err(cryptoError('invalid_key'));
    }
  }
  /** Export a defensive copy of the public JWK and its metadata restrictions. */
  jwk(): Result<Jwk> {
    return this.#pssOnly
      ? err(cryptoError('unsupported_format'))
      : ok(this.#jwk);
  }
  /** Export public SPKI bytes when metadata restrictions permit a lossless export. An X25519 key has only a JWK form. */
  spki(): Result<Uint8Array<ArrayBuffer>> {
    return !this.#spki || RESTRICTIONS.some((k) => Object.hasOwn(this.#jwk, k))
      ? err(cryptoError('unsupported_format'))
      : ok(new Uint8Array(this.#spki));
  }
  /** Export public SPKI PEM when metadata restrictions permit a lossless export. */
  pem(): Result<string> {
    const r = this.spki();
    if (!r.ok) return r;
    const p = writePem('PUBLIC KEY', r.value);
    return p.ok ? p : err(cryptoError('invalid_key'));
  }
  /** Compute the public key thumbprint defined by RFC 7638. */
  async thumbprint(): Promise<Result<string>> {
    try {
      return ok(
        encodeBase64Url(
          new Uint8Array(
            await subtle.digest(
              'SHA-256',
              encodeUtf8(
                JSON.stringify(publicMembers(this.#jwk)),
              ),
            ),
          ),
        ),
      );
    } catch {
      return err(cryptoError('invalid_key'));
    }
  }
  /** Internal equivalence ignores PSS-only type and JWK metadata. */
  identityBytes(): Result<Uint8Array<ArrayBuffer>> {
    return ok(
      encodeUtf8(JSON.stringify(publicMembers(this.#jwk))),
    );
  }
  /**
   * Check compatibility and metadata permission for the selected algorithm. P-256, P-384 and X25519 keys bind to
   * the ECDH-ES algorithms. An X25519 key binds to no signature algorithm.
   */
  bind(algorithm: unknown): Result<true> {
    const resolved = resolveJoseAlgorithm(algorithm, true);
    if (!resolved.ok) return resolved;
    const spec = resolved.value;
    const operations = !spec.unwrap ? ['verify'] : spec.family === 'ecdh' ? ['deriveKey', 'deriveBits'] : ['encrypt', 'wrapKey'];
    return compatible(this.#jwk, spec, this.#pssOnly) && operations.some(name => permitted(this.#jwk, spec, name))
      ? ok(true)
      : err(cryptoError('key_mismatch'));
  }
  /** Verify a signature with bounded input and preserved key metadata restrictions. */
  async verify(algorithm: unknown, signature: unknown, data: unknown, options: unknown = {}): Promise<Result<true>> {
    const maximum = byteLimit(options);
    if (!maximum.ok) return maximum;
    return this.#verify(algorithm, signature, data, maximum.value);
  }
  async #verify(
    algorithm: unknown,
    signature: unknown,
    data: unknown,
    maximum: number,
  ): Promise<Result<true>> {
    const resolved = resolveJoseAlgorithm(algorithm);
    if (!resolved.ok) return resolved;
    const spec: Spec = resolved.value;
    // Same order as Crypto.verify: options, algorithm, data bound, then key compatibility.
    if (!boundedData(data, maximum)) return err(cryptoError('invalid_data'));
    try {
      if (
        !compatible(this.#jwk, spec, this.#pssOnly) ||
        !permitted(this.#jwk, spec, 'verify')
      )
        return err(cryptoError('key_mismatch'));
      const key = await subtle.importKey(
        'jwk',
        publicMembers(this.#jwk) as {kty?: string},
        importParameters(spec),
        false,
        ['verify'],
      );
      return await verifyKey(spec, key, signature, data, maximum);
    } catch {
      return err(cryptoError('invalid_key'));
    }
  }
  /** Return a bounded public inspection view without retained cryptographic bytes. */
  toJSON(): Readonly<{kind: string; pssOnly: boolean}> {
    return Object.freeze({kind: 'PublicKey', pssOnly: this.#pssOnly});
  }
  [Symbol.for('nodejs.util.inspect.custom')](): unknown {
    return this.toJSON();
  }
  [Symbol.for('Deno.customInspect')](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}

Object.freeze(PublicKey.prototype);
Object.freeze(PublicKey);
const publicBind = Function.prototype.call.bind(PublicKey.prototype.bind);
export function verifyPublicKey(
  key: PublicKey,
  algorithm: unknown,
  signature: unknown,
  data: unknown,
  maximum = CRYPTO_DEFAULT_MAX_BYTES,
): Promise<Result<true>> {
  const verify = verifiers.get(key);
  return verify ? verify(algorithm, signature, data, maximum) : Promise.resolve(err(cryptoError('invalid_key')));
}
/**
 * The lossless key of a verification record: the JWK with its restrictions, or for a PSS-only RSA
 * key its SPKI beside them, because a JWK cannot state that the key is PSS-only.
 */
export function recordKey(key: PublicKey): Jwk {
  return recordForm(key);
}
/** Import a {@link recordKey} form. Callers compare the re-export, which refuses every other spelling. */
export async function importRecordKey(wire: Jwk): Promise<Result<PublicKey>> {
  if (!Object.hasOwn(wire, 'spki')) return PublicKey.import(wire);
  const {spki, ...restrictions} = wire;
  const der = decodeBase64Url(spki);
  if (!der.ok) return err(cryptoError('invalid_key'));
  const key = await PublicKey.import(der.value, 'der');
  return key.ok ? restricted(key.value, restrictions) : key;
}
export function bindPublicKey(
  key: PublicKey,
  algorithm: unknown,
): Result<true> {
  return publicBind(key, algorithm);
}

export function rsaSignatureWidth(key: PublicKey): number | undefined {
  return rsaWidth(key);
}
