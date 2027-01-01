import {denoInspection, snapshotOptions} from './brand.ts';
import {ok, err, type Result} from './result.ts';
import {custodyError} from './errors/types.ts';
import {KEY_IDENTITY_MAX_BYTES} from './constants.ts';
import {byteString} from './bytes.ts';
import {binaryByteLength} from './crypto/primitive.ts';
import {isPublicKey, type PublicKey} from './public_key.ts';
const identities = new WeakSet<object>();
let privateBytes!: (identity: KeyIdentity) => Uint8Array<ArrayBuffer> | undefined;
let privateSalt!: (identity: KeyIdentity) => Uint8Array<ArrayBuffer> | undefined;
/** Byte length of a key-identity salt and of the tag computed under it. */
const SALTED_BYTES = 32;
/** Copy a salt of exactly 32 bytes. Anything else returns undefined. */
export function copySalt(value: unknown): Uint8Array<ArrayBuffer> | undefined {
  try {
    return value instanceof Uint8Array && binaryByteLength(value) === SALTED_BYTES ? new Uint8Array(value) : undefined;
  } catch {
    return undefined;
  }
}
/** Internal copy of the canonical identity bytes; undefined for an unknown identity. */
export function identityValue(identity: KeyIdentity): Uint8Array<ArrayBuffer> | undefined {
  const value = privateBytes(identity);
  return value && new Uint8Array(value);
}
/** Internal copy of the salt of a salted identity; undefined for every other identity. */
export function identitySalt(identity: KeyIdentity): Uint8Array<ArrayBuffer> | undefined {
  const salt = privateSalt(identity);
  return salt && new Uint8Array(salt);
}
function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
/** Whether an identity carries exactly this salt. */
export function saltedBy(identity: KeyIdentity, salt: Uint8Array): boolean {
  const own = privateSalt(identity);
  return own !== undefined && equalBytes(own, salt);
}
const token = Object.freeze({});
/** Check the private brand of a key identity. */
export function isKeyIdentity(value: unknown): value is KeyIdentity {
  return typeof value === 'object' && value !== null && identities.has(value);
}
/** A branded public, symmetric, or unknown key identity. */
export class KeyIdentity {
  readonly kind: 'public' | 'symmetric' | 'unknown';
  readonly #bytes: Uint8Array<ArrayBuffer> | undefined;
  readonly #salt: Uint8Array<ArrayBuffer> | undefined;
  static {
    privateBytes = identity => identity.#bytes;
    privateSalt = identity => identity.#salt;
  }
  private constructor(
    t: object,
    kind: KeyIdentity['kind'],
    bytes?: Uint8Array<ArrayBuffer>,
    salt?: Uint8Array<ArrayBuffer>,
  ) {
    if (t !== token) throw new TypeError('Invalid identity construction');
    this.kind = kind;
    this.#bytes = bytes && new Uint8Array(bytes);
    this.#salt = salt;
    identities.add(this);
    Object.freeze(this);
  }
  /** Derive an identity from a branded public key's canonical components. */
  static fromPublic(key: PublicKey): Result<KeyIdentity> {
    if (!isPublicKey(key)) return err(custodyError('invalid_key'));
    const r = key.identityBytes();
    return r.ok
      ? ok(new KeyIdentity(token, 'public', r.value))
      : err(custodyError('invalid_key'));
  }
  /**
   * Create a symmetric identity from caller-supplied nonsecret bytes.
   *
   * @param value - 1 to 256 bytes, or an octet string of that size.
   * @param options - `{salt}`: the 32-byte salt under which `value` was computed as a 32-byte
   *   tag. Identities under different salts never match, and neither do a salted and an
   *   unsalted one.
   */
  static symmetric(value: unknown, options: unknown = {}): Result<KeyIdentity> {
    try {
      const attrs = snapshotOptions(options, ['salt']);
      if (!attrs.ok) return err(custodyError('invalid_options'));
      const salted = Object.hasOwn(attrs.value, 'salt'), salt = copySalt(attrs.value.salt);
      if (salted && !salt) return err(custodyError('invalid_options'));
      if (
        (!(value instanceof Uint8Array) && typeof value !== 'string') ||
        (value as Uint8Array | string).length > KEY_IDENTITY_MAX_BYTES
      )
        return err(custodyError('invalid_options'));
      const r = byteString(value);
      return r.ok &&
        r.value.length > 0 &&
        r.value.length <= KEY_IDENTITY_MAX_BYTES &&
        (!salt || r.value.length === SALTED_BYTES)
        ? ok(new KeyIdentity(token, 'symmetric', r.value, salt))
        : err(custodyError('invalid_options'));
    } catch {
      return err(custodyError('invalid_options'));
    }
  }
  /** Create an identity that cannot establish key equivalence. */
  static unknown(): Result<KeyIdentity> {
    return ok(new KeyIdentity(token, 'unknown'));
  }
  /** Compare branded key identities using their canonical identity bytes and equal salts. */
  static same(a: unknown, b: unknown): Result<boolean> {
    if (!isKeyIdentity(a) || !isKeyIdentity(b))
      return err(custodyError('invalid_key'));
    if (!a.#bytes || !b.#bytes || b.kind !== a.kind) return ok(false);
    const salted = a.#salt ? saltedBy(b, a.#salt) : b.#salt === undefined;
    return ok(salted && equalBytes(a.#bytes, b.#bytes));
  }
  /** Return a bounded public inspection view without retained cryptographic bytes. */
  toJSON(): Readonly<{kind: KeyIdentity['kind']}> {
    return Object.freeze({kind: this.kind});
  }
  [Symbol.for('nodejs.util.inspect.custom')](): unknown {
    return this.toJSON();
  }
  [Symbol.for('Deno.customInspect')](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}

Object.freeze(KeyIdentity.prototype);
Object.freeze(KeyIdentity);
