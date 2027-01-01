import {snapshotList, snapshotOptions} from '../brand.ts';
import {
  CRYPTO_MAX_BYTES_CEILING,
  HMAC_MIN_BYTES,
  HMAC_MAX_BYTES,
  KEY_MAX_BYTES,
  SIGNATURE_MAX_BYTES,
} from '../constants.ts';
import type {Reason} from '../errors/parity.ts';
import {custodyError, isRequestSealError} from '../errors/types.ts';
import {macInput} from '../fingerprint.ts';
import {err, ok, type Result} from '../result.ts';
import {withDeadline, remainingMs, run, type Context} from '../context.ts';
import {
  createHolderHandle,
  type KeyCapability,
  type KeyHandle,
  type Custodian,
} from '../key_handle.ts';
import {copySalt, KeyIdentity} from '../key_identity.ts';
import {PublicKey} from '../public_key.ts';
import {
  resolveAlgorithm,
  selection,
  importParameters,
  type Spec,
} from '../crypto/algorithm.ts';
import {boundedBinary, signKey, verifyKey} from '../crypto/primitive.ts';
import * as subtle from '../crypto/subtle.ts';
import {encodeUtf8} from '../runtime.ts';
import {concat, decodeKey, publicSpki, type DecodedKey} from './der.ts';
import {
  component,
  snapshotJwk,
  publicMembers,
  publicMetadata,
  compatible,
  permitted,
  type Jwk,
} from './jwk.ts';
import {confineContentKey, type UnwrappedKey} from './content_key.ts';
import {gateRules, signAdmitted, type GateRules} from './gate.ts';
import {digestMatches, Lifetime, permittedInput, protocolInput, refusedUse, thumbprintText, type CustodyBinding, type CustodyRequest} from './support.ts';
import {sameBytes, validPurpose} from '../replay/frame.ts';
const IDENTITY_DOMAIN = 'request-seal key-identity v1';
/** What a local holder keeps about its key. */
type Retained = Readonly<{
  key: CryptoKey;
  verification: CryptoKey | undefined;
  publicKey: PublicKey | undefined;
  identity: KeyIdentity;
  spec: Spec;
  capabilities: KeyHandle['capabilities'];
  issuedFor: string | null;
  admission: GateRules | undefined;
}>;
/** @internal Direct custodian implementation; use the public factory for handles. */
export class LocalPort implements Custodian {
  #key: CryptoKey | undefined;
  #verify: CryptoKey | undefined;
  #public: PublicKey | undefined;
  readonly #lifetime = new Lifetime();
  readonly #retained: Omit<Retained, 'key' | 'verification' | 'publicKey'>;
  constructor({key, verification, publicKey, ...retained}: Retained) {
    this.#key = key;
    this.#verify = verification;
    this.#public = publicKey;
    this.#retained = retained;
    Object.freeze(this);
  }
  /** Compare the request with the retained state in the call that uses the key. */
  #refusal(algorithm: unknown, capability: 'sign' | 'verify', request: CustodyRequest): Reason<'custody'> | undefined {
    const {spec, capabilities, issuedFor, admission} = this.#retained;
    const requested = resolveAlgorithm(algorithm, true);
    if (!requested.ok || requested.value.id !== spec.id) return 'key_mismatch';
    if (!capabilities.includes(capability)) return 'unsupported_operation';
    return refusedUse(spec, issuedFor, request, admission !== undefined);
  }
  async sign(
    algorithm: unknown,
    data: unknown,
    context: Context,
    request: CustodyRequest,
  ): Promise<Result<Uint8Array<ArrayBuffer>>> {
    if (!boundedBinary(data, CRYPTO_MAX_BYTES_CEILING)) return err(custodyError('invalid_data'));
    const {spec, issuedFor, admission} = this.#retained;
    const refused = this.#refusal(algorithm, 'sign', request);
    if (refused) return err(custodyError(refused));
    if (!await digestMatches(data, request)) return err(custodyError('digest_mismatch'));
    const signature = async (): Promise<Result<Uint8Array<ArrayBuffer>>> => this.#key
      ? signKey(spec, this.#key, data, CRYPTO_MAX_BYTES_CEILING)
      : err(custodyError('key_not_found'));
    if (admission) return signAdmitted(admission, data, context, this.#lifetime, signature);
    if (!permittedInput(data, spec, issuedFor, request, 'sign')) return err(custodyError('invalid_data'));
    return remainingMs(context) > 0 ? signature() : err(custodyError('deadline_exceeded'));
  }
  async verify(
    algorithm: unknown,
    signature: unknown,
    data: unknown,
    _context: Context,
    request: CustodyRequest,
  ): Promise<Result<true>> {
    if (!boundedBinary(data, CRYPTO_MAX_BYTES_CEILING)) return err(custodyError('invalid_data'));
    const {spec, issuedFor, admission} = this.#retained;
    const refused = this.#refusal(algorithm, 'verify', request);
    if (refused) return err(custodyError(refused));
    if ((issuedFor !== null || admission) && !protocolInput(data, spec, 'verify')) return err(custodyError('invalid_data'));
    return this.#verify
      ? verifyKey(spec, this.#verify, signature, data, CRYPTO_MAX_BYTES_CEILING)
      : err(custodyError('key_not_found'));
  }
  async mac(label: unknown, fields: unknown, _context: Context, {issuedFor}: CustodyRequest): Promise<Result<Uint8Array<ArrayBuffer>>> {
    const {spec, capabilities} = this.#retained;
    if (!capabilities.includes('mac')) return err(custodyError('unsupported_operation'));
    if (issuedFor !== this.#retained.issuedFor) return err(custodyError('issued_for_mismatch'));
    const input = macInput(label, fields);
    if (!input) return err(custodyError('invalid_data'));
    try {
      return this.#key
        ? await signKey(spec, this.#key, input, CRYPTO_MAX_BYTES_CEILING)
        : err(custodyError('key_not_found'));
    } finally {
      input.fill(0);
    }
  }
  async binding(): Promise<Result<CustodyBinding>> {
    const {spec, issuedFor} = this.#retained;
    return this.#key
      ? ok(Object.freeze({algorithm: selection(spec), issuedFor, publicKey: this.#public ?? null}))
      : err(custodyError('key_not_found'));
  }
  async publicKey(): Promise<Result<PublicKey>> {
    return !this.#key
      ? err(custodyError('key_not_found'))
      : this.#public
        ? ok(this.#public)
        : err(custodyError('no_public_key'));
  }
  async identity(): Promise<Result<KeyIdentity>> {
    return this.#key ? ok(this.#retained.identity) : err(custodyError('key_not_found'));
  }
  async saltedIdentity(salt: unknown): Promise<Result<KeyIdentity>> {
    const {spec, capabilities} = this.#retained;
    if (!this.#key) return err(custodyError('key_not_found'));
    if (spec.family !== 'hmac' || capabilities.includes('mac')) return err(custodyError('unsupported_operation'));
    const owned = copySalt(salt);
    if (!owned) return err(custodyError('invalid_options'));
    const length = Uint8Array.of(0, 0, 0, owned.length);
    const tag = await signKey(spec, this.#key, concat(encodeUtf8(IDENTITY_DOMAIN), length, owned));
    return tag.ok ? KeyIdentity.symmetric(tag.value, {salt: owned}) : err(custodyError('custodian_failure'));
  }
  async unwrap(
    _algorithm: unknown,
    wrappedKey: unknown,
    _context: Context,
    options: unknown = {},
  ): Promise<Result<UnwrappedKey>> {
    if (!this.#key) return err(custodyError('key_not_found'));
    const r = snapshotOptions(options, ['length']);
    if (!r.ok) return err(custodyError('invalid_options'));
    const length = r.value.length ?? 256;
    if (length !== 128 && length !== 256)
      return err(custodyError('invalid_options'));
    if (
      !(wrappedKey instanceof Uint8Array) ||
      wrappedKey.length !==
        Math.ceil((this.#key.algorithm as {name: string; modulusLength: number}).modulusLength / 8) ||
      wrappedKey.length > SIGNATURE_MAX_BYTES
    )
      return err(custodyError('decryption_failed'));
    try {
      const key = await subtle.unwrapKey(
        'raw',
        new Uint8Array(wrappedKey),
        this.#key,
        {name: 'RSA-OAEP'},
        {name: 'AES-GCM', length},
        false,
        ['decrypt'],
      );
      if ((key.algorithm as {name: string; length: number}).length !== length)
        return err(custodyError('decryption_failed'));
      return ok(confineContentKey(key));
    } catch {
      return err(custodyError('decryption_failed'));
    }
  }
  async release(): Promise<Result<true>> {
    this.#lifetime.end();
    this.#key = undefined;
    this.#verify = undefined;
    this.#public = undefined;
    return ok(true);
  }
}
function sanitized(jwk: Jwk, privateKey: boolean): {kty?: string} {
  const out = Object.assign(
    Object.create(null),
    jwk.kty === 'oct' ? {kty: 'oct', k: jwk.k} : publicMembers(jwk),
  ) as Record<string, unknown>;
  if (privateKey)
    for (const name of ['d', 'p', 'q', 'dp', 'dq', 'qi'])
      if (Object.hasOwn(jwk, name)) out[name] = jwk[name];
  return out as {kty?: string};
}
function familyMatches(j: Jwk, spec: Spec): boolean {
  return compatible(j, spec);
}
/** The checked purpose and approval of a new key. It returns the refusal reason of a bad one. */
function assignment(algorithm: unknown, spec: Spec, attrs: Readonly<{issuedFor?: unknown; admission?: unknown}>):
  Result<Readonly<{issuedFor: string | null; admission: GateRules | undefined}>> {
  const issuedFor: unknown = Object.hasOwn(attrs, 'issuedFor') ? attrs.issuedFor : null;
  if (!validPurpose(issuedFor) || issuedFor !== null && spec.unwrap) return err(custodyError('invalid_options'));
  try {
    return ok({issuedFor, admission: Object.hasOwn(attrs, 'admission') ? gateRules(attrs.admission, algorithm) : undefined});
  } catch (e) {
    return err(isRequestSealError(e) ? e : custodyError('invalid_options'));
  }
}
/** Whether the option asks for a key that only computes framed MACs. */
function macOnly(capabilities: unknown): boolean {
  const names = snapshotList(capabilities, 1);
  return names?.length === 1 && names[0] === 'mac';
}
/** Read a nonempty list of distinct capabilities from the allowed ones. */
function selectedCapabilities(input: unknown, allowed: readonly KeyCapability[]): readonly KeyCapability[] | undefined {
  const names = snapshotList(input, allowed.length);
  const selected = allowed.filter(name => names?.includes(name));
  return names && names.length > 0 && selected.length === names.length ? selected : undefined;
}
/** Prove that both halves of a new or imported key belong together and work on this engine. */
async function roundTrip(spec: Spec, key: CryptoKey, verification: CryptoKey): Promise<boolean> {
  if (!spec.unwrap) {
    const signature = await signKey(spec, key, new Uint8Array());
    if (!signature.ok) return false;
    const valid = await verifyKey(spec, verification, signature.value, new Uint8Array());
    signature.value.fill(0);
    return valid.ok;
  }
  const cek = subtle.random(new Uint8Array(32));
  // WebKit's libgcrypt mpiData drops leading zeros on RSA-OAEP decrypt.
  cek[0] = 1;
  const aes = await subtle.importKey('raw', cek, {name: 'AES-GCM'}, true, ['encrypt', 'decrypt']);
  cek.fill(0);
  const wrapped = await subtle.wrapKey('raw', aes, verification, {name: 'RSA-OAEP'});
  const recovered = await subtle.unwrapKey('raw', wrapped, key, {name: 'RSA-OAEP'}, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  const iv = new Uint8Array(12), message = new Uint8Array([1, 2, 3]);
  const ciphertext = await subtle.encrypt({name: 'AES-GCM', iv}, aes, message);
  const plain = new Uint8Array(await subtle.decrypt({name: 'AES-GCM', iv}, recovered, ciphertext));
  const same = sameBytes(plain, message);
  plain.fill(0);
  return same;
}
const engineRefusal = (e: unknown): Result<never> =>
  err(custodyError(e instanceof DOMException && e.name === 'NotSupportedError' ? 'unsupported_algorithm' : 'invalid_key'));

function held(retained: Retained): Result<KeyHandle> {
  const {spec, capabilities, issuedFor, admission} = retained;
  return createHolderHandle(spec, new LocalPort(retained), capabilities, issuedFor, admission !== undefined);
}
/** Import explicitly owned material. All persistent CryptoKey references stay in private fields. */
export async function local(
  algorithm: unknown,
  material: unknown,
  options: unknown = {},
): Promise<Result<KeyHandle>> {
  const resolved = resolveAlgorithm(algorithm, true);
  if (!resolved.ok) return err(custodyError('unsupported_algorithm'));
  const spec = resolved.value;
  const opts = snapshotOptions(options, ['format', 'equivalence', 'issuedFor', 'admission', 'expectedThumbprint', 'capabilities']);
  if (!opts.ok) return err(custodyError('invalid_options'));
  const attrs = opts.value;
  const mac = Object.hasOwn(attrs, 'capabilities');
  // An imported signing key takes its capabilities from its JWK. Only the MAC restriction is a choice.
  if (mac && (spec.family !== 'hmac' || !macOnly(attrs.capabilities) || Object.hasOwn(attrs, 'admission')))
    return err(custodyError('invalid_options'));
  const assigned = assignment(algorithm, spec, attrs);
  if (!assigned.ok) return assigned;
  if (Object.hasOwn(attrs, 'expectedThumbprint') && !thumbprintText(attrs.expectedThumbprint))
    return err(custodyError('invalid_options'));
  if (
    Object.hasOwn(attrs, 'format') &&
    !['pem', 'pkcs8', 'jwk'].includes(attrs.format as string)
  )
    return err(custodyError('unsupported_format'));
  if (Object.hasOwn(attrs, 'equivalence') && spec.family !== 'hmac')
    return err(custodyError('invalid_options'));
  const context = withDeadline();
  if (!context.ok) return context;
  return run(context.value, async () => {
    let decoded: DecodedKey | undefined,
      secret: Uint8Array<ArrayBuffer> | undefined;
    try {
      let jwk: Jwk | undefined;
      let pssOnly = false;
      let identity: KeyIdentity | undefined;
      if (
        material &&
        typeof material === 'object' &&
        Object.hasOwn(material, 'hmac')
      ) {
        const r = snapshotOptions(material, ['hmac', 'identity']);
        if (!r.ok) return err(custodyError('invalid_key'));
        if (spec.family !== 'hmac') return err(custodyError('key_mismatch'));
        if (
          !(r.value.hmac instanceof Uint8Array) ||
          r.value.hmac.length < HMAC_MIN_BYTES ||
          r.value.hmac.length > HMAC_MAX_BYTES
        )
          return err(custodyError('invalid_key'));
        secret = new Uint8Array(r.value.hmac);
        if (Object.hasOwn(r.value, 'identity')) {
          if (Object.hasOwn(attrs, 'equivalence'))
            return err(custodyError('invalid_options'));
          const id = KeyIdentity.symmetric(r.value.identity);
          if (!id.ok) return id;
          identity = id.value;
        }
      } else {
        const format =
          attrs.format ??
          (typeof material === 'string'
            ? 'pem'
            : material instanceof Uint8Array
              ? 'pkcs8'
              : 'jwk');
        if (format === 'jwk') {
          const r = snapshotJwk(material, true, spec);
          if (!r.ok) return r;
          jwk = r.value;

        } else {
          if (
            (typeof material === 'string' && material.length > KEY_MAX_BYTES) ||
            (material instanceof Uint8Array && material.length > KEY_MAX_BYTES)
          )
            return err(custodyError('invalid_key'));
          const r = decodeKey(material, format as 'pem' | 'pkcs8');
          if (!r.ok) return r;
          decoded = r.value;
          pssOnly = decoded.pssOnly;
          jwk = decoded.jwk;
          if (!decoded.privateKey) return err(custodyError('invalid_key'));
        }
        if (!familyMatches(jwk, spec) || (pssOnly && spec.name !== 'RSA-PSS'))
          return err(custodyError('key_mismatch'));
        if (
          !permitted(jwk, spec, spec.unwrap ? 'unwrapKey' : 'sign') &&
          !(spec.unwrap && permitted(jwk, spec, 'decrypt'))
        )
          return err(custodyError('key_mismatch'));
        if (jwk.kty === 'oct') secret = component(jwk.k);
      }
      if (Object.hasOwn(attrs, 'equivalence')) {
        const r = KeyIdentity.symmetric(attrs.equivalence);
        if (!r.ok) return r;
        identity = r.value;
      }
      // A symmetric key has no public half to compare.
      if (secret && Object.hasOwn(attrs, 'expectedThumbprint')) return err(custodyError('key_fingerprint_unknown'));
      const params = importParameters(spec);
      let key: CryptoKey,
        verification: CryptoKey | undefined,
        publicKey: PublicKey | undefined;
      if (secret) {
        key = await subtle.importKey('raw', secret, params, false, [
          'sign',
          'verify',
        ]);
        verification = key;
        if (!await roundTrip(spec, key, verification)) return err(custodyError('invalid_key'));
        identity ??= (KeyIdentity.unknown() as {ok: true; value: KeyIdentity})
          .value;
      } else {
        let publicJwk: Jwk;
        if (
          (jwk!.kty === 'EC' && Object.hasOwn(jwk!, 'x')) ||
          jwk!.kty === 'RSA' ||
          (jwk!.kty === 'OKP' && Object.hasOwn(jwk!, 'x'))
        )
          publicJwk = publicMetadata(jwk!);
        else {
          if (!decoded) return err(custodyError('invalid_key'));
          const temporary = await subtle.importKey(
            'pkcs8',
            decoded.der,
            params,
            true,
            [spec.unwrap ? 'unwrapKey' : 'sign'],
          );
          const exported = await subtle.exportKey('jwk', temporary);
          publicJwk = publicMembers(exported as Jwk);
          // Private strings and bigints cannot be overwritten; retain no reference beyond this frame.
          for (const name of ['d', 'p', 'q', 'dp', 'dq', 'qi'])
            delete (exported as Record<string, unknown>)[name];
        }
        const pub = await PublicKey.import(publicJwk, 'jwk');
        if (!pub.ok) return err(custodyError('invalid_key'));
        publicKey = pub.value;
        if (pssOnly) {
          const der = publicSpki(publicJwk, true);
          if (!der.ok) return der;
          const result = await PublicKey.import(der.value, 'spki');
          if (!result.ok) return err(custodyError('invalid_key'));
          publicKey = result.value;
        }
        if (Object.hasOwn(attrs, 'expectedThumbprint')) {
          const actual = await publicKey.thumbprint();
          if (!actual.ok || actual.value !== attrs.expectedThumbprint) return err(custodyError('key_mismatch'));
        }
        key = decoded
          ? await subtle.importKey('pkcs8', decoded.der, params, false, [
              spec.unwrap ? 'unwrapKey' : 'sign',
            ])
          : await subtle.importKey(
              'jwk',
              sanitized(jwk!, true),
              params,
              false,
              [spec.unwrap ? 'unwrapKey' : 'sign'],
            );
        verification = await subtle.importKey(
          'jwk',
          sanitized(publicJwk, false),
          params,
          false,
          spec.unwrap ? ['encrypt', 'wrapKey'] : ['verify'],
        );
        if (!await roundTrip(spec, key, verification)) return err(custodyError('invalid_key'));
        const id = KeyIdentity.fromPublic(publicKey);
        if (!id.ok) return id;
        identity = id.value;
      }
      const capabilities: KeyHandle['capabilities'] = spec.unwrap
        ? ['unwrap']
        : mac ? ['mac']
        : jwk?.key_ops && !permitted(jwk, spec, 'verify')
          ? ['sign']
          : ['sign', 'verify'];
      return held({key, verification, publicKey, identity: identity!, spec, capabilities, ...assigned.value});
    } catch (e) {
      return engineRefusal(e);
    } finally {
      secret?.fill(0);
      decoded?.der.fill(0);
    }
  });
}
const RSA_BITS: readonly unknown[] = [2048, 3072, 4096];
/** The engine's parameters for a new key. */
function generation(spec: Spec, bits: unknown): Parameters<typeof subtle.generateKey>[0] {
  const parameters = importParameters(spec);
  if (spec.family === 'rsa') {
    const rsa = {...parameters, modulusLength: bits, publicExponent: Uint8Array.of(1, 0, 1)};
    return rsa;
  }
  // Web Crypto's default HMAC length is the block size of the hash.
  const secret = {...parameters, length: 256};
  return spec.family === 'hmac' ? secret : parameters;
}
/**
 * Generate a key inside custody. Its private bytes are never exported.
 *
 * @param algorithm - Any HTTP or JWS signing algorithm, or the RSA-OAEP selectors.
 * @param options - `bits` is required for RSA and is 2048, 3072, or 4096. `capabilities` narrows the
 *   defaults, or is exactly `['mac']` for HMAC. `issuedFor` and `admission` are those of `local`.
 *   `timeoutMs` is 1 through 300,000 (default 5,000).
 */
export async function generate(algorithm: unknown, options: unknown = {}): Promise<Result<KeyHandle>> {
  const resolved = resolveAlgorithm(algorithm, true);
  if (!resolved.ok) return err(custodyError('unsupported_algorithm'));
  const spec = resolved.value, rsa = spec.family === 'rsa';
  const opts = snapshotOptions(options, ['bits', 'capabilities', 'timeoutMs', 'issuedFor', 'admission']);
  if (!opts.ok) return err(custodyError('invalid_options'));
  const attrs = opts.value, defaults: readonly KeyCapability[] = spec.unwrap ? ['unwrap'] : ['sign', 'verify'];
  const context = withDeadline(Object.hasOwn(attrs, 'timeoutMs') ? {timeoutMs: attrs.timeoutMs} : {});
  if (!context.ok || rsa !== Object.hasOwn(attrs, 'bits') || rsa && !RSA_BITS.includes(attrs.bits)) return err(custodyError('invalid_options'));
  const assigned = assignment(algorithm, spec, attrs);
  if (!assigned.ok) return assigned;
  const capabilities = !Object.hasOwn(attrs, 'capabilities') ? defaults
    : spec.family === 'hmac' && macOnly(attrs.capabilities) ? ['mac'] as const : selectedCapabilities(attrs.capabilities, defaults);
  if (!capabilities || capabilities[0] === 'mac' && assigned.value.admission) return err(custodyError('invalid_options'));
  return run(context.value, async () => {
    try {
      // The engine's usages serve the library's own checks. The handle grants only its capabilities.
      const usages: Parameters<typeof subtle.generateKey>[2] = spec.unwrap ? ['encrypt', 'wrapKey', 'unwrapKey'] : ['sign', 'verify'];
      const created = await subtle.generateKey(generation(spec, attrs.bits), false, usages);
      const pair = 'privateKey' in created ? created : undefined;
      const key = pair ? pair.privateKey : created as CryptoKey, verification = pair ? pair.publicKey : key;
      if (remainingMs(context.value) <= 0) return err(custodyError('deadline_exceeded'));
      let publicKey: PublicKey | undefined, identity = KeyIdentity.unknown();
      if (pair) {
        const exported = await PublicKey.import(publicMembers(await subtle.exportKey('jwk', verification) as Jwk), 'jwk');
        if (!exported.ok) return err(custodyError('invalid_key'));
        publicKey = exported.value;
        identity = KeyIdentity.fromPublic(publicKey);
      }
      if (!identity.ok) return identity;
      if (remainingMs(context.value) <= 0) return err(custodyError('deadline_exceeded'));
      if (!await roundTrip(spec, key, verification)) return err(custodyError('invalid_key'));
      return held({key, verification, publicKey, identity: identity.value, spec, capabilities, ...assigned.value});
    } catch (e) {
      return engineRefusal(e);
    }
  });
}
