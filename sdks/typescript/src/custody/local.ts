import {snapshotList, snapshotOptions} from '../brand.ts';
import {
  CRYPTO_MAX_BYTES_CEILING,
  KEY_MAX_BYTES,
} from '../constants.ts';
import type {Reason} from '../errors/parity.ts';
import {custodyError, isRequestSealError} from '../errors/types.ts';
import {macInput} from '../fingerprint.ts';
import {err, ok, type Result} from '../result.ts';
import {withDeadline, remainingMs, run, type Context} from '../context.ts';
import {
  createLocalHolder,
  ed25519Handle,
  legacyHandle,
  type AnyKeyHandle,
  type Ed25519KeyHandle,
  unwrapEach,
  type DerivedCandidate,
  type DeriveRequest,
  type KeyCapability,
  type KeyHandle,
  type UnwrapItem,
  type UnwrapRequest,
  type WrappedKey,
} from '../key_handle.ts';
import {copySalt, KeyIdentity} from '../key_identity.ts';
import {PublicKey} from '../public_key.ts';
import {
  ED25519_SELECTOR,
  heldSelection,
  resolveCustodyAlgorithm,
  selection,
  signs,
  importParameters,
  type CustodyAlgorithm,
  type HeldAlgorithm,
  type Spec,
} from '../crypto/algorithm.ts';
import {isAgreementCurve, type AgreementCurve} from '../crypto/curve.ts';
import {deriveMaterial, privateContainer} from '../crypto/derivation.ts';
import {aesEncrypt, encryptionKey} from '../crypto/jose.ts';
import {ephemeralKey, recover, rsaEncrypt, sharedSecret, wrapBytes, type KeyUse} from '../crypto/key-management.ts';
import {boundedBinary, signKey, verifyKey} from '../crypto/primitive.ts';
import * as subtle from '../crypto/subtle.ts';
import {encodeUtf8, unrefTimer} from '../runtime.ts';
import {concat, decodeKey, publicSpki, type DecodedKey} from './der.ts';
import {
  component,
  snapshotJwk,
  publicMembers,
  publicMetadata,
  compatible,
  permitted,
  symmetricWidth,
  type Jwk,
} from './jwk.ts';
import {confineContentKey, type UnwrappedKey} from './content_key.ts';
import {gateRules, signAdmitted, type GateRules} from './gate.ts';
import {admissionOptions, digestMatches, Lifetime, permittedInput, protocolInput, refusedKey, refusedUse, type CustodyBinding, type CustodyRequest} from './support.ts';
import {sameBytes, validPurpose} from '../replay/frame.ts';
const IDENTITY_DOMAIN = 'request-seal key-identity v1';
/** The key itself, which a release forgets. */
type Keys = Readonly<{
  key: CryptoKey;
  verification: CryptoKey | undefined;
  publicKey: PublicKey | undefined;
}>;
/** What a local holder keeps about its key. */
type Retained<A extends HeldAlgorithm> = Keys & Readonly<{
  algorithm: A;
  identity: KeyIdentity;
  spec: Spec;
  capabilities: KeyHandle['capabilities'];
  issuedFor: string | null;
  admission: GateRules | undefined;
}>;
/** @internal Direct custodian implementation; use the public factory for handles. */
export class LocalPort<A extends HeldAlgorithm> {
  #key: CryptoKey | undefined;
  #verify: CryptoKey | undefined;
  #public: PublicKey | undefined;
  /** The keys of a derived key until its commit. No operation reads them here. */
  #withheld: Keys | undefined;
  readonly #lifetime = new Lifetime();
  readonly #retained: Omit<Retained<A>, keyof Keys>;
  constructor({key, verification, publicKey, ...retained}: Retained<A>) {
    this.#key = key;
    this.#verify = verification;
    this.#public = publicKey;
    this.#retained = retained;
    Object.freeze(this);
  }
  /**
   * Put a derived key behind its commit. Without one it ends at the deadline. The timer does that also when
   * the library no longer waits for this candidate.
   */
  static candidate(retained: Retained<CustodyAlgorithm>, context: Context): DerivedCandidate {
    const port = new LocalPort(retained);
    port.#withhold();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const expire = (): void => {
      const left = remainingMs(context);
      if (left <= 0) {
        void port.release();
        return;
      }
      timer = setTimeout(expire, left);
      unrefTimer(timer);
    };
    expire();
    return Object.freeze({
      custodian: port,
      commit: async (): Promise<Result<true>> => {
        clearTimeout(timer);
        return port.#commit(remainingMs(context) > 0);
      },
    });
  }
  #withhold(): void {
    this.#withheld = Object.freeze({key: this.#key!, verification: this.#verify, publicKey: this.#public});
    this.#key = this.#verify = this.#public = undefined;
  }
  /** Put the withheld key into use once. A release or an earlier commit leaves nothing, and a late one ends the key. */
  #commit(inTime: boolean): Result<true> {
    const keys = this.#withheld;
    this.#withheld = undefined;
    if (!inTime) return err(custodyError('deadline_exceeded'));
    if (!keys) return err(custodyError('unavailable'));
    this.#key = keys.key;
    this.#verify = keys.verification;
    this.#public = keys.publicKey;
    return ok(true);
  }
  /** Why there is no key to use. */
  #absent(): Result<never> {
    return err(custodyError(this.#withheld ? 'unavailable' : 'key_not_found'));
  }
  /** Compare the request with the retained state in the call that uses the key. */
  #refusal(algorithm: unknown, capability: 'sign' | 'verify', request: CustodyRequest): Reason<'custody'> | undefined {
    const {spec, capabilities, issuedFor, admission} = this.#retained;
    const requested = resolveCustodyAlgorithm(algorithm, true);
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
      : this.#absent();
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
      : this.#absent();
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
        : this.#absent();
    } finally {
      input.fill(0);
    }
  }
  async binding(): Promise<Result<Omit<CustodyBinding, 'algorithm'> & Readonly<{algorithm: A}>>> {
    const {algorithm, issuedFor} = this.#retained;
    return this.#key
      ? ok(Object.freeze({algorithm, issuedFor, publicKey: this.#public ?? null}))
      : this.#absent();
  }
  async publicKey(): Promise<Result<PublicKey>> {
    return !this.#key
      ? this.#absent()
      : this.#public
        ? ok(this.#public)
        : err(custodyError('no_public_key'));
  }
  async identity(): Promise<Result<KeyIdentity>> {
    return this.#key ? ok(this.#retained.identity) : this.#absent();
  }
  async saltedIdentity(salt: unknown): Promise<Result<KeyIdentity>> {
    const {spec, capabilities} = this.#retained;
    if (!this.#key) return this.#absent();
    if (spec.family !== 'hmac' || capabilities.includes('mac')) return err(custodyError('unsupported_operation'));
    const owned = copySalt(salt);
    if (!owned) return err(custodyError('invalid_options'));
    const length = Uint8Array.of(0, 0, 0, owned.length);
    const tag = await signKey(spec, this.#key, concat(encodeUtf8(IDENTITY_DOMAIN), length, owned));
    return tag.ok ? KeyIdentity.symmetric(tag.value, {salt: owned}) : err(custodyError('custodian_failure'));
  }
  async wrap(_algorithm: CustodyAlgorithm, contentKey: Uint8Array<ArrayBuffer>, _context: Context): Promise<Result<WrappedKey>> {
    if (!this.#key) return this.#absent();
    try {
      return ok({encrypted_key: await wrapBytes(this.#key, contentKey), params: {}});
    } catch {
      return err(custodyError('custodian_failure'));
    }
  }
  async unwrap(
    _algorithm: CustodyAlgorithm,
    encryptedKey: Uint8Array<ArrayBuffer>,
    _context: Context,
    {length, params}: UnwrapRequest,
  ): Promise<Result<UnwrappedKey>> {
    if (!this.#key) return this.#absent();
    try {
      return ok(confineContentKey(await recover(this.#retained.spec, this.#key, encryptedKey, length, params ?? null)));
    } catch {
      return err(custodyError('decryption_failed'));
    }
  }
  async unwrapMany(
    algorithm: CustodyAlgorithm,
    items: readonly UnwrapItem[],
    context: Context,
    deliver: (index: number, key: UnwrappedKey | Uint8Array) => void,
  ): Promise<Result<true>> {
    if (!this.#key) return this.#absent();
    return unwrapEach(this, algorithm, items, context, deliver as Parameters<typeof unwrapEach>[4]);
  }
  async derive({algorithm, curve, domain, capabilities}: DeriveRequest, context: Context): Promise<Result<DerivedCandidate>> {
    if (!this.#key) return this.#absent();
    const spec = resolveCustodyAlgorithm(algorithm);
    if (!spec.ok) return err(custodyError('unsupported_algorithm'));
    const keys = await derivedKeys(this.#key, spec.value, curve, domain);
    if (!keys.ok) return keys;
    return ok(LocalPort.candidate({...keys.value, algorithm: selection(spec.value), spec: spec.value, capabilities, issuedFor: null, admission: undefined}, context));
  }
  async release(): Promise<Result<true>> {
    this.#lifetime.end();
    this.#withheld = undefined;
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
/** The operations that a key which does not sign can grant. */
function keyCapabilities(spec: Spec): readonly KeyCapability[] {
  if (spec.family === 'hkdf') return ['derive'];
  return spec.family === 'kw' ? ['wrap', 'unwrap'] : ['unwrap'];
}
/** The operations that a new key grants when the caller chooses none. */
export function defaultCapabilities(spec: Spec): readonly KeyCapability[] {
  return signs(spec) ? ['sign', 'verify'] : keyCapabilities(spec);
}
/** The ones that the JWK's own `key_ops` leaves. Only an AES key-wrapping key can lose one. */
function listedCapabilities(spec: Spec, jwk: Jwk | undefined): readonly KeyCapability[] {
  const all = keyCapabilities(spec);
  if (!jwk || spec.family !== 'kw') return all;
  return all.filter(name => (name === 'wrap' ? ['encrypt', 'wrapKey'] : ['decrypt', 'unwrapKey']).some(op => permitted(jwk, spec, op)));
}
const SYMMETRIC_FORMS = ['hmac', 'aes', 'cek', 'ikm'] as const;
type SymmetricForm = typeof SYMMETRIC_FORMS[number];
/** The raw form of the algorithm's secret, or undefined for a key pair. */
function symmetricForm({family}: Spec): SymmetricForm | undefined {
  if (family === 'hmac') return 'hmac';
  if (family === 'hkdf') return 'ikm';
  return family === 'kw' || family === 'gcmkw' ? 'aes' : family === 'dir' ? 'cek' : undefined;
}
/** The engine's usages for the private or shared key that custody keeps. */
function heldUses({family, unwrap}: Spec): KeyUse[] {
  switch (family) {
    case 'hmac': return ['sign', 'verify'];
    case 'kw': return ['wrapKey', 'unwrapKey'];
    case 'dir': return ['decrypt'];
    case 'ecdh':
    case 'hkdf': return ['deriveBits'];
    default: return [unwrap ? 'unwrapKey' : 'sign'];
  }
}
/** The checked purpose and approval of a new key. It returns the refusal reason of a bad one. */
function assignment(algorithm: unknown, spec: Spec, attrs: Readonly<{issuedFor?: unknown; admission?: unknown}>):
  Result<Readonly<{issuedFor: string | null; admission: GateRules | undefined}>> {
  const issuedFor: unknown = Object.hasOwn(attrs, 'issuedFor') ? attrs.issuedFor : null;
  if (!validPurpose(issuedFor) || issuedFor !== null && !signs(spec)) return err(custodyError('invalid_options'));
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
export function selectedCapabilities(input: unknown, allowed: readonly KeyCapability[]): readonly KeyCapability[] | undefined {
  const names = snapshotList(input, allowed.length);
  const selected = allowed.filter(name => names?.includes(name));
  return names && names.length > 0 && selected.length === names.length ? selected : undefined;
}
/** Prove that both halves of a new or imported key belong together and work on this engine. */
async function signaturesMatch(spec: Spec, key: CryptoKey, verification: CryptoKey): Promise<boolean> {
  const signature = await signKey(spec, key, new Uint8Array());
  if (!signature.ok) return false;
  const valid = await verifyKey(spec, verification, signature.value, new Uint8Array());
  signature.value.fill(0);
  return valid.ok;
}
/**
 * Prove a JWE key: a wrap and its unwrap, or one agreement from both sides. A GCM, direct or root key has one half
 * and nothing to compare.
 */
async function unwraps(spec: Spec, key: CryptoKey, publicJwk: Jwk | undefined): Promise<boolean> {
  if (spec.family === 'gcmkw' || spec.family === 'dir' || spec.family === 'hkdf') return true;
  if (spec.family === 'ecdh') {
    if (!publicJwk || !isAgreementCurve(publicJwk.crv)) return false;
    const {key: other, epk} = await ephemeralKey(publicJwk.crv);
    const held = await sharedSecret(key, epk), expected = await sharedSecret(other, publicJwk);
    const same = sameBytes(held, expected);
    held.fill(0);
    expected.fill(0);
    return same;
  }
  const cek = subtle.random(new Uint8Array(32));
  // WebKit's libgcrypt mpiData drops leading zeros on RSA-OAEP decrypt.
  cek[0] = 1;
  let wrapped: Uint8Array<ArrayBuffer>, content: CryptoKey;
  try {
    content = await encryptionKey(cek);
    wrapped = publicJwk ? await rsaEncrypt(spec, publicJwk, cek) : await wrapBytes(key, cek);
  } finally {
    cek.fill(0);
  }
  const recovered = confineContentKey(await recover(spec, key, wrapped, 256, null));
  const iv = new Uint8Array(12), message = new Uint8Array([1, 2, 3]), context = withDeadline();
  if (!context.ok) return false;
  const plain = await recovered.decrypt(await aesEncrypt(content, message, iv, new Uint8Array()), {iv}, context.value);
  await recovered.release();
  return plain.ok && sameBytes(plain.value, message);
}
/** The public half of a PKCS8 key that does not state it. The engine computes it. */
async function engineHalf(spec: Spec, der: Uint8Array<ArrayBuffer>, curve: string | undefined): Promise<Jwk> {
  const temporary = await subtle.importKey('pkcs8', der, importParameters(spec, curve), true, heldUses(spec));
  const exported = await subtle.exportKey('jwk', temporary);
  const publicJwk = publicMembers(exported as Jwk);
  // Private strings and bigints cannot be overwritten; retain no reference beyond this frame.
  for (const name of ['d', 'p', 'q', 'dp', 'dq', 'qi'])
    delete (exported as Record<string, unknown>)[name];
  return publicJwk;
}
/** Derive a key, import it and prove it. Its bytes are overwritten before the answer. */
async function derivedKeys(
  root: CryptoKey, spec: Spec, curve: AgreementCurve | null, domain: Uint8Array<ArrayBuffer>,
): Promise<Result<Keys & Readonly<{identity: KeyIdentity}>>> {
  let material: Uint8Array<ArrayBuffer> | undefined, der: Uint8Array<ArrayBuffer> | undefined;
  try {
    material = await deriveMaterial(root, spec, curve, domain);
    const params = importParameters(spec, curve ?? undefined);
    let keys: Keys, publicJwk: Jwk | undefined, identity = KeyIdentity.unknown();
    if (symmetricForm(spec)) {
      const key = await subtle.importKey('raw', material, params, false, heldUses(spec));
      keys = {key, verification: signs(spec) ? key : undefined, publicKey: undefined};
    } else {
      der = privateContainer(curve ?? 'Ed25519', material);
      publicJwk = await engineHalf(spec, der, curve ?? undefined);
      const publicKey = await PublicKey.import(publicJwk, 'jwk');
      if (!publicKey.ok) return err(custodyError('invalid_key'));
      const key = await subtle.importKey('pkcs8', der, params, false, heldUses(spec));
      const verification = signs(spec) ? await subtle.importKey('jwk', sanitized(publicJwk, false), params, false, ['verify']) : undefined;
      keys = {key, verification, publicKey: publicKey.value};
      identity = KeyIdentity.fromPublic(publicKey.value);
    }
    if (!identity.ok) return identity;
    const {key, verification} = keys;
    const proven = await (verification ? signaturesMatch(spec, key, verification) : unwraps(spec, key, publicJwk));
    return proven ? ok({...keys, identity: identity.value}) : err(custodyError('invalid_key'));
  } catch (e) {
    // The derived material always has the right form, so an engine that refuses it does not support the algorithm.
    return err(isRequestSealError(e) && e.kind === 'custody' ? e : custodyError('unsupported_algorithm'));
  } finally {
    material?.fill(0);
    der?.fill(0);
  }
}
const engineRefusal = (e: unknown): Result<never> =>
  err(custodyError(e instanceof DOMException && e.name === 'NotSupportedError' ? 'unsupported_algorithm' : 'invalid_key'));

function held(retained: Omit<Retained<HeldAlgorithm>, 'algorithm'>): Result<AnyKeyHandle> {
  const {spec, capabilities, issuedFor, admission} = retained;
  return createLocalHolder(spec, new LocalPort({...retained, algorithm: heldSelection(spec)}), capabilities, issuedFor, admission !== undefined);
}
/** Import explicitly owned material. All persistent CryptoKey references stay in private fields. */
export async function local(
  algorithm: unknown,
  material: unknown,
  options: unknown = {},
): Promise<Result<KeyHandle>> {
  return legacyHandle(await importLocal(algorithm, material, options, false));
}
/** Import caller-owned material for the RFC 9864 JWS selector. */
export async function localEd25519(material: unknown, options: unknown = {}): Promise<Result<Ed25519KeyHandle>> {
  return ed25519Handle(await importLocal(ED25519_SELECTOR, material, options, true));
}
async function importLocal(algorithm: unknown, material: unknown, options: unknown, ed25519: boolean): Promise<Result<AnyKeyHandle>> {
  const resolved = resolveCustodyAlgorithm(algorithm, ed25519);
  if (!resolved.ok) return err(custodyError('unsupported_algorithm'));
  const spec = resolved.value, signing = signs(spec);
  const opts = snapshotOptions(options, ['format', 'equivalence', 'issuedFor', 'admission', 'expectedThumbprint', 'deny', 'capabilities']);
  if (!opts.ok) return err(custodyError('invalid_options'));
  const attrs = opts.value;
  const narrowed = Object.hasOwn(attrs, 'capabilities'), mac = narrowed && signing;
  const wanted = narrowed && !signing ? selectedCapabilities(attrs.capabilities, keyCapabilities(spec)) : undefined;
  if (narrowed && !signing && !wanted) return err(custodyError('invalid_options'));
  // An imported signing key takes its capabilities from its JWK. Only the MAC restriction is a choice.
  if (mac && (spec.family !== 'hmac' || !macOnly(attrs.capabilities) || Object.hasOwn(attrs, 'admission')))
    return err(custodyError('invalid_options'));
  const assigned = assignment(algorithm, spec, attrs);
  if (!assigned.ok) return assigned;
  const checks = admissionOptions(attrs);
  if (!checks) return err(custodyError('invalid_options'));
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
      const form = material && typeof material === 'object' ? SYMMETRIC_FORMS.find(name => Object.hasOwn(material, name)) : undefined;
      if (form) {
        const r = snapshotOptions<SymmetricForm | 'identity'>(material, form === 'hmac' ? ['hmac', 'identity'] : [form]);
        if (!r.ok) return err(custodyError('invalid_key'));
        if (symmetricForm(spec) !== form) return err(custodyError('key_mismatch'));
        const bytes = r.value[form];
        if (!(bytes instanceof Uint8Array) || !symmetricWidth(spec, bytes.length)) return err(custodyError('invalid_key'));
        secret = new Uint8Array(bytes);
        if (Object.hasOwn(r.value, 'identity')) {
          if (Object.hasOwn(attrs, 'equivalence'))
            return err(custodyError('invalid_options'));
          const id = KeyIdentity.symmetric(r.value.identity);
          if (!id.ok) return id;
          identity = id.value;
        }
      } else {
        // A root key has no encoding of its own. Only its bytes name their purpose.
        if (spec.family === 'hkdf') return err(custodyError('key_mismatch'));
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
        if (!compatible(jwk, spec) || (pssOnly && spec.name !== 'RSA-PSS'))
          return err(custodyError('key_mismatch'));
        // `snapshotJwk` checks the operations of a JWE key, which has more than one that is enough.
        if (signing && !permitted(jwk, spec, 'sign')) return err(custodyError('key_mismatch'));
        if (jwk.kty === 'oct') secret = component(jwk.k);
      }
      if (Object.hasOwn(attrs, 'equivalence')) {
        const r = KeyIdentity.symmetric(attrs.equivalence);
        if (!r.ok) return r;
        identity = r.value;
      }
      const offered = !signing ? listedCapabilities(spec, jwk) : undefined;
      if (wanted?.some(name => !offered?.includes(name))) return err(custodyError('invalid_options'));
      const unscreened = secret && await refusedKey(null, checks);
      if (unscreened) return err(custodyError(unscreened));
      const params = importParameters(spec, spec.family === 'ecdh' ? jwk?.crv as string : undefined);
      let key: CryptoKey,
        verification: CryptoKey | undefined,
        publicKey: PublicKey | undefined;
      if (secret) {
        key = await subtle.importKey('raw', secret, params, false, heldUses(spec));
        if (signing) verification = key;
        if (!await (verification ? signaturesMatch(spec, key, verification) : unwraps(spec, key, undefined))) return err(custodyError('invalid_key'));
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
          publicJwk = await engineHalf(spec, decoded.der, spec.family === 'ecdh' ? jwk?.crv as string : undefined);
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
        const refused = await refusedKey(publicKey, checks);
        if (refused) return err(custodyError(refused));
        key = decoded
          ? await subtle.importKey('pkcs8', decoded.der, params, false, heldUses(spec))
          : await subtle.importKey('jwk', sanitized(jwk!, true), params, false, heldUses(spec));
        if (signing) verification = await subtle.importKey('jwk', sanitized(publicJwk, false), params, false, ['verify']);
        if (!await (verification ? signaturesMatch(spec, key, verification) : unwraps(spec, key, publicJwk))) return err(custodyError('invalid_key'));
        const id = KeyIdentity.fromPublic(publicKey);
        if (!id.ok) return id;
        identity = id.value;
      }
      const capabilities: KeyHandle['capabilities'] = offered
        ? wanted ?? offered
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
function generation(spec: Spec, bits: unknown, curve: string | undefined): Parameters<typeof subtle.generateKey>[0] {
  const parameters = importParameters(spec, curve);
  if (spec.family === 'rsa') {
    const rsa = {...parameters, modulusLength: bits, publicExponent: Uint8Array.of(1, 0, 1)};
    return rsa;
  }
  // Web Crypto's default HMAC length is the block size of the hash.
  const secret = {...parameters, length: spec.family === 'kw' ? spec.width * 8 : 256};
  return spec.family === 'hmac' || spec.family === 'kw' ? secret : parameters;
}
/**
 * Generate a key inside custody. Its private bytes are never exported.
 *
 * @param algorithm - Any HTTP or JWS signing algorithm, or the JWE selectors for RSA-OAEP, AES key wrap and ECDH-ES.
 * @param options - `bits` is required for RSA and is 2048, 3072, or 4096. `curve` is required for ECDH-ES and is
 *   `P-256`, `P-384`, or `X25519`. Each is refused for every other algorithm. `capabilities` narrows the
 *   defaults, or is exactly `['mac']` for HMAC. `issuedFor` and `admission` are those of `local`.
 *   `timeoutMs` is 1 through 300,000 (default 5,000).
 */
export async function generate(algorithm: unknown, options: unknown = {}): Promise<Result<KeyHandle>> {
  return legacyHandle(await generateLocal(algorithm, options, false));
}
/** Generate a non-extractable key for the RFC 9864 JWS selector. */
export async function generateEd25519(options: unknown = {}): Promise<Result<Ed25519KeyHandle>> {
  return ed25519Handle(await generateLocal(ED25519_SELECTOR, options, true));
}
async function generateLocal(algorithm: unknown, options: unknown, ed25519: boolean): Promise<Result<AnyKeyHandle>> {
  const resolved = resolveCustodyAlgorithm(algorithm, ed25519);
  if (!resolved.ok) return err(custodyError('unsupported_algorithm'));
  const spec = resolved.value, rsa = spec.family === 'rsa', agrees = spec.family === 'ecdh';
  // No new AES-GCM key-wrapping or direct key is made: the library only decrypts with them. A root key comes from
  // the caller, because a lost one cannot be made again.
  if (spec.family === 'gcmkw' || spec.family === 'dir' || spec.family === 'hkdf') return err(custodyError('unsupported_algorithm'));
  const opts = snapshotOptions(options, ['bits', 'curve', 'capabilities', 'timeoutMs', 'issuedFor', 'admission']);
  if (!opts.ok) return err(custodyError('invalid_options'));
  const attrs = opts.value, defaults = defaultCapabilities(spec);
  const curve = isAgreementCurve(attrs.curve) ? attrs.curve : undefined;
  const context = withDeadline(Object.hasOwn(attrs, 'timeoutMs') ? {timeoutMs: attrs.timeoutMs} : {});
  if (!context.ok || rsa !== Object.hasOwn(attrs, 'bits') || rsa && !RSA_BITS.includes(attrs.bits) ||
    agrees !== Object.hasOwn(attrs, 'curve') || agrees && !curve) return err(custodyError('invalid_options'));
  const assigned = assignment(algorithm, spec, attrs);
  if (!assigned.ok) return assigned;
  const capabilities = !Object.hasOwn(attrs, 'capabilities') ? defaults
    : spec.family === 'hmac' && macOnly(attrs.capabilities) ? ['mac'] as const : selectedCapabilities(attrs.capabilities, defaults);
  if (!capabilities || capabilities[0] === 'mac' && assigned.value.admission) return err(custodyError('invalid_options'));
  return run(context.value, async () => {
    try {
      // The engine's usages serve the library's own checks. The handle grants only its capabilities.
      const usages: KeyUse[] = !spec.unwrap ? ['sign', 'verify'] : rsa ? ['encrypt', 'unwrapKey'] : heldUses(spec);
      const created = await subtle.generateKey(generation(spec, attrs.bits, curve), false, usages);
      const pair = 'privateKey' in created ? created : undefined;
      const key = pair ? pair.privateKey : created as CryptoKey, other = pair ? pair.publicKey : key;
      if (remainingMs(context.value) <= 0) return err(custodyError('deadline_exceeded'));
      let publicKey: PublicKey | undefined, publicJwk: Jwk | undefined, identity = KeyIdentity.unknown();
      if (pair) {
        publicJwk = publicMembers(await subtle.exportKey('jwk', other) as Jwk);
        const exported = await PublicKey.import(publicJwk, 'jwk');
        if (!exported.ok) return err(custodyError('invalid_key'));
        publicKey = exported.value;
        identity = KeyIdentity.fromPublic(publicKey);
      }
      if (!identity.ok) return identity;
      if (remainingMs(context.value) <= 0) return err(custodyError('deadline_exceeded'));
      if (!await (spec.unwrap ? unwraps(spec, key, publicJwk) : signaturesMatch(spec, key, other))) return err(custodyError('invalid_key'));
      return held({key, verification: spec.unwrap ? undefined : other, publicKey, identity: identity.value, spec, capabilities, ...assigned.value});
    } catch (e) {
      return engineRefusal(e);
    }
  });
}
