import {denoInspection, snapshotData, snapshotOptions} from './brand.ts';
import {snapshotLimit} from './crypto/options.ts';
import {
  withDeadline,
  isContext,
  remainingMs,
  run,
  type Context,
} from './context.ts';
import {CRYPTO_MAX_BYTES_CEILING, SIGNATURE_MAX_BYTES, CUSTODY_SIGNATURE_MAX_BYTES} from './constants.ts';
import {custodyError, isRequestSealError} from './errors/types.ts';
import type {Reason} from './errors/parity.ts';
import {ok, err, type Result} from './result.ts';
import {
  resolveCustodyAlgorithm,
  ED25519_SELECTOR,
  heldSelection,
  isEd25519Selector,
  signs,
  type CustodyAlgorithm,
  type DerivationAlgorithm,
  type Ed25519Selector,
  type HeldAlgorithm,
  type Spec,
  type UnwrapAlgorithm,
} from './crypto/algorithm.ts';
import {dataBytes, boundedBinary, binaryByteLength} from './crypto/primitive.ts';
import {
  confirmationChallenge,
  digestMatches,
  familyOf,
  lanes,
  unrestricted,
  type CustodyBinding,
  type CustodyRequest,
  type OperationFamily,
  type SigningAssignment,
  type SigningOperation,
} from './custody/support.ts';
import {denyOption, screened, type DenySet} from './deny_set.ts';
import {copyFields, macLabel} from './fingerprint.ts';
import {isPublicKey, verifyPublicKey, type PublicKey} from './public_key.ts';
import {copySalt, identitySalt, isKeyIdentity, KeyIdentity, saltedBy} from './key_identity.ts';
import {confineBytes, isUnwrappedKey, type UnwrappedKey} from './custody/content_key.ts';
import {unwrapParams, type UnwrapParams} from './crypto/key-management.ts';
import {validPurpose} from './replay/frame.ts';
import {decodeUtf8} from './runtime.ts';
import { emit, emitUnwrap, emitWrap, monotonicMs, span } from "./telemetry.ts";
/** One operation that a key handle grants. */
export type KeyCapability = 'sign' | 'verify' | 'wrap' | 'unwrap' | 'mac' | 'derive';
/** A content key wrapped by custody. */
export type WrappedKey = Readonly<{
  /** The wrapped bytes: eight more than the content key. */
  encrypted_key: Uint8Array<ArrayBuffer>;
  /** AES key wrap states nothing beside the wrapped bytes, so this object is empty. */
  params: Readonly<Record<string, never>>;
}>;
/** What a custodian receives beside an encrypted key. */
export type UnwrapRequest = Readonly<{
  /** The width of the content key in bits. */
  length: 128 | 256;
  /** The checked header values of an AES-GCM key unwrap or an ECDH-ES agreement. Other algorithms have none. */
  params?: UnwrapParams;
}>;
/** One encrypted key of a batch and what its unwrap needs. */
export type UnwrapItem = Readonly<{
  /** The encrypted key. It is empty for `dir` and for direct ECDH-ES. */
  encryptedKey: Uint8Array<ArrayBuffer>;
  /** The width of its content key and the checked header values. */
  request: UnwrapRequest;
}>;
/** What a custodian receives to derive a key. */
export type DeriveRequest = Readonly<{
  /** The exact algorithm of the new key. */
  algorithm: CustodyAlgorithm;
  /** The curve of an ECDH-ES key, or null for every other algorithm. */
  curve: 'P-256' | 'P-384' | 'X25519' | null;
  /** The name that separates this key from the others of the root: 1 to 255 bytes. */
  domain: Uint8Array<ArrayBuffer>;
  /** The operations that the new key's handle will grant. */
  capabilities: readonly KeyCapability[];
}>;
/** A derived key that is not in use yet. Only the library holds it until it commits. */
export type DerivedCandidate = Readonly<{
  /** The custodian of the new key. It refuses every operation before the commit. */
  custodian: Custodian | KeyManagementCustodian;
  /** Put the key into use. Any other answer than `ok(true)` or a refusal leaves the result unknown. */
  commit: (context: Context) => Promise<Result<true>>;
}>;
/** What custody retains about a handle's key. */
export type KeyBinding = SigningAssignment & Readonly<{
  /** The protocol of the algorithm. */
  operationFamily: OperationFamily;
  /** The RFC 7638 thumbprint of the public key, or null when the key has none. */
  thumbprint: string | null;
}>;
/** A branded algorithm-bound capability that confines private key operations. */
export type KeyHandle = Readonly<{
  /** The exact algorithm of the key. */
  algorithm: CustodyAlgorithm;
  /** The operations this handle grants. */
  capabilities: readonly KeyCapability[];
  /** The application's name for the key's one purpose, or null for an unassigned key. */
  issuedFor: string | null;
  /** The protocol of the algorithm: `http`, `jws`, or `jwe`, and `derive` for a root key. */
  operationFamily: OperationFamily;
  /**
   * Sign bounded bytes with the algorithm-bound custody capability. Options are `maxBytes`,
   * `issuedFor` (the key's purpose, null when omitted), `operation` (`raw` when omitted, `http`
   * for a signature base, `jws` for a compact signing input), and `declaredDigest` (the 32-byte
   * SHA-256 digest of the bytes). An assigned key accepts only its own purpose and protocol.
   */
  sign: (
    algorithm: unknown,
    data: unknown,
    context: Context,
    options?: unknown,
  ) => Promise<Result<Uint8Array<ArrayBuffer>>>;
  /**
   * Verify a signature through the custody capability. Options are `maxBytes`, `issuedFor`,
   * `operation`, and `deny`. Under a {@link DenySet} the custodian must state its public key. A
   * listed key is refused first, and that same key must also verify the signature.
   */
  verify: (
    algorithm: unknown,
    signature: unknown,
    data: unknown,
    context: Context,
    options?: unknown,
  ) => Promise<Result<true>>;
  /**
   * Prove that the handle holds the private half of the expected public key. Custody signs a
   * fresh challenge, and the public key verifies it. The option `issuedFor` names the key's purpose.
   */
  confirm: (expected: unknown, context: Context, options?: unknown) => Promise<Result<true>>;
  /** Read the algorithm, purpose, and public key thumbprint that custody retains. */
  binding: (context?: Context) => Promise<Result<KeyBinding>>;
  /**
   * Compute a 32-byte HMAC-SHA256 tag over a label and length-prefixed fields with a MAC-only key.
   * The label is 1 to 64 printable ASCII bytes with a space. The option `issuedFor` names the key's purpose.
   */
  mac: (label: unknown, fields: unknown, context: Context, options?: unknown) => Promise<Result<Uint8Array<ArrayBuffer>>>;
  /** Return the handle's branded public key. */
  publicKey: (context?: Context) => Promise<Result<PublicKey>>;
  /** Return the handle's branded key identity. */
  identity: (context?: Context) => Promise<Result<KeyIdentity>>;
  /**
   * Compute the key's symmetric identity under a 32-byte salt, inside custody. The tag is
   * HMAC-SHA256 keyed by the secret over `"request-seal key-identity v1"` and the salt with a
   * four-byte big-endian length prefix. Equal secrets give equal tags under one salt. A
   * custodian without this operation gives an unknown identity.
   */
  saltedIdentity: (salt: unknown, context?: Context) => Promise<Result<KeyIdentity>>;
  /**
   * Wrap a content key of exactly 16 or 32 bytes. Only an A128KW or A256KW handle that grants `wrap`
   * can do it.
   */
  wrap: (algorithm: unknown, contentKey: unknown, context: Context) => Promise<Result<WrappedKey>>;
  /**
   * Unwrap an encrypted key into a confined decryption capability. Options are `length`, the content
   * key's width in bits (256 when omitted), and `params`: `{iv, tag}` for AES-GCM key wrap,
   * `{epk, apu, apv, algorithm_id, key_bits}` for ECDH-ES, and nothing for the other algorithms.
   */
  unwrap: (
    algorithm: unknown,
    wrappedKey: unknown,
    context: Context,
    options?: unknown,
  ) => Promise<Result<UnwrappedKey>>;
  /** Release retained custody and invalidate the capability. */
  release: () => Promise<Result<true>>;
}>;
/**
 * The caller-provided operation port wrapped by a branded key handle. `binding`,
 * `signingAssignment`, `mac`, `saltedIdentity`, `wrap`, `unwrapMany`, and `derive` are optional.
 *
 * A handle checks the request before it calls the custodian. The assignment can change between
 * that check and the use of the key, so `sign`, `verify`, and `mac` must compare the request with
 * the retained assignment again in the call that uses the key.
 */
export type Custodian = Pick<
  KeyHandle,
  'publicKey' | 'identity' | 'release'
> & Partial<Pick<KeyHandle, 'saltedIdentity'>> & Readonly<{
  /** Sign the bytes for exactly the requested purpose, operation, and declared digest. */
  sign: (algorithm: CustodyAlgorithm, data: Uint8Array<ArrayBuffer>, context: Context, request: CustodyRequest) => Promise<Result<Uint8Array<ArrayBuffer>>>;
  /** Check a signature. `ok(false)` reports a wrong signature, which the handle returns as `invalid_signature`. */
  verify: (algorithm: CustodyAlgorithm, signature: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>, context: Context, request: CustodyRequest) => Promise<Result<boolean>>;
  /** Wrap a content key with AES key wrap. The answer holds its 24 or 40 bytes and an empty `params`. */
  wrap?: (algorithm: CustodyAlgorithm, contentKey: Uint8Array<ArrayBuffer>, context: Context) => Promise<Result<Readonly<{encrypted_key: Uint8Array; params: Readonly<Record<string, never>>}>>>;
  /**
   * Recover a content key of `request.length` bits. Answer a confined key or the raw 16 or 32 bytes. The
   * handle copies raw bytes, confines the copy, and overwrites it.
   */
  unwrap: (algorithm: CustodyAlgorithm, encryptedKey: Uint8Array<ArrayBuffer>, context: Context, request: UnwrapRequest) => Promise<Result<UnwrappedKey | Uint8Array>>;
  /**
   * Recover the content keys of one batch. Call `deliver` with an item's position and its confined key or raw
   * bytes as soon as that key is ready, then answer `ok(true)`. The first delivery for an item settles it, and
   * an item without one fails as a wrong key does. `deliver` copies raw bytes before it returns. A handle calls
   * `unwrap` for each item when the custodian has no such method.
   */
  unwrapMany?: (
    algorithm: CustodyAlgorithm,
    items: readonly UnwrapItem[],
    context: Context,
    deliver: (index: number, key: UnwrappedKey | Uint8Array) => void,
  ) => Promise<Result<true>>;
  /**
   * Derive a key from a root key and answer a candidate for it. The context carries the one deadline of this
   * call and of the commit.
   *
   * The candidate refuses every operation before its commit. Without a commit it ends by itself at the
   * context's deadline, also when this call never answers or the commit is refused. A commit after the
   * deadline, after a release, or for a second time is refused and revives nothing. A committed key outlives
   * the deadline and the root key.
   */
  derive?: (request: DeriveRequest, context: Context) => Promise<Result<DerivedCandidate>>;
  /** Compute HMAC-SHA256 over the label and each field behind its four-byte big-endian length. */
  mac?: (label: string, fields: readonly Uint8Array<ArrayBuffer>[], context: Context, request: CustodyRequest) => Promise<Result<Uint8Array<ArrayBuffer>>>;
  /** Read the algorithm, purpose, and public key together. It is used before `signingAssignment`. */
  binding?: (context: Context) => Promise<Result<CustodyBinding>>;
  /** Read the algorithm and purpose when the custodian cannot read its public key in the same answer. */
  signingAssignment?: (context: Context) => Promise<Result<SigningAssignment>>;
}>;
/** A custody handle bound to the exact RFC 9864 JWS selector. */
export type Ed25519KeyHandle = Omit<KeyHandle, 'algorithm' | 'binding'> & Readonly<{
  /** The exact selector for this handle. */
  algorithm: Ed25519Selector;
  /** Read the retained selector, purpose and public key thumbprint. */
  binding: (context?: Context) => Promise<Result<Omit<KeyBinding, 'algorithm'> & Readonly<{algorithm: Ed25519Selector}>>>;
}>;
/** A caller-owned signing port for the exact RFC 9864 JWS selector. */
export type Ed25519Custodian = Pick<Custodian, 'publicKey' | 'identity' | 'release' | 'saltedIdentity'> & Readonly<{
  /** Sign the exact request after checking the retained assignment. */
  sign: (algorithm: Ed25519Selector, data: Uint8Array<ArrayBuffer>, context: Context, request: CustodyRequest) => Promise<Result<Uint8Array<ArrayBuffer>>>;
  /** Check the retained assignment and verify the signature. */
  verify: (algorithm: Ed25519Selector, signature: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>, context: Context, request: CustodyRequest) => Promise<Result<boolean>>;
  /** Read the selector, purpose and public key in one answer. */
  binding?: (context: Context) => Promise<Result<Omit<CustodyBinding, 'algorithm'> & Readonly<{algorithm: Ed25519Selector}>>>;
  /** Read the selector and purpose if the port has no binding query. */
  signingAssignment?: (context: Context) => Promise<Result<Omit<SigningAssignment, 'algorithm'> & Readonly<{algorithm: Ed25519Selector}>>>;
}>;
export type AnyKeyHandle = KeyHandle | Ed25519KeyHandle;
type HeldBinding = Omit<KeyBinding, 'algorithm'> & Readonly<{algorithm: HeldAlgorithm}>;
type HeldPort = Omit<Custodian, 'sign' | 'verify' | 'binding' | 'signingAssignment'> & Readonly<{
  sign: (algorithm: HeldAlgorithm, ...args: Tail<Parameters<Custodian['sign']>>) => ReturnType<Custodian['sign']>;
  verify: (algorithm: HeldAlgorithm, ...args: Tail<Parameters<Custodian['verify']>>) => ReturnType<Custodian['verify']>;
  binding?: (context: Context) => Promise<Result<Omit<CustodyBinding, 'algorithm'> & Readonly<{algorithm: HeldAlgorithm}>>>;
  signingAssignment?: (context: Context) => Promise<Result<Omit<SigningAssignment, 'algorithm'> & Readonly<{algorithm: HeldAlgorithm}>>>;
}>;
type Tail<T extends readonly unknown[]> = T extends readonly [unknown, ...infer Rest] ? Rest : never;
/**
 * The custodian of a JWE key. It needs `wrap` or `unwrap` only when its handle grants that operation,
 * and it never signs.
 */
export type KeyManagementCustodian = Pick<Custodian, 'publicKey' | 'identity' | 'release'> &
  Partial<Pick<Custodian, 'wrap' | 'unwrap' | 'unwrapMany' | 'binding' | 'signingAssignment'>>;
/** The custodian of a root key. It only derives other keys. */
export type DerivationCustodian = Pick<Custodian, 'publicKey' | 'identity' | 'release'> & Readonly<{
  /** Derive a key and answer a candidate for it, as {@link Custodian} describes. */
  derive: (request: DeriveRequest, context: Context) => Promise<Result<DerivedCandidate>>;
}>;
const handles = new WeakSet<object>();
const token = Object.freeze({});
const MAC_MAX_BYTES = 1_048_576;
const TAG_BYTES = 32;
/** Check the private brand of a custody handle. */
export function isKeyHandle(value: unknown): value is KeyHandle {
  return isAnyKeyHandle(value) && !isEd25519Selector(value.algorithm);
}
/** Check the private brand and the exact RFC 9864 JWS selector. */
export function isEd25519KeyHandle(value: unknown): value is Ed25519KeyHandle {
  return isAnyKeyHandle(value) && isEd25519Selector(value.algorithm);
}
export function isAnyKeyHandle(value: unknown): value is AnyKeyHandle {
  return typeof value === 'object' && value !== null && handles.has(value);
}
type Use = CustodyRequest & Readonly<{operation: SigningOperation; deny: DenySet | null}>;
function signingOperation(value: unknown): value is SigningOperation {
  return value === 'raw' || value === 'http' || value === 'jws';
}
/** Read the caller's options once. An omitted purpose is null and an omitted operation is raw. */
function readUse(options: unknown, keys: readonly (keyof CustodyRequest | 'deny')[]): Result<Use> {
  const snapshot = snapshotOptions(options, keys);
  if (!snapshot.ok) return err(custodyError('invalid_options'));
  const a = snapshot.value, limit = snapshotLimit(a);
  const issuedFor: unknown = Object.hasOwn(a, 'issuedFor') ? a.issuedFor : null;
  const operation: unknown = Object.hasOwn(a, 'operation') ? a.operation : 'raw';
  const declaredDigest = copySalt(a.declaredDigest), deny = denyOption(a);
  if (!limit.ok || deny === undefined || !validPurpose(issuedFor) || !signingOperation(operation) ||
    Object.hasOwn(a, 'declaredDigest') && !declaredDigest) return err(custodyError('invalid_options'));
  return ok(Object.freeze({maxBytes: limit.value, issuedFor, operation, deny, ...(declaredDigest ? {declaredDigest} : {})}));
}
/** The caller's bound applied to the input already; the custodian gets the library's ceiling. */
function custodianRequest({issuedFor, operation, declaredDigest}: CustodyRequest, maxBytes = CRYPTO_MAX_BYTES_CEILING): CustodyRequest {
  return Object.freeze({maxBytes, issuedFor, operation, ...(declaredDigest ? {declaredDigest} : {})});
}
/** Custodian code is not type checked here, so only the exact success discriminant passes. */
export function answer(result: unknown): Result<unknown> {
  if (!result || typeof result !== 'object') return err(custodyError('custodian_failure'));
  const {ok: succeeded, value, error} = result as Readonly<Record<'ok' | 'value' | 'error', unknown>>;
  if (succeeded === true) return ok(value);
  return err(custodyError(isRequestSealError(error) && (error.kind === 'custody' || error.kind === 'crypto') ? error.reason : 'custodian_failure'));
}
const NO_PARAMS: Record<string, never> = {};
Object.freeze(NO_PARAMS);
const WRAPPED_BYTES: readonly number[] = [24, 40];
/** Copy a custodian's wrap answer. Any other shape or size is undefined. */
function wrappedKey(value: unknown): WrappedKey | undefined {
  const read = snapshotData(value, ['encrypted_key', 'params']);
  if (!read.ok || !snapshotData(read.value.params, []).ok) return undefined;
  const bytes = read.value.encrypted_key;
  return boundedBinary(bytes, 40) && WRAPPED_BYTES.includes(binaryByteLength(bytes))
    ? Object.freeze({encrypted_key: new Uint8Array(bytes), params: NO_PARAMS}) : undefined;
}
/** Take a key from a custodian. Custodian code is not type checked, so neither value is. */
type Delivery = (index: unknown, key: unknown) => void;
/** The confined keys that an item of a batch already uses. */
const claimed = new WeakSet<UnwrappedKey>();
/** Release a key that no item takes. A repeated delivery of a key in use leaves it alone. */
function dropKey(key: unknown): void {
  if (isUnwrappedKey(key) && !claimed.has(key)) void key.release();
}
/** The most unwraps that one batch runs at the same time. */
const UNWRAP_LANES = 32;
/** Unwrap the items of a batch one by one and deliver each key as it comes. */
export async function unwrapEach(
  port: Pick<Custodian, 'unwrap'>, algorithm: CustodyAlgorithm, items: readonly UnwrapItem[], context: Context, deliver: Delivery,
): Promise<Result<true>> {
  const lane = lanes(UNWRAP_LANES);
  await Promise.all(items.map(({encryptedKey, request}, index) => lane(async () => {
    if (remainingMs(context) <= 0) return;
    try {
      const given = answer(await port.unwrap(algorithm, encryptedKey, context, request));
      if (given.ok) deliver(index, given.value);
    } catch {/* An item without a delivery fails as a wrong key. */}
  })));
  return ok(true);
}
/** Read a custodian's derivation answer. The custodian inside is not checked yet. */
function readCandidate(value: unknown): DerivedCandidate | undefined {
  const read = snapshotData(value, ['custodian', 'commit']);
  if (!read.ok) return undefined;
  const {custodian, commit} = read.value;
  // A handle forgets its custodian at the first release, so it could never confirm one that failed.
  if (typeof commit !== 'function' || typeof custodian !== 'object' || custodian === null || isAnyKeyHandle(custodian)) return undefined;
  return Object.freeze({custodian: custodian as DerivedCandidate['custodian'], commit: commit.bind(value) as DerivedCandidate['commit']});
}
/** Ask for the end of a candidate that was not committed. It also ends by itself, so nothing waits for the answer. */
export async function dropCandidate({custodian}: DerivedCandidate): Promise<void> {
  try {await custodian.release();} catch {/* The candidate ends at its deadline. */}
}
const validSignature = (v: unknown): v is Uint8Array<ArrayBuffer> =>
  boundedBinary(v, CUSTODY_SIGNATURE_MAX_BYTES) && binaryByteLength(v) > 0;
/** What a custodian stated about its key. `stated` is false when it offers neither query. */
type Held = Readonly<{publicKey: PublicKey | null; stated: boolean}>;
/** `inner` is the existing handle behind a gate or a wrapper. It answers for the key. */
type Construction = Readonly<{issuedFor: string | null; holder: boolean; gated: boolean; inner?: AnyKeyHandle | undefined}>;
/** Why the library asks for the exact key: to screen it, to record it, or to identify the signer. */
type ExactUse = Readonly<{deny: DenySet | null; capture: boolean}>;
let heldAssignment!: (handle: AnyKeyHandle, context: Context) => Promise<Result<Held>>;
let heldSign!: (handle: AnyKeyHandle, bytes: Uint8Array<ArrayBuffer>, context: Context, request: CustodyRequest) => Promise<Result<Uint8Array<ArrayBuffer>>>;
let heldVerify!: (handle: AnyKeyHandle, algorithm: unknown, signature: unknown, data: unknown, context: Context, options: unknown, capture?: boolean) => Promise<Result<PublicKey>>;
let heldScreenedSign!: (handle: AnyKeyHandle, algorithm: unknown, data: unknown, context: Context, options: unknown, deny: DenySet) => Promise<Result<Uint8Array<ArrayBuffer>>>;
let heldWrap!: (handle: AnyKeyHandle, algorithm: unknown, contentKey: unknown, context: Context) => Promise<Result<WrappedKey>>;
let heldUnwrap!: (handle: AnyKeyHandle, algorithm: unknown, wrappedKey: unknown, context: Context, options: unknown) => Promise<Result<UnwrappedKey>>;
let heldUnwrapMany!: (handle: AnyKeyHandle, algorithm: unknown, items: readonly UnwrapItem[], context: Context, deliver: Delivery) => Promise<Result<true>>;
let heldDerive!: (handle: AnyKeyHandle, request: DeriveRequest, context: Context) => Promise<Result<DerivedCandidate>>;
let bindingOffered!: (handle: AnyKeyHandle) => boolean;
class ManagedHandle {
  readonly algorithm: HeldAlgorithm;
  readonly capabilities: readonly KeyCapability[];
  readonly issuedFor: string | null;
  readonly operationFamily: OperationFamily;
  #port: HeldPort | undefined;
  #spec: Spec;
  #holder: boolean;
  #gated: boolean;
  #inner: AnyKeyHandle | undefined;
  static {
    heldAssignment = (handle, context) => {
      const own = handle as ManagedHandle;
      return own.#invoke(context, (p, c) => own.#assignment(p, c), (v): v is Held => v !== undefined, 'custodian_failure');
    };
    heldSign = (handle, bytes, context, request) => {
      const own = handle as ManagedHandle;
      return own.#signBytes(bytes, context, request.operation === 'confirm' ? Object.freeze({...request, operation: own.#confirmation()}) : request);
    };
    heldVerify = async (handle, algorithm, signature, data, context, options, capture = false) => {
      const use = readUse(options, ['maxBytes', 'issuedFor', 'operation', 'deny']);
      return use.ok ? (handle as ManagedHandle).#verifyExact(algorithm, signature, data, context, use.value, {deny: use.value.deny, capture}) : use;
    };
    heldScreenedSign = (handle, algorithm, data, context, options, deny) =>
      ManagedHandle.#signObserved(handle as ManagedHandle, algorithm, data, context, options, deny);
    heldWrap = (handle, algorithm, contentKey, context) =>
      ManagedHandle.#wrapHeld(handle as ManagedHandle, algorithm, contentKey, context);
    heldUnwrap = (handle, algorithm, wrappedKey, context, options) =>
      ManagedHandle.#unwrapHeld(handle as ManagedHandle, algorithm, wrappedKey, context, options);
    heldUnwrapMany = (handle, algorithm, items, context, deliver) =>
      ManagedHandle.#unwrapManyHeld(handle as ManagedHandle, algorithm, items, context, deliver);
    heldDerive = (handle, request, context) => ManagedHandle.#deriveHeld(handle as ManagedHandle, request, context);
    bindingOffered = handle => (handle as ManagedHandle).#port?.binding !== undefined;
  }
  constructor(
    t: object,
    spec: Spec,
    port: HeldPort,
    capabilities: KeyHandle['capabilities'],
    {issuedFor, holder, gated, inner}: Construction,
  ) {
    if (t !== token) throw new TypeError('Invalid handle construction');
    this.algorithm = heldSelection(spec);
    this.capabilities = Object.freeze([...capabilities]);
    this.issuedFor = issuedFor;
    this.operationFamily = familyOf(spec);
    this.#spec = spec;
    this.#port = port;
    this.#holder = holder;
    this.#gated = gated;
    this.#inner = inner;
    handles.add(this);
    Object.freeze(this);
  }
  /** A custodian that states no assignment signs the confirmation challenge as ordinary raw input. */
  #confirmation(): 'confirm' | 'raw' {
    return this.#holder || this.#port?.binding || this.#port?.signingAssignment ? 'confirm' : 'raw';
  }
  /** Why no further step may start, if the handle was released or its deadline passed. */
  #ended(c: Context): 'key_not_found' | 'deadline_exceeded' | undefined {
    return !this.#port ? 'key_not_found' : remainingMs(c) <= 0 ? 'deadline_exceeded' : undefined;
  }
  async #invoke<T>(
    context: Context | undefined,
    work: (port: HeldPort, c: Context) => Promise<Result<unknown>>,
    valid: (v: unknown) => v is T,
    malformed: Reason<'custody'>,
  ): Promise<Result<T>> {
    if (!this.#port) return err(custodyError('key_not_found'));
    const c =
      context === undefined
        ? withDeadline()
        : isContext(context)
          ? ok(context)
          : err(custodyError('invalid_options'));
    if (!c.ok) return c;
    const port = this.#port;
    return run<T>(c.value, async () => {
      const result = await work(port, c.value);
      const ended = this.#ended(c.value);
      if (ended) {
        if (result.ok && result.value instanceof Uint8Array)
          result.value.fill(0);
        if (result.ok && isUnwrappedKey(result.value))
          await result.value.release();
        return err(custodyError(ended));
      }
      const checked = answer(result);
      if (!checked.ok) return checked;
      const value: unknown = checked.value;
      if (!valid(value)) return err(custodyError(malformed));
      return ok((value instanceof Uint8Array ? new Uint8Array(value) : value) as T);
    });
  }
  /** Read the retained assignment and compare it with this handle. */
  async #assignment(port: HeldPort, c: Context): Promise<Result<Held>> {
    const {binding, signingAssignment} = port;
    if (!binding && !signingAssignment)
      return this.issuedFor === null ? ok({publicKey: null, stated: false}) : err(custodyError('unsupported_operation'));
    const stated = answer(await (binding ? binding(c) : signingAssignment!(c)));
    if (!stated.ok) return stated;
    const members = binding ? ['algorithm', 'issuedFor', 'publicKey'] as const : ['algorithm', 'issuedFor'] as const;
    const r = snapshotData<'algorithm' | 'issuedFor' | 'publicKey'>(stated.value, members);
    if (!r.ok || Object.keys(r.value).length !== members.length) return err(custodyError('custodian_failure'));
    const spec = resolveCustodyAlgorithm(r.value.algorithm, isEd25519Selector(this.algorithm)), purpose = r.value.issuedFor;
    const publicKey = binding ? r.value.publicKey : null;
    if (!spec.ok || !validPurpose(purpose) || publicKey !== null && !isPublicKey(publicKey)) return err(custodyError('custodian_failure'));
    if (spec.value.id !== this.#spec.id || purpose !== this.issuedFor) return err(custodyError('key_mismatch'));
    return ok({publicKey, stated: true});
  }
  /**
   * Read the public key from the same answer that states its assignment, or null when that answer
   * has none. A gate or a wrapper passes the question to the handle behind it, because its own
   * answers hide whether the innermost custodian states its key. No approval is asked or spent.
   */
  async #statedKey(port: HeldPort, c: Context, capability: 'sign' | 'verify', request: CustodyRequest): Promise<Result<PublicKey | null>> {
    if (this.#inner) {
      const inner = this.#inner as ManagedHandle;
      if (inner.#spec.id !== this.#spec.id) return err(custodyError('key_mismatch'));
      const refused = inner.#refusedUse(capability, request);
      if (refused) return err(custodyError(refused));
      return inner.#invoke(c, (p, d) => inner.#statedKey(p, d, capability, request),
        (v): v is PublicKey | null => v === null || isPublicKey(v), 'custodian_failure');
    }
    if (!port.binding && port.signingAssignment) return err(custodyError('unsupported_operation'));
    const held = await this.#assignment(port, c);
    if (!held.ok) return held;
    if (held.value.stated) return ok(held.value.publicKey);
    const before = this.#ended(c);
    if (before) return err(custodyError(before));
    let key: unknown;
    try {
      const read = answer(await port.publicKey(c));
      key = read.ok ? read.value : undefined;
    } catch {/* A key that cannot be read is unknown. */}
    const after = this.#ended(c);
    if (after) return err(custodyError(after));
    return isPublicKey(key) ? ok(key) : err(custodyError('key_fingerprint_unknown'));
  }
  /** Read the stated key and refuse it if the set does. */
  async #screenedKey(port: HeldPort, c: Context, capability: 'sign' | 'verify', request: CustodyRequest, deny: DenySet): Promise<Result<PublicKey>> {
    const stated = await this.#statedKey(port, c, capability, request);
    if (!stated.ok) return stated;
    const denial = await screened(deny, stated.value);
    return denial || !stated.value ? err(custodyError(denial ?? 'key_fingerprint_unknown')) : ok(stated.value);
  }
  /** Check a caller's custodian before it uses the key. Built-in custodians check their own state in that call. */
  async #refusal(port: HeldPort, c: Context, request: CustodyRequest, bytes?: Uint8Array, deny: DenySet | null = null): Promise<Result<true>> {
    if (this.#holder && !deny) return ok(true);
    if (!this.#holder && bytes && !await digestMatches(bytes, request)) return err(custodyError('digest_mismatch'));
    const before = this.#ended(c);
    if (before) return err(custodyError(before));
    const held = deny ? await this.#screenedKey(port, c, 'sign', request, deny) : await this.#assignment(port, c);
    if (!held.ok) return held;
    const after = this.#ended(c);
    return after ? err(custodyError(after)) : ok(true);
  }
  /** The requested purpose, then the protocol, then the capability. */
  #refusedUse(capability: 'sign' | 'verify', use: CustodyRequest): Reason<'custody'> | undefined {
    if (use.issuedFor !== this.issuedFor) return 'issued_for_mismatch';
    if (this.issuedFor !== null && use.operation !== this.operationFamily) return 'unsupported_operation';
    return this.capabilities.includes(capability) ? undefined : 'unsupported_operation';
  }
  #matches(algorithm: unknown): boolean {
    const resolved = resolveCustodyAlgorithm(algorithm, isEd25519Selector(this.algorithm));
    return resolved.ok && resolved.value.id === this.#spec.id;
  }
  async sign(
    algorithm: unknown,
    data: unknown,
    context: Context,
    options: unknown = {},
  ): Promise<Result<Uint8Array<ArrayBuffer>>> {
    return ManagedHandle.#signObserved(this, algorithm, data, context, options, null);
  }
  /** Every key signature of a caller or of the library, under one telemetry event. */
  static async #signObserved(
    handle: ManagedHandle,
    algorithm: unknown,
    data: unknown,
    context: Context,
    options: unknown,
    deny: DenySet | null,
  ): Promise<Result<Uint8Array<ArrayBuffer>>> {
    // Options precede every handle touch, so a hostile receiver with bad
    // options still reports invalid_options; the span covers the whole call.
    const early = readUse(options, ['maxBytes', 'issuedFor', 'operation', 'declaredDigest']);
    const start = monotonicMs();
    if (!early.ok) {
      emit("custodySign", monotonicMs() - start, "error", early.error);
      return early;
    }
    return span("custodySign", () => {
      try {
        return handle == null ? Promise.resolve(err(custodyError('invalid_data'))) : handle.#signSpanned(algorithm, data, context, early.value, deny);
      } catch {
        // An unbranded receiver cannot reach the private path; the failure
        // stays a bounded custody error, never an escaping TypeError.
        return Promise.resolve(err(custodyError('invalid_data')));
      }
    }, r => r.ok ? "ok" : "error", r => r.ok ? undefined : r.error);
  }
  async #signSpanned(
    algorithm: unknown,
    data: unknown,
    context: Context,
    use: Use,
    deny: DenySet | null,
  ): Promise<Result<Uint8Array<ArrayBuffer>>> {
    try {
      if (!this.#port) return err(custodyError('key_not_found'));
      if (!isContext(context)) return err(custodyError('invalid_options'));
      if (!this.#matches(algorithm)) return err(custodyError('key_mismatch'));
      const refused = this.#refusedUse('sign', use);
      if (refused) return err(custodyError(refused));
      const bytes = dataBytes(data, use.maxBytes);
      if (!bytes.ok) return err(custodyError('invalid_data'));
      return this.#signBytes(bytes.value, context, custodianRequest(use), deny);
    } catch {
      return err(custodyError('invalid_data'));
    }
  }
  /** Sign owned bytes, then clear them. */
  #signBytes(bytes: Uint8Array<ArrayBuffer>, context: Context, request: CustodyRequest, deny: DenySet | null = null): Promise<Result<Uint8Array<ArrayBuffer>>> {
    return this.#invoke(context, async (p, c) => {
      try {
        const permitted = await this.#refusal(p, c, request, bytes, deny);
        return permitted.ok ? await p.sign(this.algorithm, bytes, c, request) : permitted;
      } finally {
        bytes.fill(0);
      }
    }, validSignature, 'invalid_signing_output');
  }
  /** Check a verification call and copy its inputs. */
  #verification(algorithm: unknown, signature: unknown, data: unknown, context: Context, use: Use): Result<Readonly<{signature: Uint8Array<ArrayBuffer>; data: Uint8Array<ArrayBuffer>}>> {
    if (!this.#port) return err(custodyError('key_not_found'));
    if (!isContext(context)) return err(custodyError('invalid_options'));
    if (!this.#matches(algorithm)) return err(custodyError('key_mismatch'));
    const refused = this.#refusedUse('verify', use);
    if (refused) return err(custodyError(refused));
    const bytes = dataBytes(data, use.maxBytes);
    if (!bytes.ok) return err(custodyError('invalid_data'));
    if (!(signature instanceof Uint8Array))
      return err(custodyError('invalid_signature'));
    if (!boundedBinary(signature, CUSTODY_SIGNATURE_MAX_BYTES))
      return err(custodyError('limit'));
    return ok({signature: new Uint8Array(signature), data: bytes.value});
  }
  /** Ask the custodian for its verdict. Wrong is `invalid_signature`. */
  async #verdict(port: HeldPort, signature: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>, c: Context, request: CustodyRequest): Promise<Result<true>> {
    const verdict = answer(await port.verify(this.algorithm, signature, data, c, request));
    if (!verdict.ok) return verdict;
    return verdict.value === true ? ok(true) : err(custodyError(verdict.value === false ? 'invalid_signature' : 'custodian_failure'));
  }
  async verify(
    algorithm: unknown,
    signature: unknown,
    data: unknown,
    context: Context,
    options: unknown = {},
  ): Promise<Result<true>> {
    const use = readUse(options, ['maxBytes', 'issuedFor', 'operation', 'deny']);
    if (!use.ok) return use;
    try {
      const {deny} = use.value;
      if (deny) {
        const held = await this.#verifyExact(algorithm, signature, data, context, use.value, {deny, capture: false});
        return held.ok ? ok(true) : held;
      }
      const input = this.#verification(algorithm, signature, data, context, use.value);
      if (!input.ok) return input;
      const owned = input.value, request = custodianRequest(use.value);
      return this.#invoke(
        context,
        async (p, c) => {
          try {
            const permitted = await this.#refusal(p, c, request);
            return permitted.ok ? await this.#verdict(p, owned.signature, owned.data, c, request) : permitted;
          } finally {
            owned.signature.fill(0);
            owned.data.fill(0);
          }
        },
        (v): v is true => v === true,
        'custodian_failure',
      );
    } catch {
      return err(custodyError('invalid_signature'));
    }
  }
  /**
   * Read the key that must verify the signature. A custodian that states its assignment must
   * give the key in the same answer. Any other one is asked once.
   */
  async #exactKey(p: Custodian, c: Context, request: CustodyRequest, {deny, capture}: ExactUse): Promise<Result<PublicKey>> {
    if (deny) return this.#screenedKey(p, c, 'verify', request, deny);
    if (capture) {
      const stated = await this.#statedKey(p, c, 'verify', request);
      if (!stated.ok) return stated;
      return stated.value ? ok(stated.value) : err(custodyError('unsupported_operation'));
    }
    // A built-in custodian never changes its key, and checks its assignment when it verifies.
    const held = this.#holder ? ok<Held>({publicKey: null, stated: false}) : await this.#assignment(p, c);
    if (!held.ok) return held;
    const ended = this.#ended(c);
    if (ended) return err(custodyError(ended));
    let key: unknown = held.value.publicKey;
    if (!held.value.stated) {
      const read = answer(await p.publicKey(c));
      if (!read.ok) return read;
      key = read.value;
    }
    if (key === null) return err(custodyError('unsupported_operation'));
    return isPublicKey(key) ? ok(key) : err(custodyError('custodian_failure'));
  }
  /** Ask the custodian to approve the signature, prove it with the exact public key, and return that key. */
  async #verifyExact(algorithm: unknown, signature: unknown, data: unknown, context: Context, use: Use, exact: ExactUse): Promise<Result<PublicKey>> {
    const input = this.#verification(algorithm, signature, data, context, use);
    if (!input.ok) return input;
    const owned = input.value, request = custodianRequest(use);
    return this.#invoke(context, async (p, c) => {
      try {
        const held = await this.#exactKey(p, c, request, exact);
        if (!held.ok) return held;
        const key = held.value;
        let ended = this.#ended(c);
        if (ended) return err(custodyError(ended));
        // The custodian gets its own copies: it cannot change what the public key checks.
        const approved = await this.#verdict(p, new Uint8Array(owned.signature), new Uint8Array(owned.data), c, request);
        if (!approved.ok) return approved;
        ended = this.#ended(c);
        if (ended) return err(custodyError(ended));
        const proof = await verifyPublicKey(key, this.algorithm, owned.signature, owned.data, CRYPTO_MAX_BYTES_CEILING);
        return proof.ok ? ok(key) : proof;
      } finally {
        owned.signature.fill(0);
        owned.data.fill(0);
      }
    }, isPublicKey, 'custodian_failure');
  }
  async confirm(expected: unknown, context: Context, options: unknown = {}): Promise<Result<true>> {
    const use = readUse(options, ['issuedFor']);
    if (!use.ok) return use;
    if (!this.#port) return err(custodyError('key_not_found'));
    if (!isContext(context)) return err(custodyError('invalid_options'));
    if (use.value.issuedFor !== this.issuedFor) return err(custodyError('issued_for_mismatch'));
    if (this.#gated || !this.capabilities.includes('sign')) return err(custodyError('unsupported_operation'));
    if (!isPublicKey(expected)) return err(custodyError('invalid_key'));
    if (this.#spec.family === 'hmac') return err(custodyError('no_public_key'));
    return this.#invoke(context, async (p, c) => {
      const read = answer(await p.publicKey(c));
      if (!read.ok) return read;
      const held: unknown = read.value;
      if (!isPublicKey(held)) return err(custodyError('custodian_failure'));
      const wanted = await expected.thumbprint(), actual = await held.thumbprint();
      if (!wanted.ok || !actual.ok) return err(custodyError('invalid_key'));
      if (wanted.value !== actual.value) return err(custodyError('key_mismatch'));
      const request = custodianRequest({...use.value, operation: this.#confirmation()});
      const challenge = confirmationChallenge();
      const permitted = await this.#refusal(p, c, request);
      if (!permitted.ok) return permitted;
      const before = this.#ended(c);
      if (before) return err(custodyError(before));
      const signed = answer(await p.sign(this.algorithm, new Uint8Array(challenge), c, request));
      if (!signed.ok) return signed;
      const signature: unknown = signed.value;
      if (!validSignature(signature)) return err(custodyError('invalid_signing_output'));
      const after = this.#ended(c);
      if (after) return err(custodyError(after));
      // A signing-only JWK cannot verify in ordinary use. This proof uses its components alone.
      const proof = await unrestricted(held);
      return proof.ok ? verifyPublicKey(proof.value, this.algorithm, signature, challenge) : proof;
    }, (v): v is true => v === true, 'custodian_failure');
  }
  async binding(context?: Context): Promise<Result<HeldBinding>> {
    return this.#invoke(context, async (p, c) => {
      if (!p.binding) return err(custodyError('unsupported_operation'));
      const held = await this.#assignment(p, c);
      if (!held.ok) return held;
      const thumbprint = held.value.publicKey ? await held.value.publicKey.thumbprint() : ok(null);
      if (!thumbprint.ok) return thumbprint;
      return ok(Object.freeze({
        algorithm: this.algorithm, operationFamily: this.operationFamily, issuedFor: this.issuedFor, thumbprint: thumbprint.value,
      }));
    }, (v): v is HeldBinding => v !== undefined, 'custodian_failure');
  }
  async mac(label: unknown, fields: unknown, context: Context, options: unknown = {}): Promise<Result<Uint8Array<ArrayBuffer>>> {
    const use = readUse(options, ['issuedFor']);
    if (!use.ok) return use;
    if (!this.#port) return err(custodyError('key_not_found'));
    if (!isContext(context)) return err(custodyError('invalid_options'));
    const compute = this.#port.mac;
    if (!compute || !this.capabilities.includes('mac')) return err(custodyError('unsupported_operation'));
    const name = macLabel(label);
    if (!name) return err(custodyError('invalid_options'));
    let owned: Uint8Array<ArrayBuffer>[] | undefined;
    try {owned = copyFields(fields, MAC_MAX_BYTES);} catch {/* An unreadable list is refused below. */}
    if (!owned) return err(custodyError('invalid_data'));
    if (use.value.issuedFor !== this.issuedFor) return err(custodyError('issued_for_mismatch'));
    const copies = Object.freeze(owned), request = custodianRequest(use.value, MAC_MAX_BYTES);
    return this.#invoke(context, async (p, c) => {
      try {
        const permitted = await this.#refusal(p, c, request);
        return permitted.ok ? await compute(decodeUtf8(name), copies, c, request) : permitted;
      } finally {
        for (const field of copies) field.fill(0);
      }
    }, (v): v is Uint8Array<ArrayBuffer> => boundedBinary(v, TAG_BYTES) && binaryByteLength(v) === TAG_BYTES, 'custodian_failure');
  }
  async publicKey(context?: Context): Promise<Result<PublicKey>> {
    return this.#invoke(
      context,
      (p, c) => p.publicKey(c),
      isPublicKey,
      'custodian_failure',
    );
  }
  async identity(context?: Context): Promise<Result<KeyIdentity>> {
    return this.#invoke(
      context,
      (p, c) => p.identity(c),
      // A salted tag answers only the operation that names its salt.
      (v): v is KeyIdentity => isKeyIdentity(v) && identitySalt(v) === undefined,
      'custodian_failure',
    );
  }
  async saltedIdentity(salt: unknown, context?: Context): Promise<Result<KeyIdentity>> {
    const owned = copySalt(salt);
    if (!owned || (context !== undefined && !isContext(context)))
      return err(custodyError('invalid_options'));
    if (!this.#port) return err(custodyError('key_not_found'));
    if (this.capabilities.includes('mac')) return err(custodyError('unsupported_operation'));
    const operation = this.#port.saltedIdentity;
    if (!operation) return KeyIdentity.unknown();
    return this.#invoke(
      context,
      (_p, c) => operation(new Uint8Array(owned), c),
      (v): v is KeyIdentity => isKeyIdentity(v) && v.kind === 'symmetric' && saltedBy(v, owned),
      'custodian_failure',
    );
  }
  async wrap(algorithm: unknown, contentKey: unknown, context: Context): Promise<Result<WrappedKey>> {
    const start = monotonicMs();
    const result = await ManagedHandle.#wrapHeld(this, algorithm, contentKey, context);
    emitWrap(monotonicMs() - start, result.ok);
    return result;
  }
  /** Wrap without a telemetry event. A JWE and an outer handle report the one wrap themselves. */
  static async #wrapHeld(handle: ManagedHandle, algorithm: unknown, contentKey: unknown, context: Context): Promise<Result<WrappedKey>> {
    try {
      const port = handle.#port;
      if (!port) return err(custodyError('key_not_found'));
      if (!isContext(context)) return err(custodyError('invalid_options'));
      if (!handle.#matches(algorithm)) return err(custodyError('key_mismatch'));
      const wrap = port.wrap;
      const selected = handle.algorithm;
      if (isEd25519Selector(selected) || !wrap || !handle.capabilities.includes('wrap')) return err(custodyError('unsupported_operation'));
      if (!boundedBinary(contentKey, 32) || ![16, 32].includes(binaryByteLength(contentKey))) return err(custodyError('invalid_data'));
      const copied = new Uint8Array(contentKey);
      return await handle.#invoke(context, async (_p, c) => {
        try {
          const given = answer(await wrap(selected, copied, c));
          return given.ok ? ok(wrappedKey(given.value)) : given;
        } finally {
          copied.fill(0);
        }
      }, (v): v is WrappedKey => v !== undefined, 'custodian_failure');
    } catch {
      return err(custodyError('invalid_data'));
    }
  }
  async unwrap(
    algorithm: unknown,
    wrappedKey: unknown,
    context: Context,
    options: unknown = {},
  ): Promise<Result<UnwrappedKey>> {
    const start = monotonicMs();
    const result = await ManagedHandle.#unwrapHeld(this, algorithm, wrappedKey, context, options);
    emitUnwrap(monotonicMs() - start);
    return result;
  }
  /** Unwrap without a telemetry event. A JWE and an outer handle report the one unwrap themselves. */
  static async #unwrapHeld(
    handle: ManagedHandle,
    algorithm: unknown,
    wrappedKey: unknown,
    context: Context,
    options: unknown,
  ): Promise<Result<UnwrappedKey>> {
    const opts = snapshotOptions(options, ['length', 'params']);
    if (!opts.ok) return err(custodyError('invalid_options'));
    const length: unknown = Object.hasOwn(opts.value, 'length') ? opts.value.length : 256;
    if (length !== 128 && length !== 256) return err(custodyError('invalid_options'));
    try {
      if (!handle.#port) return err(custodyError('key_not_found'));
      if (!isContext(context)) return err(custodyError('invalid_options'));
      if (!handle.#matches(algorithm)) return err(custodyError('key_mismatch'));
      const selected = handle.algorithm;
      if (isEd25519Selector(selected) || !handle.capabilities.includes('unwrap')) return err(custodyError('unsupported_operation'));
      if (!boundedBinary(wrappedKey, SIGNATURE_MAX_BYTES)) return err(custodyError('invalid_data'));
      const params = unwrapParams(handle.#spec, opts.value.params, length);
      if (params === undefined) return err(custodyError('invalid_data'));
      const request: UnwrapRequest = Object.freeze(params ? {length, params} : {length});
      const copied = new Uint8Array(wrappedKey);
      let produced: UnwrappedKey | undefined;
      const result = await handle.#invoke(
        context,
        async (p, c) => {
          try {
            const given = answer(await p.unwrap(selected, copied, c, request));
            if (!given.ok) return given;
            const raw = given.value;
            if (isUnwrappedKey(raw)) produced = raw;
            if (!(raw instanceof Uint8Array)) return given;
            const ended = handle.#ended(c);
            if (ended) return err(custodyError(ended));
            const confined = await confineBytes(raw, length);
            if (confined.ok) produced = confined.value;
            return confined;
          } finally {
            copied.fill(0);
          }
        },
        isUnwrappedKey,
        'custodian_failure',
      );
      // The deadline can also pass after the custodian's answer was accepted.
      if (!result.ok) await produced?.release();
      return result;
    } catch {
      return err(custodyError('invalid_data'));
    }
  }
  /** Unwrap one batch in a single custody call. The caller reports it. No key passes after the custodian's answer. */
  static async #unwrapManyHeld(
    handle: ManagedHandle, algorithm: unknown, items: readonly UnwrapItem[], context: Context, deliver: Delivery,
  ): Promise<Result<true>> {
    if (!handle.#port) return err(custodyError('key_not_found'));
    if (!handle.#matches(algorithm)) return err(custodyError('key_mismatch'));
    const selected = handle.algorithm;
    if (isEd25519Selector(selected) || !handle.capabilities.includes('unwrap')) return err(custodyError('unsupported_operation'));
    let open = true;
    const pass: Delivery = (index, key) => {
      if (open && !handle.#ended(context)) deliver(index, key);
      else dropKey(key);
    };
    return handle.#invoke(context, async (p, c) => {
      try {
        return await (p.unwrapMany ? p.unwrapMany(selected, items, c, pass) : unwrapEach(p, selected, items, c, pass));
      } finally {
        open = false;
      }
    }, (v): v is true => v === true, 'custodian_failure');
  }
  /** Ask custody for an uncommitted key. One that arrives too late, or from a released root, is dropped once. */
  static async #deriveHeld(handle: ManagedHandle, request: DeriveRequest, context: Context): Promise<Result<DerivedCandidate>> {
    const derive = handle.#port?.derive;
    if (!handle.#port) return err(custodyError('key_not_found'));
    if (!derive || !handle.capabilities.includes('derive')) return err(custodyError('unsupported_operation'));
    let waiting = true, produced: DerivedCandidate | undefined;
    const result = await handle.#invoke(context, async (_p, c) => {
      const given = answer(await derive(request, c));
      if (!given.ok) return given;
      const candidate = readCandidate(given.value);
      if (candidate && !waiting) void dropCandidate(candidate);
      else produced = candidate;
      return ok(candidate);
    }, (v): v is DerivedCandidate => v !== undefined, 'custodian_failure');
    waiting = false;
    if (!result.ok && produced) void dropCandidate(produced);
    return result;
  }
  async release(): Promise<Result<true>> {
    const port = this.#port;
    this.#port = undefined;
    if (!port) return ok(true);
    try {
      const r = await port.release();
      return r.ok && r.value === true
        ? ok(true)
        : err(custodyError('custodian_failure'));
    } catch {
      return err(custodyError('custodian_failure'));
    }
  }
  toJSON(): Readonly<{
    kind: string;
    algorithm: HeldAlgorithm;
    capabilities: KeyHandle['capabilities'];
  }> {
    return Object.freeze({
      kind: 'KeyHandle',
      algorithm: this.algorithm,
      capabilities: this.capabilities,
    });
  }
  [Symbol.for('nodejs.util.inspect.custom')](): unknown {
    return this.toJSON();
  }
  [Symbol.for('Deno.customInspect')](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
/** The custodian behind an existing handle. Its own checks stay in force. */
function handleCustodian(inner: AnyKeyHandle): HeldPort {
  const query = async <T>(c: Context, view: (held: Held) => T): Promise<Result<T>> => {
    const held = await heldAssignment(inner, c);
    return held.ok ? ok(view(held.value)) : held;
  };
  const assignment = {algorithm: inner.algorithm, issuedFor: inner.issuedFor};
  return {
    // Only the library asks for a confirmation signature, so the public method has no such operation.
    sign: (algorithm, data, c, request) => request.operation === 'confirm'
      ? heldSign(inner, data, c, request) : inner.sign(algorithm, data, c, request),
    verify: (algorithm, signature, data, c, {maxBytes, issuedFor, operation}) =>
      inner.verify(algorithm, signature, data, c, {maxBytes, issuedFor, operation}),
    mac: (label, fields, c, {issuedFor}) => inner.mac(label, fields, c, {issuedFor}),
    publicKey: c => inner.publicKey(c),
    identity: c => inner.identity(c),
    saltedIdentity: (salt, c) => inner.saltedIdentity(salt, c),
    wrap: (algorithm, contentKey, c) => heldWrap(inner, algorithm, contentKey, c),
    unwrap: (algorithm, wrapped, c, options) => heldUnwrap(inner, algorithm, wrapped, c, options),
    unwrapMany: (algorithm, items, c, deliver) => heldUnwrapMany(inner, algorithm, items, c, deliver as Delivery),
    derive: (request, c) => heldDerive(inner, request, c),
    release: () => inner.release(),
    signingAssignment: c => query(c, () => assignment),
    ...(bindingOffered(inner) ? {binding: (c: Context) => query(c, ({publicKey}) => ({...assignment, publicKey}))} : {}),
  };
}
const COMMON_METHODS = ['publicKey', 'identity', 'release'] as const;
const SIGNING_METHODS = [...COMMON_METHODS, 'sign', 'verify'] as const;
const METHODS = [...SIGNING_METHODS, 'unwrap', 'wrap', 'unwrapMany', 'derive', 'saltedIdentity', 'mac', 'binding', 'signingAssignment'] as const;
/** Every capability that a handle of this algorithm can grant. */
function grantable(spec: Spec): KeyHandle['capabilities'] {
  if (spec.family === 'hkdf') return ['derive'];
  if (spec.unwrap) return spec.family === 'kw' ? ['wrap', 'unwrap'] : ['unwrap'];
  return spec.family === 'hmac' ? ['sign', 'verify', 'mac'] : ['sign', 'verify'];
}
function construct(
  spec: Spec,
  port: Custodian | KeyManagementCustodian | DerivationCustodian | Ed25519Custodian | HeldPort,
  capabilities: unknown,
  construction: Construction,
): Result<AnyKeyHandle> {
  const signing = signs(spec), allowed = grantable(spec);
  const input = capabilities ?? (signing ? ['sign', 'verify'] : allowed);
  if (!Array.isArray(input)) return err(custodyError('invalid_handle'));
  const length = input.length;
  if (!Number.isInteger(length) || length < 1 || length > allowed.length)
    return err(custodyError('invalid_handle'));
  const selected: KeyCapability[] = [];
  for (let i = 0; i < length; i++) {
    const capability: unknown = Object.hasOwn(input, i) ? input[i] : undefined;
    const known = allowed.find(name => name === capability);
    if (!known || selected.includes(known)) return err(custodyError('invalid_handle'));
    selected.push(known);
  }
  // A capability that is not granted is refused before its method is used, so a key that never signs needs no other method.
  const captured = Object.create(null) as HeldPort, methods: Partial<HeldPort> = port as Partial<HeldPort>;
  const required: readonly string[] = !signing ? [...COMMON_METHODS, ...selected]
    : isEd25519Selector(heldSelection(spec)) ? SIGNING_METHODS : [...SIGNING_METHODS, 'unwrap'];
  for (const name of METHODS) {
    const method: unknown = methods[name];
    if (method === undefined && !required.includes(name)) continue;
    if (typeof method !== 'function') return err(custodyError('invalid_handle'));
    Object.defineProperty(captured, name, {value: method.bind(port)});
  }
  // A MAC-only key grants nothing else, so a tag can never pass as a signature.
  if (selected.includes('mac') && (selected.length !== 1 || !captured.mac)) return err(custodyError('invalid_handle'));
  if (construction.issuedFor !== null && (!signing || !captured.binding && !captured.signingAssignment))
    return err(custodyError('invalid_handle'));
  // The handle reports the same selector directly and through its binding query.
  return ok(new ManagedHandle(token, spec, Object.freeze(captured), selected, construction) as AnyKeyHandle);
}
/**
 * Wrap trusted custodian code under deadline, result validation, and fault containment.
 *
 * @param algorithm - The key's exact algorithm.
 * @param port - The custodian.
 * @param capabilities - The operations to grant. Omitted, a signing key grants `sign` and `verify`, an
 *   A128KW or A256KW key `wrap` and `unwrap`, any other JWE key `unwrap`, and a root key `derive`. An HMAC
 *   custodian with a `mac` method can grant exactly `['mac']`.
 * @param options - `{issuedFor}` assigns the key's purpose. It needs a custodian with `binding` or `signingAssignment`.
 */
export function createKeyHandle(
  algorithm: unknown,
  port: Custodian,
  capabilities?: KeyHandle['capabilities'],
  options?: unknown,
): Result<KeyHandle>;
/** Wrap the custodian of a JWE key. It needs only the methods that its capabilities use. */
export function createKeyHandle(
  algorithm: UnwrapAlgorithm,
  port: KeyManagementCustodian,
  capabilities?: KeyHandle['capabilities'],
  options?: unknown,
): Result<KeyHandle>;
/** Wrap the custodian of a root key. It derives keys and has no other operation. */
export function createKeyHandle(
  algorithm: DerivationAlgorithm,
  port: DerivationCustodian,
  capabilities?: KeyHandle['capabilities'],
  options?: unknown,
): Result<KeyHandle>;
/** Put a new handle, which can grant fewer operations, in front of an existing handle. */
export function createKeyHandle(
  algorithm: unknown,
  port: KeyHandle,
  capabilities?: KeyHandle['capabilities'],
  options?: unknown,
): Result<KeyHandle>;
export function createKeyHandle(
  algorithm: unknown,
  port: Custodian | KeyManagementCustodian | DerivationCustodian | KeyHandle,
  capabilities?: KeyHandle['capabilities'],
  options: unknown = {},
): Result<KeyHandle> {
  return legacyHandle(wrapHandle(algorithm, port, capabilities, options, false));
}
/** Wrap a custodian or existing handle bound to the RFC 9864 JWS selector. */
export function createEd25519KeyHandle(
  port: Ed25519Custodian | Ed25519KeyHandle,
  capabilities?: KeyHandle['capabilities'],
  options: unknown = {},
): Result<Ed25519KeyHandle> {
  return ed25519Handle(wrapHandle(ED25519_SELECTOR, port, capabilities, options, true));
}
function wrapHandle(
  algorithm: unknown,
  port: Custodian | KeyManagementCustodian | DerivationCustodian | Ed25519Custodian | AnyKeyHandle,
  capabilities: unknown,
  options: unknown,
  ed25519: boolean,
): Result<AnyKeyHandle> {
  try {
    const attrs = snapshotOptions(options, ['issuedFor']);
    const issuedFor: unknown = attrs.ok && Object.hasOwn(attrs.value, 'issuedFor') ? attrs.value.issuedFor : null;
    if (!attrs.ok || !validPurpose(issuedFor)) return err(custodyError('invalid_handle'));
    const spec = resolveCustodyAlgorithm(algorithm, ed25519);
    if (!spec.ok) return err(custodyError('unsupported_algorithm'));
    if (!isAnyKeyHandle(port)) return construct(spec.value, port, capabilities, {issuedFor, holder: false, gated: false});
    if (ed25519 !== isEd25519KeyHandle(port)) return err(custodyError('invalid_handle'));
    return construct(spec.value, handleCustodian(port), capabilities, {issuedFor, holder: false, gated: false, inner: port});
  } catch {
    return err(custodyError('invalid_handle'));
  }
}
export function legacyHandle(result: Result<AnyKeyHandle>): Result<KeyHandle> {
  return !result.ok ? result : isKeyHandle(result.value) ? ok(result.value) : err(custodyError('invalid_handle'));
}
export function ed25519Handle(result: Result<AnyKeyHandle>): Result<Ed25519KeyHandle> {
  return !result.ok ? result : isEd25519KeyHandle(result.value) ? ok(result.value) : err(custodyError('invalid_handle'));
}
/**
 * Wrap a built-in custodian, which checks each request against its own state in the call that uses the key.
 * `gatedKey` is the handle behind a signing approval.
 */
export function createHolderHandle(
  spec: Spec, port: Custodian, capabilities: KeyHandle['capabilities'], issuedFor: string | null, gated = false, gatedKey?: KeyHandle,
): Result<KeyHandle> {
  return legacyHandle(construct(spec, port, capabilities, {issuedFor, holder: true, gated, inner: gatedKey}));
}
export function createLocalHolder(
  spec: Spec, port: HeldPort, capabilities: KeyHandle['capabilities'], issuedFor: string | null, gated: boolean,
): Result<AnyKeyHandle> {
  return construct(spec, port, capabilities, {issuedFor, holder: true, gated});
}

Object.freeze(ManagedHandle.prototype);
Object.freeze(ManagedHandle);
const managedVerify = Function.prototype.call.bind(ManagedHandle.prototype.verify);
export function verifyHandle(
  key: AnyKeyHandle,
  algorithm: unknown,
  signature: unknown,
  data: unknown,
  context: Context,
  options: unknown = {},
): Promise<Result<true>> {
  return managedVerify(key, algorithm, signature, data, context, options);
}
/** Sign under a deny set. The key is refused before the custodian signs or an approval is spent. */
export const signScreened = (...args: Parameters<typeof heldScreenedSign>): Promise<Result<Uint8Array<ArrayBuffer>>> => heldScreenedSign(...args);
/** Wrap a content key without a telemetry event. The caller reports the wrap. */
export const wrapHeld = (...args: Parameters<typeof heldWrap>): Promise<Result<WrappedKey>> => heldWrap(...args);
/** Unwrap a content key without a telemetry event. The caller reports the unwrap. */
export const unwrapHeld = (...args: Parameters<typeof heldUnwrap>): Promise<Result<UnwrappedKey>> => heldUnwrap(...args);
/**
 * Unwrap one batch in a single custody call, without a telemetry event. `accept` gets each confined key of the
 * right width once, and the group ends when the custodian answers and every accepted key is ready.
 */
export async function unwrapGroup(
  handle: KeyHandle, algorithm: unknown, items: readonly UnwrapItem[], context: Context, accept: (index: number, key: UnwrappedKey) => void,
): Promise<void> {
  const settled = new Set<number>(), imports: Promise<void>[] = [];
  const confine = async (index: number, bytes: Uint8Array, length: 128 | 256): Promise<void> => {
    try {
      const confined = await confineBytes(bytes, length);
      if (confined.ok) accept(index, confined.value);
    } catch {/* The item fails as a wrong key. */}
  };
  await heldUnwrapMany(handle, algorithm, items, context, (index, key) => {
    const item = typeof index === 'number' && !settled.has(index) ? items[index] : undefined;
    if (typeof index !== 'number' || !item) return dropKey(key);
    settled.add(index);
    const {length} = item.request;
    if (key instanceof Uint8Array) imports.push(confine(index, key, length));
    else if (!isUnwrappedKey(key) || claimed.has(key) || key.length !== length) dropKey(key);
    else {
      claimed.add(key);
      accept(index, key);
    }
  });
  await Promise.all(imports);
}
/** Ask a root key's custody for an uncommitted key. */
export const deriveHeld = (...args: Parameters<typeof heldDerive>): Promise<Result<DerivedCandidate>> => heldDerive(...args);
/** Make the handle of a derived key. It checks the custodian's methods as `createKeyHandle` does. */
export function derivedHandle({custodian}: DerivedCandidate, {algorithm, capabilities}: DeriveRequest): Result<KeyHandle> {
  try {
    const spec = resolveCustodyAlgorithm(algorithm);
    if (!spec.ok) return err(custodyError('unsupported_algorithm'));
    return legacyHandle(construct(spec.value, custodian, capabilities, {issuedFor: null, holder: false, gated: false}));
  } catch {
    return err(custodyError('invalid_handle'));
  }
}
/**
 * Verify in custody and with the key's exact public half, and return that public key. `deny` screens
 * it first. `capture` asks the innermost custodian for the key, as a deny set does.
 */
export const verifyExactKey = (...args: Parameters<typeof heldVerify>): Promise<Result<PublicKey>> => heldVerify(...args);
/** The inner key of a signing approval: its assignment check and its signature without a second telemetry event. */
export const innerKey = Object.freeze({
  assignment: (handle: KeyHandle, context: Context): Promise<Result<Held>> => heldAssignment(handle, context),
  sign: (...args: Parameters<typeof heldSign>): Promise<Result<Uint8Array<ArrayBuffer>>> => heldSign(...args),
  offersBinding: (handle: KeyHandle): boolean => bindingOffered(handle),
});
