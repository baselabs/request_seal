import {snapshotData, snapshotList, snapshotOptions, viewed} from '../brand.ts';
import {CLOCK_MAX_SECONDS, SIGNATURE_BASE_MAX_BYTES} from '../constants.ts';
import {isContext, remainingMs, run, withDeadline, type Context} from '../context.ts';
import {algorithms, resolveAlgorithm, selection, type HttpAlgorithm} from '../crypto/algorithm.ts';
import {boundedBinary, dataBytes} from '../crypto/primitive.ts';
import type {Reason} from '../errors/parity.ts';
import {custodyError, isRequestSealError} from '../errors/types.ts';
import {Fingerprint} from '../fingerprint.ts';
import {createHolderHandle, innerKey, isKeyHandle, type Custodian, type KeyHandle} from '../key_handle.ts';
import {fieldSchemas as checkedSchemas} from '../policy.ts';
import type {PublicKey} from '../public_key.ts';
import {boundedReplayBytes, createClaim, validSeconds} from '../replay/claim.ts';
import {prefixed, sameBytes, wireIdentifiers} from '../replay/frame.ts';
import {claim as claimOnce, createReplayStore} from '../replay/store.ts';
import type {ReplayStore} from '../replay-port.ts';
import {err, ok, type Result} from '../result.ts';
import {encodeUtf8} from '../runtime.ts';
import {components as signatureComponents, parseSignatureBase, type SignatureBaseParts} from '../signature-base/index.ts';
import {boundedText, inner, parameters} from '../signature-fields.ts';
import type {StoreResult} from '../store-port.ts';
import {digestMatches, Lifetime, refusedUse, sha256} from './support.ts';

/** The covered component identifiers and their exact values, in order. */
export type GateLines = SignatureBaseParts['components'];
/** What a signing request asks to approve. Its JSON and inspection show only the algorithm and the times. */
export type GateRequest = Readonly<{
  /** The algorithm of the signing key. */
  algorithm: HttpAlgorithm;
  /** SHA-256 of the exact signature base. */
  baseSha256: Uint8Array<ArrayBuffer>;
  /** The commitment to the covered components, as `Gate.commitment` computes it. */
  commitment: Uint8Array<ArrayBuffer>;
  /** The covered identifiers and values. */
  lines: GateLines;
  /** The signature's creation time in Unix seconds. */
  created: number;
  /** The signature's exclusive expiry in Unix seconds. */
  expires: number;
  /** The signature's nonce. */
  nonce: string;
  /** The signature's key ID, or null when it has none. */
  keyid: string | null;
  /** The signature's tag. */
  tag: string;
}>;
/** One approval. The gate accepts it only for the exact commitment, and at most once. */
export type GateAdmission = Readonly<{
  /** The decision's identifier: 1 to 256 bytes, or text of that size in UTF-8. */
  decision: string | Uint8Array;
  /** The approved 32-byte commitment. */
  commitment: Uint8Array;
  /** The approval's exclusive expiry in Unix seconds. */
  notAfter: number;
  /** The approved nonce. Null or omitted accepts any nonce. */
  nonce?: string | null;
}>;
/** The port's answer: one approval, `deny`, or `unavailable` when no decision could be made. */
export type GateAnswer = StoreResult<GateAdmission, 'deny' | 'unavailable'>;
/** An admission that was spent for one exact signature base. Its JSON and inspection show only the expiry. */
export type GateAdmitted = Readonly<{
  /** The decision's identifier, as the port gave it. */
  decision: string | Uint8Array;
  /** SHA-256 of the one signature base that may now be signed. */
  baseSha256: Uint8Array<ArrayBuffer>;
  /** The signature's exclusive expiry. Do not sign at or after it. */
  notAfter: number;
}>;
/** What the recorder gets before the signature is returned. Its JSON and inspection are empty. */
export type GateSigned = Readonly<{
  /** The decision's identifier, as the port gave it. */
  decision: string | Uint8Array;
  /** SHA-256 of the signed base. */
  baseSha256: Uint8Array<ArrayBuffer>;
  /** SHA-256 of the signature. */
  signatureSha256: Uint8Array<ArrayBuffer>;
}>;
/** The rules and callbacks of a signing approval. */
export type GateConfig = Readonly<{
  /** Decide one request. It runs at most once for each signature. */
  port: (request: GateRequest, context: Context) => GateAnswer | Promise<GateAnswer>;
  /**
   * Who spends the decision. A replay store and a namespace of 1 to 256 bytes let the gate spend it.
   * With `port_owned` the port must spend it atomically before it answers.
   */
  once: 'port_owned' | Readonly<{store: ReplayStore; namespace: Uint8Array}>;
  /** 1 to 256 serialized component identifiers that every base must cover, such as `"@method"` with its quotes. */
  requiredComponents: readonly string[];
  /** The longest accepted time from `created` to `expires`, 1 to 86,400 seconds. */
  maxLifetime: number;
  /** Read trusted Unix seconds. */
  clock: (context: Context) => number | Promise<number>;
  /** The accepted distance between `created` and the clock, 0 to 300 seconds. */
  skew: number;
  /** The exact `tag` parameter of every base: 1 to 1,024 printable ASCII characters. */
  tag: string;
  /** The exact `keyid` parameter of every base. Omitted, any key ID or none is accepted. */
  keyid?: string;
  /** The algorithm the gate is for. `Gate.check` requires it. */
  algorithm?: HttpAlgorithm;
  /** Record a signature before it is returned. Anything but `{ok: true, value: true}` withholds it. */
  record?: (signed: GateSigned, context: Context) => Result<true> | Promise<Result<true>>;
}>;
/** The checked, owned copy of a configuration. */
export type GateRules = Readonly<{
  port: GateConfig['port'];
  once: 'port_owned' | Readonly<{store: ReplayStore; namespace: Uint8Array}>;
  requiredComponents: readonly string[];
  maxLifetime: number;
  clock: GateConfig['clock'];
  skew: number;
  tag: string;
  keyid: string | undefined;
  algorithm: HttpAlgorithm;
  record: GateConfig['record'] | undefined;
}>;

const MAX_TEXT = 1024;
const MAX_LIFETIME = 86_400;
const MAX_SKEW = 300;
const MAX_COMPONENTS = 256;
const MAX_DECISION_BYTES = 256;
const DIGEST_BYTES = 32;
const CONFIG_KEYS = ['port', 'once', 'requiredComponents', 'maxLifetime', 'clock', 'skew', 'tag', 'algorithm', 'keyid', 'record'] as const;

function fail(reason: Reason<'custody'>): never {throw custodyError(reason);}
function ensure(value: unknown, reason: Reason<'custody'>): asserts value {if (!value) fail(reason);}
/** Keep a custody refusal and hide every other failure. */
function refusal(e: unknown, fallback: Reason<'custody'>): Result<never> {
  return err(isRequestSealError(e) && e.kind === 'custody' ? e : custodyError(fallback));
}
const printable = (value: unknown): value is string => typeof value === 'string' && /^[\x20-\x7e]+$/.test(value) && value.length <= MAX_TEXT;
const between = (value: unknown, min: number, max: number): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;

/** Check and copy a configuration. It throws the bounded refusal. */
export function gateRules(config: unknown, algorithm: unknown): GateRules {
  const http = algorithms();
  const selected = http.ok ? http.value.find(name => name === algorithm) : undefined;
  ensure(selected, 'unsupported_algorithm');
  const r = snapshotOptions(config, CONFIG_KEYS);
  ensure(r.ok, 'invalid_options');
  const a = r.value, {port, clock, record, maxLifetime, skew, tag, keyid} = a;
  ensure(typeof port === 'function' && typeof clock === 'function' && between(maxLifetime, 1, MAX_LIFETIME) &&
    between(skew, 0, MAX_SKEW) && printable(tag), 'invalid_options');
  ensure(!Object.hasOwn(a, 'keyid') || printable(keyid), 'invalid_options');
  ensure(!Object.hasOwn(a, 'record') || typeof record === 'function', 'invalid_options');
  ensure(!Object.hasOwn(a, 'algorithm') || a.algorithm === selected, 'invalid_options');
  return Object.freeze({
    port: port as GateConfig['port'], clock: clock as GateConfig['clock'], record: record as GateConfig['record'],
    once: spender(a.once), requiredComponents: identifiers(a.requiredComponents), maxLifetime, skew, tag,
    keyid: printable(keyid) ? keyid : undefined, algorithm: selected,
  });
}
function spender(input: unknown): GateRules['once'] {
  if (input === 'port_owned') return input;
  const r = snapshotOptions(input, ['store', 'namespace']);
  ensure(r.ok && boundedReplayBytes(r.value.namespace), 'invalid_options');
  const store = createReplayStore(r.value.store);
  ensure(store.ok, 'invalid_options');
  return Object.freeze({store: store.value, namespace: new Uint8Array(r.value.namespace)});
}
/** Distinct identifiers that are already in their canonical serialized form. */
function identifiers(input: unknown): readonly string[] {
  const ids = snapshotList(input, MAX_COMPONENTS);
  ensure(ids && ids.length > 0 && new Set(ids).size === ids.length, 'invalid_options');
  const texts = ids.filter((id): id is string => typeof id === 'string' && id.length >= 1 && id.length <= MAX_TEXT);
  ensure(texts.length === ids.length, 'invalid_options');
  const parsed = inner(`(${texts.join(' ')})`);
  ensure(parsed.ok && parsed.value.parameters.length === 0, 'invalid_options');
  const wires = wireIdentifiers(parsed.value);
  ensure(wires && wires.length === texts.length && wires.every((wire, i) => wire === texts[i]), 'invalid_options');
  return wires;
}

/** SHA-256 over the domain and one framed field for each covered line. */
async function commit(lines: GateLines): Promise<Uint8Array<ArrayBuffer>> {
  const fields = lines.map(([identifier, value]) => {
    const name = prefixed(encodeUtf8(identifier)), content = prefixed(encodeUtf8(value));
    const field = new Uint8Array(name.length + content.length);
    field.set(name);
    field.set(content, name.length);
    return field;
  });
  const digest = await Fingerprint.digest('request-seal signing-commitment', fields);
  ensure(digest.ok, 'invalid_data');
  return digest.value;
}

type Session = Readonly<{rules: GateRules; context: Context; lifetime: Lifetime}>;
/** Stop before the next step when custody was released or the deadline passed. */
function live({context, lifetime}: Session): void {
  ensure(!lifetime.ended, 'key_not_found');
  ensure(remainingMs(context) > 0, 'deadline_exceeded');
}
/** Run one callback until the deadline or the release. Everything but an answer is the step's refusal. */
async function step(session: Session, call: () => unknown, reason: Reason<'custody'>): Promise<unknown> {
  live(session);
  const result = await session.lifetime.until(run<unknown>(session.context, async () => {
    try {return ok(await call());} catch {return err(custodyError(reason));}
  }));
  live(session);
  ensure(result?.ok, reason);
  return result.value;
}
async function readClock(session: Session): Promise<number> {
  const now = await step(session, () => session.rules.clock(session.context), 'gate_window');
  ensure(validSeconds(now), 'gate_window');
  return now;
}
type Decision = Readonly<{decision: string | Uint8Array; bytes: Uint8Array<ArrayBuffer>; commitment: Uint8Array<ArrayBuffer>; notAfter: number; nonce: string | null}>;
/** Copy an approval from plain own data. Undefined marks any other shape. */
function admission(input: unknown): Decision | undefined {
  const r = snapshotData(input, ['decision', 'commitment', 'notAfter', 'nonce']);
  if (!r.ok) return undefined;
  const {decision, commitment, notAfter} = r.value;
  const nonce: unknown = Object.hasOwn(r.value, 'nonce') ? r.value.nonce : null;
  if (!boundedBinary(commitment, DIGEST_BYTES) || !validSeconds(notAfter) || nonce !== null && !nonceText(nonce)) return undefined;
  const approved = new Uint8Array(commitment);
  const bytes = decisionBytes(decision);
  if (approved.length !== DIGEST_BYTES || !bytes) return undefined;
  return {decision: typeof decision === 'string' ? decision : new Uint8Array(bytes), bytes, commitment: approved, notAfter, nonce};
}
function decisionBytes(value: unknown): Uint8Array<ArrayBuffer> | undefined {
  if (typeof value !== 'string') return boundedReplayBytes(value, MAX_DECISION_BYTES) ? new Uint8Array(value) : undefined;
  if (!boundedText(value, MAX_DECISION_BYTES)) return undefined;
  const bytes = new Uint8Array(encodeUtf8(value));
  return bytes.length >= 1 && bytes.length <= MAX_DECISION_BYTES ? bytes : undefined;
}
const nonceText = (value: unknown): value is string => typeof value === 'string' && value.length >= 1 && value.length <= MAX_TEXT;

async function decide(session: Session, request: GateRequest): Promise<Decision> {
  const answer = await step(session, () => session.rules.port(request, session.context), 'gate_unavailable');
  const r = snapshotData(answer, ['ok', 'value', 'error']);
  ensure(r.ok && Object.keys(r.value).length === 2, 'gate_unavailable');
  if (r.value.ok === false) fail(r.value.error === 'deny' ? 'gate_denied' : 'gate_unavailable');
  const approved = r.value.ok === true ? admission(r.value.value) : undefined;
  ensure(approved, 'gate_unavailable');
  return approved;
}
async function spend(session: Session, {bytes, notAfter}: Decision): Promise<void> {
  const {once, skew} = session.rules;
  if (once === 'port_owned') return;
  const retainUntil = notAfter + skew + 1;
  ensure(retainUntil <= CLOCK_MAX_SECONDS, 'gate_window');
  const key = await Fingerprint.digest('request-seal signing-gate', [bytes]);
  ensure(key.ok, 'gate_store_failed');
  const claim = createClaim({namespace: once.namespace, key: key.value, retainUntil});
  ensure(claim.ok, 'gate_store_failed');
  live(session);
  const claimed = await session.lifetime.until(claimOnce(once.store, claim.value, session.context));
  ensure(claimed, 'key_not_found');
  ensure(claimed.ok, 'gate_store_failed');
  ensure(claimed.value === 'claimed', 'gate_spent');
}
/** Check one base in order, ask the port, and spend its decision. It throws the first refusal. */
async function admit(session: Session, base: Uint8Array): Promise<GateAdmitted> {
  const {rules} = session;
  live(session);
  const parsed = parseSignatureBase(base);
  ensure(parsed.ok, 'gate_malformed_base');
  const {components: lines, innerList} = parsed.value;
  const params = parameters(innerList), covered = new Set(lines.map(([identifier]) => identifier));
  const {created, expires, nonce, keyid = null, tag, alg} = params;
  ensure(rules.requiredComponents.every(id => covered.has(id)) &&
    typeof created === 'number' && typeof expires === 'number' && nonceText(nonce) && tag === rules.tag &&
    (rules.keyid === undefined || keyid === rules.keyid) && (alg === undefined || alg === rules.algorithm), 'gate_coverage');
  const now = await readClock(session);
  ensure(validSeconds(created) && validSeconds(expires) && Math.abs(now - created) <= rules.skew && expires > now &&
    between(expires - created, 1, rules.maxLifetime), 'gate_window');
  const baseSha256 = await sha256(base), commitment = await commit(lines);
  // The port gets copies, so it cannot change what its answer is compared with.
  const request: GateRequest = viewed({
    algorithm: rules.algorithm, baseSha256: new Uint8Array(baseSha256), commitment: new Uint8Array(commitment), lines,
    created, expires, nonce, keyid: typeof keyid === 'string' ? keyid : null, tag: rules.tag,
  }, () => Object.freeze({algorithm: rules.algorithm, created, expires}));
  const approved = await decide(session, request);
  ensure(sameBytes(approved.commitment, commitment) && (approved.nonce === null || approved.nonce === nonce), 'gate_mismatch');
  ensure(expires <= approved.notAfter && expires > await readClock(session), 'gate_window');
  await spend(session, approved);
  ensure(expires > await readClock(session), 'gate_window');
  return viewed({decision: approved.decision, baseSha256, notAfter: expires}, () => Object.freeze({notAfter: expires}));
}
const ownDecision = (decision: string | Uint8Array) => typeof decision === 'string' ? decision : new Uint8Array(decision);
async function finish(session: Session, admitted: GateAdmitted, signature: Uint8Array): Promise<void> {
  const {record} = session.rules;
  ensure(admitted.notAfter > await readClock(session), 'gate_window');
  if (record) {
    const signed: GateSigned = viewed({
      decision: ownDecision(admitted.decision), baseSha256: new Uint8Array(admitted.baseSha256), signatureSha256: await sha256(signature),
    }, () => Object.freeze({}));
    const r = snapshotData(await step(session, () => record(signed, session.context), 'gate_unrecorded'), ['ok', 'value']);
    ensure(r.ok && Object.keys(r.value).length === 2 && r.value.ok === true && r.value.value === true, 'gate_unrecorded');
  }
  ensure(admitted.notAfter > await readClock(session), 'gate_window');
}
/** Admit one base, sign it, and record the signature. Nothing runs after the first refusal. */
export async function signAdmitted(
  rules: GateRules, base: Uint8Array<ArrayBuffer>, context: Context, lifetime: Lifetime,
  sign: () => Promise<Result<Uint8Array<ArrayBuffer>>>,
): Promise<Result<Uint8Array<ArrayBuffer>>> {
  const session: Session = {rules, context, lifetime};
  let signature: Uint8Array<ArrayBuffer> | undefined;
  try {
    const admitted = await admit(session, base);
    live(session);
    const pending = sign();
    const signed = await lifetime.until(pending);
    if (!signed) {
      // The key answers after its release: nobody gets that signature.
      pending.then(late => {if (late.ok) late.value.fill(0);}, () => {});
      fail('key_not_found');
    }
    if (!signed.ok) return signed;
    signature = signed.value;
    await finish(session, admitted, signature);
    return ok(signature);
  } catch (e) {
    signature?.fill(0);
    return refusal(e, 'custodian_failure');
  }
}

/** A custodian that admits each request before it asks the inner handle to sign. */
function gatePort(key: KeyHandle, rules: GateRules): Custodian {
  const spec = resolveAlgorithm(key.algorithm);
  ensure(spec.ok, 'unsupported_algorithm');
  const lifetime = new Lifetime();
  const unsupported = async () => err(custodyError('unsupported_operation'));
  const query = async <T>(context: Context, view: (publicKey: PublicKey | null) => T): Promise<Result<T>> => {
    const held = await innerKey.assignment(key, context);
    return held.ok ? ok(view(held.value.publicKey)) : held;
  };
  const assignment = Object.freeze({algorithm: key.algorithm, issuedFor: key.issuedFor});
  return {
    async sign(algorithm, data, context, request) {
      const requested = resolveAlgorithm(algorithm);
      if (!requested.ok || requested.value.id !== spec.value.id) return err(custodyError('key_mismatch'));
      const refused = refusedUse(spec.value, key.issuedFor, request, true);
      if (refused) return err(custodyError(refused));
      if (!await digestMatches(data, request)) return err(custodyError('digest_mismatch'));
      if (remainingMs(context) <= 0) return err(custodyError('deadline_exceeded'));
      const held = await lifetime.until(innerKey.assignment(key, context));
      if (!held) return err(custodyError('key_not_found'));
      if (!held.ok) return held;
      return signAdmitted(rules, data, context, lifetime, () => innerKey.sign(key, new Uint8Array(data), context, request));
    },
    verify: unsupported,
    unwrap: unsupported,
    publicKey: context => key.publicKey(context),
    identity: context => key.identity(context),
    signingAssignment: context => query(context, () => assignment),
    ...(innerKey.offersBinding(key)
      ? {binding: (context: Context) => query(context, publicKey => Object.freeze({...assignment, publicKey}))}
      : {}),
    async release() {
      lifetime.end();
      return ok(true);
    },
  };
}
/**
 * Put a one-time approval in front of an existing HTTP signing handle.
 *
 * The new handle grants only `sign` and keeps the inner algorithm and purpose. It checks the
 * inner key's assignment before each admission. For a key in an SSH agent, that includes whether
 * the agent still holds the key. Releasing the new handle leaves the inner handle alive, and
 * whoever keeps the inner handle can sign without approval.
 *
 * @param handle - A branded handle that grants `sign` for an HTTP algorithm.
 * @param config - The {@link GateConfig}. It is checked and copied here.
 */
async function wrap(handle: unknown, config: unknown): Promise<Result<KeyHandle>> {
  try {
    ensure(isKeyHandle(handle), 'invalid_handle');
    const rules = gateRules(config, handle.algorithm);
    ensure(handle.capabilities.includes('sign'), 'unsupported_operation');
    const context = withDeadline();
    if (!context.ok) return context;
    const held = await innerKey.assignment(handle, context.value);
    if (!held.ok) return held;
    const spec = resolveAlgorithm(handle.algorithm);
    ensure(spec.ok, 'unsupported_algorithm');
    return createHolderHandle(spec.value, gatePort(handle, rules), ['sign'], handle.issuedFor, true);
  } catch (e) {
    return refusal(e, 'custodian_failure');
  }
}
/**
 * Admit one signature base and spend its decision without using a key.
 *
 * Use it when an external signer holds the key: give that signer the returned digest and expiry,
 * and let it sign only those bytes before that time. With `once: 'port_owned'` the port must spend
 * the decision before it answers.
 *
 * @param base - The exact signature base, at most 1 MiB.
 * @param config - The {@link GateConfig}. `algorithm` is required.
 * @param context - The deadline and cancellation of the whole admission. The callbacks get it too.
 */
async function check(base: unknown, config: unknown, context: unknown): Promise<Result<GateAdmitted>> {
  try {
    const r = snapshotOptions(config, CONFIG_KEYS);
    ensure(r.ok && Object.hasOwn(r.value, 'algorithm'), 'invalid_options');
    const rules = gateRules(r.value, r.value.algorithm);
    ensure(isContext(context), 'invalid_options');
    const bytes = dataBytes(base, SIGNATURE_BASE_MAX_BYTES);
    ensure(bytes.ok, 'gate_malformed_base');
    return ok(await admit({rules, context, lifetime: new Lifetime()}, bytes.value));
  } catch (e) {
    return refusal(e, 'custodian_failure');
  }
}
/**
 * Compute the 32-byte commitment to the covered components of a message.
 *
 * The approving side computes it from the request it approves. It covers the ordered identifiers
 * and their exact values, and no signature parameter.
 *
 * @param message - A branded Message.
 * @param components - A serialized inner list without parameters, such as `("@method" "@path")`.
 * @param options - `{fieldSchemas}` as in `sign`.
 */
async function commitment(message: unknown, components: unknown, options: unknown = {}): Promise<Result<Uint8Array<ArrayBuffer>>> {
  try {
    const r = snapshotOptions(options, ['fieldSchemas']);
    const schemas = checkedSchemas(r.ok && Object.hasOwn(r.value, 'fieldSchemas') ? r.value.fieldSchemas : {});
    ensure(r.ok && schemas.ok, 'invalid_options');
    const list = inner(components);
    ensure(list.ok && list.value.parameters.length === 0, 'invalid_data');
    const parts = signatureComponents(message, list.value, {fieldSchemas: schemas.value});
    ensure(parts.ok, 'invalid_data');
    return ok(await commit(parts.value.components));
  } catch (e) {
    return refusal(e, 'invalid_data');
  }
}
/** One-time approval of HTTP signatures for exact covered components. */
export const Gate = Object.freeze({
  /** Put an approval in front of an existing HTTP signing handle. */
  wrap,
  /** Admit one signature base and spend its decision for an external signer. */
  check,
  /** Compute the commitment to the covered components of a message. */
  commitment,
});
