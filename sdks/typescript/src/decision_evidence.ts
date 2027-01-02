import {snapshotList, snapshotOptions, viewed} from './brand.ts';
import {decodeBase64UrlWithin, encodeBase64Url} from './bytes.ts';
import {CLOCK_MAX_SECONDS, SF_MAX_INTEGER, SIGNATURE_BASE_MAX_BYTES} from './constants.ts';
import {boundedBinary} from './crypto/primitive.ts';
import {digest} from './crypto/subtle.ts';
import {compareSignedDigest, coversDigest, parseSignedDigest, type DigestKind} from './digest.ts';
import {isResolution, type Resolution} from './discovery/body.ts';
import {decisionEvidenceError, isRequestSealError, type DecisionEvidenceError} from './errors/types.ts';
import {checkFreshness} from './freshness.ts';
import * as JWS from './jose/jws.ts';
import {isPublicKey, recordKey, type PublicKey} from './public_key.ts';
import type {ReplayPending, ReplayReceipt} from './replay-port.ts';
import {sameBytes} from './replay/frame.ts';
import {isReplayPending, spend as spendReplay} from './replay/verification.ts';
import {err, ok, type Result} from './result.ts';
import {encodeUtf8} from './runtime.ts';
import {parseSignatureBase, type ParsedSignatureBase} from './signature-base/index.ts';
import {parameters} from './signature-fields.ts';
import type {Dictionary} from './structured-fields/index.ts';
import {isVerification, verificationEvidence} from './verification.ts';
import {retainedRecord, VerificationRecord} from './verification_record.ts';
import {canonical, decodeRecordJson, isObject} from './verification_record_json.ts';

const FORMAT = 'request-seal-decision-evidence/1';
const TYPE = 'request-seal-decision-evidence+jws';
const MAX_COMPACT = 65_536;
const MAX_PAYLOAD = 32_768;
const MAX_RECORD = 2_097_152;
const MAX_BODY = 16_777_216;
const ALGORITHMS = ['sha-256', 'sha-512'] as const;

type EvidenceSection = 'headers' | 'trailers';
type EvidenceFreshness = Readonly<{
  evaluated_at: number;
  max_age: number | null;
  max_lifetime: null;
  require_expires: boolean;
  result: 'passed' | 'no_bound';
  skew: number;
}>;
type EvidenceContent = Readonly<{status: 'not_required'}> | Readonly<{
  status: 'digest_verified';
  kind: DigestKind;
  section: EvidenceSection;
  checked: readonly string[];
  unsupported_count: number;
  bytes: number;
}>;
type EvidenceReplay = Readonly<{status: 'not_required'; retain_until: null}> |
  Readonly<{status: 'pending' | 'claimed'; retain_until: number}>;
type EvidenceEntry = Readonly<{
  record_digest: string;
  created: number | null;
  expires: number | null;
  freshness: EvidenceFreshness | null;
  content: EvidenceContent;
  recognition: 'unattributed';
}>;
type EvidenceStatement = Readonly<{
  authorization: 'not_evaluated';
  format: 'request-seal-decision-evidence/1';
  kind: 'single';
  replay: EvidenceReplay;
  signatures: readonly [EvidenceEntry];
}>;
type EvidenceBody = Readonly<{kind: DigestKind; bytes: Uint8Array}>;
type EvidenceSender = Readonly<{
  signature: 'verified';
  covered: readonly string[];
  thumbprint: string;
  algorithm: string | readonly ['jws', string];
  reportedProfile: Readonly<{name: 'rfc9421'; revision: 'RFC9421'}>;
  reportedDirectory: Readonly<{origin: string; fetched_at: number}> | null;
}>;

/** A privately held statement, record and optional original pending replay claim. */
export type DecisionEvidenceDraft = Readonly<{kind: 'DecisionEvidenceDraft'}>;
/** The operator key, historical partner pin and optionally the independently retained JWS digest. */
export type DecisionEvidenceTrust = Readonly<{
  operatorKey: PublicKey;
  partnerThumbprints?: readonly string[];
  statementDigest?: string;
}>;
/** Optional complete version 1 attachment and the bytes used for a selected digest check. */
export type DecisionEvidenceOptions = Readonly<{
  records?: readonly Uint8Array[];
  bodies?: Readonly<{0?: EvidenceBody}>;
}>;
/** Provenance of a reviewed statement, with covered values omitted. */
export type DecisionEvidenceReport = Readonly<{
  verdict: 'replay_claim_pending' | 'accepted';
  authorization: 'not_evaluated';
  observation: 'identified' | 'not_identified';
  operatorThumbprint: string;
  requestContext: 'reported' | 'sender_verified';
  sender: 'withheld' | EvidenceSender;
  body: 'not_checked' | 'reported' | 'signed_digest_verified' | 'supplied_bytes_match';
  timestamps: 'reported' | 'sender_verified';
  freshnessArithmetic: 'consistent' | 'not_evaluated';
  operatorReport: EvidenceStatement;
}>;
type DraftData = Readonly<{statement: EvidenceStatement; record: Uint8Array; pending: ReplayPending | null}>;
const drafts = new WeakMap<DecisionEvidenceDraft, DraftData>();

function refuse(reason: DecisionEvidenceError['reason'] = 'invalid_evidence'): never {
  throw decisionEvidenceError(reason);
}
function ensure(value: unknown, reason?: DecisionEvidenceError['reason']): asserts value {
  if (!value) refuse(reason);
}
function failure(error: unknown): Result<never> {
  return err(isRequestSealError(error) && error.kind === 'decision_evidence'
    ? error : decisionEvidenceError('invalid_evidence'));
}
function closed(value: unknown, keys: readonly string[]): asserts value is Readonly<Record<string, unknown>> {
  ensure(isObject(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
}
function int(value: unknown, lower: number, upper: number): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= lower && value <= upper;
}
function seconds(value: unknown): value is number | null {
  return value === null || int(value, -SF_MAX_INTEGER, SF_MAX_INTEGER);
}
function segment(value: unknown, max: number): Uint8Array<ArrayBuffer> {
  const decoded = decodeBase64UrlWithin(value, Math.floor((max * 4 + 2) / 3));
  ensure(decoded.ok && decoded.value.length > 0 && decoded.value.length <= max);
  return decoded.value;
}
function isHash(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 43) return false;
  const decoded = decodeBase64UrlWithin(value, 43);
  return decoded.ok && decoded.value.length === 32;
}

function validateFreshness(freshness: unknown, created: number | null, expires: number | null): void {
  if (freshness === null) return;
  closed(freshness, ['evaluated_at', 'max_age', 'max_lifetime', 'require_expires', 'result', 'skew']);
  const {evaluated_at: now, max_age: maxAge, max_lifetime: life, require_expires: requireExpires, result, skew} = freshness;
  ensure(int(now, 0, CLOCK_MAX_SECONDS) && int(skew, 0, 86_400));
  ensure((maxAge === null || int(maxAge, 1, CLOCK_MAX_SECONDS)) && life === null && typeof requireExpires === 'boolean');
  const checked = checkFreshness({created, expires, maxAge, skew}, [now, now], requireExpires);
  ensure(checked.ok && result === (checked.value.checked ? 'passed' : 'no_bound'));
}
function validateContent(content: unknown): void {
  if (isObject(content) && content.status === 'not_required') {
    closed(content, ['status']);
    return;
  }
  closed(content, ['status', 'kind', 'section', 'checked', 'unsupported_count', 'bytes']);
  const {status, kind, section, bytes, checked, unsupported_count: count} = content;
  ensure(status === 'digest_verified' && (kind === 'content' || kind === 'representation'));
  ensure(section === 'headers' || section === 'trailers');
  ensure(int(count, 0, 1023) && int(bytes, 0, Number.MAX_SAFE_INTEGER));
  ensure(Array.isArray(checked) && (checked.length === 1 && ALGORITHMS.some(name => name === checked[0]) ||
    checked.length === 2 && checked[0] === 'sha-256' && checked[1] === 'sha-512'));
}
function validateReplay(replay: unknown, {created, expires, freshness}: EvidenceEntry): void {
  closed(replay, ['status', 'retain_until']);
  const {status, retain_until: end} = replay;
  if (status === 'not_required') {
    ensure(end === null);
    return;
  }
  ensure((status === 'pending' || status === 'claimed') && freshness);
  const {evaluated_at: now, max_age: age, skew} = freshness;
  ensure(int(end, now + 1, CLOCK_MAX_SECONDS) && (expires !== null || age !== null));
  const expiration = expires === null ? Infinity : expires + skew;
  const ageEnd = age === null || created === null ? Infinity : created + age + skew + 1;
  ensure(end >= Math.min(expiration, ageEnd));
}
function validate(value: unknown): asserts value is EvidenceStatement {
  if (isObject(value) && Object.hasOwn(value, 'kind') && value.kind !== 'single') refuse('unsupported_kind');
  closed(value, ['authorization', 'format', 'kind', 'replay', 'signatures']);
  ensure(value.authorization === 'not_evaluated' && value.format === FORMAT && value.kind === 'single');
  const signatures = snapshotList(value.signatures, 1);
  ensure(signatures?.length === 1);
  const [entry] = signatures;
  closed(entry, ['record_digest', 'created', 'expires', 'freshness', 'content', 'recognition']);
  ensure(isHash(entry.record_digest) && entry.recognition === 'unattributed');
  ensure(seconds(entry.created) && seconds(entry.expires));
  validateFreshness(entry.freshness, entry.created, entry.expires);
  validateContent(entry.content);
  validateReplay(value.replay, entry as EvidenceEntry);
}

function makeDraft(data: DraftData): DecisionEvidenceDraft {
  const result = viewed({kind: 'DecisionEvidenceDraft' as const}, () => ({kind: 'DecisionEvidenceDraft'}));
  drafts.set(result, data);
  return result;
}
function draftData(value: DecisionEvidenceDraft): DraftData {
  const data = drafts.get(value);
  ensure(data);
  return data;
}

/** Build a draft from an accepted, captured generic request verification. */
async function fromVerification(
  verification: unknown,
  options: Readonly<{directory?: Resolution}> = {},
): Promise<Result<DecisionEvidenceDraft>> {
  try {
    const opts = snapshotOptions(options, ['directory']);
    ensure(opts.ok && isVerification(verification));
    const captured = verificationEvidence(verification);
    const decision = captured?.decision;
    ensure(decision?.origin === 'rfc9421' && decision.kind === 'request' && verification.profile.name === 'rfc9421');
    const {directory} = opts.value;
    ensure(!Object.hasOwn(opts.value, 'directory') || isResolution(directory));
    const record = await VerificationRecord.fromVerification(verification, isResolution(directory) ? {directory} : {});
    ensure(record.ok);
    const [, recordDigest] = retainedRecord(record.value);
    const encoded = await VerificationRecord.encode(record.value);
    ensure(encoded.ok);
    ensure(captured);
    const parsed = parseSignatureBase(captured.base);
    ensure(parsed.ok);
    const {created = null, expires = null} = parameters(parsed.value.innerList);
    ensure(seconds(created) && seconds(expires));
    const {replay, freshness: fresh, content: checked} = verification;
    const pending = isReplayPending(replay) ? replay : null;
    const replayState: EvidenceReplay = replay === 'not_required' ? {status: 'not_required', retain_until: null}
      : {status: pending ? 'pending' : 'claimed', retain_until: replay.retainUntil};
    const freshness: EvidenceFreshness | null = fresh === 'not_evaluated' ? null : {
      evaluated_at: fresh.now, max_age: fresh.maxAge, max_lifetime: null, skew: fresh.skew,
      require_expires: decision.requireExpires === true, result: fresh.checked ? 'passed' : 'no_bound',
    };
    const content: EvidenceContent = checked === 'not_required' ? {status: 'not_required'} : {
      status: 'digest_verified',
      kind: checked.kind === 'content-digest' ? 'content' : 'representation',
      section: decision.section!,
      checked: [...checked.checked].sort(),
      unsupported_count: checked.unsupported.length,
      bytes: checked.bytes,
    };
    const statement: EvidenceStatement = {
      authorization: 'not_evaluated', format: FORMAT, kind: 'single', replay: replayState,
      signatures: [{record_digest: recordDigest, created, expires, freshness, content, recognition: 'unattributed'}],
    };
    validate(statement);
    return ok(makeDraft({statement, record: encoded.value, pending}));
  } catch {
    return err(decisionEvidenceError('not_captured'));
  }
}
function encode(draft: DecisionEvidenceDraft): Result<Uint8Array<ArrayBuffer>> {
  try {
    const {statement} = draftData(draft);
    return ok(encodeUtf8(canonical(statement)));
  } catch (error) {
    return failure(error);
  }
}
function records(draft: DecisionEvidenceDraft, mode: 'full'): Result<readonly [Uint8Array<ArrayBuffer>]> {
  try {
    ensure(mode === 'full');
    return ok([new Uint8Array(draftData(draft).record)]);
  } catch (error) {
    return failure(error);
  }
}
async function spend(draft: DecisionEvidenceDraft): Promise<Result<Readonly<{receipt: ReplayReceipt; draft: DecisionEvidenceDraft}>>> {
  try {
    const {statement, record, pending} = draftData(draft);
    ensure(pending && statement.replay.status === 'pending' && statement.replay.retain_until === pending.retainUntil);
    const claimed: EvidenceStatement = {...statement, replay: {...statement.replay, status: 'claimed'}};
    validate(claimed);
    const updated = makeDraft({statement: claimed, record, pending: null});
    const receipt = await spendReplay(pending);
    return receipt.ok ? ok(Object.freeze({receipt: receipt.value, draft: updated})) : receipt;
  } catch (error) {
    return failure(error);
  }
}

async function authenticate(compact: string, key: unknown): Promise<readonly [Uint8Array<ArrayBuffer>, string]> {
  ensure(typeof compact === 'string' && compact.length <= MAX_COMPACT);
  const pieces = compact.split('.');
  ensure(pieces.length === 3);
  const [protectedHeader, encoded, signature] = pieces;
  const header = segment(protectedHeader, 128);
  const payload = segment(encoded, MAX_PAYLOAD);
  ensure(segment(signature, 64).length === 64);
  const head = String.fromCharCode(...header);
  const kid = /^\{"alg":"EdDSA","kid":"([A-Za-z0-9_-]{43})","typ":"request-seal-decision-evidence\+jws"\}$/.exec(head)?.[1];
  ensure(isHash(kid) && head === canonical({alg: 'EdDSA', kid, typ: TYPE}));
  ensure(isPublicKey(key) && recordKey(key).crv === 'Ed25519', 'untrusted_operator');
  const pin = await key.thumbprint();
  ensure(pin.ok && pin.value === kid, 'untrusted_operator');
  const checked = await JWS.verify(compact, {
    algorithms: ['EdDSA'], timeout: 5_000,
    protected: {expected: {kid, typ: TYPE}, permitted: [], embedded_key: 'refuse'},
    key_resolver: () => ok({algorithm: 'EdDSA', key}),
  });
  ensure(checked.ok && sameBytes(checked.value.payload, payload));
  return [payload, kid];
}
function reviewInputs(options: DecisionEvidenceOptions): readonly [Uint8Array<ArrayBuffer> | null, EvidenceBody | null] {
  const opts = snapshotOptions(options, ['records', 'bodies']);
  ensure(opts.ok);
  const list = Object.hasOwn(opts.value, 'records') ? snapshotList(opts.value.records, 1) : [];
  ensure(list);
  const [record] = list;
  ensure(list.length === 0 || boundedBinary(record, MAX_RECORD));
  const bodies = snapshotOptions(Object.hasOwn(opts.value, 'bodies') ? opts.value.bodies : {}, ['0']);
  ensure(bodies.ok);
  if (!Object.hasOwn(bodies.value, '0')) return [record instanceof Uint8Array ? new Uint8Array(record) : null, null];
  const body = snapshotOptions(bodies.value['0'], ['kind', 'bytes']);
  ensure(body.ok && record instanceof Uint8Array);
  const {kind, bytes} = body.value;
  ensure((kind === 'content' || kind === 'representation') && boundedBinary(bytes, MAX_BODY));
  return [new Uint8Array(record), {kind, bytes: new Uint8Array(bytes)}];
}
function digestSummary(value: string): Readonly<{key: string; names: readonly string[]; count: number; dictionary: Dictionary}> {
  const parsed = parseSignedDigest(encodeUtf8(value));
  ensure(parsed.ok);
  const supported = parsed.value.value.flatMap(([name, member]) =>
    ALGORITHMS.some(algorithm => name === algorithm) && member.kind === 'item' && member.value.kind === 'bytes'
      ? [[name, encodeBase64Url(member.value.value)] as const] : []);
  supported.sort(([a], [b]) => a < b ? -1 : a === b ? 0 : 1);
  const count = parsed.value.value.length - supported.length;
  return {key: canonical([supported, count]), names: supported.map(([name]) => name), count, dictionary: parsed.value};
}
async function checkBody(content: EvidenceContent, body: EvidenceBody | null, parsed: ParsedSignatureBase): Promise<DecisionEvidenceReport['body']> {
  if (content.status === 'not_required') {
    ensure(!body);
    return 'not_checked';
  }
  const values = parsed.innerList.value.flatMap((item, index) =>
    coversDigest(item, content.kind, content.section) ? [digestSummary(parsed.components[index]![1])] : []);
  const [first] = values;
  ensure(first && values.every(value => value.key === first.key));
  ensure(canonical(first.names) === canonical(content.checked) && first.count === content.unsupported_count);
  if (!body) return 'signed_digest_verified';
  ensure(body.kind === content.kind && body.bytes.length === content.bytes);
  ensure((await compareSignedDigest(body.bytes, first.dictionary)).ok);
  return 'supplied_bytes_match';
}

async function review(
  compact: string,
  trust: DecisionEvidenceTrust,
  options: DecisionEvidenceOptions = {},
): Promise<Result<DecisionEvidenceReport>> {
  try {
    const [record, body] = reviewInputs(options);
    const trusted = snapshotOptions(trust, ['operatorKey', 'partnerThumbprints', 'statementDigest']);
    ensure(trusted.ok);
    const {operatorKey, partnerThumbprints, statementDigest} = trusted.value;
    const pins = record ? snapshotList(partnerThumbprints, 1) : undefined;
    const [payload, operatorThumbprint] = await authenticate(compact, operatorKey);
    const identified = Object.hasOwn(trusted.value, 'statementDigest');
    if (identified) {
      ensure(isHash(statementDigest));
      ensure(statementDigest === encodeBase64Url(new Uint8Array(await digest('SHA-256', encodeUtf8(compact)))));
    }
    const statement = decodeRecordJson(payload, {
      maxBytes: MAX_PAYLOAD, maxDepth: 6, maxContainers: 512, maxMembers: 12, maxArrayLength: 64,
    });
    validate(statement);
    ensure(sameBytes(encodeUtf8(canonical(statement)), payload));
    const [entry] = statement.signatures;
    let sender: DecisionEvidenceReport['sender'] = 'withheld';
    let requestContext: DecisionEvidenceReport['requestContext'] = 'reported';
    let bodyCheck: DecisionEvidenceReport['body'] = entry.content.status === 'not_required' ? 'not_checked' : 'reported';
    if (record) {
      ensure(pins?.length === 1 && isHash(pins[0]), 'untrusted_partner');
      const decoded = await VerificationRecord.decode(record);
      ensure(decoded.ok);
      const [data, recordDigest] = retainedRecord(decoded.value);
      ensure(recordDigest === entry.record_digest);
      ensure(data.thumbprint === pins?.[0], 'untrusted_partner');
      const profile = {name: 'rfc9421', revision: 'RFC9421'} as const;
      ensure(canonical(data.profile) === canonical(profile));
      const parsed = parseSignatureBase(segment(data.base, SIGNATURE_BASE_MAX_BYTES));
      ensure(parsed.ok);
      const signed = parameters(parsed.value.innerList);
      ensure((signed.created ?? null) === entry.created && (signed.expires ?? null) === entry.expires);
      const items = parsed.value.innerList.value;
      ensure(items.every(item => item.value.value !== '@status' && item.parameters.every(([name]) => name !== 'req')));
      requestContext = items.some(item => typeof item.value.value === 'string' && item.value.value.startsWith('@'))
        ? 'sender_verified' : 'reported';
      sender = Object.freeze({
        signature: 'verified',
        covered: Object.freeze(parsed.value.components.map(([name]) => name)),
        thumbprint: data.thumbprint as string,
        algorithm: data.algorithm as EvidenceSender['algorithm'],
        reportedProfile: Object.freeze(profile),
        reportedDirectory: data.directory as EvidenceSender['reportedDirectory'],
      });
      bodyCheck = await checkBody(entry.content, body, parsed.value);
    }
    return ok(Object.freeze({
      verdict: statement.replay.status === 'pending' ? 'replay_claim_pending' : 'accepted',
      authorization: 'not_evaluated',
      observation: identified ? 'identified' : 'not_identified',
      operatorThumbprint, requestContext, sender, body: bodyCheck,
      timestamps: sender === 'withheld' ? 'reported' : 'sender_verified',
      freshnessArithmetic: entry.freshness === null ? 'not_evaluated' : 'consistent',
      operatorReport: statement,
    }));
  } catch (error) {
    return failure(error);
  }
}

/** Produce and review an Ed25519-operator statement over one captured request record. */
export const DecisionEvidence = Object.freeze({
  /** Draft an unsigned statement from one verification made with record capture. */
  fromVerification,
  /** Encode the canonical payload for the caller to sign with compact JWS. */
  encode,
  /** Release the complete version 1 record after approving exact covered values. */
  records,
  /** Spend the retained pending claim and return the receipt and an updated draft. */
  spend,
  /** Check the statement and any supplied attachments without a clock or network lookup. */
  review,
});
