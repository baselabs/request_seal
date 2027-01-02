import {DecisionEvidence, PublicKey, VerificationRecord, err, isRequestSealError, ok, verify, type KeyHandle} from '../../src/index.ts';
import type {Surface} from './loader.ts';
import {built, manifestPolicy} from './sign-surfaces.ts';
import {decoded} from './wire.ts';

export const recordCapture: Surface = async (manifest, resources) => {
  if (Object.keys(manifest.inputs).sort().join() !== 'append_fields,label,message') return {ok: false, loaderReason: 'invalid_manifest'};
  const handles: KeyHandle[] = [];
  try {
    const message = built(manifest, resources);
    if (!message.ok) return message;
    const policy = await manifestPolicy(manifest, resources, handles);
    if (!policy.ok) return policy;
    const verification = await verify(message.value, policy.value, {label: manifest.inputs.label, capture: true});
    if (!verification.ok) return verification;
    const record = await VerificationRecord.fromVerification(verification.value);
    if (!record.ok) return record;
    const bytes = await VerificationRecord.encode(record.value);
    return bytes.ok ? ok({bytes: bytes.value}) : bytes;
  } catch (error) {
    return isRequestSealError(error) ? err(error) : {ok: false, loaderReason: 'invalid_manifest'};
  } finally {
    for (const handle of handles) await handle.release();
  }
};

export const recordReverify: Surface = async (manifest, resources) => {
  if (Object.keys(manifest.inputs).join() !== 'record') return {ok: false, loaderReason: 'invalid_manifest'};
  const bytes: unknown = decoded(manifest.inputs.record, resources);
  if (!(bytes instanceof Uint8Array)) return {ok: false, loaderReason: 'invalid_manifest'};
  const result = await VerificationRecord.reverify(bytes);
  const record = await VerificationRecord.decode(bytes);
  if (!result.ok) {
    if (record.ok || record.error.reason !== result.error.reason) return {ok: false, loaderReason: 'invalid_manifest'};
    return result;
  }
  if (!record.ok) return record;
  const encoded = await VerificationRecord.encode(record.value);
  if (!encoded.ok) return encoded;
  return Buffer.from(bytes).equals(encoded.value) ? ok({valid: true}) : {ok: false, loaderReason: 'invalid_manifest'};
};

export const decisionCapture: Surface = async (manifest, resources) => {
  const handles: KeyHandle[] = [];
  try {
    const message = built(manifest, resources);
    if (!message.ok) return message;
    const policy = await manifestPolicy(manifest, resources, handles);
    if (!policy.ok) return policy;
    const verification = await verify(message.value, policy.value, {label: manifest.inputs.label, capture: true});
    if (!verification.ok) return verification;
    const draft = await DecisionEvidence.fromVerification(verification.value);
    if (!draft.ok) return draft;
    const bytes = DecisionEvidence.encode(draft.value);
    return bytes.ok ? ok({bytes: bytes.value}) : bytes;
  } catch {
    return {ok: false, loaderReason: 'invalid_manifest'};
  } finally {
    for (const handle of handles) await handle.release();
  }
};

export const decisionReview: Surface = async (manifest, resources) => {
  const i = manifest.inputs;
  const operatorKey = await PublicKey.import(i.operator_key);
  const record: unknown = decoded(i.record, resources);
  const bytes: unknown = decoded(i.body, resources);
  const kind = i.body_kind;
  const segments = i.compact;
  const compact = Array.isArray(segments) && segments.length === 3 &&
    segments.every(segment => typeof segment === 'string') ? segments.join('.') : segments;
  if (!operatorKey.ok || typeof compact !== 'string') return {ok: false, loaderReason: 'invalid_manifest'};
  const report = await DecisionEvidence.review(compact, {
    operatorKey: operatorKey.value,
    ...(typeof i.partner_pin === 'string' ? {partnerThumbprints: [i.partner_pin]} : {}),
    ...(typeof i.statement_digest === 'string' ? {statementDigest: i.statement_digest} : {}),
  }, {
    ...(record instanceof Uint8Array ? {records: [record]} : {}),
    ...(bytes instanceof Uint8Array && (kind === 'content' || kind === 'representation') ? {bodies: {0: {kind, bytes}}} : {}),
  });
  return report.ok ? ok({
    facts: {
      verdict: report.value.verdict,
      sender_verified: report.value.sender !== 'withheld',
      body: report.value.body,
      observation: report.value.observation,
    },
  }) : report;
};
