import {VerificationRecord, err, isRequestSealError, ok, verify, type KeyHandle} from '../../src/index.ts';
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
