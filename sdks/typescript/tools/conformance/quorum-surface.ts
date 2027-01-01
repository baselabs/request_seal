import {
  Custody, Policy, Quorum, Replay, createMemoryStore, decodeBase64, encodeBase64Url, err, isRequestSealError,
  ok, ruleId, verifyQuorum, withDeadline, type KeyHandle, type QuorumVerification, type ReplayClaim, type ReplayStore, type Result,
} from '../../src/index.ts';
import {canonicalJson, type Surface} from './loader.ts';
import {decoded, message} from './wire.ts';

function value<T>(result: Result<T>): T {
  if (!result.ok) throw result.error;
  return result.value;
}

function facts({count, satisfied, qualifying, nonqualifying}: QuorumVerification) {
  return {count: {int: String(count)}, slots: [...satisfied].sort(), qualifying: qualifying.map(({label, slot}) => ({label, slot})), nonqualifying};
}

export const quorumSurface: Surface = async (manifest, resources) => {
  const handles = new Map<string, KeyHandle>();
  const claims: ReplayClaim[] = [];
  const invalid = () => ({ok: false, loaderReason: 'invalid_manifest'} as const);
  try {
    const i = decoded(manifest.inputs, resources), now = decoded(manifest.now, resources);
    const published = value(decodeBase64(new TextDecoder().decode(value(resources.read('sources/rfc9421/keys/hmac.txt'))).trim()));
    for (const [id, source] of Object.entries(i.keys)) {
      if (source !== 'published' && source !== 'derived') return invalid();
      const bytes = source === 'published' ? published : new Uint8Array(await crypto.subtle.digest('SHA-256', Buffer.concat([published, Buffer.from(id)])));
      handles.set(id, value(await Custody.local('hmac-sha256', {hmac: bytes}, {equivalence: id})));
    }

    const algorithm = 'hmac-sha256';
    const clock = () => now;
    const bindings = ((i.nested_bindings ?? []) as [string, string][]).map(([outer, inner]) => ({nested: {outer, inner}}));
    const schemas = bindings.length ? {
      'signature-input': {revision: 'rfc8941', type: 'dictionary', itemTypes: ['string'], innerLists: true},
      signature: {revision: 'rfc8941', type: 'dictionary', itemTypes: ['bytes'], innerLists: false},
    } : {};
    const slots = (i.slots as {id: string; required: boolean; label?: string; principal?: string; keyid?: string; flags_schema?: string; freshness?: string}[]).map(slot => ({
      id: slot.id, required: slot.required,
      ...(Object.hasOwn(slot, 'label') ? {label: slot.label} : {}),
      ...(Object.hasOwn(slot, 'principal') ? {principal: slot.principal} : {}),
      policy: value(Policy.create({
        algorithms: [algorithm], components: i.components,
        keyResolver: ({keyid}: {keyid: string}) => {
          const handle = handles.get(keyid);
          return handle && (slot.keyid == null || keyid === slot.keyid) ? ok({algorithm, key: handle}) : {ok: false};
        },
        content: 'not_required',
        fieldSchemas: slot.flags_schema ? {...schemas, flags: {revision: 'rfc8941', type: slot.flags_schema, itemTypes: ['token', 'boolean']}} : schemas,
        freshness: slot.freshness === 'not_evaluated' ? 'not_evaluated' : {clock, maxAge: 120, skew: 0, requireExpires: true},
        replay: 'not_required',
      })),
    }));
    const memory = value(createMemoryStore({maxEntries: 8}));
    const store: ReplayStore = {
      claim: async (claim, context) => {
        const result = await memory.claim(claim, context);
        if (result.ok && result.value === 'claimed') claims.push(claim);
        return result;
      },
      sweep: (cutoff, context) => memory.sweep(cutoff, context),
    };
    const replay = i.identifier === 'not_required' ? 'not_required' : {
      scope: 'namespace', namespace: new TextEncoder().encode('corpus'),
      identifier: i.identifier === 'shared_nonce' ? 'nonce' : i.identifier,
      store, timeoutMs: 1000, retainUntil: i.retain_until,
    };
    const quorum = Quorum.create({mode: i.mode, unit: i.unit ?? 'key', slots, bindings, unexpected: i.unexpected ?? 'reject', invalid: i.invalid ?? 'reject', replay});
    const cutoffs = Array.isArray(i.sweep_before) ? i.sweep_before : i.sweep_before === undefined ? [] : [i.sweep_before];
    for (const cutoff of cutoffs) {
      if (value(await Replay.sweep(store, cutoff, value(withDeadline()))) !== 0) return invalid();
    }

    if (!quorum.ok) return quorum;
    const result = await verifyQuorumMessage(i.message);
    if (!result.ok) return claims.length === 0 ? result : invalid();
    const projected = facts(result.value);
    if (result.value.replay === 'not_required') {
      if (i.retry !== undefined) {
        const retry = await verifyQuorumMessage(i.retry);
        if (!retry.ok || retry.value.replay !== 'not_required' || canonicalJson(facts(retry.value)) !== canonicalJson(projected)) return invalid();
      }
      return claims.length === 0 ? ok({facts: {...projected, replay: 'not_required', ...(i.retry !== undefined ? {retry: 'accepted'} : {})}}) : invalid();
    }
    if (claims.length !== 1 || result.value.replay.retainUntil !== claims[0]!.retainUntil) return invalid();
    const claim = claims[0]!;
    const stored = {commitment: {b64: encodeBase64Url(claim.key)}, retain_until: {int: String(claim.retainUntil)}};
    if (i.retry === undefined) return ok({facts: {...projected, ...stored}});
    const retry = await verifyQuorumMessage(i.retry);
    return !retry.ok && claims.length === 1 ? ok({facts: {...projected, ...stored, retry_rule_id: ruleId(retry.error)}}) : invalid();

    async function verifyQuorumMessage(input: unknown) {
      const wire = value(message(input, resources));
      return verifyQuorum(wire, value(quorum));
    }
  } catch (error) {
    return isRequestSealError(error) && claims.length === 0 ? err(error) : invalid();
  } finally {
    for (const handle of handles.values()) await handle.release();
  }
};
