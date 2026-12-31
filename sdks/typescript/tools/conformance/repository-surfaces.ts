import { Claim, Fingerprint, Replay, createMemoryStore, parseSignatureBase, withDeadline } from '../../src/index.ts';
import { byteString, decodeBase64Url, encodeBase64Url } from '../../src/bytes.ts';
import { ok, type Result } from '../../src/result.ts';
import { ruleId } from '../../src/errors/types.ts';
import { canonicalJson, type CorpusCase, type Outcome, type Surface, type SurfaceResult } from './loader.ts';
import { verifySurface } from './sign-surfaces.ts';
import { decoded, resolve } from './wire.ts';

type Compare = (actual: Result<Outcome>) => boolean;
type RepositorySurface = {run: Surface; expected: (manifest: CorpusCase) => Compare | undefined};
function exact(value: unknown, keys: string): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join(',') === keys;
}
function taggedBytes(value: unknown): value is {b64: string} {
  return exact(value, 'b64') && typeof value.b64 === 'string' && decodeBase64Url(value.b64).ok;
}
function rejection(manifest: CorpusCase, ...rules: string[]): Compare | undefined {
  const {expected} = manifest;
  return manifest.class === 'rejection' && exact(expected, 'rule_id') && typeof expected.rule_id === 'string' && rules.includes(expected.rule_id)
    ? actual => !actual.ok && ruleId(actual.error) === expected.rule_id : undefined;
}
function bytes(value: Uint8Array | string): string {
  if (typeof value !== 'string') return encodeBase64Url(value);
  const result = byteString(value);
  if (!result.ok) throw new Error('Non-byte signature-base result');
  return encodeBase64Url(result.value);
}
const invalid = (): SurfaceResult => ({ok: false, loaderReason: 'invalid_manifest'});

const fingerprint: RepositorySurface = {
  expected(manifest) {
    if (manifest.class === 'rejection') return rejection(manifest, 'fingerprint/invalid_input');
    const {expected} = manifest;
    if (manifest.class !== 'byte_exact' || !exact(expected, 'digest') || !taggedBytes(expected.digest) || expected.digest.b64.length !== 43) return undefined;
    const expectedDigest = expected.digest.b64;
    return actual => actual.ok && 'bytes' in actual.value && bytes(actual.value.bytes) === expectedDigest;
  },
  async run({inputs}, resources) {
    if (!exact(inputs, 'domain,fields') || typeof inputs.domain !== 'string' || !Array.isArray(inputs.fields) || !inputs.fields.every(taggedBytes)) return invalid();
    const result = await Fingerprint.digest(inputs.domain, decoded(inputs.fields, resources));
    return result.ok ? ok({bytes: result.value}) : result;
  },
};

const signatureBase: RepositorySurface = {
  expected(manifest) {
    if (manifest.class === 'rejection') return rejection(manifest, 'signature_base/malformed', 'signature_base/limit');
    const {expected} = manifest;
    if (manifest.class !== 'byte_exact' || !exact(expected, 'components,signature_params') || !taggedBytes(expected.signature_params) ||
        !Array.isArray(expected.components) || !expected.components.every(pair => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string' && taggedBytes(pair[1]))) return undefined;
    const expectedParams = expected.signature_params.b64;
    const expectedComponents: readonly (readonly [string, {b64: string}])[] = expected.components;
    return actual => {
      if (!actual.ok || !('facts' in actual.value) || !actual.value.facts) return false;
      const {components, signature_params} = actual.value.facts;
      return signature_params === expectedParams && Array.isArray(components) && components.length === expectedComponents.length &&
        components.every((pair, index) => pair[0] === expectedComponents[index]![0] && pair[1] === expectedComponents[index]![1].b64);
    };
  },
  run({inputs}, resources) {
    if (!exact(inputs, 'base')) return invalid();
    const base: unknown = resolve(inputs.base, resources);
    if (typeof base !== 'string' && !taggedBytes(base)) return invalid();
    const result = parseSignatureBase(decoded(base, resources));
    return result.ok ? ok({facts: {components: result.value.components.map(([id, wire]) => [id, bytes(wire)]), signature_params: bytes(result.value.signatureParams)}}) : result;
  },
};

const pair: RepositorySurface = {
  expected(manifest) {
    if (manifest.class === 'rejection') return rejection(manifest, 'replay/invalid_store');
    const {expected} = manifest;
    if (manifest.class !== 'byte_exact' || !exact(expected, 'destination,outcome,retiring') || typeof expected.destination !== 'boolean' ||
        typeof expected.retiring !== 'boolean' || (expected.outcome !== 'claimed' && expected.outcome !== 'already_claimed')) return undefined;
    return actual => actual.ok && 'facts' in actual.value && actual.value.facts?.destination === expected.destination &&
      actual.value.facts?.retiring === expected.retiring && actual.value.facts?.outcome === expected.outcome;
  },
  async run({inputs}, resources) {
    if (!exact(inputs, 'destination_seeded,key,namespace,retain_until,retiring_seeded,same_store') || !taggedBytes(inputs.key) || !taggedBytes(inputs.namespace) ||
        ![inputs.destination_seeded, inputs.retiring_seeded, inputs.same_store].every(flag => typeof flag === 'boolean')) return invalid();
    const claim = Claim.create({namespace: decoded(inputs.namespace, resources), key: decoded(inputs.key, resources), retainUntil: decoded(inputs.retain_until, resources)});
    const context = withDeadline(), destination = createMemoryStore({maxEntries: 16}), retiring = inputs.same_store ? destination : createMemoryStore({maxEntries: 16});
    if (!claim.ok || !context.ok || !destination.ok || !retiring.ok) return invalid();
    const composed = Replay.pair(destination.value, retiring.value);
    if (!composed.ok) return composed;
    const reserve = (store: typeof destination.value) => Replay.claim(store, claim.value, context.value);
    for (const [seeded, store] of [[inputs.destination_seeded, destination.value], [inputs.retiring_seeded, retiring.value]] as const) {
      if (seeded) {
        const initial = await reserve(store);
        if (!initial.ok || initial.value !== 'claimed') return invalid();
      }
    }
    const result = await reserve(composed.value);
    if (!result.ok) return result;
    const left = await reserve(destination.value), right = await reserve(retiring.value);
    if (!left.ok || !right.ok) return invalid();
    return ok({facts: {destination: left.value === 'already_claimed', retiring: right.value === 'already_claimed', outcome: result.value}});
  },
};

export const repositorySurfaces: ReadonlyMap<string, RepositorySurface> = new Map([
  ['fingerprint.digest/v1', fingerprint],
  ['signature_base.parse', signatureBase],
  ['replay.pair/v1', pair],
  ['verify', {
    run: verifySurface,
    expected({class: classification, expected}) {
      if (classification !== 'byte_exact' || !exact(expected, 'verification') ||
          !exact(expected.verification, 'authorization,content,freshness,label,principal,profile,replay,signature') ||
          !exact(expected.verification.signature, 'algorithm,covered,crypto,keyid,parameters')) return undefined;
      return actual => actual.ok && 'verification' in actual.value && canonicalJson(actual.value.verification) === canonicalJson(expected.verification);
    },
  }],
]);
