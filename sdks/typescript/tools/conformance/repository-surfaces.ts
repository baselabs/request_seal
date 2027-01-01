import {
  AuthorityPolicy, AuthorityResponsePolicy, Claim, Custody, Fingerprint, PublicKey, Replay, RULE_IDS, ServicePolicy,
  createMemoryStore, parseSignatureBase, serializeVerification, signAuthorityRequest, signAuthorityResponse,
  signServiceRequest, verifyAuthorityRequest, verifyAuthorityResponse, verifyServiceRequest, withDeadline,
} from '../../src/index.ts';
import { byteString, decodeBase64Url, encodeBase64Url } from '../../src/bytes.ts';
import { err, ok, type Result } from '../../src/result.ts';
import { isRequestSealError, ruleId } from '../../src/errors/types.ts';
import { canonicalJson, type CorpusCase, type Outcome, type Surface, type SurfaceResult } from './loader.ts';
import { built, verifySurface } from './sign-surfaces.ts';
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

type Profile = "service" | "authority" | "authority-response";
function profileExpected(manifest: CorpusCase): Compare | undefined {
  const { expected } = manifest;
  if (manifest.class === "rejection") {
    return typeof expected.rule_id === "string" && expected.rule_id.startsWith("core/") && RULE_IDS.has(expected.rule_id)
      ? rejection(manifest, expected.rule_id) : undefined;
  }
  if (manifest.class !== "byte_exact") return undefined;
  if (manifest.surface.endsWith(".sign")) {
    if (!exact(expected, "fields") || !Array.isArray(expected.fields) ||
        !expected.fields.every(pair => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string" && taggedBytes(pair[1])))
      return undefined;
    return actual => actual.ok && "fields" in actual.value &&
      canonicalJson(actual.value.fields.map(([name, field]) => [name, { b64: bytes(field) }])) === canonicalJson(expected.fields);
  }
  if (!exact(expected, "verification") ||
      !exact(expected.verification, "authorization,content,freshness,label,principal,profile,replay,signature")) return undefined;
  return actual => actual.ok && "verification" in actual.value &&
    canonicalJson(actual.value.verification) === canonicalJson(expected.verification);
}
const profileSign = (name: Profile): Surface => async (manifest, resources) => {
  try {
    const { inputs } = manifest;
    if (!exact(inputs, "key,message,options,spec") || inputs.key !== "rfc9421/ed25519") return invalid();
    const input = built(manifest, resources);
    if (!input.ok) return input;
    const pem = resources.read("sources/rfc9421/keys/ed25519_private.pem");
    if (!pem.ok) return pem;
    const signer = await Custody.local("ed25519", new TextDecoder().decode(pem.value));
    if (!signer.ok) return signer;
    try {
      const spec = decoded(inputs.spec, resources);
      const opts = decoded(inputs.options, resources);
      const options = { clock: () => opts.clock, lifetime: opts.lifetime };
      const request = { origin: spec.origin, keyid: spec.keyid, idempotencyKey: spec.idempotency_key };
      const requestOptions = { ...options, nonce: opts.nonce };
      const output = name === "service" ? await signServiceRequest(input.value, request, signer.value, requestOptions)
        : name === "authority" ? await signAuthorityRequest(input.value,
          { ...request, version: spec.version, installation: spec.installation, grant: spec.grant }, signer.value, requestOptions)
        : await signAuthorityResponse(input.value, {
          keyid: spec.keyid, requestId: spec.request_id, version: spec.version, location: spec.location,
          retryAfter: spec.retry_after, provenance: {
            operation: spec.provenance.operation, tenant: spec.provenance.tenant,
            consumerIdentity: spec.provenance.consumer_identity, consumerCredential: spec.provenance.consumer_credential,
            build: spec.provenance.build, contract: spec.provenance.contract,
          },
        }, signer.value, options);
      return output.ok ? ok({ fields: output.value.fields.slice(input.value.fields.length).map(f => [f.name, f.value] as const) }) : output;
    } finally { await signer.value.release(); }
  } catch (error) { return isRequestSealError(error) ? err(error) : invalid(); }
};
const profileVerify = (name: Profile): Surface => async (manifest, resources) => {
  try {
    const { inputs } = manifest;
    const descriptor = decoded(manifest.policy, resources);
    if (!exact(inputs, "message") || descriptor?.key !== "rfc9421/ed25519") return invalid();
    const parsed = built(manifest, resources);
    if (!parsed.ok) return parsed;
    const pem = resources.read("sources/rfc9421/keys/ed25519_public.pem");
    if (!pem.ok) return pem;
    const key = await PublicKey.import(new TextDecoder().decode(pem.value), "pem");
    if (!key.ok) return key;
    const now = decoded(manifest.now, resources);
    const policyOptions = {
      keyResolver: ({ keyid }: Readonly<{ keyid: string }>) => ok(descriptor.keyid == null
        ? { key: key.value, principal: descriptor.principal + keyid }
        : keyid === descriptor.keyid ? { key: key.value, principal: descriptor.principal } : null),
      freshness: { clock: () => now, skew: descriptor.skew }, testKeys: descriptor.test_keys,
    };
    const requestOptions = { ...policyOptions, origin: descriptor.origin, replay: "not_required" as const };
    const policy = name === "service" ? ServicePolicy.create(requestOptions)
      : name === "authority" ? AuthorityPolicy.create(requestOptions) : AuthorityResponsePolicy.create(policyOptions);
    if (!policy.ok) return policy;
    const result = name === "service" ? await verifyServiceRequest(parsed.value, policy.value)
      : name === "authority" ? await verifyAuthorityRequest(parsed.value, policy.value)
      : await verifyAuthorityResponse(parsed.value, policy.value);
    if (!result.ok) return result;
    const serialized = serializeVerification(result.value);
    if (!serialized.ok) return serialized;
    const projection = JSON.parse(new TextDecoder().decode(serialized.value));
    const { profile, content } = result.value;
    if (content === "not_required") return invalid();
    projection.content = { ...projection.content, kind: "content", unsupported: { int: String(content.unsupported.length) } };
    if (name === "authority") projection.profile.grant = Reflect.get(profile, "grant");
    if (name === "authority-response") {
      const { consumerIdentity, consumerCredential, status, ...rest } = projection.profile;
      projection.profile = { ...rest, consumer_identity: consumerIdentity, consumer_credential: consumerCredential, status: { int: String(status) } };
    }
    return ok({ verification: projection });
  } catch (error) { return isRequestSealError(error) ? err(error) : invalid(); }
};
const profiles: readonly Profile[] = ["service", "authority", "authority-response"];
const profileSurfaces: readonly (readonly [string, RepositorySurface])[] = profiles.flatMap(name => [
  [`${name}.sign`, { run: profileSign(name), expected: profileExpected }] as const,
  [`${name}.verify`, { run: profileVerify(name), expected: profileExpected }] as const,
]);

export const repositorySurfaces: ReadonlyMap<string, RepositorySurface> = new Map([
  ...profileSurfaces,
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
