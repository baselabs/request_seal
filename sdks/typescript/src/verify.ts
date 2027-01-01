import { snapshotData, snapshotOptions } from "./brand.ts";
import { isContext, withDeadline, run, remainingMs, releaseContext, type Context } from "./context.ts";
import { SIGNATURE_MAX_BYTES } from "./constants.ts";
import {
  isMessage,
  isBody,
  Message,
  type Message as HttpMessage,
} from "./message/index.ts";
import {
  isPolicy,
  type Policy,
  type Freshness,
  type ContentPolicy,
} from "./policy.ts";
import { resolveAlgorithm, selection, type SigningAlgorithm } from "./crypto/algorithm.ts";
import { Crypto } from "./crypto/index.ts";
import { screened } from "./deny_set.ts";
import { isKeyHandle, verifyExactKey, type KeyHandle } from "./key_handle.ts";
import { isPublicKey, type PublicKey } from "./public_key.ts";
import { KeyIdentity, identitySalt, isKeyIdentity, saltedBy } from "./key_identity.ts";
import { buildWithComponents } from "./signature-base/index.ts";
import { digestField, checkDigest, isDigestState, type DigestFacts } from "./digest.ts";
import {
  label,
  pairedDictionaries,
  validInner,
  parameters,
  identities,
  ensure,
  fail,
  bounded,
  envelope,
} from "./signature-fields.ts";
import { span } from "./telemetry.ts";
import {
  completed,
  type Verification,
  type VerificationEvidence,
  type FreshnessFacts,
} from "./verification.ts";
import type { InnerList, Item } from "./structured-fields/index.ts";
import type { ReplayFacts } from "./replay-port.ts";
import { claimRetention } from "./replay/claim.ts";
import { identifierBytes, libraryKey, operationLines, parseScope, sameScope, type KeyScope, type OperationLines } from "./replay/commitment.ts";
import { validPurpose } from "./replay/frame.ts";
import { callbackKey, completeReplay } from "./replay/verification.ts";
import { readClock, checkFreshness, type Interval } from "./freshness.ts";
import { coreError, custodyError, discoveryKeyOutcome, isRequestSealError } from "./errors/types.ts";
import { ok, err, type Result } from "./result.ts";
async function freshness(
  params: Readonly<Record<string, unknown>>,
  policy: Freshness | "not_evaluated",
  context: Context,
  at?: Interval,
): Promise<Verification["freshness"]> {
  if (policy === "not_evaluated") return policy;
  const clock = at ? ok(at) : await run(context, () => readClock(() => policy.clock()));
  if (!clock.ok && clock.error.kind === "custody" && clock.error.reason === "deadline_exceeded") throw clock.error;
  ensure(clock.ok, "invalid_clock", "freshness");
  const checked = checkFreshness({
    created: (params.created ?? null) as number | null,
    expires: (params.expires ?? null) as number | null,
    maxAge: policy.maxAge,
    skew: policy.skew,
  }, clock.value, policy.requireExpires);
  if (!checked.ok) throw checked.error;
  return checked.value;
}
/** Internal coverage/freshness pipeline shared by selected verification and preflight. */
export async function authenticationPreflight(input: InnerList, components: InnerList, extra: Policy["extraComponents"], freshnessPolicy: Policy["freshness"] | (() => Policy["freshness"]), context: Context, at?: Interval): Promise<Verification["freshness"]> {
  const covered = new Set(identities(input)),
    needed = new Set(identities(components));
  ensure(
    [...needed].every((id) => covered.has(id)),
    "missing_required_component",
    "policy",
  );
  ensure(
    extra === "allow" ||
      [...covered].every((id) => needed.has(id)),
    "unexpected_component",
    "policy",
  );
  return freshness(parameters(input), typeof freshnessPolicy === "function" ? freshnessPolicy() : freshnessPolicy, context, at);
}
/** The signature must cover the whole digest field in the section the policy names. */
function digestCoverage(input: InnerList, policy: ContentPolicy): void {
  const name = policy.kind === "content" ? "content-digest" : "repr-digest";
  ensure(
    input.value.some(
      (item) =>
        item.value.value === name &&
        item.parameters.every(
          ([k, v]) =>
            (policy.section === "trailers" ? ["tr", "sf"] : ["sf"]).includes(
              k,
            ) &&
            v.kind === "boolean" &&
            v.value === true,
        ) &&
        item.parameters.some(([k]) => k === "tr") ===
          (policy.section === "trailers"),
    ),
    "digest_not_covered",
    "content",
  );
}
async function content(
  m: HttpMessage,
  policy: ContentPolicy,
  options: Readonly<Record<string, unknown>>,
): Promise<DigestFacts> {
  const expected = digestField(m, policy.kind, policy.section);
  if (!expected.ok) {
    if (expected.error.reason === "limit") fail("limit", "input");
    fail("digest_unsupported", "content");
  }
  const names = expected.value.value
    .filter(([k]) => k === "sha-256" || k === "sha-512")
    .map(([k]) => k);
  ensure(
    names.length > 0 && names.every((k) => policy.algorithms.includes(k)),
    "digest_unsupported",
    "content",
  );
  const checked = await checkDigest(m, policy.kind, {
    section: policy.section,
    ...(Object.hasOwn(options, "representation")
      ? { representation: options.representation }
      : {}),
    ...(Object.hasOwn(options, "digestState")
      ? { digestState: options.digestState }
      : {}),
  });
  if (!checked.ok) {
    if (checked.error.reason === "mismatch") fail("digest_mismatch", "content");
    if (
      ["invalid_body", "body_unavailable", "representation_required"].includes(
        checked.error.reason,
      )
    )
      fail("body_unavailable", "content");
    if (checked.error.reason === "limit") fail("limit", "input");
    fail("digest_unsupported", "content");
  }
  return checked.value;
}
/** Check the body once for each distinct digest rule when several signatures share the checks. */
async function contentResult(
  m: HttpMessage,
  policy: ContentPolicy,
  options: Readonly<Record<string, unknown>>,
  checks?: Map<string, Result<DigestFacts>>,
): Promise<Result<DigestFacts>> {
  const rule = JSON.stringify([policy.kind, policy.section, [...policy.algorithms].sort()]);
  const known = checks?.get(rule);
  if (known) return known;
  let result: Result<DigestFacts>;
  try { result = ok(await content(m, policy, options)); }
  catch (e) { result = err(bounded(e, "digest_unsupported", "content")); }
  checks?.set(rule, result);
  return result;
}
async function replay(
  params: Readonly<Record<string, unknown>>,
  algorithm: SigningAlgorithm,
  fresh: Verification["freshness"],
  policy: Policy,
  context: Context,
  profile: ReplayFacts["profile"],
  signer: Readonly<{scope: KeyScope | null; identity: KeyIdentity | undefined; components: OperationLines}>,
): Promise<Verification["replay"]> {
  if (policy.replay === "not_required") return policy.replay;
  const library = "scope" in policy.replay;
  ensure(
    library || typeof params.nonce === "string" && params.nonce.length > 0,
    "missing_replay_identifier",
    "replay",
  );
  ensure(fresh !== "not_evaluated" && policy.freshness !== "not_evaluated", "invalid_policy", "input");
  const freshnessPolicy = policy.freshness;
  const f = fresh as FreshnessFacts;
  const retained = claimRetention("scope" in policy.replay ? policy.replay.retainUntil ?? "policy" : "signature", [f]);
  if (!retained.ok) {
    if (retained.error.kind === "core") throw retained.error;
    // Unreachable: branded Policy and authenticated freshness already validate
    // every retention option; the only remaining rejection is core retention_exceeded.
    fail("invalid_policy", "input");
  }
  const retainUntil = retained.value;
  const clock = () => freshnessPolicy.clock();
  if ("scope" in policy.replay) {
    const {scope: kind, identifier} = policy.replay;
    const scope: KeyScope | null = kind === "key" ? {kind, identity: signer.identity}
      : signer.scope?.kind === kind ? signer.scope : null;
    const use = identifier === "nonce" ? {nonce: params.nonce} : {operation: operationLines(identifier.operation, signer.components)};
    return completeReplay(libraryKey(policy.replay, profile, scope, use), retainUntil, policy.replay, context, [clock], [f]);
  }
  const facts: ReplayFacts = Object.freeze({
    identifier: params.nonce as string,
    algorithm,
    keyid: (params.keyid ?? null) as string | null,
    tag: (params.tag ?? null) as string | null,
    created: f.created,
    expires: f.expires,
    profile,
  });
  return completeReplay(callbackKey(policy.replay, facts), retainUntil, policy.replay, context, [clock], [f]);
}
const TRUST_MEMBERS = ["issuedFor", "credentialId", "identity", "replayScope"] as const;
type ResolverAnswer = Readonly<Partial<Record<"algorithm" | "key" | typeof TRUST_MEMBERS[number], unknown>>>;
/** An answer that states trusted facts must hold them as plain own data. */
function resolverAnswer(value: unknown): ResolverAnswer {
  let trusted: boolean;
  try {
    trusted = typeof value === "object" && value !== null && TRUST_MEMBERS.some(member => Object.hasOwn(value, member));
  } catch {
    return fail("key_resolver_failed", "key");
  }
  const r: Result<ResolverAnswer> = trusted
    ? snapshotData(value, ["algorithm", "key", ...TRUST_MEMBERS])
    : snapshotOptions(value, ["algorithm", "key"]);
  ensure(r.ok, "key_resolver_failed", "key");
  return r.value;
}
/** What the verifier holds about the signer besides its key. */
type SignerFacts = Readonly<{purpose: string | null; scope: KeyScope | null; identity: KeyIdentity | undefined}>;
/** Check purpose, credential and scope against the policy and against each other. */
function signerFacts(
  answer: ResolverAnswer, algorithm: SigningAlgorithm, required: string | null,
): SignerFacts {
  const key = answer.key, own = isKeyHandle(key) ? key.issuedFor : null;
  const purpose = Object.hasOwn(answer, "issuedFor") ? answer.issuedFor : own;
  ensure(validPurpose(purpose), "key_resolver_failed", "key");
  if (isKeyHandle(key)) {
    ensure(JSON.stringify(key.algorithm) === JSON.stringify(algorithm), "algorithm_mismatch", "key");
    // A handle states its own purpose. The resolver can only repeat it.
    ensure(purpose === own, "key_issued_for_mismatch", "key");
  }
  ensure(purpose === required, "key_issued_for_mismatch", "key");
  ensure(purpose === null || typeof algorithm === "string", "algorithm_mismatch", "key");
  const identity = answer.identity;
  ensure(!Object.hasOwn(answer, "identity") || isKeyIdentity(identity), "key_resolver_failed", "key");
  const stated = Object.hasOwn(answer, "replayScope") && answer.replayScope !== null;
  let scope = stated ? parseScope(answer.replayScope) : null;
  if (Object.hasOwn(answer, "credentialId")) {
    const value = identifierBytes(answer.credentialId);
    ensure(value, "key_resolver_failed", "key");
    const credential: KeyScope = {kind: "credential", purpose, value};
    ensure(!stated || sameScope(scope, credential), "key_resolver_failed", "key");
    scope = credential;
  }
  return {purpose, scope, identity: identity as KeyIdentity | undefined};
}
function unknownIdentity(): KeyIdentity {
  const unknown = KeyIdentity.unknown();
  ensure(unknown.ok, "verifier_failed", "crypto");
  return unknown.value;
}
/** Compute an HMAC key's tag under the policy salt. A stated tag for that salt must still match. */
async function saltedIdentity(
  key: KeyHandle, salt: Uint8Array, supplied: KeyIdentity | undefined, context: Context,
): Promise<KeyIdentity> {
  const tag = await key.saltedIdentity(salt, context);
  const computed = tag.ok && tag.value.kind === "symmetric" ? tag.value : undefined;
  if (!supplied || supplied.kind === "unknown") return computed ?? unknownIdentity();
  ensure(saltedBy(supplied, salt), "key_resolver_failed", "key");
  const same = computed && KeyIdentity.same(computed, supplied);
  ensure(computed && same && same.ok && same.value, "key_identity_changed", "key");
  return computed;
}
/**
 * Prove the key identity of a verified signature. An unknown identity means custody cannot tell
 * the key from another one; undefined means custody failed or contradicted the verified key.
 */
async function signerIdentity(
  key: unknown, exported: PublicKey | undefined, symmetric: boolean, salt: Uint8Array | null,
  supplied: KeyIdentity | undefined, context: Context,
): Promise<KeyIdentity | undefined> {
  const agreed = (actual: KeyIdentity): KeyIdentity => {
    if (supplied) {
      const same = KeyIdentity.same(actual, supplied);
      ensure(same.ok && same.value, "key_resolver_failed", "key");
    }
    return actual;
  };
  const publicKey = isPublicKey(key) ? key : exported;
  if (publicKey) {
    const actual = KeyIdentity.fromPublic(publicKey);
    ensure(actual.ok, "key_resolver_failed", "key");
    if (isKeyHandle(key)) {
      const claimed = await key.identity(context);
      const same = claimed.ok && KeyIdentity.same(claimed.value, actual.value);
      if (!same || !same.ok || !same.value) return undefined;
    }
    return agreed(actual.value);
  }
  if (isKeyHandle(key) && symmetric) {
    if (salt) return saltedIdentity(key, salt, supplied, context);
    const actual = await key.identity(context);
    if (!actual.ok) return undefined;
    if (actual.value.kind !== "unknown" || !supplied) return agreed(actual.value);
    ensure(supplied.kind === "symmetric" && !identitySalt(supplied), "key_resolver_failed", "key");
    return supplied;
  }
  ensure(!supplied, "key_resolver_failed", "key");
  return undefined;
}
type ParsedSignature = Readonly<{input: InnerList; signature: Item}>;
/** What several signature checks of one message share: the trusted time, the identity salt and equal results. */
export type SharedChecks = Readonly<{
  /** The reading that judges every signature, or null when no policy has a clock. */
  now: Interval | null;
  salt: Uint8Array | null;
  /** Signature bases of one label by field schemas. */
  bases: Map<string, ReturnType<typeof buildWithComponents>>;
  digests: Map<string, Result<DigestFacts>>;
}>;
/** One verified signature with the facts that stay out of its Verification. */
export type LabelEvidence = Readonly<{
  verification: Verification;
  /** The proven identity. It is always present under shared checks. */
  identity: KeyIdentity | undefined;
  /** The derived components in covered order. */
  components: OperationLines;
}>;
function signatureBase(m: HttpMessage, input: InnerList, policy: Policy, shared: SharedChecks | undefined): ReturnType<typeof buildWithComponents> {
  const build = () => buildWithComponents(m, input, { fieldSchemas: policy.fieldSchemas });
  if (!shared) return build();
  const schemas = JSON.stringify(Object.keys(policy.fieldSchemas).sort().map(name => [name, policy.fieldSchemas[name]]));
  const base = shared.bases.get(schemas) ?? build();
  shared.bases.set(schemas, base);
  return base;
}
export async function verifyLabel(
  message: unknown,
  policy: unknown,
  options: unknown,
  parsed?: ParsedSignature,
  profile: ReplayFacts["profile"] = Object.freeze({name: "rfc9421"}),
): Promise<Result<Verification>> {
  try {
    // Reserved stamps have their own bounded reason even when other options reject.
    ensure(options !== null && typeof options === "object" && !Array.isArray(options), "invalid_options", "input");
    const keys = Reflect.ownKeys(options);
    // Read all own values once before applying the reference's reserved-key order.
    const own = Object.create(null) as Record<PropertyKey, unknown>;
    for (const key of keys) own[key] = Reflect.get(options, key);
    const a = Object.freeze(own);
    ensure(!Object.hasOwn(a, "profile") && !Object.hasOwn(a, "principal"), "invalid_profile", "input");
    ensure(keys.every(k => typeof k === "string" && ["label", "representation", "digestState", "context", "capture"].includes(k)), "invalid_options", "input");
    ensure(!Object.hasOwn(a, "capture") || typeof a.capture === "boolean", "invalid_options", "input");
    ensure(label(a.label), "invalid_options", "input");
    ensure(isPolicy(policy), "invalid_policy", "input");
    ensure(
      !(Object.hasOwn(a, "representation") && Object.hasOwn(a, "digestState")),
      "invalid_options",
      "input",
    );
    if (Object.hasOwn(a, "representation"))
      ensure(
        policy.content !== "not_required" &&
          policy.content.kind === "representation" &&
          isBody(a.representation),
        "invalid_options",
        "input",
      );
    if (Object.hasOwn(a, "digestState"))
      ensure(
        policy.content !== "not_required" &&
          isDigestState(a.digestState) &&
          a.digestState.kind === policy.content.kind,
        "invalid_options",
        "input",
      );
    const c = Object.hasOwn(a, "context")
      ? isContext(a.context)
        ? ok(a.context)
        : err(coreError("invalid_options", "input"))
      : withDeadline();
    ensure(c.ok, "invalid_options", "input");
    ensure(isMessage(message), "invalid_message", "input");
    const validated = parsed ? ok(message) : Message.create(message);
    ensure(validated.ok, "invalid_message", "input");
    const m = validated.value;
    let input: InnerList, signature: Item;
    if (parsed) { input = parsed.input; signature = parsed.signature; }
    else {
      const [inputs, signatures] = pairedDictionaries(m, policy.maxSignatures);
      ensure(inputs.has(a.label), "unknown_label", "fields");
      input = inputs.get(a.label)!; signature = signatures.get(a.label)! as Item;
    }
    const evidence = await checkLabel(m, policy, a.label, {input, signature}, c.value, profile, a);
    return ok(evidence.verification);
  } catch (e) {
    if (isRequestSealError(e) && e.kind === "custody" && e.reason === "deadline_exceeded") return err(e);
    return err(envelope(e));
  }
}
/** Check one parsed signature under one policy. It throws the bounded error of the first failed step. */
export async function checkLabel(
  m: HttpMessage,
  policy: Policy,
  name: string,
  {input, signature}: ParsedSignature,
  c: Context,
  profile: ReplayFacts["profile"],
  options: Readonly<Record<string, unknown>>,
  shared?: SharedChecks,
): Promise<LabelEvidence> {
  ensure(validInner(input), "invalid_signature_input", "fields");
  const params = parameters(input);
  ensure(
    params.nonce === undefined ||
      (typeof params.nonce === "string" &&
        params.nonce.length <= SIGNATURE_MAX_BYTES),
    "limit",
    "input",
  );
  const fresh = await authenticationPreflight(input, policy.components, policy.extraComponents, policy.freshness, c, shared?.now ?? undefined);
  ensure(
    !Object.hasOwn(params, "alg") ||
      policy.algorithms.some(a => typeof a === "string" && a === params.alg),
    "algorithm_not_permitted",
    "policy",
  );
  const resolution = await run(c, async (context) => {
    try {
      return ok(await policy.keyResolver(
        Object.freeze({
          keyid: (params.keyid ?? null) as string | null,
          label: name,
          tag: (params.tag ?? null) as string | null,
        }),
        context,
      ));
    } catch {
      return err(coreError("key_resolver_failed", "key"));
    }
  });
  if (!resolution.ok) {
    if (resolution.error.kind === "custody" && resolution.error.reason === "deadline_exceeded") throw resolution.error;
    fail("key_resolver_failed", "key");
  }
  // Callback failures are data. Only run's own cancellation may carry a deadline.
  const resolved = snapshotOptions(resolution.value, ["ok", "value", "error"]);
  if (resolved.ok && resolved.value.ok === false)
    fail(discoveryKeyOutcome(resolved.value.error) ?? "key_resolver_failed", "key");
  ensure(resolved.ok && resolved.value.ok === true && Object.hasOwn(resolved.value, "value"), "key_resolver_failed", "key");
  ensure(resolved.value.value !== null, "unknown_key", "key");
  const binding = resolverAnswer(resolved.value.value);
  const selected = resolveAlgorithm(binding.algorithm),
    algorithm = selected.ok ? selection(selected.value) as SigningAlgorithm : null,
    key = binding.key;
  ensure(
    algorithm !== null &&
      Object.hasOwn(binding, "algorithm") &&
      Object.hasOwn(binding, "key") &&
      (isPublicKey(key) || isKeyHandle(key)),
    "key_resolver_failed",
    "key",
  );
  ensure(selected.ok && (selected.value.family !== "hmac" || isKeyHandle(key)), "key_resolver_failed", "key");
  const signer = signerFacts(binding, algorithm, policy.requireIssuedFor);
  const keyScoped = policy.replay !== "not_required" && "scope" in policy.replay && policy.replay.scope === "key";
  const identified = keyScoped || shared !== undefined;
  const symmetric = selected.value.family === "hmac";
  const capture = options.capture === true, {deny} = policy;
  let exported: PublicKey | undefined, proven = isPublicKey(key) ? key : undefined;
  ensure(
    !Object.hasOwn(params, "alg") || (typeof algorithm === "string" && params.alg === algorithm),
    "algorithm_mismatch",
    "policy",
  );
  ensure(
    policy.algorithms.some(a => JSON.stringify(a) === JSON.stringify(algorithm)),
    "algorithm_not_permitted",
    "policy",
  );
  ensure(!capture || !symmetric, "invalid_options", "input");
  // A symmetric key has no public half to compare. A handle states its key in the call that uses it.
  ensure(!deny || !symmetric, "key_fingerprint_unknown", "key");
  const denial = isPublicKey(key) ? await screened(deny, key) : undefined;
  if (denial) fail(denial, "key");
  const base = signatureBase(m, input, policy, shared);
  if (!base.ok)
    fail("signature_base_failed", "crypto", base.error.reason as "limit");
  const checked = await run(c, async (context) => {
    try {
      const sig = new Uint8Array(signature.value.value as Uint8Array),
        data = new Uint8Array(base.value.bytes);
      const use = {issuedFor: signer.purpose, operation: "http", deny} as const;
      let r: Result<unknown>;
      if (!isKeyHandle(key)) r = await Crypto.verify(algorithm, key, sig, data);
      else if (symmetric || !identified && !capture && !deny) r = await key.verify(algorithm, sig, data, context, use);
      else {
        // The stated key identifies the signer only because it verifies the same signature.
        const held = await verifyExactKey(key, algorithm, sig, data, context, use, capture);
        if (held.ok) proven = held.value;
        if (held.ok && identified) exported = held.value;
        r = held;
      }
      if (r.ok) return ok(true as const);
      if (r.error.kind === "custody") {
        const {reason} = r.error;
        if (reason === "key_denied" || reason === "key_fingerprint_unknown" && deny) return err(coreError(reason, "key"));
        // Nothing was denied here: the caller asked to record a key that custody cannot read.
        if (reason === "key_fingerprint_unknown" && capture) return err(coreError("invalid_options", "input"));
      }
      const rejected = (r.error.kind === "crypto" || r.error.kind === "custody") && r.error.reason === "invalid_signature";
      return err(coreError(rejected ? "invalid_signature" : "verifier_failed", "crypto"));
    } catch {
      return err(coreError("verifier_failed", "crypto"));
    }
  });
  if (!checked.ok) {
    if (checked.error.kind === "core" || (checked.error.kind === "custody" && checked.error.reason === "deadline_exceeded")) throw checked.error;
    fail("verifier_failed", "crypto");
  }
  if (remainingMs(c) <= 0) throw custodyError("deadline_exceeded");
  const rule = policy.content;
  if (rule !== "not_required") digestCoverage(input, rule);
  const body = rule === "not_required" ? ok("not_required" as const) : await run(c, () => contentResult(m, rule, options, shared?.digests));
  if (!body.ok) {
    if (body.error.kind === "custody" && body.error.reason === "deadline_exceeded") throw body.error;
    if (body.error.kind === "core") throw body.error;
    fail("digest_unsupported", "content");
  }
  let identity: KeyIdentity | undefined;
  if (identified || signer.identity) {
    const identification = await run(c, async context => {
      try { return ok(await signerIdentity(key, exported, symmetric, shared ? shared.salt : policy.keyIdentitySalt, signer.identity, context)); }
      catch (e) { return err(bounded(e, "key_resolver_failed", "key")); }
    });
    if (!identification.ok) throw identification.error;
    identity = identification.value;
    ensure(!shared || identity, "verifier_failed", "crypto");
  }
  const replayFacts = await replay(params, algorithm, fresh, policy, c, profile, {scope: signer.scope, identity, components: base.value.components});
  ensure(!capture || proven, "verifier_failed", "crypto");
  const evidence: VerificationEvidence | undefined = capture && proven ? Object.freeze({
    key: proven,
    base: new Uint8Array(base.value.bytes),
    signature: new Uint8Array(signature.value.value as Uint8Array),
  }) : undefined;
  const result = completed({
    label: name,
    signature: {
      algorithm,
      covered: input.value.map(item => [item.value.value as string, item.parameters] as const),
      parameters: input.parameters,
      keyid: (params.keyid ?? null) as string | null,
      crypto: "valid",
    },
    profile, content: body.value, freshness: fresh,
    replay: replayFacts, principal: "unattributed", authorization: "not_evaluated",
  }, evidence);
  if (!result.ok) throw result.error;
  return {verification: result.value, identity, components: base.value.components};
}

/**
 * Verify one HTTP signature under an explicit branded policy.
 *
 * Checks exactly the named label; it never tries other labels. Success means the
 * cryptography, coverage, freshness, content, and replay layers all passed. It does not
 * authorize: the Verification records `authorization: "not_evaluated"`.
 *
 * @param message - A branded Message carrying the signature.
 * @param policy - A branded Policy from `Policy.create`.
 * @param options - `{label, context?, representation?, digestState?, capture?}`. `representation` is a
 *   complete retained Body and needs a `"representation"` content policy. `digestState` is a
 *   DigestState of the policy's content kind that you fed with a streamed body; verify finishes
 *   it. The two are mutually exclusive. `capture: true` keeps the verified public key, the exact
 *   signed bytes, and the signature for `VerificationRecord.fromVerification`. It refuses
 *   symmetric algorithms.
 * @returns `ok(verification)`, or a bounded error such as `core` `crypto.invalid_signature`,
 *   `freshness.expired`, `content.digest_mismatch`, `key.unknown_key`, `key.key_denied`, or
 *   `replay.replayed`.
 * @see [Signing and verifying guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/signing-and-verifying.md),
 *   [reference](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/sign-and-verify.md), and the
 *   [error reasons](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/errors.md).
 */
export function verify(message: unknown, policy: unknown, options: unknown): Promise<Result<Verification>> {
  // The public entry carries the telemetry span; internal per-label calls do not.
  return span("verify", () => verifyLabel(message, policy, options), r => r.ok ? "ok" : "error", r => r.ok ? undefined : r.error);
}
