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
  type Verifier,
} from "./policy.ts";
import { resolveAlgorithm, selection, type SigningAlgorithm } from "./crypto/algorithm.ts";
import { Crypto } from "./crypto/index.ts";
import { isKeyHandle } from "./key_handle.ts";
import { isPublicKey, type PublicKey } from "./public_key.ts";
import { KeyIdentity, isKeyIdentity } from "./key_identity.ts";
import { buildWithComponents } from "./signature-base/index.ts";
import { digestField, checkDigest, isDigestState } from "./digest.ts";
import {
  label,
  dictionaries,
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
  type FreshnessFacts,
} from "./verification.ts";
import type { InnerList, Item } from "./structured-fields/index.ts";
import type { ReplayFacts } from "./replay-port.ts";
import { claimRetention } from "./replay/claim.ts";
import { identifierBytes, libraryKey, operationLines, parseScope, sameScope, type KeyScope, type OperationLines } from "./replay/commitment.ts";
import { validPurpose } from "./replay/frame.ts";
import { callbackKey, completeReplay } from "./replay/verification.ts";
import { readClock, checkFreshness } from "./freshness.ts";
import { coreError, custodyError, isRequestSealError } from "./errors/types.ts";
import { ok, err, type Result } from "./result.ts";
async function freshness(
  params: Readonly<Record<string, unknown>>,
  policy: Freshness | "not_evaluated",
  context: Context,
): Promise<Verification["freshness"]> {
  if (policy === "not_evaluated") return policy;
  const clock = await run(context, () => readClock(() => policy.clock()));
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
export async function authenticationPreflight(input: InnerList, components: InnerList, extra: Policy["extraComponents"], freshnessPolicy: Policy["freshness"] | (() => Policy["freshness"]), context: Context): Promise<Verification["freshness"]> {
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
  return freshness(parameters(input), typeof freshnessPolicy === "function" ? freshnessPolicy() : freshnessPolicy, context);
}
async function content(
  m: HttpMessage,
  input: InnerList,
  policy: Policy["content"],
  options: Readonly<Record<string, unknown>>,
): Promise<Verification["content"]> {
  if (policy === "not_required") return policy;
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
    return completeReplay(libraryKey(policy.replay, profile, scope, use), retainUntil, policy.replay, context, clock, [f]);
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
  return completeReplay(callbackKey(policy.replay, facts), retainUntil, policy.replay, context, clock, [f]);
}
const TRUST_MEMBERS = ["issuedFor", "credentialId", "identity", "replayScope"] as const;
type ResolverAnswer = Readonly<Partial<Record<"algorithm" | "key" | typeof TRUST_MEMBERS[number], unknown>>>;
/** An answer that states trusted facts must hold them as plain own data. */
function resolverAnswer(value: unknown): Readonly<{answer: ResolverAnswer; trusted: boolean}> {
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
  return {answer: r.value, trusted};
}
/** Check purpose, credential and scope against the policy and against each other. */
function signerFacts(
  answer: ResolverAnswer, trusted: boolean, algorithm: SigningAlgorithm, required: string | null,
): Readonly<{scope: KeyScope | null; identity: KeyIdentity | undefined}> {
  const key = answer.key, purpose = Object.hasOwn(answer, "issuedFor") ? answer.issuedFor : null;
  ensure(validPurpose(purpose), "key_resolver_failed", "key");
  if (trusted && isKeyHandle(key))
    ensure(JSON.stringify(key.algorithm) === JSON.stringify(algorithm), "algorithm_mismatch", "key");
  // Only a public key's resolver can assign a purpose: a handle carries none.
  ensure(purpose === null || isPublicKey(key), "key_issued_for_mismatch", "key");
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
  return {scope, identity: identity as KeyIdentity | undefined};
}
/** Prove the key identity of a verified signature, or return undefined when custody cannot. */
async function signerIdentity(
  key: unknown, exported: PublicKey | undefined, symmetric: boolean, supplied: KeyIdentity | undefined, context: Context,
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
    const actual = await key.identity(context);
    if (!actual.ok) return undefined;
    if (actual.value.kind !== "unknown" || !supplied) return agreed(actual.value);
    ensure(supplied.kind === "symmetric", "key_resolver_failed", "key");
    return supplied;
  }
  ensure(!supplied, "key_resolver_failed", "key");
  return undefined;
}
type ParsedSignature = Readonly<{input: InnerList; signature: Item}>;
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
    ensure(keys.every(k => typeof k === "string" && ["label", "representation", "digestState", "context"].includes(k)), "invalid_options", "input");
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
      const [inputs, signatures] = dictionaries(m, policy.maxSignatures);
      ensure(JSON.stringify([...inputs.keys()].sort()) === JSON.stringify([...signatures.keys()].sort()), "label_mismatch", "fields");
      ensure(inputs.has(a.label), "unknown_label", "fields");
      input = inputs.get(a.label)!; signature = signatures.get(a.label)! as Item;
    }
    ensure(validInner(input), "invalid_signature_input", "fields");
    const params = parameters(input);
    ensure(
      params.nonce === undefined ||
        (typeof params.nonce === "string" &&
          params.nonce.length <= SIGNATURE_MAX_BYTES),
      "limit",
      "input",
    );
    const fresh = await authenticationPreflight(input, policy.components, policy.extraComponents, policy.freshness, c.value);
    ensure(
      !Object.hasOwn(params, "alg") ||
        policy.algorithms.some(a => typeof a === "string" && a === params.alg),
      "algorithm_not_permitted",
      "policy",
    );
    const resolution = await run(c.value, async (context) => {
      try {
        return ok(await policy.keyResolver(
          Object.freeze({
            keyid: (params.keyid ?? null) as string | null,
            label: a.label as string,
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
    ensure(resolved.ok && resolved.value.ok === true && Object.hasOwn(resolved.value, "value"), "key_resolver_failed", "key");
    ensure(resolved.value.value !== null, "unknown_key", "key");
    const {answer: binding, trusted} = resolverAnswer(resolved.value.value);
    const selected = resolveAlgorithm(binding.algorithm),
      algorithm = selected.ok ? selection(selected.value) as SigningAlgorithm : null,
      key = binding.key;
    ensure(
      algorithm !== null &&
        Object.hasOwn(binding, "algorithm") &&
        Object.hasOwn(binding, "key") &&
        (typeof key === "function" || isPublicKey(key) || isKeyHandle(key)),
      "key_resolver_failed",
      "key",
    );
    ensure(selected.ok && (selected.value.family !== "hmac" || typeof key === "function" || isKeyHandle(key)), "key_resolver_failed", "key");
    const signer = signerFacts(binding, trusted, algorithm, policy.requireIssuedFor);
    const keyScoped = policy.replay !== "not_required" && "scope" in policy.replay && policy.replay.scope === "key";
    const symmetric = selected.value.family === "hmac";
    let exported: PublicKey | undefined;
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
    const base = buildWithComponents(m, input, { fieldSchemas: policy.fieldSchemas });
    if (!base.ok)
      fail("signature_base_failed", "crypto", base.error.reason as "limit");
    const checked = await run(c.value, async (context) => {
      try {
        const sig = new Uint8Array(signature.value.value as Uint8Array),
          data = new Uint8Array(base.value.bytes);
        const r =
          typeof key === "function"
            ? await (key as Verifier)(algorithm, data, sig, context)
            : isKeyHandle(key)
              ? await key.verify(algorithm, sig, data, context)
              : await Crypto.verify(algorithm, key, sig, data);
        if (typeof key === "function") {
          const result = snapshotOptions(r, ["ok", "value", "error"]);
          if (result.ok && Object.keys(result.value).length === 2) {
            const v = result.value;
            if (v.ok === true && Object.hasOwn(v, "value")) {
              if (v.value === true) return ok(true as const);
              if (v.value === false) return err(coreError("invalid_signature", "crypto"));
            }
            if (v.ok === false && Object.hasOwn(v, "error")) return err(coreError("invalid_signature", "crypto"));
          }
        } else {
          if (r && r.ok === true && r.value === true) {
            if (!keyScoped || symmetric || !isKeyHandle(key)) return ok(true as const);
            // The exported key identifies the signer only after it verifies the same signature.
            const held = await key.publicKey(context);
            const proof = held.ok ? await Crypto.verify(algorithm, held.value, sig, data) : held;
            if (held.ok && proof.ok) {
              exported = held.value;
              return ok(true as const);
            }
            return err(coreError(!proof.ok && proof.error.kind === "crypto" && proof.error.reason === "invalid_signature" ? "invalid_signature" : "verifier_failed", "crypto"));
          }
          if (r && r.ok === false && r.error && (r.error.kind === "crypto" || r.error.kind === "custody") && r.error.reason === "invalid_signature")
            return err(coreError("invalid_signature", "crypto"));
        }
        return err(coreError("verifier_failed", "crypto"));
      } catch {
        return err(coreError("verifier_failed", "crypto"));
      }
    });
    if (!checked.ok) {
      if (checked.error.kind === "core" || (checked.error.kind === "custody" && checked.error.reason === "deadline_exceeded")) throw checked.error;
      fail("verifier_failed", "crypto");
    }
    if (remainingMs(c.value) <= 0) throw custodyError("deadline_exceeded");
    const contentResult = policy.content === "not_required" ? ok("not_required" as const) : await run(c.value, async () => {
      try { return ok(await content(m, input, policy.content, a)); }
      catch (e) { return err(bounded(e, "digest_unsupported", "content")); }
    });
    if (!contentResult.ok) {
      if (contentResult.error.kind === "custody" && contentResult.error.reason === "deadline_exceeded") throw contentResult.error;
      if (contentResult.error.kind === "core") throw contentResult.error;
      fail("digest_unsupported", "content");
    }
    let identity: KeyIdentity | undefined;
    if (keyScoped || signer.identity) {
      const proven = await run(c.value, async context => {
        try { return ok(await signerIdentity(key, exported, symmetric, signer.identity, context)); }
        catch (e) { return err(bounded(e, "key_resolver_failed", "key")); }
      });
      if (!proven.ok) throw proven.error;
      identity = proven.value;
    }
    const replayFacts = await replay(params, algorithm, fresh, policy, c.value, profile, {scope: signer.scope, identity, components: base.value.components});
    const result = completed({
      label: a.label as string,
      signature: {
        algorithm,
        covered: input.value.map(item => [item.value.value as string, item.parameters] as const),
        parameters: input.parameters,
        keyid: (params.keyid ?? null) as string | null,
        crypto: "valid",
      },
      profile, content: contentResult.value, freshness: fresh,
      replay: replayFacts, principal: "unattributed", authorization: "not_evaluated",
    });
    return result;
  } catch (e) {
    if (isRequestSealError(e) && e.kind === "custody" && e.reason === "deadline_exceeded") return err(e);
    return err(envelope(e));
  }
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
 * @param options - `{label, context?, representation?, digestState?}`. `representation` is a
 *   complete retained Body and needs a `"representation"` content policy. `digestState` is a
 *   DigestState of the policy's content kind that you fed with a streamed body; verify finishes
 *   it. The two are mutually exclusive.
 * @returns `ok(verification)`, or a bounded error such as `core` `crypto.invalid_signature`,
 *   `freshness.expired`, `content.digest_mismatch`, `key.unknown_key`, or `replay.replayed`.
 * @see [Signing and verifying guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/signing-and-verifying.md),
 *   [reference](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/sign-and-verify.md), and the
 *   [error reasons](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/errors.md).
 */
export function verify(message: unknown, policy: unknown, options: unknown): Promise<Result<Verification>> {
  // The public entry carries the telemetry span; internal per-label calls do not.
  return span("verify", () => verifyLabel(message, policy, options), r => r.ok ? "ok" : "error", r => r.ok ? undefined : r.error);
}
