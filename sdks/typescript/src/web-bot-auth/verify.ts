import { snapshotData, snapshotOptions } from "../brand.ts";
import { encodeUtf8 } from "../runtime.ts";
import { ok, err, type Result } from "../result.ts";
import {
  isContext,
  withDeadline,
  run,
  remainingMs,
  releaseContext,
  type Context,
} from "../context.ts";
import {
  isMessage,
  Message,
} from "../message/index.ts";
import { Policy } from "../policy.ts";
import { verify } from "../verify.ts";
import { callbackKey, completeReplay } from "../replay/verification.ts";
import { completed, verificationEvidence } from "../verification.ts";
import { isWebBotAuthPolicy, type WebBotAuthPolicy } from "./policy.ts";
import {
  isDiscoverySource,
  sourceOrigin,
} from "../discovery/source.ts";
import { DenySet, screenedSigners, thumbprintId, usableSigners } from "../deny_set.ts";
import { isKeySet, isResolution, type Resolution } from "../discovery/body.ts";
import { isPublicKey } from "../public_key.ts";
import {
  coreError,
  isRequestSealError,
  type CoreDetail,
} from "../errors/types.ts";
import {
  pairedDictionaries,
  validInner,
  parameters,
  identities,
  ensure,
  fail,
  bounded,
  envelope,
} from "../signature-fields.ts";
import { checkFreshness, readClock, type Interval } from "../freshness.ts";
import { claimRetention } from "../replay/claim.ts";
import { identifierBytes, libraryKey, sameScope, type KeyScope, type UseIdentity } from "../replay/commitment.ts";
import { validPurpose } from "../replay/frame.ts";
import { signedLines } from "../replay/key.ts";
import { KeyIdentity } from "../key_identity.ts";
import type { PublicKey } from "../public_key.ts";
import type { ReplayKeyPolicy } from "../policy.ts";
import type { Message as HttpMessage } from "../message/index.ts";
import type { InnerList } from "../structured-fields/index.ts";
import type { FreshnessFacts } from "../verification.ts";
import {
  agents,
  identifier,
  originAgent,
  component,
  required,
  nested,
  schemas,
  type Agent,
} from "./support.ts";
import {
  WEB_BOT_AUTH_PROFILE,
  completedEnvelope,
  type WebBotAuthVerification,
  type WebBotAuthSignature,
  type AgentPrincipal,
  type WebBotAuthReplayFacts,
} from "./verification.ts";
import { span } from "../telemetry.ts";
const testKeys = new Set(DenySet.publishedTestKeys());
function unresolved(detail: CoreDetail): never {
  return fail("agent_unresolved", "key", detail);
}
/** Read the policy clock once. The signature's times, its key and its verification share this reading. */
function freshInterval(params: Readonly<Record<string, unknown>>, p: WebBotAuthPolicy): Interval {
  const at = readClock(() => p.freshness.clock());
  if (!at.ok) throw at.error;
  const checked = checkFreshness({
    created: params.created as number,
    expires: params.expires as number,
    maxAge: p.freshness.maxAge,
    skew: p.freshness.skew,
  }, at.value);
  if (!checked.ok) throw checked.error;
  return at.value;
}
async function callback<T>(
  context: Context,
  fn: () => Promise<Result<T>> | Result<T>,
  failureDetail: CoreDetail = "untrusted_agent",
): Promise<T> {
  const r = await run(context, async () => {
    try {
      return ok(await fn());
    } catch {
      return err(coreError("agent_unresolved", "key", "source_unavailable"));
    }
  });
  if (!r.ok)
    unresolved(
      r.error.reason === "deadline_exceeded" ? "timeout" : "source_unavailable",
    );
  const s = snapshotOptions(r.value, ["ok", "value", "error"]);
  if (
    !s.ok ||
    Object.keys(s.value).length !== 2 ||
    s.value.ok !== true ||
    !Object.hasOwn(s.value, "value")
  )
    unresolved(failureDetail);
  return s.value.value as T;
}
/** Refuse a key that a test key or a denied key introduced. Held keys do not replace it. */
function provenBy(signers: readonly string[], p: WebBotAuthPolicy): void {
  if (p.testKeys === "reject") {
    ensure(usableSigners(signers), "key_fingerprint_unknown", "key");
    ensure(!signers.some((signer) => testKeys.has(signer)), "test_key_rejected", "policy");
  }
  const denial = screenedSigners(p.deny, signers);
  if (denial) fail(denial, "key");
}
async function associated(
  agent: Agent | undefined,
  params: Readonly<Record<string, unknown>>,
  p: WebBotAuthPolicy,
  c: Context,
  at: Interval,
): Promise<
  Readonly<{
    algorithm: Resolution["algorithm"];
    key: Resolution["key"];
    principal: AgentPrincipal;
    credential: null;
  }>
> {
  if (!agent) unresolved("missing_member");
  if (agent.type === "unsupported") unresolved("unsupported_type");
  // Discovery states no purpose for a key, so it cannot meet a required one.
  ensure(p.requireIssuedFor === null, "key_issued_for_mismatch", "key");
  if (agent.type === "directory" && !originAgent(agent.location))
    unresolved("not_an_origin");
  const id = identifier(agent);
  const configured = await callback(c, () =>
    p.agents(
      Object.freeze({
        identifier: id,
        location: agent.location,
        type: agent.type as "directory" | "jwks_uri" | "cimd",
      }),
    ),
  );
  if (!isKeySet(configured) && !isDiscoverySource(configured))
    unresolved("untrusted_agent");
  const source = isKeySet(configured) ? configured.source : configured;
  if (
    source.type !== agent.type ||
    identifier({ location: source.location, type: source.type }) !== id ||
    (agent.type !== "directory" &&
      source.location !== agent.location.split("#")[0]) ||
    source.maxRedirects !== 0
  )
    unresolved("source_mismatch");
  if (source.revoked.includes(params.keyid as string))
    unresolved("revoked_key");
  let resolved: Result<Resolution>;
  if (isKeySet(configured))
    resolved = await run(c, () =>
      configured.lookup(params.keyid, p.algorithms, at),
    );
  else {
    if (!p.cache) unresolved("source_unavailable");
    resolved = await p.cache.resolve(source, params.keyid, {
      algorithms: p.algorithms,
      clock: () => at,
      context: c,
    });
  }
  if (!resolved.ok)
    unresolved(
      resolved.error.reason === "deadline_exceeded"
        ? "timeout"
        : isKeySet(configured) || resolved.error.reason === "unknown_key"
          ? "unknown_key"
          : resolved.error.reason === "revoked_key"
            ? "revoked_key"
            : "source_unavailable",
    );
  const r = resolved.value;
  if (
    !isResolution(r) ||
    r.sourceType !== source.type ||
    r.location !== source.location ||
    r.origin !== sourceOrigin(new URL(source.location))
  )
    unresolved("source_mismatch");
  const thumb = await run(c, () => r.key.thumbprint());
  if (!thumb.ok) {
    if (thumb.error.reason === "deadline_exceeded") unresolved("timeout");
    unresolved("source_mismatch");
  }
  if (thumb.value !== params.keyid) unresolved("source_mismatch");
  if (
    source.type === "directory" &&
    source.requireSignedDirectory &&
    r.proof !== "signed"
  )
    unresolved("source_unavailable");
  if (r.proof === "signed") provenBy(r.proofSigners, p);
  return Object.freeze({
    algorithm: r.algorithm,
    key: r.key,
    principal: Object.freeze({
      kind: "agent",
      identifier:
        agent.type === "directory" ? id : agent.location.split("#")[0]!,
      type: agent.type,
      origin: r.origin,
      thumbprint: thumb.value,
      provenance: Object.freeze({
        sourceType: r.sourceType,
        proof: r.proof,
        fetchedAt: r.fetchedAt,
        revision: r.revision,
        address: r.address,
      }),
    }),
    credential: null,
  });
}
/** The trusted credential of a held key; its purpose is absent or a stated name. */
function heldCredential(held: Readonly<Partial<Record<"issuedFor" | "credentialId", unknown>>>): KeyScope | null {
  const purpose = Object.hasOwn(held, "issuedFor") ? held.issuedFor : null;
  if (!validPurpose(purpose)) unresolved("unknown_key");
  if (!Object.hasOwn(held, "credentialId")) return null;
  const value = identifierBytes(held.credentialId);
  if (!value || purpose === null && Object.hasOwn(held, "issuedFor")) unresolved("unknown_key");
  return Object.freeze({ kind: "credential", purpose, value });
}
async function resolve(
  agent: Agent | undefined,
  label: string,
  params: Readonly<Record<string, unknown>>,
  p: WebBotAuthPolicy,
  c: Context,
  at: Interval,
) {
  try {
    return await associated(agent, params, p, c, at);
  } catch (e) {
    if (
      !isRequestSealError(e) ||
      e.kind !== "core" ||
      e.reason !== "agent_unresolved" ||
      p.unresolved === "reject" ||
      ["revoked_key", "source_mismatch", "not_an_origin"].includes(e.detail!)
    )
      throw e;
    const result = await callback(
      c,
      () =>
        p.unresolved !== "reject"
          ? p.unresolved.heldKeys(
              Object.freeze({
                label,
                keyid: params.keyid as string,
                tag: params.tag as string,
              }),
              c,
            )
          : ok(null),
      "unknown_key",
    );
    // Held keys are public, so their identity is derived; identity and replayScope refuse.
    const r = heldAnswer(result);
    if (
      !r.ok ||
      !isPublicKey(r.value.key) ||
      !p.algorithms.some(
        (a) => JSON.stringify(a) === JSON.stringify(r.value.algorithm),
      )
    )
      unresolved("unknown_key");
    const key = r.value.key;
    const thumb = await run(c, () => key.thumbprint());
    if (!thumb.ok) {
      if (thumb.error.reason === "deadline_exceeded") unresolved("timeout");
      unresolved("unknown_key");
    }
    if (thumb.value !== params.keyid) unresolved("unknown_key");
    ensure(
      p.requireIssuedFor === null || r.value.issuedFor === p.requireIssuedFor,
      "key_issued_for_mismatch",
      "key",
    );
    const credential = heldCredential(r.value);
    return {
      algorithm: r.value.algorithm as Resolution["algorithm"],
      key,
      principal: Object.freeze({
        kind: "key" as const,
        thumbprint: thumb.value,
      }),
      credential,
    };
  }
}
function heldAnswer(value: unknown): Result<Readonly<Partial<Record<"algorithm" | "key" | "issuedFor" | "credentialId", unknown>>>> {
  let trusted = false;
  try {
    trusted = typeof value === "object" && value !== null &&
      (Object.hasOwn(value, "issuedFor") || Object.hasOwn(value, "credentialId"));
  } catch {
    unresolved("unknown_key");
  }
  return trusted
    ? snapshotData(value, ["algorithm", "key", "issuedFor", "credentialId"])
    : snapshotOptions(value, ["algorithm", "key"]);
}
type SignerFacts = Readonly<{ key: PublicKey; credential: KeyScope | null }>;
function selectedScope(kind: ReplayKeyPolicy["scope"], signature: WebBotAuthSignature, signer: SignerFacts): KeyScope | null {
  if (kind === "credential") return signer.credential;
  if (kind === "key") {
    const identity = KeyIdentity.fromPublic(signer.key);
    return identity.ok ? { kind, identity: identity.value } : null;
  }
  const { principal } = signature;
  return { kind, value: encodeUtf8(principal.kind === "key" ? principal.thumbprint : principal.identifier) };
}
function selectedUse(
  policy: ReplayKeyPolicy, signature: WebBotAuthSignature, message: HttpMessage, input: InnerList,
  fields: Parameters<typeof schemas>[0],
): UseIdentity {
  // The reference reports an absent use by scope; the two reasons trade places there.
  const credential = policy.scope === "credential";
  if (policy.identifier === "nonce") {
    const nonce = parameters(input).nonce;
    ensure(
      typeof nonce === "string" && nonce.length > 0,
      credential ? "missing_replay_identifier" : "replay_identity_mismatch",
      "replay",
    );
    return { nonce };
  }
  const operation = signedLines(message, input, policy.identifier.operation, schemas(fields));
  ensure(operation, credential ? "replay_identity_mismatch" : "missing_replay_identifier", "replay");
  return { operation };
}
/** One scope and one use shared by every selected signature. */
function sharedUse(
  policy: ReplayKeyPolicy, message: HttpMessage, fields: Parameters<typeof schemas>[0],
  signatures: readonly Readonly<{ signature: WebBotAuthSignature; input: InnerList; signer: SignerFacts }>[],
): Readonly<{ scope: KeyScope; use: UseIdentity }> {
  const scopes = signatures.map(s => selectedScope(policy.scope, s.signature, s.signer));
  const scope = scopes[0];
  ensure(scope && (scopes.length === 1 || scopes.every(other => sameScope(scope, other))), "ambiguous_replay_scope", "replay");
  const uses = signatures.map(s => selectedUse(policy, s.signature, message, s.input, fields));
  const use = uses[0]!;
  ensure(uses.every(other => JSON.stringify(other) === JSON.stringify(use)), "replay_identity_mismatch", "replay");
  return { scope, use };
}
function retained(bound: "signature" | "policy" | number, windows: readonly FreshnessFacts[], lifetime: number): number {
  const end = claimRetention(bound, windows, lifetime);
  if (!end.ok) throw end.error;
  return end.value;
}
/** Flat facts of the single signature a callback commits to. */
function callbackFacts(v: WebBotAuthSignature): WebBotAuthReplayFacts {
  const params = Object.fromEntries(
    v.signature.parameters.map(([k, b]) => [k, b.value]),
  );
  ensure(
    typeof params.nonce === "string" && params.nonce.length > 0,
    "missing_replay_identifier",
    "replay",
  );
  const principal = v.principal;
  const agent = principal.kind === "key" ? principal : Object.freeze({
    kind: principal.kind,
    identifier: principal.identifier,
    type: principal.type,
    origin: principal.origin,
    thumbprint: principal.thumbprint,
  });
  return Object.freeze({
    identifier: params.nonce,
    algorithm: v.signature.algorithm,
    keyid: params.keyid as string,
    agent,
    created: params.created as number,
    expires: params.expires as number,
    profile: WEB_BOT_AUTH_PROFILE,
  });
}
export function verifyWebBotAuth(
  message: unknown,
  policy: unknown,
  options: unknown = {},
): Promise<Result<WebBotAuthVerification>> {
  return span("webBotAuthVerify", () => verifyWebBotAuthSpanned(message, policy, options), r => r.ok ? "ok" : "error", r => r.ok ? undefined : r.error);
}
async function verifyWebBotAuthSpanned(
  message: unknown,
  policy: unknown,
  options: unknown = {},
): Promise<Result<WebBotAuthVerification>> {
  let owned: Context | undefined;
  try {
    ensure(isWebBotAuthPolicy(policy), "invalid_policy", "input");
    const p = policy;
    const o = snapshotOptions(options, [
      "representation",
      "digestState",
      "timeoutMs",
      "context",
      "capture",
    ]);
    ensure(o.ok, "invalid_options", "input");
    ensure(
      !Object.hasOwn(o.value, "capture") || typeof o.value.capture === "boolean",
      "invalid_options",
      "input",
    );
    const timeout = Object.hasOwn(o.value, "timeoutMs")
      ? o.value.timeoutMs
      : 5000;
    ensure(
      typeof timeout === "number" &&
        Number.isInteger(timeout) &&
        timeout >= 1 &&
        timeout <= 300000,
      "invalid_options",
      "input",
    );
    ensure(
      !Object.hasOwn(o.value, "context") || isContext(o.value.context),
      "invalid_options",
      "input",
    );
    const child = withDeadline({
      timeoutMs: timeout,
      ...(isContext(o.value.context) ? { parent: o.value.context } : {}),
    });
    ensure(child.ok, "invalid_options", "input");
    const c = (owned = child.value);
    ensure(
      isMessage(message) && message.kind === "request",
      "invalid_message",
      "input",
    );
    const checked = Message.create(message);
    ensure(checked.ok, "invalid_message", "input");
    const m = checked.value;
    const [inputs] = pairedDictionaries(m, p.maxSignatures);
    const selected = [...inputs].filter(
        ([, v]) => parameters(v).tag === "web-bot-auth",
      ),
      ignored = [...inputs]
        .filter(([, v]) => parameters(v).tag !== "web-bot-auth")
        .map(([k]) => k);
    ensure(
      p.untagged !== "reject" || !ignored.length,
      "unexpected_signature",
      "policy",
    );
    ensure(selected.length > 0, "no_web_bot_auth_signature", "fields");
    const members = agents(m),
      present = m.fields.some(
        (f) => f.name.toLowerCase() === "signature-agent",
      );
    const results = Object.create(null) as Record<string, WebBotAuthSignature>;
    const signers = new Map<string, SignerFacts>();
    for (const [label, input] of selected) {
      if (remainingMs(c) <= 0) unresolved("timeout");
      ensure(validInner(input), "invalid_signature_input", "fields");
      const params = parameters(input);
      ensure(thumbprintId(params.keyid), "invalid_keyid", "policy");
      ensure(
        p.testKeys === "allow" || !testKeys.has(params.keyid),
        "test_key_rejected",
        "policy",
      );
      const ids = new Set(identities(input));
      const has = (name: string, key?: string) =>
        ids.has(
          identities({
            kind: "inner_list",
            value: [component(name, key)],
            parameters: [],
          })[0]!,
        );
      ensure(
        has("@authority") || has("@target-uri"),
        "missing_required_component",
        "policy",
      );
      const agent = members.get(label);
      if (!agent && present) unresolved("missing_member");
      ensure(
        !agent || has("signature-agent", label),
        "missing_required_component",
        "policy",
      );
      ensure(
        typeof params.created === "number",
        "missing_created",
        "freshness",
      );
      ensure(
        typeof params.expires === "number",
        "missing_expires",
        "freshness",
      );
      ensure(
        params.expires > params.created &&
          params.expires - params.created <= p.maxLifetime,
        "lifetime_exceeded",
        "freshness",
      );
      const at = freshInterval(params, p);
      const resolved = await resolve(agent, label, params, p, c, at);
      const generic = Policy.create({
        algorithms: p.algorithms,
        components: required(
          p.components,
          agent ? [component("signature-agent", label)] : [],
        ),
        keyResolver: async () =>
          ok({ algorithm: resolved.algorithm, key: resolved.key }),
        freshness: { ...p.freshness, clock: () => at },
        content: p.content,
        replay: "not_required",
        maxSignatures: p.maxSignatures,
        fieldSchemas: schemas(p.fieldSchemas),
        deny: p.deny,
      });
      ensure(generic.ok, "invalid_policy", "input");
      const v = await verify(m, generic.value, {
        label,
        context: c,
        ...(Object.hasOwn(o.value, "representation")
          ? { representation: o.value.representation }
          : {}),
        ...(Object.hasOwn(o.value, "digestState")
          ? { digestState: o.value.digestState }
          : {}),
        ...(o.value.capture === true ? { capture: true } : {}),
      });
      if (!v.ok) throw v.error;
      const stamped = completed({
        ...v.value,
        profile: WEB_BOT_AUTH_PROFILE,
        principal: resolved.principal,
      }, verificationEvidence(v.value));
      if (!stamped.ok) throw stamped.error;
      results[label] = stamped.value as WebBotAuthSignature;
      signers.set(label, { key: resolved.key, credential: resolved.credential });
    }
    const evidence = nested(selected, inputs);
    let replay: WebBotAuthVerification["replay"] = "not_required";
    if (p.replay !== "not_required") {
      const windows = selected.map(([label]) => {
        const { freshness } = results[label]!;
        ensure(freshness !== "not_evaluated", "invalid_policy", "input");
        return freshness;
      });
      const clock = () => p.freshness.clock();
      if ("scope" in p.replay) {
        const { scope, use } = sharedUse(p.replay, m, p.fieldSchemas,
          selected.map(([label, input]) => ({ signature: results[label]!, input, signer: signers.get(label)! })));
        const end = retained(p.replay.retainUntil ?? "policy", windows, p.maxLifetime);
        replay = await completeReplay(libraryKey(p.replay, WEB_BOT_AUTH_PROFILE, scope, use), end, p.replay, c, [clock], windows);
      } else {
        // RFC 9421 Section 7.2.5 leaves labels uncovered. A set of signatures
        // also changes when captures are stripped or combined: claim one only.
        ensure(selected.length === 1, "unexpected_signature", "policy");
        const facts = callbackFacts(results[selected[0]![0]]!);
        const end = retained("signature", windows, p.maxLifetime);
        replay = await completeReplay(callbackKey(p.replay, facts), end, p.replay, c, [clock], windows);
      }
      for (const [label] of selected) {
        const checked = results[label]!;
        const stamped = completed({ ...checked, replay }, verificationEvidence(checked));
        if (!stamped.ok) throw stamped.error;
        results[label] = stamped.value as WebBotAuthSignature;
      }
    }
    return completedEnvelope(results, evidence, ignored, replay);
  } catch (e) {
    if (isRequestSealError(e)) return err(e);
    return err(envelope(e));
  } finally {
    if (owned) releaseContext(owned);
  }
}
