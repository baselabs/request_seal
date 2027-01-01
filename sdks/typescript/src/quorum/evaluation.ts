import { applicable, isAcceptSignature, type AcceptSignature } from "../accept-signature.ts";
import { snapshotOptions } from "../brand.ts";
import { TIMEOUT_DEFAULT_MS, TIMEOUT_MAX_MS } from "../constants.ts";
import { isContext, releaseContext, remainingMs, run, withDeadline, type Context } from "../context.ts";
import { coreError, isRequestSealError } from "../errors/types.ts";
import { readClocks, type ClockReading } from "../freshness.ts";
import { identitySalt, identityValue, saltedBy, type KeyIdentity } from "../key_identity.ts";
import { isMessage, Message, type Message as HttpMessage } from "../message/index.ts";
import { claimRetention, hex } from "../replay/claim.ts";
import { libraryKey, operationLines, type KeyScope, type UseIdentity } from "../replay/commitment.ts";
import { wireIdentifiers } from "../replay/frame.ts";
import { completeReplay } from "../replay/verification.ts";
import { err, ok, type Result } from "../result.ts";
import { compareCodePoints, ensure, envelope, fail, identities, pairedDictionaries, parameters } from "../signature-fields.ts";
import type { InnerList, Item } from "../structured-fields/index.ts";
import { span } from "../telemetry.ts";
import type { Verification } from "../verification.ts";
import { checkLabel, type SharedChecks } from "../verify.ts";
import { assign, classify, publicKeyVertex, symmetricKeyVertex, UNKNOWN_KEY, Work, type Candidate } from "./assignment.ts";
import { isQuorum, preparedQuorum, selects, verificationBudget, type PreparedSlot, type Quorum } from "./policy.ts";
import { completedQuorum, type NonqualifyingSignature, type QuorumVerification } from "./verification.ts";

/** One verified signature in one slot, with the use it names for the shared claim. */
type Verified = Candidate & Readonly<{ verification: Verification; use: UseIdentity | null }>;
type Admitted = Readonly<{ label: string; input: InnerList; slots: readonly PreparedSlot[] }>;
const PROFILE = Object.freeze({ name: "rfc9421" as const });

const expired = (error: unknown) => isRequestSealError(error) && error.kind === "custody" && error.reason === "deadline_exceeded";
function checkpoint(context: Context): void {
  ensure(remainingMs(context) > 0, "deadline", "quorum");
}
function slotClocks(slots: readonly PreparedSlot[]): readonly (() => ClockReading)[] {
  return slots.flatMap(({ policy: { freshness } }) => freshness === "not_evaluated" ? [] : [freshness.clock]);
}
/** Pair every label with the slots that select it, before any callback runs. */
function admission(inputs: ReadonlyMap<string, InnerList>, slots: readonly PreparedSlot[], budget: number): readonly Admitted[] {
  const ordered = [...slots].sort((a, b) => compareCodePoints(a.id, b.id));
  let checks = 0;
  return [...inputs].sort(([a], [b]) => compareCodePoints(a, b)).map(([label, input]) => {
    const tag = parameters(input).tag, eligible = ordered.filter((slot) => selects(slot, label, tag));
    checks += eligible.length;
    ensure(checks <= budget, "limit", "input");
    return { label, input, slots: eligible };
  });
}
/** An identity that carries another salt than the quorum's proves nothing here. */
function identityVertex(identity: KeyIdentity | undefined, salt: Uint8Array | null): string {
  const value = identity && identityValue(identity);
  if (!identity || !value) return UNKNOWN_KEY;
  if (identity.kind === "public") return publicKeyVertex(hex(value));
  if (salt ? !saltedBy(identity, salt) : identitySalt(identity) !== undefined) return UNKNOWN_KEY;
  return symmetricKeyVertex(salt ? hex(salt) : "", hex(value));
}
async function qualify(
  m: HttpMessage, quorum: Quorum, admitted: readonly Admitted[], signatures: ReadonlyMap<string, unknown>,
  clocks: readonly (() => ClockReading)[], context: Context,
): Promise<Readonly<{ candidates: readonly Verified[]; nonqualifying: readonly NonqualifyingSignature[] }>> {
  const reading = clocks.length === 0 ? ok(null) : readClocks(clocks);
  if (!reading.ok) throw reading.error;
  const salt = quorum.keyIdentitySalt, { replay } = quorum;
  const digests: SharedChecks["digests"] = new Map();
  const candidates: Verified[] = [], nonqualifying: NonqualifyingSignature[] = [];
  for (const { label, input, slots } of admitted) {
    checkpoint(context);
    const shared: SharedChecks = { now: reading.value, salt, bases: new Map(), digests };
    const failures: NonqualifyingSignature[] = [];
    let qualified = false;
    for (const slot of slots) {
      checkpoint(context);
      try {
        const evidence = await checkLabel(m, slot.policy, label, { input, signature: signatures.get(label) as Item }, context, PROFILE, {}, shared);
        const covered = wireIdentifiers(input), facts = parameters(input);
        ensure(covered, "invalid_signature_input", "fields");
        const use = replay === "not_required" ? null
          : replay.identifier === "nonce" ? { nonce: facts.nonce }
          : { operation: operationLines(replay.identifier.operation, evidence.components) };
        candidates.push({
          slot, label, key: identityVertex(evidence.identity, salt), covered: new Set(covered),
          parameters: facts, verification: evidence.verification, use,
        });
        qualified = true;
      } catch (e) {
        if (expired(e)) fail("deadline", "quorum");
        const error = envelope(e), { reason, layer } = error.kind === "core" ? error : coreError("verifier_failed", "crypto");
        failures.push(Object.freeze({ label, slot: slot.id, reason, layer }));
      }
      checkpoint(context);
    }
    if (slots.length === 0) {
      ensure(quorum.unexpected === "ignore", "unexpected_signature", "quorum");
      failures.push(Object.freeze({ label, slot: null, reason: "unexpected_signature", layer: "quorum" }));
    } else if (!qualified && quorum.invalid === "reject")
      fail("nonqualifying_signature", "quorum", failures[failures.length - 1]!.reason);
    nonqualifying.push(...failures);
  }
  return { candidates, nonqualifying };
}
/** Every requested signature must be in the pool that could fill slots, selected or not. */
function negotiate(requests: AcceptSignature, pool: readonly Verified[], inputs: ReadonlyMap<string, InnerList>, context: Context): "fulfilled" {
  const qualified = new Map(pool.map((candidate) => [candidate.label, candidate.parameters] as const));
  for (const request of requests) {
    checkpoint(context);
    const signed = qualified.get(request.label), input = inputs.get(request.label);
    ensure(signed && input, "negotiation_unfulfilled", "negotiation");
    const covered = new Set(identities(input)), wanted = new Set(identities(request.components));
    ensure(
      covered.size === wanted.size && [...wanted].every((id) => covered.has(id)) &&
        Object.entries(request.parameters).every(([name, value]) =>
          value === true ? typeof signed[name] === "number" : signed[name] === value),
      "negotiation_unfulfilled",
      "negotiation",
    );
  }
  return "fulfilled";
}
/** Spend or prepare the one claim that all qualifying signatures agree on. */
async function claim(
  candidates: readonly Verified[], quorum: Quorum, slots: readonly PreparedSlot[],
  clocks: readonly (() => ClockReading)[], context: Context,
): Promise<QuorumVerification["replay"]> {
  const { replay } = quorum;
  if (replay === "not_required") return replay;
  const windows = candidates.map(({ verification: { freshness } }) => {
    ensure(freshness !== "not_evaluated", "invalid_quorum", "input");
    return freshness;
  });
  const end = claimRetention(replay.retainUntil ?? "policy", windows);
  if (!end.ok) throw end.error;
  const uses = new Map(candidates.map(({ use }) => [JSON.stringify(use), use] as const));
  const [use] = uses.values();
  ensure(use && uses.size === 1, "replay_identity_mismatch", "replay");
  const scope: KeyScope = replay.scope === "namespace" ? { kind: "namespace" }
    : { kind: "principals", values: slots.flatMap(({ bytes }) => bytes ? [bytes] : []) };
  try {
    return await completeReplay(libraryKey(replay, PROFILE, scope, use), end.value, replay, context, clocks, windows);
  } catch (e) {
    // Signatures that all lack the value do not agree on one use.
    if (isRequestSealError(e) && e.reason === "missing_replay_identifier") fail("replay_identity_mismatch", "replay");
    throw e;
  }
}
/** Requests that are present but unbranded refuse, so a failed parse cannot skip negotiation. */
function requested(options: Readonly<Partial<Record<"acceptSignature", unknown>>>): AcceptSignature {
  if (!Object.hasOwn(options, "acceptSignature")) return [];
  const requests = options.acceptSignature;
  ensure(isAcceptSignature(requests), "invalid_accept_signature", "negotiation");
  return requests;
}
async function evaluate(message: unknown, quorum: Quorum, options: Parameters<typeof requested>[0], context: Context): Promise<QuorumVerification> {
  ensure(isMessage(message), "invalid_message", "input");
  const validated = Message.create(message);
  ensure(validated.ok, "invalid_message", "input");
  const m = validated.value;
  const wanted = requested(options), allowed = applicable(wanted, m.kind);
  if (!allowed.ok) throw allowed.error;
  const rules = preparedQuorum(quorum), { slots } = rules;
  const [inputs, signatures] = pairedDictionaries(m, quorum.maxSignatures);
  ensure(slots.every(({ policy }) => inputs.size <= policy.maxSignatures), "limit", "input");
  const admitted = admission(inputs, slots, verificationBudget(quorum));
  const clocks = slotClocks(slots);
  const { candidates, nonqualifying } = await qualify(m, quorum, admitted, signatures, clocks, context);
  const work = new Work(() => checkpoint(context));
  const pool = classify(candidates, rules, work);
  const { count, selected } = assign(pool, rules, new Set(wanted.map((request) => request.label)), work);
  const negotiation = wanted.length === 0 ? "not_requested" : negotiate(wanted, pool, inputs, context);
  const replay = await claim(candidates, quorum, slots, clocks, context);
  return completedQuorum(quorum, selected, count, { nonqualifying, negotiation, replay });
}
async function verifySlots(message: unknown, quorum: unknown, options: unknown): Promise<Result<QuorumVerification>> {
  let owned: Context | undefined;
  try {
    const o = snapshotOptions(options, ["context", "timeoutMs", "acceptSignature"]);
    ensure(o.ok, "invalid_options", "input");
    const a = o.value, limited = Object.hasOwn(a, "timeoutMs"), parent = a.context;
    ensure(!limited || typeof a.timeoutMs === "number" && Number.isInteger(a.timeoutMs) && a.timeoutMs >= 1 && a.timeoutMs <= TIMEOUT_MAX_MS, "invalid_options", "input");
    ensure(!Object.hasOwn(a, "context") || isContext(parent), "invalid_options", "input");
    ensure(isQuorum(quorum), "invalid_quorum", "input");
    const rules = quorum;
    // A caller's Context alone sets the deadline. The default applies without either option.
    const fallback = isContext(parent) ? TIMEOUT_MAX_MS : quorum.replay === "not_required" ? TIMEOUT_DEFAULT_MS : quorum.replay.timeoutMs;
    const child = withDeadline({ timeoutMs: limited ? a.timeoutMs : fallback, ...(isContext(parent) ? { parent } : {}) });
    ensure(child.ok, "invalid_options", "input");
    owned = child.value;
    const result = await run(owned, async (context): Promise<Result<QuorumVerification>> => {
      try { return ok(await evaluate(message, rules, a, context)); }
      catch (e) { return err(expired(e) ? coreError("deadline", "quorum") : envelope(e)); }
    });
    if (result.ok || result.error.kind !== "custody") return result;
    return err(expired(result.error) ? coreError("deadline", "quorum") : coreError("internal", "internal"));
  } catch (e) {
    return err(envelope(e));
  } finally {
    if (owned) releaseContext(owned);
  }
}
/**
 * Verify several signatures on one message under an explicit branded quorum.
 *
 * Every signature that a slot selects is checked under that slot's policy at one trusted time.
 * One key fills at most one slot, and the whole operation spends at most one replay claim. Success
 * means the quorum is met, its bindings and requests hold, and the claim was new. It does not
 * authorize: the verdict records `authorization: "not_evaluated"`.
 *
 * @param message - A branded Message carrying the signatures.
 * @param quorum - A branded Quorum from `Quorum.create`.
 * @param options - `{context?, timeoutMs?, acceptSignature?}`. `timeoutMs` is an integer from 1
 *   through 300,000. With both time options the earlier deadline applies. With neither, the
 *   deadline is the replay policy's `timeoutMs`, or 5 seconds without a claim. `acceptSignature`
 *   holds branded requests from `AcceptSignature.parse` that the message must fulfill.
 * @returns `ok(verdict)`, or a bounded error such as `core` `quorum.quorum_not_met`,
 *   `quorum.binding_unsatisfied`, `replay.replay_identity_mismatch`, or `replay.replayed`.
 * @see [Quorum guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/quorum.md) and the
 *   [error reasons](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/errors.md).
 */
export function verifyQuorum(message: unknown, quorum: unknown, options: unknown = {}): Promise<Result<QuorumVerification>> {
  return span("verifyQuorum", () => verifySlots(message, quorum, options), (r) => r.ok ? "ok" : "error", (r) => r.ok ? undefined : r.error);
}
