import { inspection } from "../brand.ts";
import type { Layer, Reason } from "../errors/parity.ts";
import type { ReplayPending, ReplayReceipt } from "../replay-port.ts";
import type { Verification } from "../verification.ts";
import type { Quorum, QuorumBinding, QuorumMode, QuorumUnit } from "./policy.ts";

/** A signature selected for one slot, with the slot's configured names. */
export type QualifyingSignature = Readonly<{
  label: string;
  slot: string;
  principal: Uint8Array | string | null;
  role: string | null;
}>;
/** One failed slot check. An ignored label that no slot selects has a null slot. */
export type NonqualifyingSignature = Readonly<{
  label: string;
  slot: string | null;
  reason: Reason<"core">;
  layer: Layer<"core">;
}>;
/**
 * A branded successful quorum verdict. JSON and inspection show only `profile`, `mode`, `unit`,
 * `required`, `satisfied`, `count`, `replay`, `principal`, and `authorization`.
 */
export type QuorumVerification = Readonly<{
  profile: Readonly<{ name: "rfc9421" }>;
  mode: QuorumMode;
  unit: QuorumUnit;
  /** Required slot IDs in configured order. */
  required: readonly string[];
  /** Filled slot IDs in configured order. */
  satisfied: readonly string[];
  /** Distinct counted units. */
  count: number;
  /** The selected signature of each filled slot, in configured order. */
  qualifying: readonly QualifyingSignature[];
  /** The single-signature verdict of each selected label. */
  signatures: Readonly<Record<string, Verification>>;
  /** Failed slot checks, by label and then by slot ID. */
  nonqualifying: readonly NonqualifyingSignature[];
  /** The configured bindings, all satisfied, or `"not_required"` when there are none. */
  bindings: "not_required" | readonly Readonly<{ binding: QuorumBinding; satisfied: true }>[];
  /** Whether the message met the `acceptSignature` requests. */
  negotiation: "not_requested" | "fulfilled";
  /** The single claim of the whole quorum. */
  replay: "not_required" | ReplayReceipt | ReplayPending;
  principal: "unattributed";
  authorization: "not_evaluated";
}>;
const verdicts = new WeakSet<object>();
/** Check the private brand of a quorum verdict. */
export function isQuorumVerification(value: unknown): value is QuorumVerification {
  return typeof value === "object" && value !== null && verdicts.has(value);
}
type Selection = ReadonlyMap<string, Readonly<{ label: string; verification: Verification }>>;
/** Build the verdict of a met quorum from the selected signature of each slot ID. */
export function completedQuorum(
  quorum: Quorum, selected: Selection, count: number,
  outcome: Pick<QuorumVerification, "nonqualifying" | "negotiation" | "replay">,
): QuorumVerification {
  const { mode, unit, slots, bindings } = quorum;
  const signatures = Object.create(null) as Record<string, Verification>;
  const qualifying = slots.flatMap((slot): QualifyingSignature[] => {
    const match = selected.get(slot.id);
    if (!match) return [];
    signatures[match.label] = match.verification;
    return [Object.freeze({ label: match.label, slot: slot.id, get principal() { return slot.principal; }, role: slot.role })];
  });
  const verdict: QuorumVerification = {
    profile: Object.freeze({ name: "rfc9421" }),
    mode,
    unit,
    required: Object.freeze(slots.filter((slot) => slot.required).map((slot) => slot.id)),
    satisfied: Object.freeze(qualifying.map((match) => match.slot)),
    count,
    qualifying: Object.freeze(qualifying),
    signatures: Object.freeze(signatures),
    nonqualifying: Object.freeze([...outcome.nonqualifying]),
    bindings: bindings.length === 0 ? "not_required" : Object.freeze(bindings.map((binding) => Object.freeze({ binding, satisfied: true as const }))),
    negotiation: outcome.negotiation,
    replay: outcome.replay,
    principal: "unattributed",
    authorization: "not_evaluated",
  };
  const inspect = () => Object.freeze({
    profile: verdict.profile, mode, unit, required: verdict.required, satisfied: verdict.satisfied, count,
    replay: verdict.replay, principal: verdict.principal, authorization: verdict.authorization,
  });
  Object.defineProperties(verdict, { toJSON: { value: inspect }, ...inspection(inspect) });
  Object.freeze(verdict);
  verdicts.add(verdict);
  return verdict;
}
