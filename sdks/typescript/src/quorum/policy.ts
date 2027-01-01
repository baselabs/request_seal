import { inspection, snapshotData } from "../brand.ts";
import { SIGNATURE_DEFAULT_MAX_MEMBERS } from "../constants.ts";
import { coreError } from "../errors/types.ts";
import { copySalt } from "../key_identity.ts";
import { boundedFreshness, isPolicy, libraryReplay, mandatoryOperation, type Policy, type ReplayIdentifier } from "../policy.ts";
import type { ReplayStore } from "../replay-port.ts";
import { hex } from "../replay/claim.ts";
import { identifierBytes } from "../replay/commitment.ts";
import { sameBytes, validPurpose } from "../replay/frame.ts";
import { err, ok, type Result } from "../result.ts";
import { ensure, inner, label } from "../signature-fields.ts";
import { bindingSlots, countUnits, requiredRolesDistinct, type AssignmentRules, type UnitSlot } from "./assignment.ts";

/** How many counted units a quorum needs beside its required slots. */
export type QuorumMode =
  | "all"
  | "any"
  | Readonly<{
      /** At least this many distinct units, from 1 to the lower of the slot count and `maxSignatures`. */
      threshold: number;
    }>;
/** What the quorum counts: distinct keys, trusted principals, or trusted roles. */
export type QuorumUnit =
  | "key"
  | "principal"
  | Readonly<{
      role: Readonly<{
        /** Whether one principal can fill several roles. */
        sharedPrincipal: boolean;
      }>;
    }>;
/** A constraint between slots. Every slot it names must be filled. */
export type QuorumBinding =
  | Readonly<{
      /** The outer signature covers both dictionary members of the inner signature. */
      nested: Readonly<{ outer: string; inner: string }>;
    }>
  | Readonly<{
      /** All named slots have the same signed value of one parameter. */
      sameParameter: Readonly<{ name: "nonce" | "tag" | "created"; slots: readonly string[] }>;
    }>;
/** One place in a quorum, with its own verification policy and trusted signer names. */
export type QuorumSlot = Readonly<{
  /** A unique name of at most 255 code points. */
  id: string;
  /** A branded policy with `replay: "not_required"`. */
  policy: Policy;
  required: boolean;
  /** Accept only this signature label, or null for any label. */
  label: string | null;
  /** Accept only signatures with this `tag` parameter, or null for any. */
  tag: string | null;
  /** The trusted principal of 1 to 256 bytes that this slot stands for, or null. */
  principal: Uint8Array | string | null;
  /** The trusted role that this slot stands for, or null. */
  role: string | null;
}>;
/** The single replay claim of a quorum, with a key built by the library. */
export type QuorumReplayPolicy = Readonly<{
  /** `"namespace"`, or the principals of all configured slots. */
  scope: "namespace" | "principals";
  /** The value that every qualifying signature must share. */
  identifier: ReplayIdentifier;
  /** Row namespace of 1 to 256 bytes. One namespace uses one key form. */
  namespace: Uint8Array;
  /** The atomic claim store. */
  store: ReplayStore;
  /** Deadline of key derivation and the claim, 1 to 300,000 milliseconds. */
  timeoutMs: number;
  /** A 32-byte digest, or the readable frame that carries the namespace. Defaults to `"digest"`. */
  encoding?: "digest" | "framed";
  /** Who atomically spends the claim. Defaults to verification. */
  spend?: "verification" | "caller";
  /**
   * Fixed exclusive retention end in Unix seconds. Set it whenever different signers can approve one
   * operation. The default is the latest policy bound among the signatures on the message, so after
   * a sweep other signatures with a later bound can claim the operation again.
   */
  retainUntil?: number;
}>;
/** A branded policy for several independent signatures on one message. */
export type Quorum = Readonly<{
  mode: QuorumMode;
  unit: QuorumUnit;
  /** 1 to 16 slots in configured order. */
  slots: readonly QuorumSlot[];
  /** What to do with a signature that no slot selects. */
  unexpected: "ignore" | "reject";
  /** What to do with a signature that fails every slot that selects it. */
  invalid: "ignore" | "reject";
  replay: "not_required" | QuorumReplayPolicy;
  bindings: readonly QuorumBinding[];
  /** The most signatures a message can carry, 1 to 64. */
  maxSignatures: number;
  /**
   * The 32-byte salt of every HMAC key identity in this quorum, or null. Each read returns a
   * copy. JSON and inspection omit it.
   */
  keyIdentitySalt: Uint8Array | null;
}>;
/** A slot with the values that evaluation compares. */
export type PreparedSlot = UnitSlot & Readonly<{
  slot: QuorumSlot;
  policy: Policy;
  label: string | null;
  tag: string | null;
  /** The principal's bytes, or null. */
  bytes: Uint8Array | null;
}>;
/** Snapshot that evaluation reads, with the slots in configured order. */
export type PreparedQuorum = Omit<AssignmentRules, "slots"> & Readonly<{ slots: readonly PreparedSlot[] }>;

const MAX_SLOTS = 16;
const MAX_SIGNATURES = 64;
const MAX_BINDINGS = 64;
const CLAIM_CHECKS = 128;
const prepared = new WeakMap<object, PreparedQuorum>();

/** Check the private brand of a quorum. */
export function isQuorum(value: unknown): value is Quorum {
  return typeof value === "object" && value !== null && prepared.has(value);
}
/** Internal view of a branded quorum. */
export function preparedQuorum(quorum: Quorum): PreparedQuorum {
  return prepared.get(quorum)!;
}
/** The most label and slot pairs that one verification can check. */
export function verificationBudget(quorum: Quorum): number {
  return quorum.replay === "not_required" ? MAX_SIGNATURES * MAX_SLOTS : CLAIM_CHECKS;
}
/** Whether a slot selects a signature with this label and authenticated tag. */
export function selects(slot: Pick<PreparedSlot, "label" | "tag">, name: string | null, tag: unknown): boolean {
  return (slot.label === null || slot.label === name) && (slot.tag === null || slot.tag === tag);
}

function check(value: unknown): asserts value {
  ensure(value, "invalid_quorum", "input");
}
/** Snapshot own data members. Accessors, inherited members and unknown members refuse. */
function members<K extends string>(input: unknown, required: readonly K[], optional: readonly K[] = []): Readonly<Partial<Record<K, unknown>>> {
  const r = snapshotData(input, [...required, ...optional]);
  check(r.ok && required.every((key) => Object.hasOwn(r.value, key)));
  return r.value;
}
/** Copy the elements of a dense array of plain data. */
function elements(input: unknown, min: number, max: number): readonly unknown[] {
  check(Array.isArray(input));
  const count = input.length;
  check(count >= min && count <= max);
  return Array.from({ length: count }, (_, i) => {
    const element = Object.getOwnPropertyDescriptor(input, i);
    check(element && Object.hasOwn(element, "value"));
    return element.value as unknown;
  });
}
const unique = (values: readonly unknown[]) => new Set(values).size === values.length;
const name = (value: unknown): value is string => value !== null && validPurpose(value);
const choice = (value: unknown): value is "ignore" | "reject" => value === "ignore" || value === "reject";
const count = (value: unknown, max: number): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 1 && value <= max;

function parseUnit(input: unknown): QuorumUnit {
  if (input === "key" || input === "principal") return input;
  const { role } = members(input, ["role"]);
  const { sharedPrincipal } = members(role, ["sharedPrincipal"]);
  check(typeof sharedPrincipal === "boolean");
  return Object.freeze({ role: Object.freeze({ sharedPrincipal }) });
}
function parseMode(input: unknown, slots: readonly UnitSlot[], maxSignatures: number): QuorumMode {
  if (input === "any") return input;
  if (input === "all") {
    check(slots.some((slot) => slot.required));
    return input;
  }
  const { threshold } = members(input, ["threshold"]);
  check(count(threshold, Math.min(slots.length, maxSignatures)));
  return Object.freeze({ threshold });
}
function parseSlot(input: unknown, unit: QuorumUnit, salt: Uint8Array | null): PreparedSlot {
  const a = members(input, ["id", "policy", "required"], ["label", "tag", "principal", "role"]);
  const selector = a.label ?? null, tag = a.tag ?? null, role = a.role ?? null, principal = a.principal ?? null;
  const { id, policy, required } = a;
  check(name(id) && typeof required === "boolean" && isPolicy(policy));
  check(policy.replay === "not_required" && (policy.content === "not_required" || policy.content.kind === "content"));
  check(policy.keyIdentitySalt === null || salt !== null && sameBytes(policy.keyIdentitySalt, salt));
  check(selector === null || label(selector));
  check(tag === null || typeof tag === "string" && /^[ -~]{1,256}$/.test(tag));
  check(role === null || name(role));
  const bytes = principal === null ? null : identifierBytes(principal);
  check(bytes !== undefined && (unit === "key" || bytes !== null) && (typeof unit === "string" || role !== null));
  const text = typeof principal === "string" ? principal : null;
  const slot: QuorumSlot = Object.freeze({
    id, policy, required, label: selector, tag, role,
    get principal() { return text ?? (bytes && new Uint8Array(bytes)); },
  });
  return Object.freeze({ slot, id, policy, required, label: selector, tag, role, bytes, principal: bytes && hex(bytes) });
}
function parseBinding(input: unknown, ids: ReadonlySet<unknown>): QuorumBinding {
  const a = members(input, [], ["nested", "sameParameter"]);
  check(Object.keys(a).length === 1);
  if (Object.hasOwn(a, "nested")) {
    const { outer, inner: within } = members(a.nested, ["outer", "inner"]);
    check(typeof outer === "string" && typeof within === "string" && outer !== within && ids.has(outer) && ids.has(within));
    return Object.freeze({ nested: Object.freeze({ outer, inner: within }) });
  }
  const { name: parameter, slots } = members(a.sameParameter, ["name", "slots"]);
  check(parameter === "nonce" || parameter === "tag" || parameter === "created");
  const named = elements(slots, 1, MAX_SLOTS);
  check(unique(named) && named.every((id): id is string => typeof id === "string" && ids.has(id)));
  return Object.freeze({ sameParameter: Object.freeze({ name: parameter, slots: Object.freeze([...named]) }) });
}
/** An `sf` or `key` value needs one schema in every slot, so that all signers derive one value. */
function commonSchema(id: string, slots: readonly PreparedSlot[]): boolean {
  const parsed = inner(`(${id})`), component = parsed.ok ? parsed.value.value[0] : undefined;
  if (!component) return false;
  const member = component.parameters.some(([key]) => key === "key");
  if (!member && !component.parameters.some(([key]) => key === "sf")) return true;
  const field = String(component.value.value);
  const schemas = slots.map(({ policy }) => Object.hasOwn(policy.fieldSchemas, field) ? policy.fieldSchemas[field] : undefined);
  return schemas.every((schema) => schema !== undefined && JSON.stringify(schema) === JSON.stringify(schemas[0]) && (!member || schema.type === "dictionary"));
}
function parseReplay(input: unknown, slots: readonly PreparedSlot[]): Quorum["replay"] {
  if (input === "not_required") return input;
  const replay = libraryReplay(input, ["namespace", "principals"]);
  const { scope, identifier } = replay;
  check(slots.every(({ policy, bytes }) => boundedFreshness(policy.freshness) && (scope === "namespace" || bytes !== null)));
  if (identifier !== "nonce") {
    const { operation } = identifier;
    check(slots.every(({ policy }) => mandatoryOperation(operation, policy.components)));
    check(operation.every((id) => commonSchema(id, slots)));
  }
  return replay;
}

/** Tags that a tag binding fixes for its slots, or undefined when two fixed tags differ. */
function boundTags(bindings: readonly QuorumBinding[], required: readonly PreparedSlot[]): ReadonlyMap<string, string> | undefined {
  let groups: ReadonlySet<string>[] = [];
  for (const binding of bindings) {
    if (!("sameParameter" in binding) || binding.sameParameter.name !== "tag") continue;
    const ids = binding.sameParameter.slots;
    const overlapping = groups.filter((group) => ids.some((id) => group.has(id)));
    groups = [new Set([...ids, ...overlapping.flatMap((group) => [...group])]), ...groups.filter((group) => !overlapping.includes(group))];
  }
  const tags = new Map<string, string>();
  for (const group of groups) {
    const fixed = new Set(required.flatMap((slot) => group.has(slot.id) && slot.tag !== null ? [slot.tag] : []));
    if (fixed.size > 1) return undefined;
    for (const tag of fixed) for (const id of group) tags.set(id, tag);
  }
  return tags;
}
type Priced = readonly [cost: number, slot: PreparedSlot];
/** Whether some choice of optional slots reaches the target within the checks that remain. */
function feasible(
  optional: readonly Priced[], selected: readonly PreparedSlot[], labels: ReadonlySet<string>,
  budget: number, room: number, unit: QuorumUnit, target: number,
): boolean {
  const missing = target - countUnits(selected, unit);
  if (budget < 0) return false;
  if (missing <= 0) return true;
  if (room < missing) return false;
  // Costs ascend, so the affordable slots are a prefix.
  const affordable = optional.filter(([cost, slot]) => cost <= budget && (slot.label === null || !labels.has(slot.label)));
  // All remaining slots give an optimistic bound. The recursion applies the budget and the labels.
  const possible = [...selected, ...affordable.map(([, slot]) => slot)];
  const cheapest = affordable.slice(0, missing).reduce((total, [cost]) => total + cost, 0);
  return cheapest <= budget && countUnits(possible, unit) >= target && affordable.some(([cost, slot], i) =>
    feasible(affordable.slice(i + 1), [slot, ...selected], slot.label === null ? labels : new Set([...labels, slot.label]),
      budget - cost, room - 1, unit, target));
}
/** Refuse a claiming quorum whose mandatory work can never fit the admission limit. */
function admissionPossible(rules: PreparedQuorum, maxSignatures: number): boolean {
  const { mode, unit, slots, bindings } = rules, bound = bindingSlots(bindings);
  const needed = (slot: PreparedSlot) => slot.required || bound.has(slot.id);
  const required = slots.filter(needed);
  const most = Math.min(maxSignatures, ...slots.map(({ policy }) => policy.maxSignatures));
  const target = typeof mode === "object" ? mode.threshold : 1;
  if (required.length > most || target > most) return false;
  if (mode === "all" && typeof unit === "object" && !unit.role.sharedPrincipal &&
      !requiredRolesDistinct(slots.filter((slot) => slot.required), unit)) return false;
  const tags = boundTags(bindings, required);
  if (!tags) return false;
  // A signature for this slot is checked by every slot that certainly selects it too.
  const price = (slot: PreparedSlot) => slots.filter((other) => selects(other, slot.label, tags.get(slot.id) ?? slot.tag)).length;
  const labels = required.flatMap((slot) => slot.label === null ? [] : [slot.label]);
  const optional = slots.filter((slot) => !needed(slot)).map((slot): Priced => [price(slot), slot]).sort(([a], [b]) => a - b);
  return unique(labels) && feasible(optional, required, new Set(labels),
    CLAIM_CHECKS - required.reduce((total, slot) => total + price(slot), 0), most - required.length, unit, target);
}

function createQuorum(input: unknown): Result<Quorum> {
  try {
    const a = members(input, ["mode", "unit", "slots", "unexpected", "invalid", "replay"], ["bindings", "maxSignatures", "keyIdentitySalt"]);
    const maxSignatures = Object.hasOwn(a, "maxSignatures") ? a.maxSignatures : SIGNATURE_DEFAULT_MAX_MEMBERS;
    const { unexpected, invalid } = a;
    check(count(maxSignatures, MAX_SIGNATURES) && choice(unexpected) && choice(invalid));
    const stated = Object.hasOwn(a, "keyIdentitySalt") ? a.keyIdentitySalt : null, salt = stated === null ? null : copySalt(stated);
    check(salt !== undefined);
    const unit = parseUnit(a.unit);
    const slots = Object.freeze(elements(a.slots, 1, MAX_SLOTS).map((slot) => parseSlot(slot, unit, salt)));
    const ids = new Set(slots.map((slot) => slot.id));
    check(ids.size === slots.length);
    const mode = parseMode(a.mode, slots, maxSignatures);
    const bindings = Object.freeze(elements(Object.hasOwn(a, "bindings") ? a.bindings : [], 0, MAX_BINDINGS).map((binding) => parseBinding(binding, ids)));
    check(unique(bindings.map((binding) => JSON.stringify(binding))));
    const replay = parseReplay(a.replay, slots);
    const rules: PreparedQuorum = Object.freeze({ mode, unit, slots, bindings });
    check(replay === "not_required" || admissionPossible(rules, maxSignatures));
    const quorum: Quorum = {
      mode, unit, slots: Object.freeze(slots.map(({ slot }) => slot)), unexpected, invalid, replay, bindings, maxSignatures,
      get keyIdentitySalt() { return salt && new Uint8Array(salt); },
    };
    const inspect = () => Object.freeze({ mode, unit, maxSignatures });
    Object.defineProperties(quorum, { toJSON: { value: inspect }, ...inspection(inspect) });
    Object.freeze(quorum);
    prepared.set(quorum, rules);
    return ok(quorum);
  } catch { return err(coreError("invalid_quorum", "input")); }
}
/** Quorum construction. */
export const Quorum = Object.freeze({
  /**
   * Snapshot, validate, and brand a policy for several signatures. It runs no callback.
   *
   * Six members are required: `mode`, `unit`, `slots`, `unexpected`, `invalid`, and `replay`.
   * Optional members are `bindings` (default `[]`), `maxSignatures` (1 through 64, default 16),
   * and `keyIdentitySalt` (32 bytes, default null). A quorum with a claim is refused when its
   * required signatures need more than 128 label and slot checks.
   *
   * @returns `ok(quorum)`, or `core` `input.invalid_quorum` for any malformed or impossible choice.
   * @see [Quorum guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/quorum.md).
   */
  create: createQuorum });
