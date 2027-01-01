import { coreError } from "../errors/types.ts";
import { compareCodePoints } from "../signature-fields.ts";
import type { QuorumBinding, QuorumMode, QuorumUnit } from "./policy.ts";

const WORK_BUDGET = 16_384;
/** The facts of a slot that counting and matching read. Principals compare by their bytes. */
export type UnitSlot = Readonly<{
  id: string;
  required: boolean;
  /** Lowercase hexadecimal bytes, whose text order is the byte order. */
  principal: string | null;
  role: string | null;
}>;
/** One signature that passed the policy of one slot. */
export type Candidate = Readonly<{
  slot: UnitSlot;
  label: string;
  /** The identity vertex of the key. All unknown identities share one vertex. */
  key: string;
  /** Canonical identifiers of the covered components. */
  covered: ReadonlySet<string>;
  parameters: Readonly<Record<string, unknown>>;
}>;
/** A candidate with the identity class that gives it at most one slot. */
export type Classified<C extends Candidate> = C & Readonly<{ class: string }>;
/** The configured rules the assignment follows. */
export type AssignmentRules = Readonly<{
  mode: QuorumMode;
  unit: QuorumUnit;
  slots: readonly UnitSlot[];
  bindings: readonly QuorumBinding[];
}>;
type Edges<R> = ReadonlyMap<string, readonly (readonly [key: string, record: R])[]>;
type Matching<R> = ReadonlyMap<string, readonly [vertex: string, record: R]>;
type Selected<C> = ReadonlyMap<string, C>;
type Score = readonly [count: number, slots: number];

export const UNKNOWN_KEY = "0";
const labelVertex = (label: string) => `1${label}`;
export const publicKeyVertex = (hex: string) => `2${hex}`;
export const symmetricKeyVertex = (salt: string, value: string) => `3${salt}:${value}`;

class BudgetSpent extends Error {}
/** Steps shared by the identity classes and the search. */
export class Work {
  #steps = 0;
  readonly #checkpoint: () => void;
  constructor(checkpoint: () => void) { this.#checkpoint = checkpoint; }
  spend(): void {
    this.#checkpoint();
    if (this.#steps >= WORK_BUDGET) throw new BudgetSpent();
    this.#steps++;
  }
}
const exhausted = () => coreError("limit", "input");

const exclusiveRole = (unit: QuorumUnit) => typeof unit === "object" && !unit.role.sharedPrincipal;
function unitName(slot: UnitSlot, unit: QuorumUnit): string {
  return (unit === "principal" ? slot.principal : slot.role) ?? "";
}
/** Upper bound of the units that the slots can count. */
function unitBound(slots: readonly UnitSlot[], unit: QuorumUnit): number {
  return unit === "key" ? slots.length : new Set(slots.map((slot) => unitName(slot, unit))).size;
}
/** Count units. Exclusive roles are matched to distinct principals. */
export function countUnits(slots: readonly UnitSlot[], unit: QuorumUnit, work?: Work): number {
  if (!exclusiveRole(unit)) return unitBound(slots, unit);
  const edges = new Map<string, (readonly [string, null])[]>();
  for (const slot of slots) push(edges, slot.role ?? "", [slot.principal ?? "", null] as const);
  let matching: Matching<null> = new Map();
  for (const role of [...edges.keys()].sort(compareCodePoints))
    matching = augment(role, edges, matching, new Set(), work) ?? matching;
  return matching.size;
}
/** Whether every required role can have its own principal. */
export function requiredRolesDistinct(slots: readonly UnitSlot[], unit: QuorumUnit, work?: Work): boolean {
  return countUnits(slots, unit, work) === unitBound(slots, { role: { sharedPrincipal: true } });
}
function push<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const values = map.get(key);
  if (values) values.push(value);
  else map.set(key, [value]);
}
/** Find an augmenting path from a vertex. Returns the larger matching, or undefined. */
function augment<R>(vertex: string, edges: Edges<R>, matching: Matching<R>, seen: Set<string>, work?: Work): Matching<R> | undefined {
  work?.spend();
  for (const [key, record] of edges.get(vertex) ?? []) {
    work?.spend();
    if (seen.has(key)) continue;
    const taken = matching.get(key);
    let next: Matching<R> | undefined = matching;
    if (taken) {
      seen.add(key);
      next = augment(taken[0], edges, matching, seen, work);
    }
    if (next) return new Map(next).set(key, [vertex, record]);
  }
  return undefined;
}

/**
 * Group candidates whose keys are not proven different. An unknown identity connects its label to
 * one shared class, so it can never count beside another unknown one.
 */
export function classify<C extends Candidate>(candidates: readonly C[], rules: AssignmentRules, work: Work): readonly Classified<C>[] {
  const parents = new Map<string, string>();
  const root = (vertex: string): string => {
    for (;;) {
      work.spend();
      const next = parents.get(vertex);
      if (next === undefined) return vertex;
      vertex = next;
    }
  };
  try {
    const known = new Set(candidates.filter((c) => c.key !== UNKNOWN_KEY).map((c) => c.label));
    for (const { label, key } of candidates) {
      const left = root(labelVertex(label)), right = root(key);
      if (left !== right) parents.set(left > right ? left : right, left > right ? right : left);
    }
    // Only a symmetric handle can verify without an identity. A label without a known identity
    // is not proven different from another symmetric class.
    const symmetric = candidates.some((c) => c.key.startsWith("3"));
    let pool = candidates;
    if (rules.unit === "key" || symmetric) {
      pool = candidates.filter((c) => known.has(c.label));
      const available = new Set(pool.map((c) => c.slot.id));
      const dropped = new Set(candidates.filter((c) => !known.has(c.label)).map((c) => c.slot.id));
      if (rules.slots.some((slot) => slot.required && !available.has(slot.id) && dropped.has(slot.id)))
        throw coreError("ambiguous_key_identity", "quorum");
    }
    return pool.map((candidate) => ({ ...candidate, class: root(labelVertex(candidate.label)) }));
  } catch (e) {
    if (e instanceof BudgetSpent) throw exhausted();
    throw e;
  }
}

function uniqueClasses<C extends Candidate>(records: readonly Classified<C>[]): (readonly [string, Classified<C>])[] {
  const classes = new Map<string, Classified<C>>();
  for (const record of records) if (!classes.has(record.class)) classes.set(record.class, record);
  return [...classes];
}
/** Slot assignments in slot-ID order. */
function selectedSlots<C extends Candidate>(matching: Matching<C>): Selected<C> {
  const records = [...matching.values()].map(([, record]) => record);
  return new Map(records.sort((a, b) => compareCodePoints(a.slot.id, b.slot.id)).map((record) => [record.slot.id, record]));
}
function bindingHolds(selected: Selected<Candidate>, binding: QuorumBinding, partial: boolean): boolean {
  if ("nested" in binding) {
    const outer = selected.get(binding.nested.outer), inner = selected.get(binding.nested.inner);
    if (!outer || !inner) return partial;
    return ["signature-input", "signature"].every((field) => outer.covered.has(`"${field}";key="${inner.label}"`));
  }
  const { name, slots } = binding.sameParameter;
  const values = slots.flatMap((id) => {
    const record = selected.get(id);
    return record ? [record.parameters[name]] : [];
  });
  return (partial || values.length === slots.length) && !values.includes(undefined) && new Set(values).size <= 1;
}
/** Slots a binding names. Every one of them must be filled. */
export function bindingSlots(bindings: readonly QuorumBinding[]): ReadonlySet<string> {
  return new Set(bindings.flatMap((binding) =>
    "nested" in binding ? [binding.nested.outer, binding.nested.inner] : binding.sameParameter.slots));
}

class Search<C extends Candidate> {
  best: Readonly<{ score: Score; selected: Selected<Classified<C>> }> | undefined;
  /** Whether a full assignment of the bound slots satisfied every binding. */
  bound: boolean;
  readonly #rules: AssignmentRules;
  readonly #work: Work;
  constructor(rules: AssignmentRules, work: Work) {
    this.#rules = rules;
    this.#work = work;
    this.bound = rules.bindings.length === 0;
  }
  #improves([count, slots]: Score): boolean {
    if (!this.best) return true;
    const [bestCount, bestSlots] = this.best.score;
    return count > bestCount || count === bestCount && slots > bestSlots;
  }
  #met(count: number, slots: readonly UnitSlot[]): boolean {
    const { mode, unit } = this.#rules;
    if (typeof mode === "object") return count >= mode.threshold;
    if (mode === "all" && exclusiveRole(unit)) return requiredRolesDistinct(slots.filter((slot) => slot.required), unit, this.#work);
    return count > 0;
  }
  remember(matching: Matching<Classified<C>>): void {
    const selected = selectedSlots(matching), slots = [...selected.values()].map((record) => record.slot);
    const count = countUnits(slots, this.#rules.unit, this.#work), score: Score = [count, selected.size];
    if (this.#met(count, slots) && this.#improves(score)) this.best = { score, selected };
  }
  #fill(vertices: readonly string[], edges: Edges<Classified<C>>, matching: Matching<Classified<C>>): Matching<Classified<C>> {
    for (const vertex of vertices) {
      const next = augment(vertex, edges, matching, new Set(), this.#work);
      if (next) this.remember(matching = next);
    }
    return matching;
  }
  /** A maximum matching that fills one slot of every uncovered unit before the spare slots. */
  maximize(required: readonly UnitSlot[], optional: readonly UnitSlot[], edges: Edges<Classified<C>>, matching: Matching<Classified<C>>): void {
    const { unit } = this.#rules;
    this.remember(matching);
    if (unit !== "key") {
      const covered = new Set(required.map((slot) => unitName(slot, unit)));
      const groups = new Map<string, UnitSlot[]>();
      for (const slot of optional) if (!covered.has(unitName(slot, unit))) push(groups, unitName(slot, unit), slot);
      const names = [...groups.keys()].sort(compareCodePoints);
      const all = new Map(edges);
      for (const [name, slots] of groups) {
        const records = slots.flatMap((slot) => (edges.get(slot.id) ?? []).map(([, record]) => record));
        all.set(unitVertex(name), uniqueClasses<C>(records));
      }
      const filled = this.#fill(names.map(unitVertex), all, matching);
      matching = new Map([...filled].map(([key, [, record]]) => [key, [record.slot.id, record]] as const));
    }
    const filled = selectedSlots(matching);
    this.#fill(optional.filter((slot) => !filled.has(slot.id)).map((slot) => slot.id), edges, matching);
  }
  /** Try every binding-compatible choice of the bound slots, then the free slots. */
  bindings(
    fixed: readonly (readonly [string, readonly Classified<C>[]])[], free: readonly UnitSlot[],
    edges: Edges<Classified<C>>, matching: Matching<Classified<C>> = new Map(),
  ): void {
    this.#work.spend();
    const [first, ...rest] = fixed;
    if (!first) return this.#slots(free, edges, matching);
    const [slot, candidates] = first;
    const size = matching.size + fixed.length + free.length;
    for (const candidate of candidates) {
      if (!this.#improves([Math.min(size, this.#upper()), size])) return;
      this.#work.spend();
      if (matching.has(candidate.class)) continue;
      const updated = new Map(matching).set(candidate.class, [slot, candidate]);
      if (this.#bindingsHold(selectedSlots<Classified<C>>(updated), rest.length > 0)) this.bindings(rest, free, edges, updated);
    }
  }
  #bindingsHold(selected: Selected<Classified<C>>, partial: boolean): boolean {
    return this.#rules.bindings.every((binding) => {
      this.#work.spend();
      return bindingHolds(selected, binding, partial);
    });
  }
  #upper(): number { return unitBound(this.#rules.slots, this.#rules.unit); }
  #slots(free: readonly UnitSlot[], edges: Edges<Classified<C>>, matching: Matching<Classified<C>>): void {
    this.#work.spend();
    const [slot, ...rest] = free;
    if (!slot) {
      this.bound = true;
      return this.remember(matching);
    }
    const size = matching.size + free.length;
    if (!this.#improves([Math.min(size, this.#upper()), size])) return;
    const updated = augment(slot.id, edges, matching, new Set(), this.#work);
    if (updated) this.#slots(rest, edges, updated);
    if (!slot.required) this.#slots(rest, edges, matching);
  }
}
/** Slot IDs are well-formed text, so none can hold the lone surrogate that marks a unit's vertex. */
const unitVertex = (name: string) => `\ud800:${name}`;

/**
 * Assign identity classes to slots: the most units first, then the most slots. Slots are tried in
 * ID order, requested labels before the others, and labels in order.
 */
export function assign<C extends Candidate>(
  pool: readonly Classified<C>[], rules: AssignmentRules, requested: ReadonlySet<string>, work: Work,
): Readonly<{ count: number; selected: Selected<Classified<C>> }> {
  const sorted = [...pool].sort((a, b) =>
    compareCodePoints(a.slot.id, b.slot.id) ||
    Number(!requested.has(a.label)) - Number(!requested.has(b.label)) ||
    compareCodePoints(a.label, b.label));
  const records = new Map<string, Classified<C>[]>();
  for (const candidate of sorted) push(records, candidate.slot.id, candidate);
  const edges = new Map([...records].map(([id, values]) => [id, uniqueClasses<C>(values)]));
  const slots = [...rules.slots].sort((a, b) => compareCodePoints(a.id, b.id));
  const required = slots.filter((slot) => slot.required), optional = slots.filter((slot) => !slot.required);
  const search = new Search<C>(rules, work);
  try {
    let matching: Matching<Classified<C>> = new Map();
    for (const slot of required) {
      const next = augment(slot.id, edges, matching, new Set(), work);
      if (!next) throw coreError("quorum_not_met", "quorum");
      matching = next;
    }
    if (rules.bindings.length === 0 && !exclusiveRole(rules.unit)) search.maximize(required, optional, edges, matching);
    else {
      const bound = bindingSlots(rules.bindings), ordered = [...required, ...optional];
      const fixed = ordered.filter((slot) => bound.has(slot.id)).map((slot) => [slot.id, records.get(slot.id) ?? []] as const);
      search.bindings(fixed, ordered.filter((slot) => !bound.has(slot.id)), new Map([...edges].filter(([id]) => !bound.has(id))));
    }
  } catch (e) {
    if (!(e instanceof BudgetSpent)) throw e;
    if (!search.best) throw exhausted();
  }
  if (!search.best) throw coreError(search.bound ? "quorum_not_met" : "binding_unsatisfied", "quorum");
  return { count: search.best.score[0], selected: search.best.selected };
}
