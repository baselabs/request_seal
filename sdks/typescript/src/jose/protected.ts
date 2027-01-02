import { snapshotData, snapshotList, snapshotMembers } from "../brand.ts";
import { JSON_LIMITS } from "../constants.ts";
import type { JsonNode } from "../json.ts";
import { encodeUtf8 } from "../runtime.ts";
import { integer, need, safe, type Header } from "./header.ts";
/** The caller's copied choices about protected members. `embedded` is null for a JWE. */
export type ProtectedPolicy = Readonly<{
  expected: ReadonlyMap<string, JsonNode>;
  permitted: ReadonlySet<string>;
  embedded: "refuse" | "require" | null;
}>;
type Bounds = Readonly<{
  /** Members that the library reads itself. */
  reserved: readonly string[];
  /** Whether the policy itself states the expected members. In a batch each item states its own. */
  expected: boolean;
  permitted: number;
  nameBytes: number;
  depth: number;
  embedded: readonly ("refuse" | "require")[] | null;
  totalNameBytes?: number;
}>;
// Elixir checks the two envelopes with different validators. Only the JWE one bounds a permitted
// name and the depth of the expected object.
const JWE = {
  reserved: ["alg", "enc", "iv", "tag", "epk", "apu", "apv"], expected: true, permitted: 64, nameBytes: JSON_LIMITS.maxStringBytes,
  depth: JSON_LIMITS.maxDepth, embedded: null,
} satisfies Bounds;
const BOUNDS = Object.freeze({
  jws: {reserved: ["alg", "jwk"], expected: true, permitted: 64, nameBytes: Infinity, depth: Infinity, embedded: ["refuse", "require"]},
  jwsJson: {reserved: ["alg", "jwk"], expected: true, permitted: 64, nameBytes: JSON_LIMITS.maxStringBytes,
    totalNameBytes: JSON_LIMITS.maxBytes, depth: JSON_LIMITS.maxDepth, embedded: ["refuse", "require"]},
  quorum: {reserved: ["alg", "kid", "jwk"], expected: true, permitted: 2048, nameBytes: Infinity, depth: Infinity, embedded: ["refuse"]},
  jwe: JWE,
  jweJson: {...JWE, totalNameBytes: JSON_LIMITS.maxBytes},
  batch: {...JWE, expected: false},
} satisfies Record<string, Bounds>);
type Pending = Readonly<{value: unknown; level: number; put: (node: JsonNode) => void}>;
type Expected = Readonly<{expected: ProtectedPolicy["expected"]; bytes: number}>;
/** Copy the expected object into an owned tree and count its JSON bytes. The byte limit also ends a cyclic value. */
function expectedMembers(input: unknown, {depth, reserved, totalNameBytes}: Bounds, permitted: ReadonlySet<string>): Expected {
  let size = 0;
  const spend = (count: number): void => {
    size += count;
    need(size <= JSON_LIMITS.maxBytes, "invalid_policy");
  };
  const text = (value: string): string => {
    need(value.length <= JSON_LIMITS.maxStringBytes && value.isWellFormed(), "invalid_policy");
    spend(encodeUtf8(JSON.stringify(value)).length);
    return value;
  };
  const root: JsonNode[] = [];
  const pending: Pending[] = [{value: input, level: 1, put: node => {root.push(node);}}];
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const {value, level, put} = next;
    if (value === null || typeof value === "boolean") {
      spend(String(value).length);
      put(value);
    } else if (typeof value === "string") put(text(value));
    else if (typeof value === "number" || typeof value === "bigint") {
      const number = integer(value);
      spend(number.lexeme.length);
      put(number);
    } else if (Array.isArray(value)) {
      const source = snapshotList(value, JSON_LIMITS.maxArrayLength, totalNameBytes !== undefined), items: JsonNode[] = [];
      need(source !== undefined && level <= depth, "invalid_policy");
      spend(2 + Math.max(0, source.length - 1));
      put({kind: "array", items});
      source.forEach((item, index) => pending.push({value: item, level: level + 1, put: node => {items[index] = node;}}));
    } else {
      const source = snapshotMembers(value, JSON_LIMITS.maxMembers);
      need(source !== undefined && level <= depth, "invalid_policy");
      spend(2 + Math.max(0, source.length - 1) + source.length);
      const pairs = source.map(([name]): [string, JsonNode] => [text(name), null]);
      put({kind: "object", pairs});
      source.forEach(([, member], index) => pending.push({value: member, level: level + 1, put: node => {pairs[index]![1] = node;}}));
    }
  }
  const tree = root[0];
  need(tree !== undefined && tree !== null && typeof tree === "object" && tree.kind === "object", "invalid_policy");
  need(tree.pairs.every(([name]) => !reserved.includes(name) && !permitted.has(name)), "invalid_policy");
  return {expected: new Map(tree.pairs), bytes: size};
}
function permittedNames(input: unknown, {permitted, nameBytes, reserved, totalNameBytes}: Bounds): ReadonlySet<string> {
  const names = snapshotList(input, permitted, totalNameBytes !== undefined), copied = new Set<string>();
  need(names !== undefined, "invalid_policy");
  let total = 0;
  for (const name of names) {
    need(typeof name === "string" && name.isWellFormed() && !reserved.includes(name) && !copied.has(name) &&
      (totalNameBytes === undefined || name.length <= totalNameBytes), "invalid_policy");
    const width = encodeUtf8(name).length;
    total += width;
    need(width <= nameBytes && (totalNameBytes === undefined || total <= totalNameBytes), "invalid_policy");
    copied.add(name);
  }
  return copied;
}
/** Copy and check `protected` once. Every fault is `invalid_policy`. */
export function protectedPolicy(input: unknown, kind: keyof typeof BOUNDS): ProtectedPolicy {
  const copied = safe((): ProtectedPolicy => {
    const bounds: Bounds = BOUNDS[kind], keys = [
      ...(bounds.expected ? ["expected"] : []), "permitted", ...(bounds.embedded ? ["embedded_key"] : []),
    ];
    const r = snapshotData(input, keys);
    need(r.ok && Object.keys(r.value).length === keys.length, "invalid_policy");
    const mode = r.value.embedded_key, embedded = bounds.embedded ? bounds.embedded.find(name => name === mode) : null;
    need(embedded !== undefined, "invalid_policy");
    const permitted = permittedNames(r.value.permitted, bounds);
    const expected = bounds.expected ? expectedMembers(r.value.expected, bounds, permitted).expected : new Map<string, JsonNode>();
    return Object.freeze({expected, permitted, embedded});
  });
  need(copied.ok, "invalid_policy");
  return copied.value;
}
/** Copy and check the `expected` of one batch item under the batch's permitted names. */
export function itemExpected(input: unknown, permitted: ReadonlySet<string>): Expected {
  const copied = safe(() => expectedMembers(input, BOUNDS.batch, permitted));
  need(copied.ok, "invalid_policy");
  return copied.value;
}
/** Exact JSON equality. Object member order is not significant, and integers compare by value. */
function equal(a: JsonNode, b: JsonNode): boolean {
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return a === b;
  if (a.kind === "number") return b.kind === "number" && BigInt(a.lexeme) === BigInt(b.lexeme);
  if (a.kind === "array")
    return b.kind === "array" && a.items.length === b.items.length && a.items.every((item, index) => equal(item, b.items[index]!));
  if (b.kind !== "object" || a.pairs.length !== b.pairs.length) return false;
  return a.pairs.every(([name, value]) => {
    const member = b.pairs.find(pair => pair[0] === name);
    return member !== undefined && equal(value, member[1]);
  });
}
/** Refuse a member that the caller did not name, then a missing or different expected value. */
export function admitMembers(header: Header, policy: ProtectedPolicy, read: readonly string[]): void {
  need(header.every(([name]) => read.includes(name) || policy.expected.has(name) || policy.permitted.has(name)), "unexpected_member");
  for (const [name, value] of policy.expected) {
    const member = header.find(pair => pair[0] === name);
    need(member !== undefined && equal(value, member[1]), "protected_mismatch");
  }
}
