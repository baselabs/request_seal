import { inspection, snapshotData, snapshotOptions } from "./brand.ts";
import { inner, ensure, bounded } from "./signature-fields.ts";
import { resolveAlgorithm, selection, type SigningAlgorithm } from "./crypto/algorithm.ts";
import {
  createSchema,
  type Schema,
  type InnerList,
} from "./structured-fields/index.ts";
import { token } from "./message/index.ts";
import {
  CLOCK_MAX_SECONDS,
  FRESHNESS_MAX_SKEW_SECONDS,
  STRUCTURED_FIELDS_LIMITS,
  SIGNATURE_DEFAULT_MAX_MEMBERS,
  TIMEOUT_MAX_MS,
} from "./constants.ts";
import { ok, err, type Result } from "./result.ts";
import type { Context } from "./context.ts";
import type { ClockReading } from "./freshness.ts";
import type { KeyHandle } from "./key_handle.ts";
import { denyOption, type DenySet } from "./deny_set.ts";
import type { PublicKey } from "./public_key.ts";
import { copySalt, type KeyIdentity } from "./key_identity.ts";
import { boundedReplayBytes } from "./replay/claim.ts";
import { parseOperation } from "./replay/commitment.ts";
import { validPurpose, wireIdentifiers } from "./replay/frame.ts";
import { createReplayStore } from "./replay/store.ts";
import type { ReplayStore, ReplayFacts } from "./replay-port.ts";
/**
 * A caller-authenticated signer: a principal, or a credential with its trusted purpose.
 * Strings are UTF-8. Values hold 1 to 256 bytes. An omitted purpose is null.
 */
export type ReplayScope =
  | Readonly<{
      /** The authenticated principal identifier. */
      principal: Uint8Array | string;
    }>
  | Readonly<{
      /** The authenticated credential identifier. */
      credential: Uint8Array | string;
      /** The trusted purpose the credential was issued for. */
      purpose?: string | null;
    }>;
/** The authoritative algorithm, its public key or custody handle, and optional trusted facts about the key. */
export type ResolvedKey = Readonly<{
  algorithm: SigningAlgorithm;
  key: PublicKey | KeyHandle;
  /** The purpose the key was issued for. A handle states its own purpose, which this must equal. */
  issuedFor?: string | null;
  /** The credential that holds the key: 1 to 256 bytes, or UTF-8 text of that size. */
  credentialId?: Uint8Array | string;
  /**
   * The expected key identity. It must equal the identity of the returned key. Under a policy
   * `keyIdentitySalt`, an HMAC key's identity is the salted tag.
   */
  identity?: KeyIdentity;
  /** The replay scope of the signer. It must agree with `credentialId` when both are present. */
  replayScope?: ReplayScope | null;
}>;
/** Resolve a verification key from signature facts and an operation context. */
export type KeyResolver = (
  facts: Readonly<{ keyid: string | null; label: string; tag: string | null }>,
  context: Context,
) => Result<ResolvedKey | null> | Promise<Result<ResolvedKey | null>>;
/** Clock, age, skew, and expiration rules for signature freshness. */
export type Freshness = Readonly<{
  /**
   * Return the current Unix time: one second, or `[lower, upper]` when the clock has a known
   * error. Every freshness rule uses the upper bound.
   */
  clock: () => ClockReading;
  maxAge: number | null;
  skew: number;
  requireExpires: boolean;
}>;
/** Digest algorithms and field section required for content verification. */
export type ContentPolicy = Readonly<{
  kind: "content" | "representation";
  algorithms: readonly string[];
  section: "headers" | "trailers";
}>;
/** Replay rules with a caller-built key: nonce namespace, commitment, atomic store, and timeout. */
export type ReplayPolicy = Readonly<{
  identifier: "nonce";
  namespace: Uint8Array;
  /** Derive caller-owned replay commitment bytes from verified facts. */
  commitment: (
    facts: ReplayFacts,
    context: Context,
  ) => Result<Uint8Array> | Promise<Result<Uint8Array>>;
  store: ReplayStore;
  timeoutMs: number;
  /** Who atomically spends the nonce. Defaults to verification. */
  spend?: "verification" | "caller";
}>;
/** The authenticated value that makes one use unique: the nonce, or the values of mandatory components. */
export type ReplayIdentifier =
  | "nonce"
  | Readonly<{
      /** 1 to 64 distinct canonical component identifiers, all required by the policy. */
      operation: readonly string[];
    }>;
/** Replay rules with a key built by the library, equal to the key Elixir builds from the same facts. */
export type ReplayKeyPolicy = Readonly<{
  /** Which authenticated signer a use belongs to. */
  scope: "key" | "principal" | "credential";
  /** The authenticated value that makes one use unique. */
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
  /** Fixed exclusive retention end in Unix seconds. Defaults to the policy freshness bound. */
  retainUntil?: number;
}>;
/** A branded verification policy with explicit key, freshness, content, and replay rules. */
export type Policy = Readonly<{
  algorithms: readonly SigningAlgorithm[];
  components: InnerList;
  keyResolver: KeyResolver;
  freshness: "not_evaluated" | Freshness;
  content: "not_required" | ContentPolicy;
  replay: "not_required" | ReplayPolicy | ReplayKeyPolicy;
  fieldSchemas: Readonly<Record<string, Schema>>;
  extraComponents: "allow" | "reject";
  maxSignatures: number;
  /** The trusted purpose the resolver must return as `issuedFor` or as a handle with it, or null. */
  requireIssuedFor: string | null;
  /**
   * A 32-byte salt that gives each HMAC custody handle a salted key identity, or null. Services
   * that share the secret and the salt then claim the same `"key"` replay scope. Each read
   * returns a copy. JSON and inspection omit it. Public keys ignore it.
   */
  keyIdentitySalt: Uint8Array | null;
  /**
   * Public keys to refuse, or null. Any set, even an empty one, also refuses a symmetric key and a
   * handle that cannot state its public key. The refusal comes before the cryptography.
   */
  deny: DenySet | null;
}>;
const MAX_POLICY_ITEMS = 64;
const policies = new WeakSet<object>();
const integer = (n: unknown, min: number, max: number): n is number =>
  typeof n === "number" && Number.isSafeInteger(n) && n >= min && n <= max;
function snapshot(
  input: unknown,
  keys: readonly string[],
): Readonly<Record<string, unknown>> {
  const r = snapshotOptions(input, keys);
  ensure(r.ok, "invalid_policy", "input");
  return r.value;
}
function list(
  input: unknown,
  pred: (v: unknown) => boolean,
): readonly string[] {
  ensure(Array.isArray(input), "invalid_policy", "input");
  const length = input.length;
  ensure(integer(length, 1, MAX_POLICY_ITEMS), "invalid_policy", "input");
  const values = Array.from({ length }, (_, i) => input[i] as unknown);
  ensure(
    values.every(pred) && new Set(values).size === length,
    "invalid_policy",
    "input",
  );
  return Object.freeze(values as string[]);
}
function algorithmList(input: unknown): readonly SigningAlgorithm[] {
  ensure(Array.isArray(input), "invalid_policy", "input");
  const length = input.length;
  ensure(integer(length, 1, MAX_POLICY_ITEMS), "invalid_policy", "input");
  const ids = new Set<string>(), choices: SigningAlgorithm[] = [];
  for (let i = 0; i < length; i++) {
    const r = resolveAlgorithm(input[i]);
    ensure(r.ok && !ids.has(r.value.id), "invalid_policy", "input");
    ids.add(r.value.id);
    choices.push(selection(r.value) as SigningAlgorithm);
  }
  return Object.freeze(choices);
}
export function fieldSchemas(
  input: unknown,
): Result<Readonly<Record<string, Schema>>> {
  try {
    ensure(
      input !== null && typeof input === "object" && !Array.isArray(input),
      "invalid_policy",
      "input",
    );
    const keys = Reflect.ownKeys(input);
    ensure(
      keys.length <= STRUCTURED_FIELDS_LIMITS.maxMembers &&
        keys.every(
          (k) => typeof k === "string" && token(k) && k === k.toLowerCase(),
        ),
      "invalid_policy",
      "input",
    );
    const attrs = snapshot(input, keys as string[]),
      schemas = Object.create(null) as Record<string, Schema>;
    for (const key of keys as string[]) {
      const r = createSchema(attrs[key]);
      ensure(r.ok, "invalid_policy", "input");
      schemas[key] = r.value;
    }
    return ok(Object.freeze(schemas));
  } catch (e) {
    return err(bounded(e, "invalid_policy", "input"));
  }
}
/** Check the private brand of a verification policy. */
export function isPolicy(value: unknown): value is Policy {
  return typeof value === "object" && value !== null && policies.has(value);
}
/** Internal shared freshness boundary for policies and extension preflight. */
export function normalizeFreshness(input: unknown): Freshness | "not_evaluated" {
  if (input === "not_evaluated") return input;
  const f = snapshot(input, [
    "clock",
    "maxAge",
    "skew",
    "requireExpires",
  ]);
  ensure(
    Object.keys(f).length === 4 &&
      typeof f.clock === "function" &&
      (f.maxAge === null || integer(f.maxAge, 1, CLOCK_MAX_SECONDS)) &&
      integer(f.skew, 0, FRESHNESS_MAX_SKEW_SECONDS) &&
      typeof f.requireExpires === "boolean",
    "invalid_policy",
    "input",
  );
  return Object.freeze({
    clock: f.clock as () => ClockReading,
    maxAge: f.maxAge as number | null,
    skew: f.skew,
    requireExpires: f.requireExpires,
  });
}
/** Admission rules of a caller key. */
function replayCallbackPolicy(input: object, freshness: Policy["freshness"]): ReplayPolicy {
  const commitment = Object.getOwnPropertyDescriptor(input, "commitment");
  ensure(commitment && Object.hasOwn(commitment, "value") && typeof commitment.value === "function", "invalid_policy", "input");
  const r = snapshot(input, [
    "identifier",
    "namespace",
    "commitment",
    "store",
    "timeoutMs",
    "spend",
  ]);
  const hasSpend = Object.hasOwn(r, "spend");
  ensure(
    Object.keys(r).length === (hasSpend ? 6 : 5) &&
      r.identifier === "nonce" &&
      (!hasSpend || r.spend === "verification" || r.spend === "caller") &&
      boundedReplayBytes(r.namespace) &&
      typeof r.commitment === "function" &&
      integer(r.timeoutMs, 1, TIMEOUT_MAX_MS) &&
      freshness !== "not_evaluated" &&
      (freshness.requireExpires || freshness.maxAge !== null),
    "invalid_policy",
    "input",
  );
  const store = createReplayStore(r.store);
  ensure(store.ok, "invalid_policy", "input");
  const ns = new Uint8Array(r.namespace);
  return Object.freeze({
    identifier: "nonce",
    get namespace() {
      return new Uint8Array(ns);
    },
    commitment: r.commitment as ReplayPolicy["commitment"],
    store: store.value,
    timeoutMs: r.timeoutMs,
    ...(hasSpend ? {spend: r.spend as "verification" | "caller"} : {}),
  });
}
/** Whether every claim under these freshness rules ends. */
export function boundedFreshness(freshness: Policy["freshness"]): boolean {
  return freshness !== "not_evaluated" && (freshness.requireExpires || freshness.maxAge !== null);
}
/** Whether a policy requires each operation component in every signature it accepts. */
export function mandatoryOperation(operation: readonly string[], components: InnerList): boolean {
  const covered = wireIdentifiers(components);
  return covered !== null && operation.every((id) => covered.includes(id));
}
/** Settings of a claim whose key the library builds, with the scopes of one verifier. */
export function libraryReplay<S extends string>(input: unknown, scopes: readonly S[]): Omit<ReplayKeyPolicy, "scope"> & Readonly<{ scope: S }> {
  const r = snapshotData(input, ["scope", "identifier", "namespace", "store", "timeoutMs", "encoding", "spend", "retainUntil"]);
  ensure(r.ok, "invalid_policy", "input");
  const a = r.value,
    scope = scopes.find((choice) => choice === a.scope),
    hasEncoding = Object.hasOwn(a, "encoding"),
    hasSpend = Object.hasOwn(a, "spend"),
    hasRetention = Object.hasOwn(a, "retainUntil");
  ensure(
    scope !== undefined &&
      boundedReplayBytes(a.namespace) &&
      integer(a.timeoutMs, 1, TIMEOUT_MAX_MS) &&
      (!hasEncoding || a.encoding === "digest" || a.encoding === "framed") &&
      (!hasSpend || a.spend === "verification" || a.spend === "caller") &&
      (!hasRetention || integer(a.retainUntil, 1, CLOCK_MAX_SECONDS)),
    "invalid_policy",
    "input",
  );
  let identifier: ReplayIdentifier = "nonce";
  if (a.identifier !== "nonce") {
    const operation = parseOperation(a.identifier);
    ensure(operation, "invalid_policy", "input");
    identifier = Object.freeze({ operation });
  }
  const store = createReplayStore(a.store);
  ensure(store.ok, "invalid_policy", "input");
  const ns = new Uint8Array(a.namespace);
  return Object.freeze({
    scope,
    identifier,
    get namespace() {
      return new Uint8Array(ns);
    },
    store: store.value,
    timeoutMs: a.timeoutMs,
    ...(hasEncoding ? { encoding: a.encoding as "digest" | "framed" } : {}),
    ...(hasSpend ? { spend: a.spend as "verification" | "caller" } : {}),
    ...(hasRetention ? { retainUntil: a.retainUntil as number } : {}),
  });
}
/** Admission rules of a library key: every operation component must be mandatory. */
function replayKeyPolicy(input: unknown, components: InnerList, freshness: Policy["freshness"]): ReplayKeyPolicy {
  const replay = libraryReplay(input, ["key", "principal", "credential"]);
  ensure(
    boundedFreshness(freshness) &&
      (replay.identifier === "nonce" || mandatoryOperation(replay.identifier.operation, components)),
    "invalid_policy",
    "input",
  );
  return replay;
}
/** Snapshot, validate, and brand an explicit verification policy. */
export function createPolicy(input: unknown): Result<Policy> {
  try {
    const a = snapshot(input, [
      "algorithms",
      "components",
      "keyResolver",
      "freshness",
      "content",
      "replay",
      "fieldSchemas",
      "extraComponents",
      "maxSignatures",
      "requireIssuedFor",
      "keyIdentitySalt",
      "deny",
    ]);
    ensure(
      [
        "algorithms",
        "components",
        "keyResolver",
        "freshness",
        "content",
        "replay",
      ].every((k) => Object.hasOwn(a, k)),
      "invalid_policy",
      "input",
    );
    const algorithms = algorithmList(a.algorithms),
      components = inner(a.components);
    ensure(
      components.ok && components.value.parameters.length === 0,
      "invalid_policy",
      "input",
    );
    ensure(typeof a.keyResolver === "function", "invalid_policy", "input");
    const freshness = normalizeFreshness(a.freshness);
    let content: Policy["content"] = "not_required";
    if (a.content !== "not_required") {
      const c = snapshot(a.content, ["kind", "algorithms", "section"]);
      ensure(
        Object.keys(c).length === 3 &&
          (c.kind === "content" || c.kind === "representation") &&
          (c.section === "headers" || c.section === "trailers"),
        "invalid_policy",
        "input",
      );
      content = Object.freeze({
        kind: c.kind,
        algorithms: list(
          c.algorithms,
          (v) => v === "sha-256" || v === "sha-512",
        ),
        section: c.section,
      });
    }
    let replay: Policy["replay"] = "not_required";
    if (a.replay !== "not_required") {
      ensure(a.replay !== null && typeof a.replay === "object", "invalid_policy", "input");
      replay = Object.hasOwn(a.replay, "commitment")
        ? replayCallbackPolicy(a.replay, freshness)
        : replayKeyPolicy(a.replay, components.value, freshness);
    }
    const schemas = fieldSchemas(
      Object.hasOwn(a, "fieldSchemas") ? a.fieldSchemas : {},
    );
    ensure(schemas.ok, "invalid_policy", "input");
    const extra = Object.hasOwn(a, "extraComponents")
        ? a.extraComponents
        : "allow",
      max = Object.hasOwn(a, "maxSignatures")
        ? a.maxSignatures
        : SIGNATURE_DEFAULT_MAX_MEMBERS,
      purpose = Object.hasOwn(a, "requireIssuedFor") ? a.requireIssuedFor : null;
    ensure(validPurpose(purpose), "invalid_policy", "input");
    ensure(
      (extra === "allow" || extra === "reject") &&
        integer(max, 1, MAX_POLICY_ITEMS),
      "invalid_policy",
      "input",
    );
    const stated = Object.hasOwn(a, "keyIdentitySalt") ? a.keyIdentitySalt : null,
      salt = stated === null ? null : copySalt(stated);
    ensure(salt !== undefined, "invalid_policy", "input");
    const deny = denyOption(a);
    ensure(deny !== undefined, "invalid_policy", "input");
    const p: Policy = {
      algorithms,
      components: components.value,
      keyResolver: a.keyResolver as KeyResolver,
      freshness,
      content,
      replay,
      fieldSchemas: schemas.value,
      extraComponents: extra,
      maxSignatures: max,
      requireIssuedFor: purpose,
      get keyIdentitySalt() {
        return salt && new Uint8Array(salt);
      },
      deny,
    };
    const inspect = () =>
      Object.freeze({
        algorithms: p.algorithms,
        extraComponents: p.extraComponents,
        maxSignatures: p.maxSignatures,
      });
    Object.defineProperties(p, { toJSON: { value: inspect }, ...inspection(inspect) });
    Object.freeze(p);
    policies.add(p);
    return ok(p);
  } catch (e) {
    return err(bounded(e, "invalid_policy", "input"));
  }
}
/** Verification policy construction. */
export const Policy = Object.freeze({
  /**
   * Snapshot, validate, and brand an explicit verification policy.
   *
   * Six choices are required and none is defaulted: `algorithms`, `components`,
   * `keyResolver`, `freshness`, `content`, and `replay`. Optional members are
   * `extraComponents` (`"allow"` or `"reject"`), `maxSignatures` (1 through 64, default 16),
   * `fieldSchemas`, `requireIssuedFor` (the trusted key purpose, default null),
   * `keyIdentitySalt` (32 bytes, default null), and `deny` (a {@link DenySet}, default null).
   *
   * @returns `ok(policy)`, or `core` `input.invalid_policy` when any choice is missing,
   *   unknown, or malformed.
   * @see [Signing and verifying guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/signing-and-verifying.md#verify) and
   *   [reference](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/sign-and-verify.md).
   */
  create: createPolicy });
