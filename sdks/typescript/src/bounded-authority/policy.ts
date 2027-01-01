import { inspection, snapshotData } from "../brand.ts";
import type { Context } from "../context.ts";
import { denyOption, type DenySet } from "../deny_set.ts";
import type { ClockReading } from "../freshness.ts";
import { authority } from "../message/index.ts";
import { Policy, type ReplayKeyPolicy, type ReplayPolicy } from "../policy.ts";
import type { PublicKey } from "../public_key.ts";
import { validPurpose } from "../replay/frame.ts";
import { err, ok, type Result } from "../result.ts";
import { bounded, ensure } from "../signature-fields.ts";

export const serviceLabel = "ba-management";
export const authorityLabel = "ba-authority";
export const responseLabel = "ba-authority-response";
export const serviceRead = '("@method" "@target-uri" "content-digest")';
export const authorityRead = '("@method" "@target-uri" "bounded-authority-version" "bounded-authority-installation" "content-digest")';

/** A trusted Ed25519 key and the principal it represents for this profile. */
export type BoundedAuthorityKey = Readonly<{
  key: PublicKey;
  principal: string;
  issuedFor?: string;
  credentialId?: string;
}>;
/** Resolve a signature's key ID. Answer `ok(null)` when the key is unknown. */
export type BoundedAuthorityKeyResolver = (
  request: Readonly<{ keyid: string }>,
  context: Context,
) => Result<BoundedAuthorityKey | null> | Promise<Result<BoundedAuthorityKey | null>>;
/** The authenticated facts available to a service or authority replay commitment. */
export type BoundedAuthorityReplayFacts = Readonly<{
  profile: Readonly<{
    name: readonly ["baselabs", "service" | "authority"];
    kind: "read" | "mutation";
    grant?: boolean;
    installation?: string;
  }>;
  identifier: string;
  keyid: string;
  principal: string;
  created: number;
  expires: number;
  credentialId?: string;
  issuedFor?: string | null;
}>;
/** A caller-built replay commitment over authenticated Bounded Authority request facts. */
export type BoundedAuthorityReplayPolicy = Omit<ReplayPolicy, "commitment"> & Readonly<{
  /** Return the replay key bytes for these authenticated facts. */
  commitment: (facts: BoundedAuthorityReplayFacts, context: Context) =>
    Result<Uint8Array> | Promise<Result<Uint8Array>>;
}>;
/** Key trust and freshness for an authority response bound to its related request. */
export type AuthorityResponsePolicy = Readonly<{
  keyResolver: BoundedAuthorityKeyResolver;
  freshness: Readonly<{
    /** Return the current time in Unix seconds, or an inclusive interval. */
    clock: () => ClockReading;
    skew: number;
  }>;
  testKeys: "allow" | "reject";
}>;
/** Trust and replay choices shared by the two Bounded Authority request policies. */
export type BoundedAuthorityRequestPolicyOptions = AuthorityResponsePolicy & Readonly<{
  origin: string;
  replay: "not_required" | ReplayKeyPolicy | BoundedAuthorityReplayPolicy;
  requireIssuedFor?: string | null;
  deny?: DenySet | null;
}>;
/** An explicit trust policy for Bounded Authority management requests. */
export type ServicePolicy = BoundedAuthorityRequestPolicyOptions;
/** An explicit trust policy for Bounded Authority decision requests. */
export type AuthorityPolicy = BoundedAuthorityRequestPolicyOptions;

const servicePolicies = new WeakSet<object>();
const authorityPolicies = new WeakSet<object>();
const responsePolicies = new WeakSet<object>();
/** Check whether the value is a service policy created by this library. */
export function isServicePolicy(value: unknown): value is ServicePolicy {
  return typeof value === "object" && value !== null && servicePolicies.has(value);
}
/** Check whether the value is an authority request policy created by this library. */
export function isAuthorityPolicy(value: unknown): value is AuthorityPolicy {
  return typeof value === "object" && value !== null && authorityPolicies.has(value);
}
/** Check whether the value is an authority response policy created by this library. */
export function isAuthorityResponsePolicy(value: unknown): value is AuthorityResponsePolicy {
  return typeof value === "object" && value !== null && responsePolicies.has(value);
}
export function canonicalOrigin(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 512 || !value.startsWith("https://")) return false;
  const hostAndPort = value.slice(8);
  if (!authority(hostAndPort) || /%/.test(hostAndPort) || hostAndPort !== hostAndPort.toLowerCase()) return false;
  const match = /^(\[[^\]]+\]|[^:]+)(?::([0-9]+))?$/.exec(hostAndPort);
  if (!match) return false;
  const [, host, port] = match;
  if (port !== undefined && (port.startsWith("0") || port === "443")) return false;
  if (host!.startsWith("[")) {
    try { return new URL(value).hostname === host; } catch { return false; }
  }
  return true;
}

const baseKeys = ["keyResolver", "freshness", "testKeys"] as const;
const requestKeys = [...baseKeys, "origin", "replay", "requireIssuedFor", "deny"] as const;
function basePolicy(input: unknown) {
  const options = snapshotData(input, requestKeys);
  ensure(options.ok, "invalid_policy", "input");
  const a = options.value;
  const freshness = snapshotData(a.freshness, ["clock", "skew"]);
  ensure(freshness.ok, "invalid_policy", "input");
  const { clock, skew } = freshness.value;
  ensure(typeof clock === "function" && typeof skew === "number" &&
    Number.isInteger(skew) && skew >= 0 && skew <= 86400 &&
    typeof a.keyResolver === "function" && (a.testKeys === "allow" || a.testKeys === "reject"),
    "invalid_policy", "input");
  const p: AuthorityResponsePolicy = {
    freshness: Object.freeze({ clock: clock as () => ClockReading, skew }),
    keyResolver: a.keyResolver as BoundedAuthorityKeyResolver,
    testKeys: a.testKeys,
  };
  return { a, p };
}
function branded<T extends object>(policy: T, brand: WeakSet<object>, inspect: () => object): T {
  Object.defineProperties(policy, { toJSON: { value: inspect }, ...inspection(inspect) });
  brand.add(policy);
  return Object.freeze(policy);
}
function requestPolicy(input: unknown, components: string, brand: WeakSet<object>): Result<BoundedAuthorityRequestPolicyOptions> {
  try {
    const { a, p } = basePolicy(input);
    const { origin } = a;
    const purpose = Object.hasOwn(a, "requireIssuedFor") ? a.requireIssuedFor : null;
    const deny = denyOption(a);
    ensure(canonicalOrigin(origin) && validPurpose(purpose) && deny !== undefined,
      "invalid_policy", "input");
    let replay = a.replay;
    if (replay !== "not_required") {
      const own = snapshotData(replay, ["identifier", "scope", "namespace", "store", "timeoutMs",
        "commitment", "encoding", "spend", "retainUntil"]);
      ensure(own.ok, "invalid_policy", "input");
      replay = own.value;
    }
    const generic = Policy.create({
      algorithms: ["ed25519"], components, keyResolver: () => ok(null),
      freshness: { ...p.freshness, maxAge: 300, requireExpires: true },
      content: "not_required", replay,
    });
    ensure(generic.ok, "invalid_policy", "input");
    const policy: BoundedAuthorityRequestPolicyOptions = {
      ...p, origin, replay: generic.value.replay as BoundedAuthorityRequestPolicyOptions["replay"],
      ...(Object.hasOwn(a, "requireIssuedFor") ? { requireIssuedFor: purpose } : {}),
      ...(Object.hasOwn(a, "deny") ? { deny } : {}),
    };
    return ok(branded(policy, brand, () => Object.freeze({ origin, testKeys: p.testKeys })));
  } catch (error) {
    return err(bounded(error, "invalid_policy", "input"));
  }
}
function createService(input: BoundedAuthorityRequestPolicyOptions): Result<ServicePolicy>;
function createService(input: unknown): Result<ServicePolicy>;
function createService(input: unknown): Result<ServicePolicy> {
  return requestPolicy(input, serviceRead, servicePolicies);
}
function createAuthority(input: BoundedAuthorityRequestPolicyOptions): Result<AuthorityPolicy>;
function createAuthority(input: unknown): Result<AuthorityPolicy>;
function createAuthority(input: unknown): Result<AuthorityPolicy> {
  return requestPolicy(input, authorityRead, authorityPolicies);
}
function createResponse(input: AuthorityResponsePolicy): Result<AuthorityResponsePolicy>;
function createResponse(input: unknown): Result<AuthorityResponsePolicy>;
function createResponse(input: unknown): Result<AuthorityResponsePolicy> {
  try {
    const { a, p } = basePolicy(input);
    ensure(Object.keys(a).length === baseKeys.length, "invalid_policy", "input");
    return ok(branded(p, responsePolicies, () => Object.freeze({ testKeys: p.testKeys })));
  } catch (error) {
    return err(bounded(error, "invalid_policy", "input"));
  }
}
/** Construct a policy for verifying Bounded Authority management requests. */
export const ServicePolicy = Object.freeze({
  /** Check the choices and return a frozen policy. */
  create: createService,
});
/** Construct a policy for verifying Bounded Authority decision requests. */
export const AuthorityPolicy = Object.freeze({
  /** Check the choices and return a frozen policy. */
  create: createAuthority,
});
/** Construct a policy for verifying request-bound Bounded Authority responses. */
export const AuthorityResponsePolicy = Object.freeze({
  /** Check the choices and return a frozen policy. */
  create: createResponse,
});
