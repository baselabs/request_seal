import { snapshotData, snapshotList, snapshotOptions } from "../brand.ts";
import {
  withDeadline,
  withDeadlineFrom,
  isContext,
  remainingMs,
  run,
  type Context,
} from "../context.ts";
import { JWE_ALGORITHMS } from "../crypto/algorithm.ts";
import { random as randomBytes } from "../crypto/jose.ts";
import { denyOption, type DenySet } from "../deny_set.ts";
import { JOSE_MAX_PLAINTEXT_BYTES } from "../constants.ts";
import { discoveryKeyOutcome, joseError, isRequestSealError } from "../errors/types.ts";
import type { PublicKey } from "../public_key.ts";
import { err, ok, type Result } from "../result.ts";
import { validPurpose } from "../replay/frame.ts";
import { take, need, fail, type Header } from "./header.ts";
import { protectedPolicy, type ProtectedPolicy } from "./protected.ts";
export const JWS_ALGORITHMS = Object.freeze([
  "RS256",
  "PS256",
  "PS384",
  "PS512",
  "HS256",
  "ES256",
  "ES384",
  "EdDSA",
]);
export const ENCRYPTION = Object.freeze(["A128GCM", "A256GCM"]);
export type Resolution = Readonly<Record<string, unknown>>;
export type KeyRequest = Readonly<{
  algorithm: string;
  encryption?: string;
  header: Header;
  embedded_key?: PublicKey;
}>;
type Common = Readonly<{
  algorithms: readonly string[];
  timeout: number;
  key_resolver: (request: KeyRequest, context: Context) => unknown;
  protected: ProtectedPolicy;
}>;
export type JwsPolicy = Common & Readonly<{
  /** The exact purpose of the verifying handle. Null asks for a key without one. */
  requireIssuedFor: string | null;
  /** The public keys the policy refuses. */
  deny: DenySet | null;
}>;
export type JwePolicy = Common & Readonly<{
  encryption: readonly string[];
  max_plaintext: number;
  resolve_timeout: number;
  unwrap_timeout: number;
  content: "binary" | "object";
}>;
/** The policy of a batch. Its `protected` expects nothing, because each item states that. */
export type BatchPolicy = JwePolicy & Readonly<{
  max_tokens: number;
  max_total_input: number;
  max_total_plaintext: number;
}>;
function list(input: unknown, allowed: readonly string[], strict = false): readonly string[] {
  need(
    Array.isArray(input) && input.length > 0 && input.length <= 16,
    "invalid_policy",
  );
  const copied = strict ? snapshotList(input, allowed.length, true) : Array.from(input);
  need(
    copied !== undefined && new Set(copied).size === copied.length &&
      copied.every((x) => typeof x === "string" && allowed.includes(x)),
    "invalid_policy",
  );
  return Object.freeze(copied) as readonly string[];
}
export function isTimeout(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 300000;
}
const COMMON = ["algorithms", "timeout", "key_resolver", "protected"] as const;
type CommonInput = Readonly<Partial<Record<typeof COMMON[number], unknown>>>;
function common(p: CommonInput, allowed: readonly string[], kind: "jws" | "jwsJson" | "jwe" | "jweJson" | "batch"): Common {
  const { timeout, key_resolver } = p;
  need(isTimeout(timeout) && typeof key_resolver === "function", "invalid_policy");
  return {
    algorithms: list(p.algorithms, allowed, kind === "jwsJson" || kind === "jweJson"),
    timeout,
    key_resolver: key_resolver as Common["key_resolver"],
    protected: protectedPolicy(p.protected, kind),
  };
}
/** Copy and check a JWS policy before the first await. */
export function jwsPolicy(input: unknown, json?: Readonly<{slotTimeout?: number}>): JwsPolicy {
  const fields = [...COMMON, "requireIssuedFor", "deny"] as const;
  const r = json ? snapshotData(input, fields) : snapshotOptions(input, fields);
  need(r.ok, "invalid_policy");
  if (json?.slotTimeout !== undefined) need(!Object.hasOwn(r.value, "timeout"), "invalid_policy");
  const p = json?.slotTimeout === undefined ? r.value : {...r.value, timeout: json.slotTimeout};
  need(COMMON.every((k) => Object.hasOwn(p, k)), "invalid_policy");
  const requireIssuedFor: unknown = Object.hasOwn(p, "requireIssuedFor") ? p.requireIssuedFor : null;
  const deny = denyOption(p);
  need(validPurpose(requireIssuedFor) && deny !== undefined, "invalid_policy");
  return Object.freeze({ ...common(p, JWS_ALGORITHMS, json ? "jwsJson" : "jws"), requireIssuedFor, deny });
}
const JWE_MEMBERS = [...COMMON, "encryption", "max_plaintext", "resolve_timeout", "unwrap_timeout"] as const;
const BATCH_MEMBERS = ["max_tokens", "max_total_input", "max_total_plaintext"] as const;
const MAX_BATCH_TOKENS = 10_000, MAX_BATCH_BYTES = 67_108_864;
type JweInput = Readonly<Partial<Record<typeof JWE_MEMBERS[number] | "content", unknown>>>;
function whole(value: unknown, maximum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= maximum;
}
/** Copy and check a JWE policy before the first await. */
export function jwePolicy(input: unknown, json = false): JwePolicy {
  const snapshot = json ? snapshotData : snapshotOptions;
  const r = snapshot(input, [...JWE_MEMBERS, "content"]);
  need(r.ok, "invalid_policy");
  return Object.freeze(jweMembers(r.value, json ? "jweJson" : "jwe"));
}
/** Copy and check the policy of a batch before the first await. */
export function batchPolicy(input: unknown): BatchPolicy {
  const r = snapshotOptions(input, [...JWE_MEMBERS, ...BATCH_MEMBERS, "content"]);
  need(r.ok, "invalid_policy");
  const { max_tokens, max_total_input, max_total_plaintext } = r.value;
  need(
    whole(max_tokens, MAX_BATCH_TOKENS) && whole(max_total_input, MAX_BATCH_BYTES) && whole(max_total_plaintext, MAX_BATCH_BYTES),
    "invalid_policy",
  );
  return Object.freeze({ ...jweMembers(r.value, "batch"), max_tokens, max_total_input, max_total_plaintext });
}
function jweMembers(p: JweInput, kind: "jwe" | "jweJson" | "batch"): JwePolicy {
  need(JWE_MEMBERS.every((k) => Object.hasOwn(p, k)), "invalid_policy");
  const shared = common(p, JWE_ALGORITHMS, kind), encryption = list(p.encryption, ENCRYPTION, kind === "jweJson");
  const { max_plaintext, resolve_timeout, unwrap_timeout } = p;
  const content = Object.hasOwn(p, "content") ? p.content : "binary";
  need(whole(max_plaintext, JOSE_MAX_PLAINTEXT_BYTES), "invalid_policy");
  // The strict sum leaves time for content decryption after both phases.
  need(
    isTimeout(resolve_timeout) && isTimeout(unwrap_timeout) && resolve_timeout + unwrap_timeout < shared.timeout,
    "invalid_policy",
  );
  need(content === "binary" || content === "object", "invalid_policy");
  return { ...shared, encryption, max_plaintext, resolve_timeout, unwrap_timeout, content };
}
/** The deadline, the requested key purpose, and the refused keys of one signature. */
export function signingOptions(options: unknown): Readonly<{ context: Context; issuedFor: string | null; deny: DenySet | null }> {
  const r = snapshotOptions(options, ["timeout", "context", "issuedFor", "deny"]);
  need(r.ok, "invalid_options");
  const issuedFor: unknown = Object.hasOwn(r.value, "issuedFor") ? r.value.issuedFor : null;
  const deny = denyOption(r.value);
  need(validPurpose(issuedFor) && deny !== undefined, "invalid_options");
  return { context: deadline(r.value, 5000), issuedFor, deny };
}
/** The deadline and the refused recipients of one encryption. */
export function encryptionOptions(options: unknown): Readonly<{ context: Context; deny: DenySet | null }> {
  const r = snapshotOptions(options, ["timeout", "context", "deny"]);
  need(r.ok, "invalid_options");
  const deny = denyOption(r.value);
  need(deny !== undefined, "invalid_options");
  return { context: deadline(r.value, 5000), deny };
}
export function context(options: unknown, timeout: number, started?: number): Context {
  const r = snapshotOptions(options, ["context"]);
  need(r.ok, "invalid_options");
  return deadline(r.value, timeout, started);
}
function deadline(
  p: Readonly<{ timeout?: unknown; context?: unknown }>,
  timeout: number,
  started?: number,
): Context {
  if (Object.hasOwn(p, "timeout")) {
    need(isTimeout(p.timeout), "invalid_options");
    timeout = p.timeout;
  }
  if (Object.hasOwn(p, "context"))
    need(isContext(p.context), "invalid_options");
  const options = Object.hasOwn(p, "context")
      ? { timeoutMs: timeout, parent: p.context }
      : { timeoutMs: timeout };
  const c = started === undefined ? withDeadline(options) : withDeadlineFrom(options, started);
  need(c.ok, "invalid_options");
  return c.value;
}
export async function bounded<T>(
  c: Context,
  work: () => Promise<Result<T>>,
  fallback: "signer_failed" | "invalid_signature" | "decryption_failed",
): Promise<Result<T>> {
  const r = await run(c, async () => {
    try {
      return await work();
    } catch (e) {
      return err(
        isRequestSealError(e) && e.kind === "jose"
          ? e
          : joseError(fallback, "crypto"),
      );
    }
  });
  if (!r.ok && r.error.kind !== "jose")
    return err(
      joseError(
        r.error.reason === "deadline_exceeded" ? "deadline_exceeded" : fallback,
        "crypto",
      ),
    );
  return r;
}
export function alive(c: Context): void {
  need(remainingMs(c) > 0, "deadline_exceeded", "crypto");
}
/**
 * Read a resolver's answer once. Its algorithm must be the token's. The caller checks the other members, so an
 * `unwrap` member of another shape is refused after a different algorithm.
 */
export function resolution(result: unknown, algorithm: string, strict = false): Resolution {
  const snapshot = strict ? snapshotData : snapshotOptions;
  const r = snapshot(result, ["ok", "value", "error"]);
  need(r.ok, "key_resolver_failed", "key");
  if (r.value.ok === false) fail(discoveryKeyOutcome(r.value.error) ?? "unknown_key", "key");
  need(r.value.ok === true && Object.hasOwn(r.value, "value"), "key_resolver_failed", "key");
  const entry = snapshot(r.value.value, ["algorithm", "key", "unwrap"]);
  // An entry without an algorithm is malformed. A mismatch names a present, different one.
  need(entry.ok && Object.hasOwn(entry.value, "algorithm"), "key_resolver_failed", "key");
  need(entry.value.algorithm === algorithm, "algorithm_mismatch", "key");
  return entry.value;
}
export async function resolve(
  { key_resolver }: JwsPolicy,
  request: KeyRequest,
  c: Context,
  strict = false,
): Promise<Resolution> {
  let result: unknown;
  try {
    result = await key_resolver(Object.freeze(request), c);
  } catch {
    fail("key_resolver_failed", "key");
  }
  alive(c);
  return resolution(result, request.algorithm, strict);
}
/** Draw fresh bytes. Any failure of the generator is `entropy_failure`. */
export function random(length: number): Uint8Array<ArrayBuffer> {
  try {
    // Enforce the WebCrypto quota even when a runtime accepts larger requests.
    need(Number.isInteger(length) && length >= 0 && length <= 65536, "entropy_failure", "crypto");
    return randomBytes(new Uint8Array(length));
  } catch {
    fail("entropy_failure", "crypto");
  }
}
export async function publicSafe<T>(
  work: () => Promise<Result<T>>,
): Promise<Result<T>> {
  try {
    return await work();
  } catch (e) {
    return err(
      isRequestSealError(e) && e.kind === "jose"
        ? e
        : joseError("invalid_options", "input"),
    );
  }
}
export function selected(
  h: Header,
  algorithms: readonly string[],
  encryption?: readonly string[],
): string {
  const alg = h.find((p) => p[0] === "alg")?.[1];
  need(
    typeof alg === "string" && algorithms.includes(alg),
    "algorithm_not_permitted",
  );
  if (encryption) {
    const enc = h.find((p) => p[0] === "enc")?.[1];
    need(
      typeof enc === "string" && encryption.includes(enc),
      "algorithm_not_permitted",
    );
  }
  return alg;
}
export { take, ok, err };
