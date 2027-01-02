import { remainingMs, type Context } from "../context.ts";
import { decodeJson, type JsonNode } from "../json.ts";
import { PublicKey } from "../public_key.ts";
import {
  resolveAlgorithm,
  assertedJose,
  joseId,
  type JwsAlgorithm,
  selection, type SigningAlgorithm,
} from "../crypto/algorithm.ts";
import { digest } from "../crypto/subtle.ts";
import { encodeBase64Url } from "../bytes.ts";
import type { ClockReading, Interval } from "../freshness.ts";
import { ok, type Result } from "../result.ts";
import {
  isDiscoverySource,
  keyIdValid,
  type DiscoverySource,
  sourceOrigin,
  sourceUrl,
} from "./source.ts";
import {
  ensure,
  unwrap,
  failure,
  interval,
  inspectable,
  systemClock,
  list,
} from "./support.ts";
import type { DiscoveryValidators, Headers } from "./headers.ts";
/** Discovery proof status. @inline */
export type Proof = "signed" | "unsigned" | "not_applicable";
/** A conditional revalidation outcome: the stored representation is unchanged (RFC 9111 Section 4.3.4). */
export type NotModified = Readonly<{
  /** Discriminant for a response without a new representation. */
  notModified: true;
  /** The same ETag sent on the conditional request. */
  etag: string;
  /** The upper bound of the response clock reading. */
  fetchedAt: number;
  /** HTTP freshness after merging the stored and received fields. */
  expiresAt: number;
  /** The merged Cache-Control, Date, Expires, and Age fields. */
  freshness: Headers;
  /** The canonical address of the responding peer, when recorded. */
  address?: string | null;
}>;
/** A branded resolved public key with origin, proof, and expiration facts. */
export type Resolution = Readonly<{
  key: PublicKey;
  keyId: string;
  thumbprint: string;
  algorithm: SigningAlgorithm;
  /** The source's alg assertion normalized once at import to its JOSE name. */
  assertedAlgorithm: JwsAlgorithm | null;
  origin: string;
  sourceType: DiscoverySource["type"];
  location: string;
  /** The canonical address of the peer that served the key set, when recorded. */
  address: string | null;
  /** The upper bound of the clock reading when the key arrived. */
  fetchedAt: number;
  /** The first second at which the key is valid: its `nbf` and the directory proof, or 0. */
  notBefore: number;
  /** The first second at which the key is no longer valid. */
  expiresAt: number;
  proof: Proof;
  /** Sorted thumbprints of every key that signed this directory. It is empty unless `proof` is `signed`. */
  proofSigners: readonly string[];
  revision: string | null;
}>;
/** One verified directory signature: its signer, algorithm and validity window. */
export type ProofFact = Readonly<{
  signer: string;
  algorithm: SigningAlgorithm;
  created: number;
  expires: number;
}>;
/** Every usable published key by identifier, including keys that are valid only earlier or later. */
export type Candidates = ReadonlyMap<string, readonly Resolution[]>;
type SetFacts = Readonly<{
  candidates: Candidates;
  proofs: readonly ProofFact[];
  /** The lower bound of the clock reading when the set arrived. */
  fetchedLower: number;
  finalUrl: string;
  redirected: boolean;
  issuerRestricted: boolean;
  freshness: Headers;
}>;
/** What selects a key, without the HTTP facts of its response. */
type SelectionFacts = Pick<SetFacts, "candidates" | "proofs">;
const resolutions = new WeakSet<object>(),
  sets = new WeakMap<object, SetFacts>();
/** Internal selection facts of a branded key set. */
export function setFacts(set: KeySet): SetFacts {
  return sets.get(set)!;
}
/** Check the private brand of a discovery resolution. */
export function isResolution(v: unknown): v is Resolution {
  return !!v && typeof v === "object" && resolutions.has(v);
}
/** Check the private brand of a discovery key set. */
export function isKeySet(v: unknown): v is KeySet {
  return !!v && typeof v === "object" && sets.has(v);
}
export function resolution(data: Resolution): Resolution {
  const out = Object.assign(Object.create(null), data) as Resolution;
  resolutions.add(out);
  return inspectable(out, {
    kind: "Resolution",
    algorithm: data.algorithm,
    sourceType: data.sourceType,
    proof: data.proof,
  });
}
/** A branded immutable discovery key set with bounded key lookup. */
export type KeySet = Readonly<{
  source: DiscoverySource;
  origin: string;
  /** The canonical address of the peer that served the key set, when recorded. */
  address: string | null;
  /** The keys that were valid when the set was fetched. `lookup` also finds keys that became valid later. */
  keys: Readonly<Record<string, Resolution>>;
  /** The upper bound of the clock reading when the set arrived. */
  fetchedAt: number;
  expiresAt: number;
  revision: string;
  proof: Proof;
  /** The source's ETag validator, if it sent one; the cache revalidates with it. */
  etag: string | null;
  /**
   * Resolve a key by identifier, allowed algorithms, and current time. With `[lower, upper]`,
   * the key must be valid at both bounds. The default is system time.
   */
  lookup: (
    keyId: unknown,
    algorithms: unknown,
    now?: ClockReading,
  ) => Promise<Result<Resolution>>;
}>;
export function algorithmList(input: unknown): readonly SigningAlgorithm[] {
  return Object.freeze(Array.from(list(input, 64, 1), v => {
    const r = resolveAlgorithm(v);
    ensure(r.ok, 'invalid_options');
    return selection(r.value) as SigningAlgorithm;
  }));
}

/** Return the conditional request validator only for the configured representation. */
export function validators(set: unknown): DiscoveryValidators | null {
  if (!isKeySet(set) || set.etag === null || set.source.type === "cimd") return null;
  const { finalUrl, freshness, redirected } = setFacts(set);
  return !redirected && finalUrl === sourceUrl(set.source.location).href
    ? Object.freeze({ etag: set.etag, freshness })
    : null;
}

export function keySet(data: Omit<KeySet, "lookup">, facts: SetFacts): KeySet {
  const out = Object.assign(Object.create(null), data) as KeySet;
  Object.defineProperty(out, "lookup", {
    enumerable: false,
    value: (kid: unknown, allowed: unknown, now: unknown = systemClock()) =>
      lookup(out, kid, allowed, now),
  });
  sets.set(out, facts);
  return inspectable(out, {
    kind: "KeySet",
    fetchedAt: data.fetchedAt,
    expiresAt: data.expiresAt,
    proof: data.proof,
  });
}
const within = (entry: Resolution, start: number, end: number): boolean =>
  entry.notBefore <= start && end < entry.expiresAt;
/**
 * Select the one key valid at both bounds. A second key that may be valid makes the choice
 * ambiguous, and a second key that is certainly valid makes it a duplicate.
 */
export function select(
  entries: readonly Resolution[] | undefined,
  source: DiscoverySource,
  [lower, upper]: Interval,
): Resolution | "unavailable" | "ambiguous" | "duplicate" {
  const possible = (entries ?? []).filter(
    (entry) => within(entry, upper, lower) && !source.revoked.includes(entry.thumbprint),
  );
  const first = possible[0];
  if (!first) return "unavailable";
  if (possible.length === 1) return within(first, lower, upper) ? first : "unavailable";
  return possible.filter((entry) => within(entry, lower, upper)).length > 1
    ? "duplicate"
    : "ambiguous";
}
function compatible(entry: Resolution, algorithm: SigningAlgorithm): boolean {
  return (
    (entry.assertedAlgorithm === null || entry.assertedAlgorithm === joseId(algorithm)) &&
    entry.key.bind(algorithm).ok
  );
}
/** Select a key whose directory signatures and their signers are valid too, and narrow its window to theirs. */
function selectProven(
  facts: SelectionFacts,
  source: DiscoverySource,
  id: string,
  at: Interval,
): Resolution | undefined {
  const entry = select(facts.candidates.get(id), source, at);
  if (typeof entry === "string") return undefined;
  let { notBefore, expiresAt } = entry;
  for (const proof of facts.proofs) {
    const signer = select(facts.candidates.get(proof.signer), source, at);
    if (
      typeof signer === "string" ||
      signer.thumbprint !== proof.signer ||
      proof.created > at[0] ||
      at[1] >= proof.expires ||
      !compatible(signer, proof.algorithm)
    )
      return undefined;
    notBefore = Math.max(notBefore, proof.created, signer.notBefore);
    expiresAt = Math.min(expiresAt, proof.expires, signer.expiresAt);
  }
  return resolution({ ...entry, notBefore, expiresAt });
}
/** The keys a set shows: those valid at the reading that fetched it. */
export function validKeys(
  facts: SelectionFacts,
  source: DiscoverySource,
  at: Interval,
): Readonly<Record<string, Resolution>> {
  const keys = Object.create(null) as Record<string, Resolution>;
  for (const id of facts.candidates.keys()) {
    const entry = selectProven(facts, source, id, at);
    if (entry) keys[id] = entry;
  }
  return Object.freeze(keys);
}
/** Whether every key under an identifier was live when fetched and has certainly expired since. */
export function expired(set: KeySet, id: string, lower: number): boolean {
  const entries = setFacts(set).candidates.get(id) ?? [];
  return (
    entries.some((entry) => entry.fetchedAt < entry.expiresAt) &&
    entries.every((entry) => lower >= entry.expiresAt)
  );
}
/** Resolve a valid key by identifier, allowed algorithms, and current time. */
export async function lookup(
  set: unknown,
  kid: unknown,
  allowed: unknown,
  now: unknown = systemClock(),
  transient = false,
): Promise<Result<Resolution>> {
  try {
    ensure(isKeySet(set), "invalid_options");
    const choices = algorithmList(allowed);
    const at = interval(now);
    ensure(
      keyIdValid(set.source, kid) && (transient || at[1] < set.expiresAt),
      "unknown_key",
    );
    const entry = selectProven(setFacts(set), set.source, kid, at);
    ensure(entry, "unknown_key");
    const algorithm = choices.find((a) => compatible(entry, a));
    ensure(algorithm, "unknown_key");
    return ok(resolution({ ...entry, algorithm, revision: set.revision }));
  } catch (e) {
    return failure(e, "unknown_key");
  }
}
function plain(node: JsonNode): unknown {
  if (node === null || typeof node !== "object") return node;
  if (node.kind === "number") return node;
  if (node.kind === "array") return node.items.map(plain);
  const out = Object.create(null) as Record<string, unknown>;
  for (const [k, v] of node.pairs) out[k] = plain(v);
  return out;
}
export function bodyDocument(
  bytes: unknown,
  source: DiscoverySource,
): Record<string, unknown> {
  ensure(bytes instanceof Uint8Array, "invalid_response");
  const cap =
    source.type === "cimd"
      ? Math.min(5120, source.maxDecodedBytes)
      : source.maxDecodedBytes;
  ensure(bytes.length <= cap, "limit");
  const decoded = decodeJson(bytes, {
    maxBytes: cap,
    maxDepth: 32,
    maxMembers: 256,
    maxArrayLength: 256,
    maxStringBytes: cap,
  });
  if (!decoded.ok)
    ensure(
      false,
      decoded.error.reason === "limit" ? "limit" : "invalid_response",
    );
  ensure(decoded.value.duplicates.length === 0, "invalid_response");
  const doc = plain(decoded.value.node);
  ensure(
    doc && typeof doc === "object" && !Array.isArray(doc),
    source.type === "cimd" ? "client_id_mismatch" : "invalid_key_set",
  );
  return doc as Record<string, unknown>;
}
function keyTime(v: unknown): number {
  ensure(
    v &&
      typeof v === "object" &&
      Object.hasOwn(v, "kind") &&
      Object.hasOwn(v, "lexeme"),
    "invalid_key_set",
  );
  const n = v as { kind: unknown; lexeme: unknown };
  ensure(
    n.kind === "number" &&
      typeof n.lexeme === "string" &&
      /^-?(0|[1-9][0-9]*)$/.test(n.lexeme),
    "invalid_key_set",
  );
  const t = Number(n.lexeme);
  ensure(
    Number.isSafeInteger(t) && t >= 0 && t <= 999_999_999_999_999,
    "invalid_key_set",
  );
  return t;
}
export async function bodyKeys(
  doc: Record<string, unknown>,
  source: DiscoverySource,
  at: Interval,
  location = source.location,
  context?: Context,
): Promise<Candidates> {
  ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
  ensure(Array.isArray(doc.keys), "invalid_key_set");
  ensure(doc.keys.length <= source.maxKeys, "limit");
  const upper = at[1];
  const candidates = new Map<string, Resolution[]>();
  for (const input of doc.keys) {
    ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
    ensure(
      input &&
        typeof input === "object" &&
        !Array.isArray(input) &&
        Object.keys(input).length <= 32,
      "invalid_key_set",
    );
    const j = input as Record<string, unknown>,
      asserted = j.alg;
    // Leaked private members are a publisher blunder the whole set rejects
    // loudly, before any skip decision: skipping must never hide them.
    ensure(
      !["d", "p", "q", "dp", "dq", "qi", "oth", "k"].some((k) =>
        Object.hasOwn(j, k),
      ),
      "invalid_key_set",
    );
    // A key for encryption or an unrecognized signing algorithm cannot
    // satisfy any signature policy: skip it and keep the rest of the set.
    if (typeof asserted === "string" && assertedJose(asserted) === undefined)
      continue;
    ensure(
      asserted === undefined ||
        asserted === null ||
        typeof asserted === "string",
      "invalid_key_set",
    );
    // RFC 7517 sources assert standard JOSE names; either spelling normalizes
    // once, here, to the JOSE name, which exists for every registry entry.
    const normalized =
      typeof asserted === "string" ? assertedJose(asserted) : undefined;
    const imported = Object.assign(Object.create(null), j) as Record<
      string,
      unknown
    >;
    if (normalized !== undefined) imported.alg = normalized;
    const attempt = await PublicKey.import(imported);
    if (!attempt.ok) {
      // A well-formed key this verifier cannot import for signature work (an
      // unknown kty or curve, RFC 7517 Section 5) is skipped like an
      // out-of-registry alg; other import failures stay set rejections.
      if (attempt.error.kind !== "crypto" || attempt.error.reason !== "invalid_key")
        ensure(false, "invalid_key_set");
      ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
      continue;
    }
    const key = attempt.value;
    ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
    // An X25519 key imports for encryption only, so it is skipped like an encryption `alg`.
    if (j.crv === "X25519") continue;
    const thumbprint = unwrap(await key.thumbprint(), "invalid_key_set");
    ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
    const kid = source.keyId === "directory" ? j.kid : thumbprint;
    ensure(keyIdValid(source, kid), "invalid_key_set");
    ensure(
      source.keyId === "directory" ||
        !Object.hasOwn(j, "kid") ||
        j.kid === thumbprint,
      "invalid_key_set",
    );
    const notBefore = Object.hasOwn(j, "nbf") ? keyTime(j.nbf) : 0,
      exp = Object.hasOwn(j, "exp") ? keyTime(j.exp) : Infinity,
      expiresAt = Math.min(upper + source.maxTtl, exp);
    const publicJwk = unwrap(key.jwk(), "invalid_key_set");
    const algorithm: SigningAlgorithm =
      normalized === undefined
        ? (publicJwk.kty === "OKP"
            ? "ed25519"
            : publicJwk.kty === "EC"
              ? publicJwk.crv === "P-256"
                ? "ecdsa-p256-sha256"
                : "ecdsa-p384-sha384"
              : "rsa-pss-sha512")
        : { jws: normalized };
    // A key that starts later stays: a later lookup can prove that it has started.
    if (
      key.bind(algorithm).ok &&
      notBefore < expiresAt &&
      !source.revoked.includes(thumbprint)
    ) {
      const entry = resolution({
        key,
        keyId: kid,
        thumbprint,
        algorithm,
        assertedAlgorithm: normalized ?? null,
        origin: sourceOrigin(sourceUrl(location)),
        sourceType: source.type,
        location,
        address: null,
        fetchedAt: upper,
        notBefore,
        expiresAt,
        proof: "not_applicable",
        proofSigners: Object.freeze([]),
        revision: null,
      });
      const same = candidates.get(kid);
      if (same) same.push(entry);
      else candidates.set(kid, [entry]);
    }
  }
  for (const entries of candidates.values())
    ensure(select(entries, source, at) !== "duplicate", "invalid_key_set");
  return candidates;
}
export async function parseBody(
  bytes: unknown,
  source: unknown,
  now: unknown,
): Promise<Result<Readonly<Record<string, Resolution>>>> {
  try {
    ensure(
      isDiscoverySource(source) &&
        (source.type === "directory" || source.type === "jwks_uri"),
      "invalid_source",
    );
    ensure(
      source.type !== "directory" || !source.requireSignedDirectory,
      "directory_unsigned",
    );
    ensure(bytes instanceof Uint8Array, "invalid_response");
    ensure(bytes.length <= source.maxBytes, "limit");
    const at = interval(now);
    const owned = new Uint8Array(bytes);
    const candidates = await bodyKeys(bodyDocument(owned, source), source, at);
    return ok(validKeys({ candidates, proofs: [] }, source, at));
  } catch (e) {
    return failure(e);
  }
}
export async function revision(bytes: Uint8Array): Promise<string> {
  return encodeBase64Url(
    new Uint8Array(await digest("SHA-256", new Uint8Array(bytes))),
  );
}
