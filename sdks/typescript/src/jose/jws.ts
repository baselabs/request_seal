import { encodeBase64Url, decodeBase64Url } from "../bytes.ts";
import { encodeUtf8 } from "../runtime.ts";
import type { Context } from "../context.ts";
import { denyOption, screened, type DenySet } from "../deny_set.ts";
import { isKeyHandle, signScreened } from "../key_handle.ts";
import { validSigner } from "../signer.ts";
import { bindPublicKey, isPublicKey, PublicKey, verifyPublicKey } from "../public_key.ts";
import { sameBytes } from "../replay/frame.ts";
import { resolveAlgorithm } from "../crypto/algorithm.ts";
import { binaryByteLength } from "../crypto/primitive.ts";
import { denoInspection, snapshotData, snapshotMembers, snapshotOptions } from "../brand.ts";
import { CUSTODY_SIGNATURE_MAX_BYTES, JOSE_MAX_COMPACT_BYTES, JSON_LIMITS } from "../constants.ts";
import { joseError, isRequestSealError } from "../errors/types.ts";
import type { Result } from "../result.ts";
import {
  bytes,
  json,
  serialize,
  parse,
  compact,
  headerValue,
  need,
  fail,
  safe,
  type Header,
} from "./header.ts";
import { admitMembers, protectedPolicy, type ProtectedPolicy } from "./protected.ts";
import {
  JWS_ALGORITHMS,
  context,
  signingOptions,
  isTimeout,
  jwsPolicy,
  resolve,
  selected,
  bounded,
  publicSafe,
  alive,
  take,
  ok,
  err,
  type JwsPolicy,
} from "./support.ts";
const branded = new WeakSet<object>(),
  unverified = new WeakSet<object>(),
  quorums = new WeakSet<object>(),
  token = Object.freeze({});
/** Check the private brand of a verified JWS result. */
export function isJwsResult(value: unknown): value is JwsResult {
  return typeof value === "object" && value !== null && branded.has(value);
}
/** A branded verified JWS result that confines payload bytes. */
export class JwsResult {
  readonly algorithm: string;
  readonly header: Header;
  readonly protected: string;
  readonly crypto = "valid";
  readonly principal = "unattributed";
  readonly authorization = "not_evaluated";
  #payload: Uint8Array<ArrayBuffer>;
  constructor(
    t: object,
    algorithm: string,
    header: Header,
    protectedPart: string,
    payload: Uint8Array,
  ) {
    if (t !== token) throw new TypeError("Invalid JWS result construction");
    this.algorithm = algorithm;
    this.header = header;
    this.protected = protectedPart;
    this.#payload = new Uint8Array(payload);
    branded.add(this);
    Object.freeze(this);
  }
  get payload(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.#payload);
  }
  /** Return a bounded public inspection view without retained cryptographic bytes. */
  toJSON(): unknown {
    return Object.freeze({
      algorithm: this.algorithm,
      crypto: this.crypto,
      principal: this.principal,
      authorization: this.authorization,
    });
  }
  [Symbol.for("nodejs.util.inspect.custom")](): unknown {
    return this.toJSON();
  }
  [Symbol.for("Deno.customInspect")](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
Object.freeze(JwsResult.prototype);
Object.freeze(JwsResult);
/** Check the private brand of inspected, unverified JWS data. */
export function isUnverifiedJws(value: unknown): value is UnverifiedJws {
  return typeof value === "object" && value !== null && unverified.has(value);
}
/** What a compact JWS claims. No key was selected and no signature was checked. */
export class UnverifiedJws {
  /** Always true: verify the token before you use its contents. */
  readonly unverified: true = true;
  readonly header: Header;
  #payload: Uint8Array<ArrayBuffer>;
  constructor(t: object, header: Header, payload: Uint8Array) {
    if (t !== token) throw new TypeError("Invalid unverified JWS construction");
    this.header = header;
    this.#payload = new Uint8Array(payload);
    unverified.add(this);
    Object.freeze(this);
  }
  /** A copy of the payload bytes that nobody has authenticated. */
  get untrusted_payload(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.#payload);
  }
  /** Return a public inspection view without the header or the payload. */
  toJSON(): unknown {
    return Object.freeze({ unverified: this.unverified });
  }
  [Symbol.for("nodejs.util.inspect.custom")](): unknown {
    return this.toJSON();
  }
  [Symbol.for("Deno.customInspect")](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
Object.freeze(UnverifiedJws.prototype);
Object.freeze(UnverifiedJws);
/** Check the private brand of a verified JWS quorum result. */
export function isJwsQuorumResult(value: unknown): value is JwsQuorumResult {
  return typeof value === "object" && value !== null && quorums.has(value);
}
/** One payload that enough distinct pinned keys signed. */
export class JwsQuorumResult {
  /** The sorted RFC 7638 thumbprints of the distinct verified keys. */
  readonly signer_thumbprints: readonly string[];
  readonly crypto = "valid";
  readonly principal = "unattributed";
  readonly authorization = "not_evaluated";
  #payload: Uint8Array<ArrayBuffer>;
  constructor(t: object, payload: Uint8Array, thumbprints: readonly string[]) {
    if (t !== token) throw new TypeError("Invalid JWS quorum construction");
    this.signer_thumbprints = Object.freeze([...thumbprints].sort());
    this.#payload = new Uint8Array(payload);
    quorums.add(this);
    Object.freeze(this);
  }
  /** A copy of the payload that every token carried. */
  get payload(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.#payload);
  }
  /** Return a public inspection view without the payload or the signers. */
  toJSON(): unknown {
    return Object.freeze({
      crypto: this.crypto,
      principal: this.principal,
      authorization: this.authorization,
    });
  }
  [Symbol.for("nodejs.util.inspect.custom")](): unknown {
    return this.toJSON();
  }
  [Symbol.for("Deno.customInspect")](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
Object.freeze(JwsQuorumResult.prototype);
Object.freeze(JwsQuorumResult);
async function signing(
  protectedPart: string,
  h: Header,
  payload: unknown,
  handle: unknown,
  c: Context,
  issuedFor: string | null,
  deny: DenySet | null,
  signatureLimit?: number,
): Promise<Result<string>> {
  const data = bytes(payload);
  try {
    need(data.length !== 0, "detached_payload");
    const alg = selected(h, JWS_ALGORITHMS);
    const base = protectedPart + "." + encodeBase64Url(data);
    bytes(base);
    need(validSigner(handle), "invalid_options");
    if (isKeyHandle(handle)) {
      const spec = resolveAlgorithm(handle.algorithm);
      need(spec.ok && spec.value.id === "jws:" + alg, "algorithm_mismatch", "key");
    }
    // A callback names no public key, so a set cannot pass it.
    need(!deny || isKeyHandle(handle), "key_fingerprint_unknown");
    return await bounded(
      c,
      async () => {
        const input = encodeUtf8(base);
        let signature: Uint8Array<ArrayBuffer>;
        try {
          let result: unknown;
          try {
            result = isKeyHandle(handle)
              ? await (deny
                ? signScreened(handle, { jws: alg }, input, c, { issuedFor, operation: "jws" }, deny)
                : handle.sign({ jws: alg }, input, c, { issuedFor, operation: "jws" }))
              : await (handle as (selector: unknown, input: Uint8Array) => unknown)({ jws: alg }, input);
          } catch {
            alive(c);
            need(false, "signer_failed", "crypto");
          }
          alive(c);
          const r = snapshotOptions(result, ["ok", "value", "error"]);
          need(r.ok, "signer_failed", "crypto");
          if (r.value.ok !== true) {
            const e = r.value.error, refusal = isRequestSealError(e) ? e.reason : undefined;
            if (deny && (refusal === "key_denied" || refusal === "key_fingerprint_unknown")) return err(joseError(refusal, "input"));
            return err(joseError(isRequestSealError(e) && e.reason === "deadline_exceeded" ? "deadline_exceeded" : "signer_failed", "crypto"));
          }
          need(r.value.value instanceof Uint8Array, "signer_failed", "crypto");
          need(r.value.value.length > 0 && r.value.value.length <= CUSTODY_SIGNATURE_MAX_BYTES, "signer_failed", "crypto");
          // A trusted signer can return a view into its operation input.
          signature = new Uint8Array(r.value.value);
        } finally {input.fill(0);}
        try {
          need(signatureLimit === undefined || signature.length <= signatureLimit, "limit");
          const output = base + "." + encodeBase64Url(signature);
          bytes(output);
          return ok(output);
        } finally {signature.fill(0);}
      },
      "signer_failed",
    );
  } finally {
    data.fill(0);
  }
}
/**
 * Sign a compact JWS with an explicit algorithm and caller-owned signer.
 *
 * Options are `timeout`, `context`, `issuedFor` (the purpose of the signing handle), and `deny`, a
 * {@link DenySet} that refuses the handle's public key before the handle signs.
 */
export async function sign(
  protectedPairs: unknown,
  payload: unknown,
  handle: unknown,
  options: unknown = {},
): Promise<Result<string>> {
  return publicSafe(async () => {
    const { context: c, issuedFor, deny } = signingOptions(options);
    need(issuedFor === (isKeyHandle(handle) ? handle.issuedFor : null), "issued_for_mismatch", "key");
    const data = bytes(payload);
    try {
      need(data.length !== 0, "detached_payload");
      const h = take(serialize(protectedPairs));
      return await signing(h.protected, h.header, data, handle, c, issuedFor, deny);
    } finally {data.fill(0);}
  });
}
/** Sign already admitted compact claims under the original deadline. */
export function signCompact(
  header: unknown,
  payload: Uint8Array<ArrayBuffer>,
  handle: unknown,
  c: Context,
  issuedFor: string | null,
  deny: DenySet | null,
  signatureLimit: number,
): Promise<Result<string>> {
  const h = take(serialize(header));
  return signing(h.protected, h.header, payload, handle, c, issuedFor, deny, signatureLimit);
}
/** Sign a compact JWS while preserving the supplied protected-header bytes. */
export async function signProtected(
  protectedBytes: unknown,
  payload: unknown,
  handle: unknown,
  options: unknown = {},
): Promise<Result<string>> {
  return publicSafe(async () => {
    const { context: c, issuedFor, deny } = signingOptions(options);
    need(issuedFor === (isKeyHandle(handle) ? handle.issuedFor : null), "issued_for_mismatch", "key");
    const data = bytes(payload);
    try {
      need(data.length !== 0, "detached_payload");
      const raw = bytes(protectedBytes), h = take(json(raw));
      return await signing(encodeBase64Url(raw), h, data, handle, c, issuedFor, deny);
    } finally {data.fill(0);}
  });
}
/** Where the payload comes from: the token, or the caller's bytes, copied before the first await. */
type PayloadSource = "attached" | Readonly<{ detached: Result<Uint8Array<ArrayBuffer>> }>;
function payloadFrom(source: PayloadSource, wire: string): Readonly<{ payload: Uint8Array<ArrayBuffer>; wire: string }> {
  if (source === "attached") {
    need(wire !== "", "detached_payload");
    return { payload: take(decodeBase64Url(wire)), wire };
  }
  need(wire === "", "unexpected_payload");
  const payload = take(source.detached);
  return { payload, wire: encodeBase64Url(payload) };
}
function signatureFrom(wire: string): Uint8Array<ArrayBuffer> {
  const signature = take(decodeBase64Url(wire));
  need(signature.length > 0, "invalid_signature", "crypto");
  return signature;
}
/** Import the token's own key. Its exact public members precede its fit to the algorithm. */
async function embeddedKey(h: Header, alg: string): Promise<PublicKey> {
  const jwk = headerValue(h, "jwk");
  need(jwk !== null && typeof jwk === "object" && jwk.kind === "object", "invalid_header");
  const { pairs } = jwk, kty = headerValue(pairs, "kty"), crv = headerValue(pairs, "crv");
  const members = kty === "RSA" ? ["e", "kty", "n"]
    : kty === "EC" && (crv === "P-256" || crv === "P-384") ? ["crv", "kty", "x", "y"]
    : kty === "OKP" && crv === "Ed25519" ? ["crv", "kty", "x"]
    : [];
  need(
    members.length > 0 && pairs.length === members.length &&
      pairs.every(([name, member]) => members.includes(name) && typeof member === "string"),
    "invalid_header",
  );
  const key = await PublicKey.import(Object.fromEntries(pairs));
  need(key.ok, "invalid_header");
  need(bindPublicKey(key.value, { jws: alg }).ok, "algorithm_mismatch", "key");
  return key.value;
}
/** Screen a public key, then check the signature with it. */
async function checkPublic(
  key: PublicKey,
  alg: string,
  signature: Uint8Array<ArrayBuffer>,
  base: Uint8Array<ArrayBuffer>,
  deny: DenySet | null,
): Promise<void> {
  // An X25519 key verifies nothing, so it is the wrong key before it is a refused one.
  const jwk = key.jwk();
  need(!jwk.ok || jwk.value.crv !== "X25519", "algorithm_mismatch", "key");
  const denial = await screened(deny, key);
  if (denial) fail(denial, "key");
  const checked = await verifyPublicKey(key, { jws: alg }, signature, base);
  need(checked.ok, "invalid_signature", "crypto");
}
type CompactPolicy = Pick<JwsPolicy, 'algorithms' | 'protected' | 'deny'>;
type CompactKey = Readonly<{key: unknown; purpose: string | null}>;
type CompactResolver = (request: Parameters<typeof resolve>[1], c: Context) => Promise<CompactKey>;

/** The one path for attached, detached, embedded-key and nested verification. The policy is already copied. */
export async function verifyOwned(
  input: unknown,
  source: PayloadSource,
  p: JwsPolicy,
  options: unknown,
): Promise<Result<JwsResult>> {
  const c = context(options, p.timeout),
    framed = compact(input, 3);
  return verifyFramed(framed, source, p, c, async (request, c) => {
    const entry = await resolve(p, request, c);
    need(Object.keys(entry).length === 2 && Object.hasOwn(entry, "key"), "key_resolver_failed", "key");
    return {key: entry.key, purpose: p.requireIssuedFor};
  });
}

/** Admit a bounded compact JWT before decoding any segment, using the caller's deadline. */
export function verifyCompact(
  input: unknown,
  p: CompactPolicy,
  c: Context,
  limits: readonly [number, number, number, number],
  admit: (h: Header) => void,
  key: (request: Parameters<typeof resolve>[1], c: Context) => Result<CompactKey> | Promise<Result<CompactKey>>,
): Promise<Result<JwsResult>> {
  const framed = compact(input, 3, true, limits);
  return verifyFramed(framed, "attached", p, c, async (request, c) => take(await key(request, c)), admit);
}

function verifyFramed(
  framed: Result<readonly string[]>,
  source: PayloadSource,
  p: CompactPolicy,
  c: Context,
  resolveKey: CompactResolver,
  admit?: (h: Header) => void,
): Promise<Result<JwsResult>> {
  return bounded(
    c,
    async () => {
      const parts = take(framed),
        protectedPart = parts[0]!,
        required = p.protected.embedded === "require",
        h = take(parse(protectedPart, required ? "require" : "refuse")),
        alg = selected(h, p.algorithms);
      admitMembers(h, p.protected, required ? ["alg", "jwk"] : ["alg"]);
      admit?.(h);
      const embedded = required ? await embeddedKey(h, alg) : undefined;
      const { payload, wire } = payloadFrom(source, parts[1]!);
      try {
        need(protectedPart.length + wire.length + parts[2]!.length + 2 <= JOSE_MAX_COMPACT_BYTES, "limit");
        const signature = signatureFrom(parts[2]!);
        alive(c);
        const entry = await resolveKey({ algorithm: alg, header: h, ...(embedded ? { embedded_key: embedded } : {}) }, c);
        if (admit) alive(c);
        // Only a token that had to carry its key may be answered with it, and only with it.
        need((entry.key === "embedded") === (embedded !== undefined), "key_resolver_failed", "key");
        const key: unknown = embedded ?? entry.key,
          purpose = entry.purpose;
        // Only a handle states a purpose, so a public key never meets a required one.
        need(purpose === null || (isKeyHandle(key) && key.issuedFor === purpose), "issued_for_mismatch", "key");
        const base = encodeUtf8(protectedPart + "." + wire);
        if (isKeyHandle(key)) {
          const spec = resolveAlgorithm(key.algorithm, true);
          need(spec.ok && spec.value.id === "jws:" + alg, "algorithm_mismatch", "key");
          need(key.issuedFor === purpose, "issued_for_mismatch", "key");
          const checked = await key.verify({ jws: alg }, signature, base, c, { issuedFor: purpose, operation: "jws", deny: p.deny });
          alive(c);
          const refusal = checked.ok ? undefined : checked.error.reason;
          if (p.deny && (refusal === "key_denied" || refusal === "key_fingerprint_unknown")) fail(refusal, "key");
          if (admit && refusal === "deadline_exceeded") fail(refusal, "crypto");
          need(checked.ok, "invalid_signature", "crypto");
        } else {
          need(isPublicKey(key), "key_resolver_failed", "key");
          await checkPublic(key, alg, signature, base, p.deny);
          alive(c);
        }
        return ok(new JwsResult(token, alg, h, protectedPart, payload));
      } finally {
        payload.fill(0);
      }
    },
    "invalid_signature",
  );
}
/**
 * Verify a compact JWS under an explicit algorithm, member and key policy.
 *
 * The policy holds `algorithms`, `timeout`, `key_resolver`, and `protected`, which is exactly
 * `{expected, permitted, embedded_key}`. Each received member other than `alg` must be in `expected`,
 * with an equal JSON value, or in `permitted`. The resolver answers exactly `{algorithm, key}` with a
 * public key or a handle. With `embedded_key: "require"` the token must carry a public `jwk`; the
 * resolver receives it as `embedded_key` and accepts it with `key: "embedded"`. That proves only that
 * its holder signed the bytes.
 *
 * Optional `requireIssuedFor` accepts only a handle with that purpose. Optional `deny` is a
 * {@link DenySet} that refuses the verification key before the cryptography.
 */
export async function verify(
  input: unknown,
  inputPolicy: unknown,
  options: unknown = {},
): Promise<Result<JwsResult>> {
  return publicSafe(async () => verifyOwned(input, "attached", jwsPolicy(inputPolicy), options));
}
/**
 * Verify a compact JWS whose middle segment is empty over the caller's exact payload bytes
 * (RFC 7515 Appendix F).
 *
 * The payload can be empty. The received token and the token with its payload are each limited to
 * 1,048,576 bytes. The policy, deadline and result are those of `verify`.
 */
export async function verifyDetached(
  input: unknown,
  payload: unknown,
  inputPolicy: unknown,
  options: unknown = {},
): Promise<Result<JwsResult>> {
  return publicSafe(async () => {
    const p = jwsPolicy(inputPolicy);
    return verifyOwned(input, Object.freeze({ detached: safe(() => bytes(payload)) }), p, options);
  });
}
/**
 * Read the header and payload of a compact JWS without trusting either.
 *
 * The bounds and refusals of `verify` apply, and a received `jwk` is header data. No key is selected
 * and no signature is checked, so use the result only to choose how to verify the token.
 */
export function peek(input: unknown): Result<UnverifiedJws> {
  return safe(() => {
    const parts = take(compact(input, 3)),
      h = take(parse(parts[0], "inspect")),
      { payload } = payloadFrom("attached", parts[1]!);
    signatureFrom(parts[2]!);
    return new UnverifiedJws(token, h, payload);
  });
}
const MAX_QUORUM_ENTRIES = 32;
type QuorumPolicy = Readonly<{
  signers: readonly (readonly [string, Result<Readonly<{ algorithm?: unknown; key?: unknown }>>])[];
  /** A number is a threshold of distinct keys. Undefined is an invalid mode. */
  mode: "any" | "all" | number | undefined;
  timeout: number;
  deny: DenySet | null;
  protected: ProtectedPolicy;
}>;
function quorumMode(input: unknown): QuorumPolicy["mode"] {
  if (input === "any" || input === "all") return input;
  const r = snapshotData(input, ["threshold"]);
  return r.ok && typeof r.value.threshold === "number" ? r.value.threshold : undefined;
}
/** Copy the policy and check its shape. The pins and the mode are judged after the token bounds. */
function quorumPolicy(input: unknown): QuorumPolicy {
  const keys = ["signers", "mode", "timeout", "protected"] as const;
  const r = snapshotOptions(input, [...keys, "deny"]);
  need(r.ok, "invalid_policy");
  const p = r.value, { timeout } = p;
  need(keys.every((k) => Object.hasOwn(p, k)), "invalid_policy");
  const signers = snapshotMembers(p.signers, MAX_QUORUM_ENTRIES), deny = denyOption(p);
  need(signers !== undefined && signers.length > 0 && isTimeout(timeout) && deny !== undefined, "invalid_policy");
  return Object.freeze({
    signers: signers.map(([kid, pin]) => [kid, snapshotData(pin, ["algorithm", "key"])] as const),
    mode: quorumMode(p.mode),
    timeout,
    deny,
    protected: protectedPolicy(p.protected, "quorum"),
  });
}
/** Copy the presented tokens and apply the count and byte limits in list order. */
function quorumTokens(input: unknown): readonly (string | Uint8Array<ArrayBuffer>)[] {
  need(Array.isArray(input) && input.length > 0, "invalid_serialization");
  const count: number = input.length, tokens: (string | Uint8Array<ArrayBuffer>)[] = [];
  let total = 0;
  for (let i = 0; i < count; i++) {
    need(i < MAX_QUORUM_ENTRIES, "limit");
    const entry: unknown = Object.getOwnPropertyDescriptor(input, i)?.value;
    need(typeof entry === "string" || entry instanceof Uint8Array, "invalid_serialization");
    const length = typeof entry === "string" ? entry.length : binaryByteLength(entry);
    need(length <= JOSE_MAX_COMPACT_BYTES, "limit");
    // An octet string has one byte for each unit. Other text has its UTF-8 size, as in `compact`.
    total += typeof entry === "string" && /[^\u0000-\u00ff]/u.test(entry) ? encodeUtf8(entry).length : length;
    need(total <= JOSE_MAX_COMPACT_BYTES, "limit");
    tokens.push(typeof entry === "string" ? entry : new Uint8Array(entry));
  }
  return tokens;
}
type Pin = Readonly<{ algorithm: string; key: PublicKey; thumbprint: string }>;
async function pinned({ signers, mode }: QuorumPolicy): Promise<Readonly<{ pins: ReadonlyMap<string, Pin>; minimum: number }>> {
  const pins = new Map<string, Pin>();
  for (const [kid, entry] of signers) {
    need(entry.ok, "invalid_policy");
    const { algorithm, key } = entry.value;
    need(
      kid.length > 0 && kid.isWellFormed() && encodeUtf8(kid).length <= JSON_LIMITS.maxStringBytes &&
        typeof algorithm === "string" && JWS_ALGORITHMS.includes(algorithm) && algorithm !== "HS256" &&
        isPublicKey(key) && bindPublicKey(key, { jws: algorithm }).ok,
      "invalid_policy",
    );
    const thumbprint = await key.thumbprint();
    need(thumbprint.ok, "invalid_policy");
    pins.set(kid, { algorithm, key, thumbprint: thumbprint.value });
  }
  const distinct = new Set([...pins.values()].map((pin) => pin.thumbprint)).size;
  const minimum = mode === "any" ? 1 : mode === "all" ? distinct : mode;
  need(minimum !== undefined && Number.isInteger(minimum) && minimum >= 1 && minimum <= distinct, "invalid_policy");
  return { pins, minimum };
}
/**
 * Verify 1 to 32 compact JWS tokens that several pinned keys signed over one payload.
 *
 * The policy is exactly `{signers, mode, timeout, protected}` and optional `deny`. `signers` maps
 * each protected `kid` to `{algorithm, key}` with a {@link PublicKey}. `mode` is `"any"`, `"all"`, or
 * `{threshold: n}`. `protected` is that of `verify` with `embedded_key: "refuse"` and up to 2,048
 * permitted names; `kid` belongs in neither list.
 *
 * Every token must verify and carry the same payload bytes, in every mode. A key counts once, by its
 * RFC 7638 thumbprint, whatever its `kid`. One deadline covers the whole call.
 */
export async function verifyQuorum(
  inputTokens: unknown,
  inputPolicy: unknown,
  options: unknown = {},
): Promise<Result<JwsQuorumResult>> {
  return publicSafe(async () => {
    const p = quorumPolicy(inputPolicy),
      c = context(options, p.timeout),
      tokens = quorumTokens(inputTokens);
    return bounded(
      c,
      async () => {
        const { pins, minimum } = await pinned(p), verified = new Set<string>();
        let common: Uint8Array<ArrayBuffer> | undefined;
        for (const presented of tokens) {
          alive(c);
          const parts = take(compact(presented, 3)),
            protectedPart = parts[0]!,
            h = take(parse(protectedPart)),
            alg = selected(h, JWS_ALGORITHMS);
          admitMembers(h, p.protected, ["alg", "kid"]);
          const { payload, wire } = payloadFrom("attached", parts[1]!),
            signature = signatureFrom(parts[2]!),
            kid = headerValue(h, "kid"),
            pin = typeof kid === "string" ? pins.get(kid) : undefined;
          need(pin !== undefined, "unknown_key", "key");
          need(pin.algorithm === alg, "algorithm_mismatch", "key");
          await checkPublic(pin.key, alg, signature, encodeUtf8(protectedPart + "." + wire), p.deny);
          need(common === undefined || sameBytes(common, payload), "payload_mismatch");
          common = payload;
          verified.add(pin.thumbprint);
        }
        need(common !== undefined && verified.size >= minimum, "quorum_not_met", "crypto");
        return ok(new JwsQuorumResult(token, common, [...verified]));
      },
      "invalid_signature",
    );
  });
}
/** Compact JWS signing and verification operations. */
export const JWS = Object.freeze({
  /** Sign a compact JWS with an explicit algorithm and caller-owned signer. */
  sign,
  /** Sign a compact JWS while preserving the supplied protected-header bytes. */
  signProtected,
  /** Verify a compact JWS under an explicit algorithm, member and key policy. */
  verify,
  /** Verify a compact JWS whose payload travels separately. */
  verifyDetached,
  /** Verify several signatures over one payload. */
  verifyQuorum,
  /** Read a compact JWS without verifying it. */
  peek,
  /** Check the private brand of the operation result. */
  isResult: isJwsResult,
});
