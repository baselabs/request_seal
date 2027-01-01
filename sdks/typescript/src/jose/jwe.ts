import {denoInspection} from "../brand.ts";
import { encodeJson, type JsonNode } from "../json.ts";
import { encodeUtf8, now } from "../runtime.ts";
import { encodeBase64Url, decodeBase64Url } from "../bytes.ts";
import { releaseContext, remainingMs, run, withDeadline, type Context } from "../context.ts";
import { JWE_ENCRYPTION_ALGORITHMS, resolveAlgorithm, type Spec } from "../crypto/algorithm.ts";
import { agreementKey, isAgreementCurve } from "../crypto/curve.ts";
import {
  agreedIdentity,
  agreeTo,
  ephemeralKey,
  partiesAllowed,
  rsaEncrypt,
  type Derivation,
  type UnwrapParams,
} from "../crypto/key-management.ts";
import { isKeyHandle, unwrapHeld, wrapHeld, type KeyHandle } from "../key_handle.ts";
import { screened, type DenySet } from "../deny_set.ts";
import { bindPublicKey, isPublicKey, type PublicKey } from "../public_key.ts";
import { confineContentKey, type UnwrappedKey } from "../custody/content_key.ts";
import type { Jwk } from "../custody/jwk.ts";
import { joseError, isRequestSealError } from "../errors/types.ts";
import type { Result } from "../result.ts";
import { emitContentAuthentication, emitUnwrap, emitWrap, monotonicMs } from "../telemetry.ts";
import * as primitive from "../crypto/jose.ts";
import {
  bytes,
  serialize,
  parse,
  compact,
  headerValue,
  need,
  fail,
  safe,
  type Header,
} from "./header.ts";
import { decodeObject, type JoseObject } from "./object.ts";
import { admitMembers } from "./protected.ts";
import {
  ENCRYPTION,
  context,
  encryptionOptions,
  jwePolicy,
  resolution,
  selected,
  bounded,
  publicSafe,
  alive,
  take,
  ok,
  err,
  random,
  type JwePolicy,
} from "./support.ts";
const branded = new WeakSet<object>(),
  token = Object.freeze({});
/** Check the private brand of an authenticated JWE result. */
export function isJweResult(value: unknown): value is JweResult {
  return typeof value === "object" && value !== null && branded.has(value);
}
/** A branded authenticated JWE result that confines plaintext bytes. */
export class JweResult {
  readonly algorithm: string;
  readonly encryption: string;
  readonly header: Header;
  readonly protected: string;
  readonly recipient_integrity = "valid";
  readonly origin = "unbound";
  readonly principal = "unattributed";
  readonly authorization = "not_evaluated";
  /** The decoded plaintext under `content: "object"`, otherwise null. */
  readonly object: JoseObject | null;
  #plaintext: Uint8Array<ArrayBuffer>;
  constructor(
    t: object,
    algorithm: string,
    encryption: string,
    header: Header,
    protectedPart: string,
    plaintext: Uint8Array,
    object: JoseObject | null,
  ) {
    if (t !== token) throw new TypeError("Invalid JWE result construction");
    this.algorithm = algorithm;
    this.encryption = encryption;
    this.header = header;
    this.protected = protectedPart;
    this.object = object;
    this.#plaintext = new Uint8Array(plaintext);
    branded.add(this);
    Object.freeze(this);
  }
  get plaintext(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.#plaintext);
  }
  /** Return a bounded public inspection view without retained cryptographic bytes. */
  toJSON(): unknown {
    return Object.freeze({
      algorithm: this.algorithm,
      encryption: this.encryption,
      recipient_integrity: this.recipient_integrity,
      origin: this.origin,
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
Object.freeze(JweResult.prototype);
Object.freeze(JweResult);
function bits(enc: string): 128 | 256 {
  return enc === "A128GCM" ? 128 : 256;
}
function specOf(alg: string): Spec {
  return take(resolveAlgorithm({ jwe: alg }, true));
}
/** Decode `apu` or `apv`. An absent member is empty. */
function party(h: Header, name: "apu" | "apv"): Uint8Array<ArrayBuffer> {
  const value = headerValue(h, name);
  return value === undefined ? new Uint8Array() : take(decodeBase64Url(value));
}
/** Read both parties of an agreement. Every fault is `invalid_header`, and two present values must differ. */
function parties(h: Header): Pick<Derivation, "apu" | "apv"> {
  const both = h.filter(([name]) => name === "apu" || name === "apv").length === 2;
  const read = safe(() => ({ apu: party(h, "apu"), apv: party(h, "apv") }));
  need(read.ok, "invalid_header");
  const { apu, apv } = read.value;
  need(partiesAllowed(apu, apv) && !(both && apu.length === 0 && apv.length === 0), "invalid_header");
  return read.value;
}
/** The ephemeral key of a header: exactly the public members of its type and a point on its curve. */
function ephemeral(value: JsonNode | undefined): Jwk {
  need(value !== null && typeof value === "object" && value.kind === "object", "invalid_header");
  const key = agreementKey(Object.fromEntries(value.pairs));
  if (typeof key === "string") fail(key === "encoding" ? "invalid_base64" : "invalid_header");
  return key;
}
/** What the algorithm reads from the header: its member names, and the values that custody needs. */
type Reading = Readonly<{ read: readonly string[]; params: UnwrapParams | null }>;
/** Check the algorithm's own header parameters. Every check is synchronous and needs no key. */
export function recipientParameters(spec: Spec, enc: string, h: Header): Reading {
  if (spec.family === "gcmkw") {
    const iv = take(decodeBase64Url(headerValue(h, "iv")));
    need(iv.length === 12, "invalid_iv");
    const tag = take(decodeBase64Url(headerValue(h, "tag")));
    need(tag.length === 16, "invalid_tag");
    return { read: ["alg", "enc", "iv", "tag"], params: Object.freeze({ iv, tag }) };
  }
  if (spec.family !== "ecdh") return { read: ["alg", "enc"], params: null };
  const { apu, apv } = parties(h), epk = ephemeral(headerValue(h, "epk"));
  return {
    read: ["alg", "enc", "epk", "apu", "apv"],
    params: Object.freeze({ epk, apu, apv, ...agreedIdentity(spec, enc, bits(enc)) }),
  };
}
/** Whether the algorithm can produce an encrypted key of this size. */
function possibleWidth(spec: Spec, enc: string, ek: Uint8Array): boolean {
  const cek = bits(enc) / 8;
  switch (spec.family) {
    case "rsa": return ek.length >= 256 && ek.length <= 1024;
    case "gcmkw": return ek.length === cek;
    case "kw": return ek.length === cek + 8;
    case "ecdh": return ek.length === (spec.width === 0 ? 0 : cek + 8);
    default: return ek.length === 0;
  }
}
/** A content key for one encryption, its encrypted form, and the members it adds to the header. */
type Recipient = Readonly<{ cek: Uint8Array<ArrayBuffer>; ek: Uint8Array<ArrayBuffer>; additions: Header }>;
/** Agree with an EC or X25519 key through a fresh ephemeral key, whose public half joins the header. */
async function agree(spec: Spec, enc: string, h: Header, key: PublicKey): Promise<Recipient> {
  const named = parties(h);
  need(bindPublicKey(key, { jwe: spec.jose }).ok, "algorithm_mismatch", "key");
  const jwk = take(key.jwk());
  need(!h.some(([name]) => name === "epk"), "duplicate_member");
  need(isAgreementCurve(jwk.crv), "algorithm_mismatch", "key");
  const length = bits(enc), derivation = { ...named, ...agreedIdentity(spec, enc, length) };
  try {
    const own = await ephemeralKey(jwk.crv);
    const made = await agreeTo(spec, jwk, derivation, own, () => random(length / 8));
    const pairs = Object.entries(own.epk) as [string, string][];
    return { cek: made.contentKey, ek: made.encryptedKey, additions: [["epk", { kind: "object", pairs }]] };
  } catch (e) {
    if (isRequestSealError(e)) throw e;
    return fail("decryption_failed", "crypto");
  }
}
/** Encrypt the content key to an RSA public key. */
async function encryptKey(spec: Spec, cek: Uint8Array<ArrayBuffer>, key: PublicKey): Promise<Uint8Array<ArrayBuffer>> {
  need(bindPublicKey(key, { jwe: spec.jose }).ok, "algorithm_mismatch", "key");
  return rsaEncrypt(spec, take(key.jwk()), cek);
}
/** Wrap the content key in custody. Only the deadline keeps its reason. */
async function wrapKey(spec: Spec, cek: Uint8Array<ArrayBuffer>, handle: KeyHandle, c: Context, facts: WrapFacts): Promise<Uint8Array<ArrayBuffer>> {
  const held = resolveAlgorithm(handle.algorithm, true);
  need(spec.family === "kw" && held.ok && held.value.id === spec.id, "algorithm_mismatch", "key");
  facts.begun = monotonicMs();
  const r = await wrapHeld(handle, { jwe: spec.jose }, cek, c);
  facts.ms = monotonicMs() - facts.begun;
  facts.succeeded = r.ok;
  if (!r.ok) return fail(r.error.reason === "deadline_exceeded" ? "deadline_exceeded" : "signer_failed", "crypto");
  return r.value.encrypted_key;
}
/** What the wrap event reports after the operation ends. The operation's deadline can pass before custody settles. */
type WrapFacts = { begun?: number; ms?: number; succeeded?: boolean };
async function seal(
  initial: Readonly<{ header: Header }>,
  alg: string,
  data: Uint8Array<ArrayBuffer>,
  recipient: unknown,
  deny: DenySet | null,
  c: Context,
  facts: WrapFacts,
): Promise<Result<string>> {
  const spec = specOf(alg), enc = headerValue(initial.header, "enc") as string;
  let cek: Uint8Array<ArrayBuffer> | undefined;
  try {
    // Only a public key has a known identity. A handle states none here.
    const denial = await screened(deny, recipient);
    if (denial) fail(denial);
    let ek: Uint8Array<ArrayBuffer>, additions: Header = [];
    if (spec.family === "ecdh") {
      need(isPublicKey(recipient), "invalid_options");
      const agreed = await agree(spec, enc, initial.header, recipient);
      ({ cek, ek, additions } = agreed);
    } else {
      cek = random(bits(enc) / 8);
      if (isPublicKey(recipient)) ek = await encryptKey(spec, cek, recipient);
      else if (isKeyHandle(recipient)) ek = await wrapKey(spec, cek, recipient, c, facts);
      else fail("invalid_options");
    }
    alive(c);
    const iv = random(12);
    // Already parsed nodes serialize directly, which keeps the caller's order.
    const pairs: Header = [...initial.header, ...additions];
    const protectedPart = encodeBase64Url(take(encodeJson({ kind: "object", pairs }, { acceptNoncharacters: true })));
    take(parse(protectedPart));
    need(possibleWidth(spec, enc, ek), "decryption_failed", "crypto");
    const sealed = await primitive.aesEncrypt(await primitive.encryptionKey(cek), data, iv, encodeUtf8(protectedPart));
    alive(c);
    const output = [
      protectedPart,
      encodeBase64Url(ek),
      encodeBase64Url(iv),
      encodeBase64Url(sealed.subarray(0, -16)),
      encodeBase64Url(sealed.subarray(-16)),
    ].join(".");
    bytes(output);
    return ok(output);
  } finally {
    cek?.fill(0);
    data.fill(0);
  }
}
/**
 * Encrypt content into compact JWE using explicit key-management and content algorithms.
 *
 * The recipient is a {@link PublicKey} for RSA-OAEP and ECDH-ES, or a {@link KeyHandle} that grants `wrap`
 * for A128KW and A256KW. ECDH-ES adds the public `epk` of a fresh key to the header, and reads `apu` and
 * `apv` from it.
 *
 * Options are `timeout`, `context`, and `deny`, a {@link DenySet} that refuses the recipient before
 * any key is wrapped. With a set the recipient must be a {@link PublicKey}.
 */
export async function encrypt(
  protectedPairs: unknown,
  plaintext: unknown,
  recipient: unknown,
  options: unknown = {},
): Promise<Result<string>> {
  return publicSafe(async () => {
    const { context: c, deny } = encryptionOptions(options),
      initial = take(serialize(protectedPairs)),
      alg = selected(initial.header, JWE_ENCRYPTION_ALGORITHMS, ENCRYPTION),
      data = bytes(plaintext),
      facts: WrapFacts = {};
    need(specOf(alg).family !== "ecdh" || isPublicKey(recipient), "invalid_options");
    const result = await bounded(c, () => seal(initial, alg, data, recipient, deny, c, facts), "signer_failed");
    if (facts.begun !== undefined) emitWrap(facts.ms ?? monotonicMs() - facts.begun, facts.succeeded === true);
    return result;
  });
}
type Admitted = Readonly<{
  protected: string;
  header: Header;
  alg: string;
  enc: string;
  ek: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  /** The ciphertext and its tag, as the content cipher takes them. */
  sealed: Uint8Array<ArrayBuffer>;
  spec: Spec;
  params: UnwrapParams | null;
  possible: boolean;
}>;
/** Every check that needs no key, in the order of their reasons. */
function admit(framed: Result<readonly string[]>, p: JwePolicy): Admitted {
  const parts = take(framed),
    protectedPart = parts[0]!,
    h = take(parse(protectedPart)),
    alg = selected(h, p.algorithms, p.encryption),
    enc = headerValue(h, "enc") as string;
  const ek = take(decodeBase64Url(parts[1])),
    iv = take(decodeBase64Url(parts[2]));
  need(iv.length === 12, "invalid_iv");
  const tag = take(decodeBase64Url(parts[4]));
  need(tag.length === 16, "invalid_tag");
  const ciphertext = take(decodeBase64Url(parts[3]));
  need(ciphertext.length <= p.max_plaintext, "limit");
  const spec = specOf(alg), { read, params } = recipientParameters(spec, enc, h);
  admitMembers(h, p.protected, read);
  const sealed = new Uint8Array(ciphertext.length + 16);
  sealed.set(ciphertext);
  sealed.set(tag, ciphertext.length);
  // An impossible width is not reported: it takes the fallback path of a wrong key.
  return { protected: protectedPart, header: h, alg, enc, ek, iv, sealed, spec, params, possible: possibleWidth(spec, enc, ek) };
}
/** What the telemetry events report after the operation ends. */
type Facts = { authentication?: "ok" | "failed"; unwrapMs?: number };
/** Ask the resolved handle for the content key until `by`. Refusals, faults and late answers deliver none. */
async function deliver(handle: KeyHandle, t: Admitted, c: Context, by: number, facts: Facts): Promise<UnwrappedKey | undefined> {
  const length = bits(t.enc), held = resolveAlgorithm(handle.algorithm, true);
  if (!held.ok || held.value.id !== t.spec.id || !handle.capabilities.includes("unwrap")) return undefined;
  const begun = now(), r = await unwrapHeld(handle, { jwe: t.alg }, t.ek, c, t.params ? { length, params: t.params } : { length });
  facts.unwrapMs = now() - begun;
  if (!r.ok) return undefined;
  if (r.value.length === length && now() < by) return r.value;
  await r.value.release();
  return undefined;
}
/** Prepare a fresh native, non-extractable key for content that no delivered key opens. */
async function prepareFallback(enc: string, c: Context): Promise<UnwrappedKey | undefined> {
  const r = await run(c, async () => ok(
    confineContentKey(await primitive.generateKey({name: "AES-GCM", length: bits(enc)}, false, ["decrypt"])),
  ));
  return r.ok ? r.value : undefined;
}
/**
 * Open one token. Admission and resolution end at the resolve budget, custody at the unwrap budget
 * that starts when resolution completes, and everything at the total. Each limit is compared with the
 * clock after the step settles, because a step that blocks the thread is late although no timer fired.
 */
async function open(
  framed: Result<readonly string[]>,
  p: JwePolicy,
  c: Context,
  start: number,
  facts: Facts,
): Promise<Result<JweResult>> {
  const resolveBy = start + p.resolve_timeout, end = start + p.timeout;
  const inTime = (): void => need(now() < end && remainingMs(c) > 0, "deadline_exceeded", "crypto");
  const phases: Context[] = [], owned: UnwrappedKey[] = [];
  const phase = (timeoutMs: number): Context => {
    const child = take(withDeadline({ timeoutMs, parent: c }));
    phases.push(child);
    return child;
  };
  try {
    const resolving = phase(p.resolve_timeout);
    // Let the caller's turn end first. Time that it blocks counts against admission.
    await undefined;
    const admitted = safe(() => admit(framed, p));
    inTime();
    need(now() < resolveBy, "deadline_exceeded");
    const t = take(admitted);
    let delivery: Promise<UnwrappedKey | undefined> | undefined;
    if (t.possible) {
      const { key_resolver } = p, request = Object.freeze({ algorithm: t.alg, encryption: t.enc, header: t.header });
      const answered = await run<unknown>(resolving, async () => ok(await key_resolver(request, resolving)));
      const resolved = answered.ok ? safe(() => resolution(answered.value, t.alg)) : undefined;
      const completed = now();
      inTime();
      need(completed < resolveBy && resolved !== undefined, "key_resolver_failed", "key");
      const entry = take(resolved), handle = entry.key;
      need(Object.keys(entry).length === 2 && isKeyHandle(handle), "key_resolver_failed", "key");
      // Custody starts now. The fallback key is prepared beside it, not on its time.
      delivery = deliver(handle, t, phase(p.unwrap_timeout), completed + p.unwrap_timeout, facts);
    }
    const fallback = await prepareFallback(t.enc, c);
    if (fallback) owned.push(fallback);
    const delivered = await delivery;
    if (delivered) owned.push(delivered);
    inTime();
    need(fallback !== undefined, "entropy_failure", "crypto");
    const r = await (delivered ?? fallback).decrypt(
      t.sealed,
      { iv: t.iv, additionalData: encodeUtf8(t.protected), tagLength: 128 },
      c,
    );
    try {
      const plaintext = r.ok && delivered ? r.value : undefined;
      const object = plaintext && p.content === "object" ? safe(() => decodeObject(plaintext, p.max_plaintext)) : undefined;
      inTime();
      facts.authentication = plaintext ? "ok" : "failed";
      if (!plaintext) return err(joseError("decryption_failed", "crypto"));
      if (object && !object.ok) return object;
      return ok(new JweResult(token, t.alg, t.enc, t.header, t.protected, plaintext, object ? object.value : null));
    } finally {
      if (r.ok) r.value.fill(0);
    }
  } catch (e) {
    return err(isRequestSealError(e) && e.kind === "jose" ? e : joseError("decryption_failed", "crypto"));
  } finally {
    for (const key of owned) await key.release();
    for (const child of phases) releaseContext(child);
  }
}
/**
 * Authenticate and decrypt compact JWE under an explicit policy.
 *
 * The policy holds `algorithms`, `encryption`, `max_plaintext`, `key_resolver`, `protected`, and three
 * budgets in milliseconds. The resolver answers exactly `ok({algorithm, key})`, and `key` is a
 * {@link KeyHandle} that grants `unwrap`. `protected` is exactly `{expected, permitted}`: each received
 * member that the algorithm does not read must be in `expected`, with an equal JSON value, or in
 * `permitted`.
 *
 * `resolve_timeout` ends the checks and the resolver, `unwrap_timeout` ends custody and starts when
 * the resolver answers, and `timeout` ends the call. The first two together must be less than
 * `timeout`. A slow custodian, a wrong key and a forged tag give the same `decryption_failed`.
 *
 * Optional `content: "object"` also decodes the authenticated plaintext under the bounds of
 * `decodeJoseObject` and returns it as `object`. A plaintext that fails there is not returned.
 */
export async function decrypt(
  input: unknown,
  inputPolicy: unknown,
  options: unknown = {},
): Promise<Result<JweResult>> {
  const start = now();
  return publicSafe(async () => {
    const p = jwePolicy(inputPolicy),
      c = context(options, p.timeout),
      facts: Facts = {};
    const result = await open(compact(input, 5), p, c, start, facts);
    if (facts.authentication) emitContentAuthentication(facts.authentication);
    if (facts.unwrapMs !== undefined) emitUnwrap(facts.unwrapMs);
    return result;
  });
}
/** Compact JWE encryption and authenticated decryption operations. */
export const JWE = Object.freeze({
  /** Encrypt content into compact JWE using explicit key-management and content algorithms. */
  encrypt,
  /** Authenticate and decrypt compact JWE under an explicit policy. */
  decrypt,
  /** Check the private brand of the operation result. */
  isResult: isJweResult });
