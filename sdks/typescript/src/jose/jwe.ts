import {denoInspection} from "../brand.ts";
import { encodeJson } from "../json.ts";
import { encodeUtf8, now } from "../runtime.ts";
import { encodeBase64Url, decodeBase64Url } from "../bytes.ts";
import { releaseContext, remainingMs, run, withDeadline, type Context } from "../context.ts";
import { resolveAlgorithm } from "../crypto/algorithm.ts";
import { binaryByteLength } from "../crypto/primitive.ts";
import { isKeyHandle, unwrapHeld } from "../key_handle.ts";
import { screened } from "../deny_set.ts";
import { isPublicKey } from "../public_key.ts";
import {
  confineContentKey,
  isUnwrappedKey,
  type UnwrappedKey,
} from "../custody/content_key.ts";
import { snapshotOptions } from "../brand.ts";
import { joseError, isRequestSealError } from "../errors/types.ts";
import type { Result } from "../result.ts";
import { emitContentAuthentication, emitUnwrap } from "../telemetry.ts";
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
  JWE_ALGORITHMS,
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
  type JwePolicy,
  type Resolution,
} from "./support.ts";
import { random, wrapPublic } from "./key-management.ts";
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
function width(enc: string): number {
  return enc === "A128GCM" ? 16 : 32;
}
/** Check the algorithm's own header parameters and return the members it reads. */
function parameters(alg: string, h: Header): readonly string[] {
  if (!alg.endsWith("GCMKW")) return ["alg", "enc"];
  need(take(decodeBase64Url(headerValue(h, "iv"))).length === 12, "invalid_iv");
  need(take(decodeBase64Url(headerValue(h, "tag"))).length === 16, "invalid_tag");
  return ["alg", "enc", "iv", "tag"];
}
/** Whether the algorithm can produce an encrypted key of this size. */
function possibleWidth(alg: string, enc: string, ek: Uint8Array): boolean {
  if (alg === "dir") return ek.length === 0;
  return alg.endsWith("GCMKW") ? ek.length === width(enc) : ek.length >= 256 && ek.length <= 1024;
}
/**
 * Encrypt content into compact JWE using explicit key-management and content algorithms.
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
      data = bytes(plaintext),
      initial = take(serialize(protectedPairs)),
      alg = selected(initial.header, JWE_ALGORITHMS, ENCRYPTION),
      enc = headerValue(initial.header, "enc") as string;
    return bounded(
      c,
      async () => {
        // Only a public key has a known identity. A handle or a callback names none.
        const denial = await screened(deny, recipient);
        if (denial) fail(denial);
        const cek = random(width(enc));
        try {
          const iv = random(12);
          let wrapped: unknown;
          if (isKeyHandle(recipient) || isPublicKey(recipient))
            wrapped = await wrapPublic(recipient, alg, cek, c);
          else if (typeof recipient === "function") {
            const provided = new Uint8Array(cek);
            try {
              wrapped = await recipient(alg, provided, c);
            } catch {
              alive(c);
              need(false, "signer_failed", "crypto");
            } finally {
              provided.fill(0);
            }
          } else need(false, "invalid_options");
          alive(c);
          const r = snapshotOptions(wrapped, ["ok", "value", "error"]);
          need(r.ok, "signer_failed", "crypto");
          if (r.value.ok === false) {
            const error = r.value.error;
            if (isRequestSealError(error) && error.kind === "jose" && error.reason === "entropy_failure")
              throw joseError("entropy_failure", "crypto");
          }
          need(r.value.ok === true, "signer_failed", "crypto");
          const w = snapshotOptions(r.value.value, ["encrypted_key", "header"]);
          need(
            w.ok &&
              Object.keys(w.value).length === 2 &&
              w.value.encrypted_key instanceof Uint8Array &&
              Array.isArray(w.value.header),
            "signer_failed",
            "crypto",
          );
          const extra = w.value.header;
          const ek = new Uint8Array(w.value.encrypted_key);
          const count = extra.length;
          need(Number.isSafeInteger(count) && count >= 0 && count <= 2, "unsupported_header");
          const additions: [string, string][] = [];
          for (let i = 0; i < count; i++) {
            const pair = extra[i];
            need(Array.isArray(pair) && pair.length === 2, "unsupported_header");
            const name: unknown = pair[0], value: unknown = pair[1];
            need(typeof name === "string" && ["iv", "tag"].includes(name) && typeof value === "string", "unsupported_header");
            additions.push([name, value]);
          }
          need(
            alg.endsWith("GCMKW") || additions.length === 0,
            "unsupported_header",
          );
          need(
            !additions.some((p) => initial.header.some((h) => h[0] === p[0])),
            "duplicate_member",
          );
          // Snapshot caller pairs before the wrapper can mutate them. Already parsed
          // nodes serialize directly, preserving the original top-level order.
          const combined: Header = Object.freeze([
            ...initial.header,
            ...[...additions].sort((a, b) =>
              a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
            ),
          ]);
          const raw = take(encodeJson({ kind: "object", pairs: combined }, {acceptNoncharacters: true})),
            protectedPart = encodeBase64Url(raw),
            h = take(parse(protectedPart));
          need(possibleWidth(alg, enc, ek), "decryption_failed", "crypto");
          parameters(alg, h);
          const contentKey = await primitive.aesImport(cek, false, ["encrypt"]);
          const sealed = await primitive.aesEncrypt(
            contentKey,
            data,
            iv,
            encodeUtf8(protectedPart),
          );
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
          cek.fill(0);
          data.fill(0);
        }
      },
      "signer_failed",
    );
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
  admitMembers(h, p.protected, parameters(alg, h));
  const sealed = new Uint8Array(ciphertext.length + 16);
  sealed.set(ciphertext);
  sealed.set(tag, ciphertext.length);
  // An impossible width is not reported: it takes the fallback path of a wrong key.
  return { protected: protectedPart, header: h, alg, enc, ek, iv, sealed, possible: possibleWidth(alg, enc, ek) };
}
/** What the telemetry events report after the operation ends. */
type Facts = { authentication?: "ok" | "failed"; unwrapMs?: number };
/** A content key. The operation releases one that it or a handle produced, never a caller's own. */
type Delivery = Readonly<{ key: UnwrappedKey; owned: boolean }>;
/** Ask the resolved holder for the content key until `by`. Refusals, faults and late answers deliver none. */
async function deliver(entry: Resolution, t: Admitted, c: Context, by: number, facts: Facts): Promise<Delivery | undefined> {
  const bits = width(t.enc) * 8, { key, unwrap } = entry;
  const handle = isKeyHandle(key) ? key : isKeyHandle(unwrap) ? unwrap : undefined;
  if (handle) {
    const spec = resolveAlgorithm(handle.algorithm, true);
    if (!spec.ok || spec.value.id !== "jwe:" + t.alg || !handle.capabilities.includes("unwrap")) return undefined;
    const begun = now(), r = await unwrapHeld(handle, { jwe: t.alg }, t.ek, c, { length: bits });
    facts.unwrapMs = now() - begun;
    if (!r.ok) return undefined;
    if (r.value.length === bits && now() < by) return { key: r.value, owned: true };
    await r.value.release();
    return undefined;
  }
  if (typeof unwrap !== "function") return undefined;
  const made = { owned: false };
  // `run` handles a late settlement, so it can neither be used nor reject unhandled.
  const r = await run<UnwrappedKey | undefined>(c, async () => {
    const answer: unknown = await unwrap(new Uint8Array(t.ek), t.header, c);
    if (!answer || typeof answer !== "object" || !Object.hasOwn(answer, "ok") || !Object.hasOwn(answer, "value")) return ok(undefined);
    const { ok: succeeded, value } = answer as Readonly<Record<"ok" | "value", unknown>>;
    if (succeeded !== true) return ok(undefined);
    if (isUnwrappedKey(value)) return ok(value);
    if (!(value instanceof Uint8Array) || binaryByteLength(value) * 8 !== bits || now() >= by) return ok(undefined);
    const copy = new Uint8Array(value);
    try {
      const imported = confineContentKey(await primitive.aesImport(copy, false, ["decrypt"]));
      made.owned = true;
      return ok(imported);
    } finally {
      copy.fill(0);
    }
  });
  if (!r.ok || !r.value) return undefined;
  if (r.value.length === bits && now() < by) return { key: r.value, owned: made.owned };
  if (made.owned) await r.value.release();
  return undefined;
}
/** Prepare a fresh native, non-extractable key for content that no delivered key opens. */
async function prepareFallback(enc: string, c: Context): Promise<UnwrappedKey | undefined> {
  const r = await run(c, async () => ok(
    confineContentKey(await primitive.generateKey({name: "AES-GCM", length: width(enc) * 8}, false, ["decrypt"])),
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
    let delivery: Promise<Delivery | undefined> | undefined;
    if (t.possible) {
      const { key_resolver } = p, request = Object.freeze({ algorithm: t.alg, encryption: t.enc, header: t.header });
      const answered = await run<unknown>(resolving, async () => ok(await key_resolver(request, resolving)));
      const resolved = answered.ok ? safe(() => resolution(answered.value, t.alg)) : undefined;
      const completed = now();
      inTime();
      need(completed < resolveBy && resolved !== undefined, "key_resolver_failed", "key");
      const entry = take(resolved);
      need(
        Object.keys(entry).length === 2 &&
          (isKeyHandle(entry.key) || isKeyHandle(entry.unwrap) || typeof entry.unwrap === "function"),
        "key_resolver_failed",
        "key",
      );
      // Custody starts now. The fallback key is prepared beside it, not on its time.
      delivery = deliver(entry, t, phase(p.unwrap_timeout), completed + p.unwrap_timeout, facts);
    }
    const fallback = await prepareFallback(t.enc, c);
    if (fallback) owned.push(fallback);
    const delivered = await delivery;
    if (delivered?.owned) owned.push(delivered.key);
    inTime();
    need(fallback !== undefined, "entropy_failure", "crypto");
    const r = await (delivered?.key ?? fallback).decrypt(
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
 * budgets in milliseconds. `protected` is exactly `{expected, permitted}`: each received member that
 * the algorithm does not read must be in `expected`, with an equal JSON value, or in `permitted`.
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
