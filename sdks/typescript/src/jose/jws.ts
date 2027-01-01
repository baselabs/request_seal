import {denoInspection} from "../brand.ts";
import { encodeBase64Url, decodeBase64Url } from "../bytes.ts";
import { encodeUtf8 } from "../runtime.ts";
import type { Context } from "../context.ts";
import { screened, type DenySet } from "../deny_set.ts";
import { isKeyHandle, signScreened } from "../key_handle.ts";
import { validSigner } from "../signer.ts";
import { isPublicKey, verifyPublicKey } from "../public_key.ts";
import { resolveAlgorithm } from "../crypto/algorithm.ts";
import { snapshotOptions } from "../brand.ts";
import { CUSTODY_SIGNATURE_MAX_BYTES } from "../constants.ts";
import { joseError, isRequestSealError } from "../errors/types.ts";
import type { Result } from "../result.ts";
import {
  bytes,
  json,
  serialize,
  parse,
  compact,
  need,
  fail,
  type Header,
} from "./header.ts";
import {
  JWS_ALGORITHMS,
  context,
  signingOptions,
  policy,
  resolve,
  selected,
  bounded,
  publicSafe,
  alive,
  take,
  ok,
  err,
} from "./support.ts";
const branded = new WeakSet<object>(),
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
async function signing(
  protectedPart: string,
  h: Header,
  payload: unknown,
  handle: unknown,
  c: Context,
  issuedFor: string | null,
  deny: DenySet | null,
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
/**
 * Verify a compact JWS under an explicit algorithm and key policy.
 *
 * The policy holds `algorithms`, `timeout`, `key_resolver`, and optional `requireIssuedFor` and
 * `deny`, a {@link DenySet} that refuses the resolved public key before the cryptography. The
 * resolver answers exactly `{algorithm, key}` with a public key or a handle. A required purpose
 * accepts only a handle with that purpose.
 */
export async function verify(
  input: unknown,
  inputPolicy: unknown,
  options: unknown = {},
): Promise<Result<JwsResult>> {
  return publicSafe(async () => {
    const p = policy(inputPolicy, "jws"),
      c = context(options, p.timeout);
    return bounded(
      c,
      async () => {
        const parts = take(compact(input, 3)),
          protectedPart = parts[0]!,
          payloadWire = parts[1]!,
          signatureWire = parts[2]!;
        const h = take(parse(protectedPart)),
          alg = selected(h, p.algorithms);
        need(payloadWire !== "", "detached_payload");
        const payload = take(decodeBase64Url(payloadWire)),
          signature = take(decodeBase64Url(signatureWire));
        try {
          need(
            signature.length > 0,
            "invalid_signature",
            "crypto",
          );
          const entry = await resolve(p, { algorithm: alg, header: h }, c);
          need(
            Object.keys(entry).length === 2 && Object.hasOwn(entry, "key"),
            "key_resolver_failed",
            "key",
          );
          const key = entry.key,
            purpose = p.requireIssuedFor;
          // Only a handle states a purpose, so a public key never meets a required one.
          need(
            purpose === null || (isKeyHandle(key) && key.issuedFor === purpose),
            "issued_for_mismatch",
            "key",
          );
          if (isKeyHandle(key)) {
            const spec = resolveAlgorithm(key.algorithm, true);
            need(spec.ok && spec.value.id === "jws:" + alg, "algorithm_mismatch", "key");
            need(key.issuedFor === purpose, "issued_for_mismatch", "key");
          }
          const base = encodeUtf8(
            protectedPart + "." + payloadWire,
          );
          need(isKeyHandle(key) || isPublicKey(key), "key_resolver_failed", "key");
          const denial = isPublicKey(key) ? await screened(p.deny, key) : undefined;
          if (denial) fail(denial, "key");
          const checked: Result<true> = isKeyHandle(key)
            ? await key.verify({ jws: alg }, signature, base, c, { issuedFor: purpose, operation: "jws", deny: p.deny })
            : await verifyPublicKey(key, { jws: alg }, signature, base);
          alive(c);
          const refusal = checked.ok ? undefined : checked.error.reason;
          if (p.deny && (refusal === "key_denied" || refusal === "key_fingerprint_unknown")) fail(refusal, "key");
          need(checked.ok, "invalid_signature", "crypto");
          return ok(new JwsResult(token, alg, h, protectedPart, payload));
        } finally {
          payload.fill(0);
          signature.fill(0);
        }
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
  /** Verify a compact JWS under an explicit algorithm and key policy. */
  verify,
  /** Check the private brand of the operation result. */
  isResult: isJwsResult,
});
