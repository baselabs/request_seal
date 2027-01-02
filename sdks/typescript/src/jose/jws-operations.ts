import { encodeUtf8 } from "../runtime.ts";
import type { Context } from "../context.ts";
import { screened, type DenySet } from "../deny_set.ts";
import { isAnyKeyHandle, signScreened, type AnyKeyHandle } from "../key_handle.ts";
import { bindPublicKey, isPublicKey, PublicKey, rsaSignatureWidth, verifyPublicKey } from "../public_key.ts";
import { resolveJoseAlgorithm } from "../crypto/algorithm.ts";
import { snapshotOptions } from "../brand.ts";
import { CUSTODY_SIGNATURE_MAX_BYTES, JOSE_MAX_COMPACT_BYTES } from "../constants.ts";
import { joseError, isRequestSealError } from "../errors/types.ts";
import type { Result } from "../result.ts";
import { parse, take, headerValue, need, fail, type Header } from "./header.ts";
import { admitMembers } from "./protected.ts";
import { selected, bounded, alive, ok, err, type JwsPolicy, type KeyRequest } from "./support.ts";

export function signingInput(protectedPart: string, payload: string): string {
  need(protectedPart.length + 1 + payload.length <= JOSE_MAX_COMPACT_BYTES, "limit");
  return protectedPart + "." + payload;
}

export async function heldRsaWidth(handle: AnyKeyHandle, c: Context): Promise<number | undefined> {
  const read = await handle.publicKey(c);
  alive(c);
  return read.ok ? rsaSignatureWidth(read.value) : undefined;
}

export function signInput(
  base: string,
  alg: string,
  handle: unknown,
  c: Context,
  issuedFor: string | null,
  deny: DenySet | null,
  emit: (signature: Uint8Array<ArrayBuffer>) => string,
): Promise<Result<string>> {
  return bounded(
    c,
    async () => {
      const input = encodeUtf8(base);
      let signature: Uint8Array<ArrayBuffer>;
      try {
        let result: unknown;
        try {
          result = isAnyKeyHandle(handle)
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
        return ok(emit(signature));
      } finally {signature.fill(0);}
    },
    "signer_failed",
  );
}

/** Import the token's own key. Its exact public members precede its fit to the algorithm. */
export async function embeddedKey(h: Header, alg: string): Promise<PublicKey> {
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
export async function checkPublic(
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
export type CompactPolicy = Pick<JwsPolicy, 'algorithms' | 'protected' | 'deny'>;
export type CompactKey = Readonly<{key: unknown; purpose: string | null}>;
export type CompactResolver = (request: KeyRequest, c: Context) => Promise<CompactKey>;

export function protectedHeader(protectedPart: string, p: CompactPolicy): Header {
  return take(parse(protectedPart, p.protected.embedded === "require" ? "require" : "refuse"));
}

export function admitVerification(h: Header, p: CompactPolicy): string {
  const alg = selected(h, p.algorithms);
  admitMembers(h, p.protected, p.protected.embedded === "require" ? ["alg", "jwk"] : ["alg"]);
  return alg;
}

export async function verifyInput(
  protectedPart: string,
  payloadWire: string,
  signature: Uint8Array<ArrayBuffer>,
  alg: string,
  embedded: PublicKey | undefined,
  entry: CompactKey,
  p: CompactPolicy,
  c: Context,
  propagateExpiry: boolean,
  json = false,
): Promise<void> {
  // Only a token that had to carry its key may be answered with it, and only with it.
  need((entry.key === "embedded") === (embedded !== undefined), "key_resolver_failed", "key");
  const key: unknown = embedded ?? entry.key,
    purpose = entry.purpose;
  // Only a handle states a purpose, so a public key never meets a required one.
  need(purpose === null || (isAnyKeyHandle(key) && key.issuedFor === purpose), "issued_for_mismatch", "key");
  const base = encodeUtf8(signingInput(protectedPart, payloadWire));
  if (isAnyKeyHandle(key)) {
    const spec = resolveJoseAlgorithm(key.algorithm, true);
    need(spec.ok && spec.value.id === "jws:" + alg, "algorithm_mismatch", "key");
    need(key.issuedFor === purpose, "issued_for_mismatch", "key");
    if (json && spec.value.family === "rsa") {
      const width = await heldRsaWidth(key, c);
      need(width === undefined || signature.length === width, "invalid_signature", "crypto");
    }
    const checked = await key.verify({ jws: alg }, signature, base, c, { issuedFor: purpose, operation: "jws", deny: p.deny });
    alive(c);
    const refusal = checked.ok ? undefined : checked.error.reason;
    if (p.deny && (refusal === "key_denied" || refusal === "key_fingerprint_unknown")) fail(refusal, "key");
    if (propagateExpiry && refusal === "deadline_exceeded") fail(refusal, "crypto");
    need(checked.ok, "invalid_signature", "crypto");
  } else {
    need(isPublicKey(key), "key_resolver_failed", "key");
    const rsaWidth = json && (alg === "RS256" || alg.startsWith("PS")) ? rsaSignatureWidth(key) : undefined;
    need(rsaWidth === undefined || signature.length === rsaWidth, "invalid_signature", "crypto");
    await checkPublic(key, alg, signature, base, p.deny);
    alive(c);
  }
}
