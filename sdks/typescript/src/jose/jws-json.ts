import { decodeBase64Url, encodeBase64Url } from "../bytes.ts";
import { denoInspection, snapshotData, snapshotList } from "../brand.ts";
import { JSON_LIMITS, JOSE_MAX_COMPACT_BYTES } from "../constants.ts";
import { isContext, releaseContext } from "../context.ts";
import { resolveJoseAlgorithm } from "../crypto/algorithm.ts";
import { binaryByteLength } from "../crypto/primitive.ts";
import { denyOption } from "../deny_set.ts";
import type { JsonNode, JsonObject } from "../json.ts";
import { isAnyKeyHandle, type AnyKeyHandle } from "../key_handle.ts";
import { rsaSignatureWidth, type PublicKey } from "../public_key.ts";
import { validPurpose } from "../replay/frame.ts";
import type { Result } from "../result.ts";
import { decodeUtf8Fatal, now } from "../runtime.ts";
import { binary, extensions, objectNode, read, utf8Size, wireBytes } from "./envelope.ts";
import { headerValue, json, need, snapshotHeader, take, unprotectedHeader, type Header } from "./header.ts";
import { admitVerification, embeddedKey, heldRsaWidth, signingInput, signInput, verifyInput } from "./jws-operations.ts";
import { alive, bounded, context, isTimeout, JWS_ALGORITHMS, jwsPolicy, ok, publicSafe, resolve, selected, type JwsPolicy } from "./support.ts";

const MAX_PAYLOAD = 786_432, MAX_SIGNATURE = 1_024, MAX_SLOTS = 32;
const MEMBERS = ["protected", "header", "signature"] as const;
const RESERVED = ["alg", "enc", "iv", "tag", "epk", "apu", "apv", "jwk"] as const;
const results = new WeakSet<object>(), token = Object.freeze({});

/** Check the private brand of an all-signatures JWS JSON result. */
export function isJwsJsonResult(value: unknown): value is JwsJsonResult {
  return typeof value === "object" && value !== null && results.has(value);
}

/** Verified JWS JSON payload and ordered evidence for every configured signature. */
export class JwsJsonResult {
  /** The selected JSON serialization. */
  readonly serialization: "flattened" | "general";
  /** Protected metadata for every verified slot, in configured order. */
  readonly signatures: readonly Readonly<{algorithm: string; header: Header; protected: string}>[];
  /** Every configured signature is valid. */
  readonly crypto = "valid";
  /** The JWS authenticates bytes without assigning a principal. */
  readonly principal = "unattributed";
  /** Application authorization remains unevaluated. */
  readonly authorization = "not_evaluated";
  #payload: Uint8Array<ArrayBuffer>;
  constructor(t: object, serialization: JwsJsonResult["serialization"], payload: Uint8Array<ArrayBuffer>, signatures: JwsJsonResult["signatures"]) {
    if (t !== token) throw new TypeError("Invalid JWS JSON result construction");
    this.serialization = serialization;
    this.signatures = Object.freeze(signatures);
    this.#payload = new Uint8Array(payload);
    results.add(this);
    Object.freeze(this);
  }
  /** Return a defensive copy of the authenticated payload. */
  get payload(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.#payload);
  }
  /** Return the cryptographic and authorization status fields. */
  toJSON(): unknown {
    return Object.freeze({crypto: this.crypto, principal: this.principal, authorization: this.authorization});
  }
  [Symbol.for("nodejs.util.inspect.custom")](): unknown {
    return this.toJSON();
  }
  [Symbol.for("Deno.customInspect")](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}
Object.freeze(JwsJsonResult.prototype);
Object.freeze(JwsJsonResult);

type Serialization = JwsJsonResult["serialization"];
type Signer = Readonly<{
  protected: string;
  header?: string;
  algorithm: string;
  key: AnyKeyHandle;
  issuedFor: string | null;
  width: number | undefined;
}>;

function serialization(value: unknown): Serialization {
  need(value === "flattened" || value === "general", "invalid_options");
  return value;
}

function checkPlacement(protectedMembers: Header, unprotected: Header, embedded: boolean): void {
  const names = new Set(protectedMembers.map(([name]) => name));
  need(!unprotected.some(([name]) => names.has(name)), "duplicate_member");
  const read: readonly string[] = embedded ? ["alg", "jwk"] : ["alg"];
  need(!RESERVED.some(name => (!read.includes(name) && names.has(name)) ||
    unprotected.some(([member]) => member === name)), "unsupported_header");
}

function signer(input: unknown, payloadWire: string): Signer {
  const result = snapshotData(input, ["protected", "header", "key", "issuedFor"]);
  need(result.ok && isAnyKeyHandle(result.value.key), "invalid_options");
  const row = result.value, key = result.value.key;
  const purpose = Object.hasOwn(row, "issuedFor") ? row.issuedFor : null;
  need(validPurpose(purpose), "invalid_options");
  need(key.issuedFor === purpose, "issued_for_mismatch", "key");
  const source = snapshotData(row.protected, ["pairs", "json"]);
  need(source.ok && Object.keys(source.value).length === 1, "invalid_options");
  const h = Object.hasOwn(source.value, "pairs")
    ? snapshotHeader(source.value.pairs, "protected")
    : exactHeader(source.value.json);
  const part = encodeBase64Url(h.bytes);
  need(part.length + 1 + payloadWire.length <= JOSE_MAX_COMPACT_BYTES, "limit");
  const unprotected = Object.hasOwn(row, "header") ? snapshotHeader(row.header, "unprotected") : undefined;
  checkPlacement(h.header, unprotected?.header ?? [], false);
  const alg = selected(h.header, JWS_ALGORITHMS), spec = resolveJoseAlgorithm(key.algorithm);
  need(spec.ok && spec.value.id === "jws:" + alg, "algorithm_mismatch", "key");
  need(key.capabilities.includes("sign"), "signer_failed", "crypto");
  return {
    protected: part,
    ...(unprotected?.header.length ? {header: decodeUtf8Fatal(unprotected.bytes)} : {}),
    algorithm: alg, key, issuedFor: purpose, width: spec.value.width || undefined,
  };
}

function exactHeader(input: unknown): Readonly<{bytes: Uint8Array<ArrayBuffer>; header: Header}> {
  const raw = wireBytes(input, JSON_LIMITS.maxBytes, "invalid_header");
  return {bytes: raw, header: take(json(raw))};
}

function encodedSize(bytes: number): number {
  return Math.ceil(bytes * 4 / 3);
}

function signatureObject(row: Signer, signature: string, payload?: string): string {
  return "{" + (payload === undefined ? "" : `"payload":"${payload}",`) +
    `"protected":"${row.protected}",` + (row.header === undefined ? "" : `"header":${row.header},`) +
    `"signature":"${signature}"}`;
}

function envelope(form: Serialization, rows: readonly Signer[], signatures: readonly string[], payload?: string): string {
  if (form === "flattened") return signatureObject(rows[0]!, signatures[0]!, payload);
  const prefix = payload === undefined ? "" : `"payload":"${payload}",`;
  return `{${prefix}"signatures":[${rows.map((row, i) => signatureObject(row, signatures[i]!)).join(",")}]}`;
}

/**
 * Sign one payload with caller-owned handles in JSON form. Choose `serialization` and optionally
 * `detached`, `timeout`, `context` and `deny`. Each signer has `protected` as `{pairs}` or `{json}`,
 * `key`, and optional `header` pairs and `issuedFor`.
 */
export async function signJson(payload: unknown, signers: unknown, options: unknown): Promise<Result<string>> {
  const started = now();
  return publicSafe(async () => {
    const captured = snapshotData(options, ["serialization", "detached", "timeout", "context", "deny"]);
    need(captured.ok, "invalid_options");
    const opts = captured.value, form = serialization(opts.serialization);
    const detached = Object.hasOwn(opts, "detached") ? opts.detached : false;
    const timeout = Object.hasOwn(opts, "timeout") ? opts.timeout : 5000, deny = denyOption(opts);
    need(typeof detached === "boolean" && isTimeout(timeout) && deny !== undefined, "invalid_options");
    const c = context(Object.hasOwn(opts, "context") ? {context: opts.context} : {}, timeout, started);
    try {
      need(Array.isArray(signers) && signers.length > 0, "invalid_options");
      need(signers.length <= MAX_SLOTS, "limit");
      const captured = snapshotList(signers, MAX_SLOTS, true);
      need(captured !== undefined && (form === "general" || captured.length === 1), "invalid_options");
      const bytes = binary(payload, MAX_PAYLOAD);
      let payloadWire: string;
      try { payloadWire = encodeBase64Url(bytes); } finally { bytes.fill(0); }
      const rows = captured.map(row => signer(row, payloadWire));
      const blank = envelope(form, rows, rows.map(() => ""), "");
      const extra = rows.reduce((size, row) => size + encodedSize(row.width ?? MAX_SIGNATURE), payloadWire.length);
      const width = utf8Size(blank, JOSE_MAX_COMPACT_BYTES);
      need(width + extra <= JOSE_MAX_COMPACT_BYTES, "limit");
      return await bounded(c, async () => {
        const signatures: string[] = [];
        for (const row of rows) {
          alive(c);
          const base = signingInput(row.protected, payloadWire);
          const width = row.width ?? await heldRsaWidth(row.key, c);
          const signed = await signInput(base, row.algorithm, row.key, c, row.issuedFor, deny, signature => {
            need(signature.length <= MAX_SIGNATURE, "limit");
            validWidth(width, signature);
            return encodeBase64Url(signature);
          });
          signatures.push(take(signed));
        }
        const output = envelope(form, rows, signatures, detached ? undefined : payloadWire);
        utf8Size(output, JOSE_MAX_COMPACT_BYTES);
        return ok(output);
      }, "signer_failed");
    } finally {
      releaseContext(c);
    }
  });
}

function policies(form: Serialization, input: unknown): readonly [number, readonly JwsPolicy[]] {
  if (form === "flattened") {
    const policy = jwsPolicy(input, {});
    return [policy.timeout, [policy]];
  }
  const captured = snapshotData(input, ["timeout", "signatures"]);
  need(captured.ok && isTimeout(captured.value.timeout), "invalid_policy");
  const timeout = captured.value.timeout, slots = snapshotList(captured.value.signatures, MAX_SLOTS, true);
  need(slots !== undefined && slots.length > 0, "invalid_policy");
  return [timeout, slots.map(slot => jwsPolicy(slot, {slotTimeout: timeout}))];
}

type Row = Readonly<{protected: string; signature: string; header: JsonNode | undefined}>;
function row(value: JsonObject): Row {
  const protectedPart = headerValue(value.pairs, "protected"), signature = headerValue(value.pairs, "signature");
  need(typeof protectedPart === "string" && typeof signature === "string", "invalid_serialization");
  return {protected: protectedPart, signature, header: headerValue(value.pairs, "header")};
}

function rows(form: Serialization, root: JsonObject): readonly Row[] {
  const entries = headerValue(root.pairs, "signatures");
  if (form === "flattened") {
    need(entries === undefined, "invalid_serialization");
    extensions(root, ["payload", ...MEMBERS]);
    return [row(root)];
  }
  need(!MEMBERS.some(name => headerValue(root.pairs, name) !== undefined), "invalid_serialization");
  extensions(root, ["payload", "signatures"]);
  need(entries !== null && typeof entries === "object" && entries.kind === "array", "invalid_serialization");
  need(entries.items.length <= MAX_SLOTS, "limit");
  return entries.items.map(value => {
    need(objectNode(value) && headerValue(value.pairs, "payload") === undefined &&
      headerValue(value.pairs, "signatures") === undefined, "invalid_serialization");
    extensions(value, MEMBERS);
    return row(value);
  });
}

function validWidth(width: number | undefined, signature: Uint8Array<ArrayBuffer>): void {
  need(signature.length > 0 && (width === undefined || signature.length === width), "invalid_signature", "crypto");
}

function segment(value: string, maximum: number): Uint8Array<ArrayBuffer> {
  utf8Size(value, maximum);
  need(!/[^A-Za-z0-9_-]/.test(value), "invalid_base64");
  return take(decodeBase64Url(value));
}

function admit(row: Row, policy: JwsPolicy, payloadWire: string) {
  need(row.protected.length + 1 + payloadWire.length <= JOSE_MAX_COMPACT_BYTES, "limit");
  utf8Size(row.signature, 1366);
  const h = take(json(segment(row.protected, 21846), policy.protected.embedded === "require" ? "require" : "refuse"));
  let unprotected: Header = [];
  if (row.header !== undefined) {
    need(objectNode(row.header), "invalid_header");
    unprotected = unprotectedHeader(row.header);
  }
  checkPlacement(h, unprotected, policy.protected.embedded === "require");
  const algorithm = admitVerification(h, policy);
  const spec = take(resolveJoseAlgorithm({jws: algorithm}));
  const signature = segment(row.signature, 1366);
  validWidth(spec.width || undefined, signature);
  return {evidence: Object.freeze({algorithm, header: h, protected: row.protected}), signature, policy};
}

function payloadFrom(root: JsonObject, detached: Uint8Array<ArrayBuffer> | "over_limit" | undefined, size: number) {
  const part = headerValue(root.pairs, "payload");
  if (detached !== undefined) {
    need(part === undefined, "unexpected_payload");
    need(detached !== "over_limit", "limit");
    need(size + 13 + encodedSize(detached.length) <= JOSE_MAX_COMPACT_BYTES, "limit");
    return {payload: detached, wire: encodeBase64Url(detached)};
  }
  need(part !== undefined, "detached_payload");
  need(typeof part === "string", "invalid_serialization");
  return {payload: segment(part, JOSE_MAX_COMPACT_BYTES), wire: part};
}

/**
 * Verify every configured signature before returning the common payload. Flattened takes a
 * compact policy. General takes `{timeout, signatures}` with one compact policy per position,
 * omitting the individual timeouts. Supply `detachedPayload` for a detached envelope.
 */
export async function verifyJson(input: unknown, inputPolicy: unknown, options: unknown): Promise<Result<JwsJsonResult>> {
  const started = now();
  return publicSafe(async () => {
    const captured = snapshotData(options, ["serialization", "detachedPayload", "context"]);
    need(captured.ok, "invalid_options");
    const opts = captured.value, form = serialization(opts.serialization);
    const detachedInput = opts.detachedPayload;
    need(!Object.hasOwn(opts, "detachedPayload") || detachedInput instanceof Uint8Array, "invalid_options");
    need(!Object.hasOwn(opts, "context") || isContext(opts.context), "invalid_options");
    const [timeout, slots] = policies(form, inputPolicy);
    const c = context(Object.hasOwn(opts, "context") ? {context: opts.context} : {}, timeout, started);
    let detached: Uint8Array<ArrayBuffer> | undefined;
    try {
      const bytes = wireBytes(input, JOSE_MAX_COMPACT_BYTES);
      // Capture caller bytes synchronously before a resolver can observe the request.
      const oversize = detachedInput instanceof Uint8Array && binaryByteLength(detachedInput) > MAX_PAYLOAD;
      if (detachedInput instanceof Uint8Array && !oversize) detached = binary(detachedInput, MAX_PAYLOAD);
      return await bounded(c, async () => {
        const root = read(bytes), entries = rows(form, root);
        need(entries.length === slots.length, "quorum_not_met", "crypto");
        const {payload, wire} = payloadFrom(root, oversize ? "over_limit" : detached, bytes.length);
        try {
          const admitted = entries.map((row, i) => admit(row, slots[i]!, wire));
          const embedded: (PublicKey | undefined)[] = [];
          for (const {evidence, policy, signature} of admitted) {
            alive(c);
            const key = policy.protected.embedded === "require" ? await embeddedKey(evidence.header, evidence.algorithm) : undefined;
            if (key) validWidth(rsaSignatureWidth(key), signature);
            embedded.push(key);
          }
          for (const [i, {evidence, signature, policy}] of admitted.entries()) {
            alive(c);
            const key = embedded[i];
            const entry = await resolve(policy, {
              algorithm: evidence.algorithm, header: evidence.header, ...(key ? {embedded_key: key} : {}),
            }, c, true);
            need(Object.keys(entry).length === 2 && Object.hasOwn(entry, "key"), "key_resolver_failed", "key");
            await verifyInput(evidence.protected, wire, signature, evidence.algorithm, key,
              {key: entry.key, purpose: policy.requireIssuedFor}, policy, c, true, true);
          }
          return ok(new JwsJsonResult(token, form, payload, admitted.map(({evidence}) => evidence)));
        } finally {
          payload.fill(0);
        }
      }, "invalid_signature");
    } finally {
      detached?.fill(0);
      releaseContext(c);
    }
  });
}
