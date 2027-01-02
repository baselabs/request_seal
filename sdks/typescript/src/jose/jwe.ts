import {deepFreeze, denoInspection, snapshotData, snapshotList, snapshotMembers} from "../brand.ts";
import { encodeJson, type JsonNode } from "../json.ts";
import { decodeUtf8Fatal, encodeUtf8, now } from "../runtime.ts";
import { encodeBase64Url, decodeBase64Url } from "../bytes.ts";
import { releaseContext, remainingMs, run, withDeadline, withDeadlineFrom, type Context } from "../context.ts";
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
import { isKeyHandle, unwrapGroup, unwrapHeld, wrapHeld, type KeyHandle, type UnwrapRequest } from "../key_handle.ts";
import { binaryByteLength, boundedBinary } from "../crypto/primitive.ts";
import { lanes } from "../custody/support.ts";
import { JOSE_MAX_COMPACT_BYTES } from "../constants.ts";
import { denyOption, screened, type DenySet } from "../deny_set.ts";
import { bindPublicKey, isPublicKey, rsaSignatureWidth, type PublicKey } from "../public_key.ts";
import { confineContentKey, type UnwrappedKey } from "../custody/content_key.ts";
import type { Jwk } from "../custody/jwk.ts";
import { joseError, isRequestSealError, type JoseError } from "../errors/types.ts";
import type { Result } from "../result.ts";
import { emitContentAuthentication, emitDecryptMany, emitUnwrap, emitWrap, monotonicMs } from "../telemetry.ts";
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
  snapshotHeader,
  type Header,
} from "./header.ts";
import { binary, utf8Size, wireBytes } from "./envelope.ts";
import * as json from "./jwe-json.ts";
import { decodeObject, type JoseObject } from "./object.ts";
import { admitMembers, itemExpected, type ProtectedPolicy } from "./protected.ts";
import {
  ENCRYPTION,
  batchPolicy,
  context,
  encryptionOptions,
  jwePolicy,
  isTimeout,
  resolution,
  selected,
  bounded,
  publicSafe,
  alive,
  take,
  ok,
  err,
  random,
  type BatchPolicy,
  type JwePolicy,
  type KeyRequest,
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

const jsonResults = new WeakSet<object>();

/** Check the private brand of an authenticated JWE JSON result. */
export function isJweJsonResult(value: unknown): value is JweJsonResult {
  return typeof value === "object" && value !== null && jsonResults.has(value);
}

/** Authenticated content and protected metadata from the configured JWE JSON recipient. */
export class JweJsonResult {
  /** The selected JSON serialization. */
  readonly serialization: "flattened" | "general";
  /** The configured key-management algorithm. */
  readonly algorithm: string;
  /** The authenticated content-encryption algorithm. */
  readonly encryption: string;
  /** The decoded protected members. */
  readonly header: Header;
  /** The exact received protected segment. */
  readonly protected: string;
  /** The decoded plaintext under `content: "object"`, otherwise null. */
  readonly object: JoseObject | null;
  /** The selected recipient's content authenticated successfully. */
  readonly recipient_integrity = "valid";
  /** Content authentication carries no sender binding. */
  readonly origin = "unbound";
  /** A principal remains unattributed. */
  readonly principal = "unattributed";
  /** Application authorization remains unevaluated. */
  readonly authorization = "not_evaluated";
  #plaintext: Uint8Array<ArrayBuffer>;
  #aad: Uint8Array<ArrayBuffer> | null;

  constructor(t: object, serialization: JweJsonResult["serialization"], algorithm: string, encryption: string,
    header: Header, protectedPart: string, plaintext: Uint8Array, object: JoseObject | null, aad: Uint8Array | null) {
    if (t !== token) throw new TypeError("Invalid JWE JSON result construction");
    this.serialization = serialization;
    this.algorithm = algorithm;
    this.encryption = encryption;
    this.header = header;
    this.protected = protectedPart;
    this.object = object;
    this.#plaintext = new Uint8Array(plaintext);
    this.#aad = aad === null ? null : new Uint8Array(aad);
    jsonResults.add(this);
    Object.freeze(this);
  }

  /** Return a defensive copy of the authenticated plaintext. */
  get plaintext(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.#plaintext);
  }

  /** Return a defensive copy of the additional authenticated data, or null when absent. */
  get aad(): Uint8Array<ArrayBuffer> | null {
    return this.#aad === null ? null : new Uint8Array(this.#aad);
  }

  /** Return the cryptographic and authorization status fields. */
  toJSON(): unknown {
    return Object.freeze({recipient_integrity: this.recipient_integrity, origin: this.origin,
      principal: this.principal, authorization: this.authorization});
  }

  [Symbol.for("nodejs.util.inspect.custom")](): unknown { return this.toJSON(); }
  [Symbol.for("Deno.customInspect")](render?: unknown): unknown { return denoInspection(render, this.toJSON()); }
}
Object.freeze(JweJsonResult.prototype);
Object.freeze(JweJsonResult);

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
async function agree(spec: Spec, enc: string, h: Header, key: PublicKey, sharedKey?: Uint8Array<ArrayBuffer>): Promise<Recipient> {
  const named = parties(h);
  need(bindPublicKey(key, { jwe: spec.jose }).ok, "algorithm_mismatch", "key");
  const jwk = take(key.jwk());
  need(!h.some(([name]) => name === "epk"), "duplicate_member");
  need(isAgreementCurve(jwk.crv), "algorithm_mismatch", "key");
  const length = bits(enc), derivation = { ...named, ...agreedIdentity(spec, enc, length) };
  try {
    const own = await ephemeralKey(jwk.crv);
    const made = await agreeTo(spec, jwk, derivation, own, () => sharedKey ?? random(length / 8));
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

type JsonRecipient = Readonly<{
  spec: Spec;
  key: PublicKey | KeyHandle;
  header: Header;
  parameters: Header;
  width: number;
  epkWidth?: number;
}>;

function jsonRecipient(input: unknown, h: Header, shared: Header, enc: string, mode: json.Placement, count: number): JsonRecipient {
  const captured = snapshotData(input, ["key", "header"]);
  need(captured.ok, "invalid_options");
  const {key} = captured.value;
  const header = Object.hasOwn(captured.value, "header") ? snapshotHeader(captured.value.header, "unprotected").header : [];
  const parameters = [...h, ...shared, ...header];
  const alg = json.recipientHeader(h, shared, header, mode, count);
  need(JWE_ENCRYPTION_ALGORITHMS.includes(alg), "algorithm_not_permitted");
  const spec = specOf(alg);
  need(!parameters.some(([name]) => name === "epk"), "duplicate_member");
  if (spec.family === "kw") {
    need(isKeyHandle(key), "invalid_options");
    const held = resolveAlgorithm(key.algorithm, true);
    need(held.ok && held.value.id === spec.id, "algorithm_mismatch", "key");
    need(key.capabilities.includes("wrap"), "signer_failed", "crypto");
    return {spec, key, header, parameters, width: bits(enc) / 8 + 8};
  }
  need(isPublicKey(key), "invalid_options");
  need(bindPublicKey(key, {jwe: alg}).ok, "algorithm_mismatch", "key");
  if (spec.family === "rsa") return {spec, key, header, parameters, width: rsaSignatureWidth(key) ?? 1024};
  need(mode !== "protected" || count === 1, "algorithm_not_permitted");
  parties(parameters);
  const {crv} = take(key.jwk());
  need(isAgreementCurve(crv), "algorithm_mismatch", "key");
  const coordinate = "A".repeat(crv === "P-384" ? 64 : 43);
  const placeholder = crv === "X25519" ? {kty: "OKP", crv, x: coordinate} : {kty: "EC", crv, x: coordinate, y: coordinate};
  return {spec, key, header, parameters, width: spec.width === 0 ? 0 : bits(enc) / 8 + 8,
    epkWidth: JSON.stringify(placeholder).length};
}

function headerText(header: Header): string {
  return decodeUtf8Fatal(take(encodeJson({kind: "object", pairs: header}, {acceptNoncharacters: true})));
}

function rowText(header: string | undefined, encryptedKey: string | undefined): string {
  const members = [];
  if (header !== undefined) members.push(`"header":${header}`);
  if (encryptedKey !== undefined) members.push(`"encrypted_key":"${encryptedKey}"`);
  return members.join(",");
}

function jsonOutput(form: json.Serialization, common: readonly string[], rows: readonly string[]): string {
  const recipients = form === "flattened" ? rows : [`"recipients":[${rows.map(row => "{" + row + "}").join(",")}]`];
  return "{" + [...common, ...recipients.filter(row => row !== "")].join(",") + "}";
}

function jsonMembers(protectedPart: string, shared: Header, aad: string | undefined, iv: string, ct: string, tag: string): string[] {
  const members = [`"protected":"${protectedPart}"`, `"iv":"${iv}"`, `"ciphertext":"${ct}"`, `"tag":"${tag}"`];
  if (shared.length) members.push(`"unprotected":${headerText(shared)}`);
  if (aad !== undefined) members.push(`"aad":"${aad}"`);
  return members;
}

function jsonSize(form: json.Serialization, h: Header, shared: Header, aad: string | undefined, width: number,
  recipients: readonly JsonRecipient[], mode: json.Placement): void {
  const encoded = (size: number): number => Math.ceil(size * 4 / 3);
  const addition = (header: Header, epkWidth: number | undefined): number => {
    if (epkWidth === undefined) return 0;
    need(header.length < 64, "limit");
    return epkWidth + (header.length ? 7 : 6);
  };
  const protectedSize = utf8Size(headerText(h), 16_384) + addition(h, mode === "protected" ? recipients[0]!.epkWidth : undefined);
  need(protectedSize <= 16_384, "limit");
  let extra = encoded(protectedSize) + encoded(width);
  const rows = recipients.map(row => {
    const growing = mode === "pinnedUnprotected" ? row.epkWidth : undefined;
    const header = row.header.length || growing !== undefined ? headerText(row.header) : undefined;
    const size = (header === undefined ? 0 : utf8Size(header, 16_384)) + addition(row.header, growing);
    need(size <= 16_384, "limit");
    extra += (row.width ? encoded(row.width) : 0) + addition(row.header, growing);
    return rowText(header, row.width ? "" : undefined);
  });
  const fixed = jsonOutput(form, jsonMembers("", shared, aad, "A".repeat(16), "", "A".repeat(22)), rows);
  need(utf8Size(fixed, JOSE_MAX_COMPACT_BYTES) + extra <= JOSE_MAX_COMPACT_BYTES, "limit");
}

/** Encrypt content once for one or more recipients in flattened or General JWE JSON. */
export async function encryptJson(protectedPairs: unknown, plaintext: unknown, recipients: unknown, options: unknown): Promise<Result<string>> {
  const started = now();
  return publicSafe(async () => {
    const captured = snapshotData(options, ["serialization", "keyManagement", "unprotected", "aad", "timeout", "deny", "context"]);
    need(captured.ok, "invalid_options");
    const opts = captured.value, form = json.serialization(opts.serialization), mode = json.placement(opts);
    const timeout = Object.hasOwn(opts, "timeout") ? opts.timeout : 5000, deny = denyOption(opts);
    need(isTimeout(timeout) && deny !== undefined, "invalid_options");
    const aad = Object.hasOwn(opts, "aad") ? encodeBase64Url(json.aadBytes(opts.aad)) : undefined;
    const c = context(Object.hasOwn(opts, "context") ? {context: opts.context} : {}, timeout, started);
    let data: Uint8Array<ArrayBuffer> | undefined;
    try {
      const initial = snapshotHeader(protectedPairs, "unprotected").header;
      const enc = headerValue(initial, "enc");
      need(typeof enc === "string", "invalid_header");
      need(ENCRYPTION.includes(enc), "algorithm_not_permitted");
      const shared = Object.hasOwn(opts, "unprotected") ? snapshotHeader(opts.unprotected, "unprotected").header : [];
      json.checkShared(initial, shared, mode);
      need(Array.isArray(recipients) && recipients.length > 0, "invalid_options");
      need(recipients.length <= json.MAX_RECIPIENTS, "limit");
      const list = snapshotList(recipients, json.MAX_RECIPIENTS, true);
      need(list !== undefined && (form === "general" || list.length === 1), "invalid_options");
      const rows = list.map(row => jsonRecipient(row, initial, shared, enc, mode, list.length));
      const owned = binary(plaintext, JOSE_MAX_COMPACT_BYTES);
      data = owned;
      jsonSize(form, initial, shared, aad, data.length, rows, mode);
      return await bounded(c, async () => {
        let cek: Uint8Array<ArrayBuffer> | undefined;
        try {
          for (const row of rows) {
            const denial = await screened(deny, row.key);
            if (denial) fail(denial);
            alive(c);
          }
          let h = initial;
          const output: string[] = [];
          const iv = random(12);
          for (const row of rows) {
            let ek: Uint8Array<ArrayBuffer>, header = row.header;
            if (row.spec.family === "ecdh") {
              if (row.spec.width !== 0) cek ??= random(bits(enc) / 8);
              const made = await agree(row.spec, enc, row.parameters, row.key as PublicKey, cek);
              cek = made.cek;
              ek = made.ek;
              if (mode === "protected") h = [...h, ...made.additions];
              else header = [...header, ...made.additions];
            } else {
              cek ??= random(bits(enc) / 8);
              ek = isPublicKey(row.key) ? await encryptKey(row.spec, cek, row.key) : await wrapKey(row.spec, cek, row.key, c, {});
            }
            alive(c);
            need(possibleWidth(row.spec, enc, ek), "decryption_failed", "crypto");
            output.push(rowText(header.length ? headerText(header) : undefined, ek.length ? encodeBase64Url(ek) : undefined));
          }
          const protectedPart = encodeBase64Url(encodeUtf8(headerText(h)));
          const contentKey = await primitive.encryptionKey(cek!);
          alive(c);
          const sealed = await primitive.aesEncrypt(contentKey, owned, iv,
            encodeUtf8(json.associatedData(protectedPart, aad)));
          alive(c);
          const wire = jsonOutput(form, jsonMembers(protectedPart, shared, aad, encodeBase64Url(iv),
            encodeBase64Url(sealed.subarray(0, -16)), encodeBase64Url(sealed.subarray(-16))), output);
          utf8Size(wire, JOSE_MAX_COMPACT_BYTES);
          return ok(wire);
        } finally {
          cek?.fill(0);
        }
      }, "signer_failed");
    } finally {
      data?.fill(0);
      releaseContext(c);
    }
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
  spec: Spec | null;
  params: UnwrapParams | null;
  possible: boolean;
  json?: Readonly<{ format: json.JsonOptions; aad: Uint8Array<ArrayBuffer> | null; additionalData: string }>;
}>;

function sealedContent(ciphertext: Uint8Array<ArrayBuffer>, tag: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const sealed = new Uint8Array(ciphertext.length + 16);
  sealed.set(ciphertext);
  sealed.set(tag, ciphertext.length);
  return sealed;
}
/** Every check that needs no key, in the order of their reasons. */
function admit(framed: Result<readonly string[]>, p: JwePolicy, members: ProtectedPolicy): Admitted {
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
  admitMembers(h, members, read);
  const sealed = sealedContent(ciphertext, tag);
  // An impossible width is not reported: it takes the fallback path of a wrong key.
  return { protected: protectedPart, header: h, alg, enc, ek, iv, sealed, spec, params, possible: possibleWidth(spec, enc, ek) };
}

function admitJson(wire: Uint8Array<ArrayBuffer>, p: JwePolicy, format: json.JsonOptions): Admitted {
  const {h, enc, shared, row, protectedPart, iv, tag, ciphertext, aad, additionalData} =
    json.admitEnvelope(wire, format, p.max_plaintext, p.encryption);
  const alg = row?.alg ?? "", ek = row?.ek ?? new Uint8Array();
  const spec = row && p.algorithms.includes(alg) && (format.algorithm === null || alg === format.algorithm) ? specOf(alg) : null;
  const reading = spec ? safe(() => recipientParameters(spec, enc, [...h, ...shared, ...row!.header])) : undefined;
  // Placement already restricts the reserved parameters. Only the protected
  // view participates in the caller's member policy and in the resolver request.
  const reserved = ["alg", "enc", "epk", "apu", "apv", "iv", "tag"];
  admitMembers(h, p.protected, reserved);
  return { protected: protectedPart, header: take(deepFreeze(h)), alg, enc, ek, iv,
    sealed: sealedContent(ciphertext, tag), spec, params: reading?.ok ? reading.value.params : null,
    possible: spec !== null && reading?.ok === true && possibleWidth(spec, enc, ek), json: {format, aad, additionalData} };
}
/** What the telemetry events report after the operation ends. */
type Facts = { authentication?: "ok" | "failed"; unwrapMs?: number };
/** What a resolver receives for one token. */
function keyRequest(t: Admitted): KeyRequest {
  return Object.freeze({ algorithm: t.alg, encryption: t.enc, header: t.header });
}
/** Read the handle from a resolver's answer, which holds exactly the token's algorithm and a key. */
function resolvedKey(answer: unknown, alg: string, strict = false): KeyHandle {
  const entry = resolution(answer, alg, strict), handle = entry.key;
  need(Object.keys(entry).length === 2 && isKeyHandle(handle), "key_resolver_failed", "key");
  return handle;
}
/** Whether the handle can unwrap the key of this token. */
function fits(handle: KeyHandle, t: Admitted): boolean {
  const held = resolveAlgorithm(handle.algorithm, true);
  return held.ok && held.value.id === t.spec?.id && handle.capabilities.includes("unwrap");
}
function unwrapRequest(t: Admitted): UnwrapRequest {
  const length = bits(t.enc);
  return Object.freeze(t.params ? { length, params: t.params } : { length });
}
/** Ask the resolved handle for the content key until `by`. Refusals, faults and late answers deliver none. */
async function deliver(handle: KeyHandle, t: Admitted, c: Context, by: number, facts: Facts): Promise<UnwrappedKey | undefined> {
  if (!fits(handle, t)) return undefined;
  const begun = now(), request = unwrapRequest(t), r = await unwrapHeld(handle, { jwe: t.alg }, t.ek, c, request);
  facts.unwrapMs = now() - begun;
  if (!r.ok) return undefined;
  if (r.value.length === request.length && now() < by) return r.value;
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
/** Run the one content decryption of a token. Only a delivered key opens it, also when the fallback authenticates. */
async function authenticate<T>(
  t: Admitted, delivered: UnwrappedKey | undefined, fallback: UnwrappedKey, p: JwePolicy, c: Context,
  inTime: () => void, report: (outcome: "ok" | "failed") => void,
  result: (t: Admitted, plaintext: Uint8Array<ArrayBuffer>, object: JoseObject | null) => T,
): Promise<Result<T>> {
  const r = await (delivered ?? fallback).decrypt(
    t.sealed,
    { iv: t.iv, additionalData: encodeUtf8(t.json?.additionalData ?? t.protected), tagLength: 128 },
    c,
  );
  try {
    const plaintext = r.ok && delivered && (!t.json || json.aadMatches(t.json.aad, t.json.format.aad)) ? r.value : undefined;
    const object = plaintext && p.content === "object" ? safe(() => decodeObject(plaintext, p.max_plaintext)) : undefined;
    inTime();
    report(plaintext ? "ok" : "failed");
    if (!plaintext) return err(joseError("decryption_failed", "crypto"));
    if (object && !object.ok) return object;
    return ok(result(t, plaintext, object ? object.value : null));
  } finally {
    if (r.ok) r.value.fill(0);
  }
}

function compactResult(t: Admitted, plaintext: Uint8Array<ArrayBuffer>, object: JoseObject | null): JweResult {
  return new JweResult(token, t.alg, t.enc, t.header, t.protected, plaintext, object);
}

function jsonResult(t: Admitted, plaintext: Uint8Array<ArrayBuffer>, object: JoseObject | null): JweJsonResult {
  const authenticated = t.json!;
  return new JweJsonResult(token, authenticated.format.serialization, t.alg, t.enc, t.header, t.protected,
    plaintext, object, authenticated.aad);
}
/** The bounded error of an operation that threw. */
function opened(e: unknown): JoseError {
  return isRequestSealError(e) && e.kind === "jose" ? e : joseError("decryption_failed", "crypto");
}
/**
 * Open one token. Admission and resolution end at the resolve budget, custody at the unwrap budget
 * that starts when resolution completes, and everything at the total. Each limit is compared with the
 * clock after the step settles, because a step that blocks the thread is late although no timer fired.
 */
async function open<T>(
  intake: () => Admitted,
  p: JwePolicy,
  c: Context,
  start: number,
  facts: Facts,
  result: (t: Admitted, plaintext: Uint8Array<ArrayBuffer>, object: JoseObject | null) => T,
  json = false,
): Promise<Result<T>> {
  const resolveBy = start + p.resolve_timeout, end = start + p.timeout;
  const inTime = (): void => need(now() < end && remainingMs(c) > 0, "deadline_exceeded", "crypto");
  const phases: Context[] = [], owned: UnwrappedKey[] = [];
  const phase = (timeoutMs: number, started?: number): Context => {
    const child = take(withDeadlineFrom({ timeoutMs, parent: c }, started));
    phases.push(child);
    return child;
  };
  try {
    const resolving = phase(p.resolve_timeout, json ? start : undefined);
    // Let the caller's turn end first. Time that it blocks counts against admission.
    await undefined;
    const admitted = safe(intake);
    inTime();
    need(now() < resolveBy, "deadline_exceeded");
    const t = take(admitted);
    let delivery: Promise<UnwrappedKey | undefined> | undefined;
    if (t.possible) {
      const { key_resolver } = p, request = keyRequest(t);
      const answered = await run<unknown>(resolving, async () => {
        if (json) alive(resolving);
        return ok(await key_resolver(request, resolving));
      });
      const resolved = answered.ok ? safe(() => resolvedKey(answered.value, t.alg, json)) : undefined;
      const completed = now();
      inTime();
      if (!json) need(completed < resolveBy && resolved !== undefined, "key_resolver_failed", "key");
      if (completed < resolveBy && resolved !== undefined && (resolved.ok || !json)) {
        const handle = take(resolved);
        // Custody starts now. The fallback key is prepared beside it, not on its time.
        delivery = deliver(handle, t, phase(p.unwrap_timeout, json ? completed : undefined), completed + p.unwrap_timeout, facts);
      }
    }
    const fallback = await prepareFallback(t.enc, c);
    if (fallback) owned.push(fallback);
    const delivered = await delivery;
    if (delivered) owned.push(delivered);
    inTime();
    need(fallback !== undefined, "entropy_failure", "crypto");
    return await authenticate(t, delivered, fallback, p, c, inTime, outcome => {facts.authentication = outcome;}, result);
  } catch (e) {
    return err(opened(e));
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
    const framed = compact(input, 5);
    const result = await open(() => admit(framed, p, p.protected), p, c, start, facts, compactResult);
    if (facts.authentication) emitContentAuthentication(facts.authentication);
    if (facts.unwrapMs !== undefined) emitUnwrap(facts.unwrapMs);
    return result;
  });
}

/** Open one configured recipient of flattened or General JWE JSON, with an optional authenticated AAD policy. */
export async function decryptJson(input: unknown, inputPolicy: unknown, options: unknown): Promise<Result<JweJsonResult>> {
  const start = now();
  return publicSafe(async () => {
    const {format, contextOptions} = json.openOptions(options);
    const p = jwePolicy(inputPolicy, true);
    need(format.algorithm === null || p.algorithms.includes(format.algorithm), "invalid_options");
    const c = context(contextOptions, p.timeout, start);
    try {
      alive(c);
      const wire = wireBytes(input, JOSE_MAX_COMPACT_BYTES);
      return await open(() => admitJson(wire, p, format), p, c, start, {}, jsonResult, true);
    } finally {
      releaseContext(c);
    }
  });
}
/** One item of a batch while the call works on it. */
type Entry = {
  readonly index: number;
  token: unknown;
  expected: unknown;
  /** The token's five segments, and the members that it must have. */
  framed?: Result<readonly string[]>;
  members?: ProtectedPolicy;
};
/** An item that has every check behind it. */
type Checked = Readonly<{ index: number; t: Admitted }>;
/** What the telemetry events of a batch report after the operation ends. */
type BatchFacts = {
  count: number;
  groups: number;
  authentications: ("ok" | "failed")[];
  unwraps: { readonly items: number; readonly begun: number; ms?: number }[];
};
const SLICE_MS = 10, DECRYPTION_LANES = 32;
/** Give the turn back to the event loop after each ten milliseconds of work. */
function pacer(): () => Promise<void> {
  let since = now();
  return async () => {
    if (now() - since < SLICE_MS) return;
    await new Promise<void>(resolve => {setTimeout(resolve, 0);});
    since = now();
  };
}
/** The bytes of a token. A value that is no token has none. */
function tokenBytes(value: unknown): number {
  if (typeof value === "string") return /[^\u0000-\u00ff]/u.test(value) ? encodeUtf8(value).length : value.length;
  return value instanceof Uint8Array ? binaryByteLength(value) : 0;
}
/** Read the length of the caller's list. A hole or an accessor in it is a fault of that item only. */
function listLength(input: unknown, maximum: number): number {
  let length: number | undefined;
  try {
    if (Array.isArray(input)) length = input.length;
  } catch {/* A list that cannot be read is no list. */}
  need(length !== undefined, "invalid_serialization");
  need(length <= maximum, "limit");
  return length;
}
/** The members of an item, or none for another value. */
function itemMembers(list: readonly unknown[], index: number): ReadonlyMap<string, unknown> {
  try {
    return new Map(snapshotMembers(Object.getOwnPropertyDescriptor(list, index)?.value, Infinity) ?? []);
  } catch {
    return new Map();
  }
}
type ItemResult = Result<JweResult>;
/** One call of `decryptMany`. Each step stores the results that it settles, and the caller reads them once. */
class Batch {
  readonly #p: BatchPolicy;
  readonly #c: Context;
  readonly #resolveBy: number;
  readonly #end: number;
  readonly #resolving: Context;
  readonly #facts: BatchFacts;
  readonly #pace = pacer();
  readonly #decrypting = lanes(DECRYPTION_LANES);
  readonly #phases: Context[] = [];
  readonly #fallbacks = new Map<string, Promise<UnwrappedKey | undefined>>();
  readonly #results: (ItemResult | undefined)[] = [];
  #closed = false;
  constructor(p: BatchPolicy, c: Context, start: number, facts: BatchFacts) {
    this.#p = p;
    this.#c = c;
    this.#facts = facts;
    this.#resolveBy = start + p.resolve_timeout;
    this.#end = start + p.timeout;
    this.#resolving = this.#phase(p.resolve_timeout);
  }
  #phase(timeoutMs: number): Context {
    const child = take(withDeadline({ timeoutMs, parent: this.#c }));
    this.#phases.push(child);
    return child;
  }
  readonly #inTime = (): void => need(now() < this.#end && remainingMs(this.#c) > 0, "deadline_exceeded", "crypto");
  #refuse(index: number, error: JoseError): void {
    this.#results[index] = err(error);
  }
  /** Copy the list and its byte tokens before the caller's turn ends. */
  intake(input: unknown): Entry[] {
    const length = listLength(input, this.#p.max_tokens), entries: Entry[] = [];
    this.#facts.count = length;
    this.#results.length = length;
    // From here the call answers for each item, also when it is late.
    this.#inTime();
    let total = 0;
    for (let index = 0; index < length; index++) {
      const members = itemMembers(input as readonly unknown[], index), complete = members.has("token") && members.has("expected");
      const given = complete ? members.get("token") : undefined;
      total += tokenBytes(given);
      need(total <= this.#p.max_total_input, "limit");
      // A longer token is refused by its length alone.
      const token = boundedBinary(given, JOSE_MAX_COMPACT_BYTES) ? new Uint8Array(given) : given;
      if (!complete || members.size !== 2) this.#refuse(index, joseError("invalid_serialization", "input"));
      if (complete) entries.push({ index, token, expected: members.get("expected") });
    }
    return entries;
  }
  /** Count all input and all plaintext. Neither limit waits for a key. */
  async measure(entries: readonly Entry[]): Promise<Result<readonly Entry[]>> {
    const { max_total_input, max_total_plaintext } = this.#p, { permitted } = this.#p.protected;
    let input = 0, plaintext = 0;
    for (const entry of entries) {
      await this.#pace();
      this.#inTime();
      input += tokenBytes(entry.token);
      if (!this.#results[entry.index]) {
        const copied = safe(() => itemExpected(entry.expected, permitted));
        if (copied.ok) {
          input += copied.value.bytes;
          entry.members = { ...this.#p.protected, expected: copied.value.expected };
        } else this.#refuse(entry.index, joseError("invalid_policy", "input"));
      }
      need(input <= max_total_input, "limit");
      const framed = compact(entry.token, 5);
      plaintext += framed.ok ? Math.floor(framed.value[3]!.length * 3 / 4) : 0;
      need(plaintext <= max_total_plaintext, "limit");
      entry.framed = framed;
      entry.token = entry.expected = undefined;
    }
    this.#inTime();
    return ok(entries.filter(({ index }) => !this.#results[index]));
  }
  /** One fresh key for each content cipher in the batch. */
  #fallback(enc: string): Promise<UnwrappedKey | undefined> {
    const made = this.#fallbacks.get(enc) ?? prepareFallback(enc, this.#c);
    this.#fallbacks.set(enc, made);
    return made;
  }
  /** Decrypt one item with its own key, or with the fallback when custody delivered none. */
  async #settle({ index, t }: Checked, delivered?: UnwrappedKey): Promise<void> {
    try {
      const fallback = await this.#fallback(t.enc);
      // The end of the call also leaves no fallback, and it has its own reason.
      this.#inTime();
      if (!fallback) {
        this.#refuse(index, joseError("entropy_failure", "crypto"));
        return;
      }
      await this.#decrypting(async () => {
        if (this.#closed) return;
        this.#results[index] = await authenticate(t, delivered, fallback, this.#p, this.#c, this.#inTime, outcome => {
          if (!this.#closed) this.#facts.authentications.push(outcome);
        }, compactResult);
      });
    } catch (e) {
      this.#refuse(index, opened(e));
    } finally {
      await delivered?.release();
    }
  }
  /** Ask the resolver for one key. The answer counts only when it comes in time. */
  async #resolve({ t }: Checked): Promise<Result<KeyHandle>> {
    const { key_resolver } = this.#p;
    try {
      const answer = await key_resolver(keyRequest(t), this.#resolving);
      return safe(() => resolvedKey(answer, t.alg));
    } catch {
      return err(joseError("key_resolver_failed", "key"));
    }
  }
  /** Check every item and start its resolver at once. It gives the items whose handle can unwrap their key. */
  async #resolved(entries: readonly Entry[], settling: Promise<void>[]): Promise<Map<KeyHandle, Checked[]>> {
    const asked: Checked[] = [], asking: Promise<void>[] = [], handles = new Map<number, KeyHandle>();
    let open = true;
    for (const { index, framed, members } of entries) {
      await this.#pace();
      // An item that is checked too late has no other reason, also when it is malformed.
      const admitted = now() < this.#resolveBy ? safe(() => admit(framed!, this.#p, members!)) : undefined;
      this.#inTime();
      if (!admitted || now() >= this.#resolveBy) {
        this.#refuse(index, joseError("deadline_exceeded", "input"));
        continue;
      }
      if (!admitted.ok) {
        this.#results[index] = admitted;
        continue;
      }
      const item: Checked = { index, t: admitted.value };
      void this.#fallback(item.t.enc);
      if (!item.t.possible) {
        settling.push(this.#settle(item));
        continue;
      }
      asked.push(item);
      asking.push(this.#resolve(item).then(key => {
        if (!open || now() >= this.#resolveBy) return;
        if (key.ok) handles.set(index, key.value);
        else this.#results[index] = key;
      }));
    }
    await run(this.#resolving, async () => {
      await Promise.all(asking);
      return ok(true);
    });
    open = false;
    this.#inTime();
    const groups = new Map<KeyHandle, Checked[]>();
    for (const item of asked) {
      await this.#pace();
      if (this.#results[item.index]) continue;
      const handle = handles.get(item.index), fallback = await this.#fallback(item.t.enc);
      this.#inTime();
      if (!handle) this.#refuse(item.index, joseError("key_resolver_failed", "key"));
      else if (!fallback) this.#refuse(item.index, joseError("entropy_failure", "crypto"));
      else if (!fits(handle, item.t)) settling.push(this.#settle(item));
      else {
        const group = groups.get(handle) ?? [];
        group.push(item);
        groups.set(handle, group);
      }
    }
    return groups;
  }
  /** Make one custody call for the items of one handle. Each delivered item is decrypted without waiting for the others. */
  async #unwrap(handle: KeyHandle, group: readonly Checked[], unwrapping: Context): Promise<void> {
    const settling: Promise<void>[] = [], delivered = new Set<number>();
    if (remainingMs(unwrapping) > 0) {
      const fact: BatchFacts["unwraps"][number] = { items: group.length, begun: now() };
      if (!this.#closed) this.#facts.unwraps.push(fact);
      const items = Object.freeze(group.map(({ t }) => Object.freeze({ encryptedKey: t.ek, request: unwrapRequest(t) })));
      await unwrapGroup(handle, handle.algorithm, items, unwrapping, (position, key) => {
        if (this.#closed) {
          void key.release();
          return;
        }
        delivered.add(position);
        settling.push(this.#settle(group[position]!, key));
      });
      fact.ms = now() - fact.begun;
    }
    group.forEach((item, position) => {
      if (!delivered.has(position)) settling.push(this.#settle(item));
    });
    await Promise.all(settling);
  }
  async #work(entries: readonly Entry[]): Promise<Result<true>> {
    const settling: Promise<void>[] = [], groups = await this.#resolved(entries, settling);
    this.#facts.groups = groups.size;
    const unwrapping = this.#phase(this.#p.unwrap_timeout);
    for (const [handle, group] of groups) {
      await this.#pace();
      settling.push(this.#unwrap(handle, group, unwrapping));
    }
    await Promise.all(settling);
    return ok(true);
  }
  /** Settle each item until the total budget ends. What is unfinished then is late. */
  async finish(entries: readonly Entry[]): Promise<readonly ItemResult[]> {
    await run(this.#c, () => this.#work(entries));
    return this.results();
  }
  /** The result of each item at this moment. An item without one is late. */
  results(): readonly ItemResult[] {
    this.#closed = true;
    return Object.freeze(Array.from(this.#results, settled => settled ?? err(joseError("deadline_exceeded", "crypto"))));
  }
  /** Release what the call still holds. */
  close(): void {
    this.#closed = true;
    for (const made of this.#fallbacks.values()) void made.then(key => key?.release());
    for (const child of this.#phases) releaseContext(child);
  }
}
/**
 * Authenticate and decrypt up to 10,000 compact JWEs in one call, with one result for each item in order.
 *
 * Each item is exactly `{token, expected}`, where `expected` holds the protected members that this token must
 * have. The policy is that of `decrypt`, except that `protected` is exactly `{permitted}`, and it also requires
 * `max_tokens` (1 to 10,000), `max_total_input` and `max_total_plaintext` (each 1 to 67,108,864 bytes). Total
 * input is the tokens and the JSON of each `expected`. The three totals are checked before any resolver runs.
 *
 * All budgets run on one clock. The resolvers run at the same time. When the last one answers, or when
 * `resolve_timeout` ends, custody gets one call for each key handle, with `unwrap_timeout` for all of them.
 *
 * `ok(results)` holds the result that `decrypt` gives for each token, so one bad item never changes another.
 * An item of another shape is `invalid_serialization`, and a bad `expected` is `invalid_policy`. The call itself
 * fails only for a bad policy or option, a value that is not a list, a total over its limit, or a context or
 * `timeout` that ends before the items are counted. Later, each unfinished item is `deadline_exceeded`.
 *
 * The list and its byte tokens are copied when you call it. Do not change an `expected` object before the
 * promise settles.
 */
export async function decryptMany(
  items: unknown,
  inputPolicy: unknown,
  options: unknown = {},
): Promise<Result<readonly Result<JweResult>[]>> {
  const start = now();
  return publicSafe(async () => {
    const p = batchPolicy(inputPolicy), facts: BatchFacts = { count: 0, groups: 0, authentications: [], unwraps: [] };
    const result = await publicSafe<readonly ItemResult[]>(async () => {
      const c = context(options, p.timeout), batch = new Batch(p, c, start, facts);
      try {
        const entries = batch.intake(items);
        const measured = await bounded(c, () => batch.measure(entries), "decryption_failed");
        if (measured.ok) return ok(await batch.finish(measured.value));
        return measured.error.reason === "deadline_exceeded" ? ok(batch.results()) : measured;
      } finally {
        batch.close();
      }
    });
    const settled = result.ok ? result.value : [];
    for (const outcome of facts.authentications) emitContentAuthentication(outcome);
    for (const { items: count, begun, ms } of facts.unwraps) emitUnwrap(ms ?? now() - begun, count);
    emitDecryptMany({
      count: facts.count,
      groups: facts.groups,
      failed: settled.filter((r) => !r.ok).length,
      deadlineExceeded: settled.filter((r) => !r.ok && r.error.reason === "deadline_exceeded").length,
    });
    return result;
  });
}
/** Compact and JSON JWE encryption and authenticated decryption operations. */
export const JWE = Object.freeze({
  /** Encrypt content into compact JWE using explicit key-management and content algorithms. */
  encrypt,
  /** Authenticate and decrypt compact JWE under an explicit policy. */
  decrypt,
  /** Encrypt content once for one or more recipients in flattened or General JWE JSON. */
  encryptJson,
  /** Open the configured recipient of a flattened or General JWE JSON envelope. */
  decryptJson,
  /** Authenticate and decrypt a bounded list of compact JWEs, with one custody call for each key handle. */
  decryptMany,
  /** Check the private brand of the operation result. */
  isResult: isJweResult,
  /** Check the private brand of a JSON operation result. */
  isJsonResult: isJweJsonResult,
});
