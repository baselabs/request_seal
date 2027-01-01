import { snapshotData } from "../brand.ts";
import { TIMEOUT_MAX_MS } from "../constants.ts";
import { decodeBase64, encodeBase64, encodeBase64Url } from "../bytes.ts";
import { isContext, releaseContext, remainingMs, run, withDeadline, type Context } from "../context.ts";
import { random } from "../crypto/subtle.ts";
import { denyOption, DenySet, screened } from "../deny_set.ts";
import { digest } from "../digest.ts";
import { coreError, custodyError, discoveryKeyOutcome, type CoreDetail } from "../errors/types.ts";
import { checkFreshness, readClock } from "../freshness.ts";
import { isKeyHandle, type KeyHandle } from "../key_handle.ts";
import { KeyIdentity } from "../key_identity.ts";
import { isMessage, Message, type Message as HttpMessage } from "../message/index.ts";
import { Policy } from "../policy.ts";
import { Profile, type ProfileStamp } from "../profile.ts";
import { isPublicKey, recordKey, type PublicKey } from "../public_key.ts";
import { claimRetention } from "../replay/claim.ts";
import { identifierBytes, libraryKey, type KeyScope } from "../replay/commitment.ts";
import { validPurpose } from "../replay/frame.ts";
import { callbackKey, completeReplay } from "../replay/verification.ts";
import { signedLines } from "../replay/key.ts";
import { err, ok, type Result } from "../result.ts";
import { sign } from "../sign.ts";
import { ensure, envelope, fail, signatureSchema } from "../signature-fields.ts";
import { parseField, type InnerList, type Item, type Schema } from "../structured-fields/index.ts";
import { completed, type Verification } from "../verification.ts";
import { verifyLabel } from "../verify.ts";
import { markAtomKind, markBoundedAuthority, type BoundedAuthorityPrincipal } from "./verification.ts";
import { canonicalOrigin, type BoundedAuthorityReplayFacts, type AuthorityResponsePolicy, type AuthorityPolicy, type ServicePolicy } from "./policy.ts";

export const windowSeconds = 300;
const maxWireTime = 9_999_999_999;
export const token = /^[A-Za-z0-9._~-]{1,128}$/;
export const serviceKeyId = /^[A-Za-z0-9._~:-]{1,128}$/;
export const authorityKeyId = /^[A-Za-z0-9._:@/-]{1,128}$/;
export const uuid = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
export const timeWire = "(0|[1-9][0-9]{0,9})";
const dictionary: Schema = { ...signatureSchema, type: "dictionary" };
export const signatureDictionary: Schema = { ...dictionary, itemTypes: ["bytes"], parameterTypes: [], innerLists: false };
const testKeys = new Set(DenySet.publishedTestKeys());

/** Signing options common to requests and their responses. */
export type AuthorityResponseSignOptions = Readonly<{
  /** Return the creation time in Unix seconds. The default is the system clock. */
  clock?: () => number;
  lifetime?: number;
  context?: Context;
}>;
/** Signing options for a request with a caller-supplied or generated nonce. */
export type AuthorityRequestSignOptions = AuthorityResponseSignOptions & Readonly<{ nonce?: string }>;
/** The operation context for one complete profile verification. */
export type BoundedAuthorityVerifyOptions = Readonly<{ context?: Context }>;

type ProfileStampKind = BoundedAuthorityPrincipal["kind"][1];
type ProfilePolicy = AuthorityResponsePolicy | ServicePolicy | AuthorityPolicy;
type Parsed = Readonly<{ input: InnerList; signature: Item }>;
type Signing = Readonly<{ clock: () => unknown; lifetime: number; nonce: unknown; context?: Context }>;
type Resolved = Readonly<{
  key: PublicKey;
  principal: string;
  issuedFor: string | null;
  credentialId?: string;
}>;

export function value<T>(result: Result<T>): T {
  if (!result.ok) throw result.error;
  return result.value;
}

export async function protect<T>(fn: () => Promise<T>): Promise<Result<T>> {
  try { return ok(await fn()); } catch (error) { return err(envelope(error)); }
}

export function own<K extends string>(input: unknown, keys: readonly K[], required: readonly K[] = []) {
  const result = snapshotData(input, keys);
  ensure(result.ok && required.every(key => Object.hasOwn(result.value, key)), "invalid_options", "input");
  return result.value;
}

export function signingSpec<K extends string>(input: unknown, keys: readonly K[]) {
  const spec = own(input, [...keys, "issuedFor", "deny"], keys);
  const issuedFor = Object.hasOwn(spec, "issuedFor") ? spec.issuedFor : null;
  const deny = denyOption(spec);
  ensure(validPurpose(issuedFor) && deny !== undefined, "invalid_options", "input");
  return { spec, issuedFor, deny };
}

export function requestSpec(origin: unknown, keyid: unknown, idempotencyKey: unknown):
  asserts origin is string {
  ensure(canonicalOrigin(origin) && typeof keyid === "string" &&
    (idempotencyKey === null || typeof idempotencyKey === "string"), "invalid_options", "input");
}

export function signingOptions(input: unknown, request: boolean): Signing {
  const keys = ["clock", "lifetime", "context"] as const;
  const options = own(input, request ? [...keys, "nonce"] : keys);
  const clock = Object.hasOwn(options, "clock") ? options.clock : () => Math.floor(Date.now() / 1000);
  const lifetime = Object.hasOwn(options, "lifetime") ? options.lifetime : 60;
  const context = optionContext(options);
  ensure(typeof clock === "function" && typeof lifetime === "number" &&
    Number.isInteger(lifetime) && lifetime >= 1 && lifetime <= windowSeconds, "invalid_options", "input");
  return {
    clock: clock as () => unknown,
    lifetime,
    nonce: request ? (Object.hasOwn(options, "nonce") ? options.nonce : encodeBase64Url(random(new Uint8Array(18)))) : null,
    ...(context ? { context } : {}),
  };
}

export function optionContext(options: Readonly<{ context?: unknown }>): Context | undefined {
  if (!Object.hasOwn(options, "context")) return undefined;
  const context = options.context;
  ensure(isContext(context), "invalid_options", "input");
  return context;
}

export async function inContext<T>(supplied: Context | undefined, fn: (context: Context) => Promise<T>): Promise<T> {
  const context = supplied ?? value(withDeadline());
  try {
    if (remainingMs(context) <= 0) throw custodyError("deadline_exceeded");
    return await fn(context);
  } finally {
    if (!supplied) releaseContext(context);
  }
}

export function signTimes({ clock, lifetime }: Signing): readonly [number, number] {
  let created: unknown;
  try { created = clock(); } catch { fail("invalid_clock", "freshness"); }
  ensure(typeof created === "number" && Number.isInteger(created) && created >= 0 &&
    created + lifetime <= maxWireTime, "invalid_clock", "freshness");
  return [created, created + lifetime];
}

export function match(value: unknown, grammar: RegExp): value is string {
  if (typeof value !== "string") return false;
  const found = grammar.exec(value);
  return found !== null && found[0] === value;
}

export function requestNonce(nonce: unknown): string {
  ensure(match(nonce, token), "invalid_nonce", "profile");
  return nonce;
}

export function signingKeyId(keyid: unknown, grammar: RegExp): string {
  ensure(match(keyid, grammar), "invalid_keyid", "profile");
  return keyid;
}

export function atOrigin(message: HttpMessage, origin: string): void {
  ensure(message.scheme === "https" && message.targetForm === "origin" &&
    message.rawTarget?.startsWith("/") && `https://${message.authority}` === origin,
    "target_mismatch", "profile");
}

export function headerError(name: string): never {
  return fail("invalid_header", "profile", name.replaceAll("-", "_") as CoreDetail);
}

function text(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 4096)
    parts.push(String.fromCharCode(...bytes.subarray(offset, offset + 4096)));
  return parts.join("");
}

export function occurrences(message: HttpMessage, name: string): readonly string[] {
  return message.fields.filter(field => field.name.toLowerCase() === name).map(field => text(field.value));
}

export function one(message: HttpMessage, name: string, max = 4096): string {
  const found = occurrences(message, name);
  if (found.length !== 1 || !found[0] || found[0].length > max) return headerError(name);
  return found[0];
}

export function optional(message: HttpMessage, name: string, max: number): string | null {
  const found = occurrences(message, name);
  if (found.length === 0) return null;
  if (found.length !== 1 || !found[0] || found[0].length > max) return headerError(name);
  return found[0];
}

export function absent(message: HttpMessage, names: readonly string[]): void {
  for (const name of names) if (occurrences(message, name).length !== 0) headerError(name);
}

export function noTrailers(message: HttpMessage, names: readonly string[]): void {
  const trailers = message.trailers;
  if (!Array.isArray(trailers)) return;
  for (const name of names)
    if (trailers.some(field => field.name.toLowerCase() === name)) headerError(name);
}

export function append(message: HttpMessage, name: string, content: string): HttpMessage {
  const changed = Message.create({ ...message, fields: [...message.fields, { name, value: content, section: "headers" }] });
  ensure(changed.ok, "invalid_message", "input");
  return changed.value;
}

export function unsigned(message: HttpMessage, label: string): void {
  const members: string[] = [];
  let present = false;
  for (const name of ["signature-input", "signature"]) {
    if (occurrences(message, name).length === 0) continue;
    present = true;
    const schema = name === "signature" ? { ...dictionary, itemTypes: ["bytes"] as const, innerLists: false } : dictionary;
    const parsed = parseField(message, name, schema);
    if (!parsed.ok || parsed.value.kind !== "dictionary") headerError(name);
    members.push(...parsed.value.value.map(([name]) => name));
  }
  if (!present) return;
  ensure(!members.includes(label), "label_in_use", "fields");
  fail("unexpected_label", "profile");
}

export function canonicalSignature(signature: Item | undefined, wire: string, label: string): signature is Item {
  return signature?.kind === "item" && signature.value.kind === "bytes" &&
    signature.value.value.length === 64 && signature.parameters.length === 0 &&
    wire === `${label}=:${encodeBase64(signature.value.value)}:`;
}

export function signatureAt(message: HttpMessage, label: string, wire: string): Parsed {
  const [entries, signatures] = value(Profile.dictionaries(message, 1));
  const selected = entries[0];
  ensure(entries.length === 1 && selected?.[0] === label, "unexpected_label", "profile");
  const input = selected[1];
  ensure(Profile.validSignatureInput(input), "invalid_signature_params", "profile");
  const signature = signatures[label];
  if (!canonicalSignature(signature, wire, label)) headerError("signature");
  return { input, signature };
}

export function rawParameters(raw: string, label: string, components: string, grammar: RegExp): readonly string[] {
  const prefix = `${label}=${components};`;
  ensure(raw.startsWith(prefix), "invalid_signature_params", "profile");
  const suffix = raw.slice(prefix.length);
  const found = grammar.exec(suffix);
  ensure(found && found[0] === suffix, "invalid_signature_params", "profile");
  return found.slice(1);
}

export function digestHeader(message: HttpMessage): string {
  const field = one(message, "content-digest");
  const encoded = /^sha-256=:([A-Za-z0-9+/]{43}=):$/.exec(field)?.[1];
  if (!encoded) return headerError("content-digest");
  const decoded = decodeBase64(encoded);
  if (!decoded.ok || decoded.value.length !== 32 ||
      field !== `sha-256=:${encodeBase64(decoded.value)}:`) return headerError("content-digest");
  return field;
}

export async function bodyDigest(message: HttpMessage, context: Context): Promise<string> {
  ensure(message.body.state === "retained", "body_unavailable", "input");
  const hashed = await run(context, () => digest(message.body.bytes, ["sha-256"]));
  if (!hashed.ok) {
    if (hashed.error.kind === "digest" && hashed.error.reason === "limit") fail("limit", "input");
    throw hashed.error;
  }
  return text(hashed.value);
}

export function version(value: string): void {
  const date = /^(\d{4})-(\d{2})-(\d{2})(?:\.[1-9]\d*)?$/.exec(value);
  if (!date || date[0] !== value || value.length > 65_536) return headerError("bounded-authority-version");
  const year = Number(date[1]), month = Number(date[2]), day = Number(date[3]);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (month < 1 || month > 12 || day < 1 || day > days[month - 1]!) headerError("bounded-authority-version");
}

export function checkWindow(policy: AuthorityResponsePolicy, wireCreated: string, wireExpires: string) {
  const created = Number(wireCreated), expires = Number(wireExpires);
  ensure(expires > created && expires - created <= windowSeconds, "window_exceeded", "profile");
  const interval = value(readClock(policy.freshness.clock));
  return value(checkFreshness({ created, expires, maxAge: windowSeconds, skew: policy.freshness.skew }, interval, true));
}

async function resolve(policy: ProfilePolicy, keyid: string, context: Context): Promise<Resolved> {
  const result = await run(context, async c => ok(await policy.keyResolver(Object.freeze({ keyid }), c)));
  if (!result.ok) {
    if (result.error.kind === "custody" && result.error.reason === "deadline_exceeded") throw result.error;
    fail("key_resolver_failed", "key");
  }
  const reply = snapshotData(result.value, ["ok", "value", "error"]);
  ensure(reply.ok && Object.keys(reply.value).length === 2, "key_resolver_failed", "key");
  if (reply.value.ok === false) fail(discoveryKeyOutcome(reply.value.error) ?? "key_resolver_failed", "key");
  ensure(reply.value.ok === true && Object.hasOwn(reply.value, "value"), "key_resolver_failed", "key");
  if (reply.value.value === null) fail("unknown_key", "key");
  const record = snapshotData(reply.value.value, ["key", "principal", "issuedFor", "credentialId"]);
  ensure(record.ok, "key_resolver_failed", "key");
  const { key, principal, credentialId } = record.value;
  const purpose = Object.hasOwn(record.value, "issuedFor") ? record.value.issuedFor : null;
  ensure(isPublicKey(key) && typeof principal === "string" && identifierBytes(principal) &&
    validPurpose(purpose) && (!Object.hasOwn(record.value, "issuedFor") || purpose !== null) &&
    (!Object.hasOwn(record.value, "credentialId") || typeof credentialId === "string" && identifierBytes(credentialId)),
    "key_resolver_failed", "key");
  const material = recordKey(key);
  ensure(material.kty === "OKP" && material.crv === "Ed25519", "key_resolver_failed", "key");
  ensure(purpose === ("origin" in policy ? policy.requireIssuedFor ?? null : null), "key_issued_for_mismatch", "key");
  const trusted = value(await run(context, async () => {
    const denial = await screened("origin" in policy ? policy.deny ?? null : null, key);
    if (denial) return err(coreError(denial, "key"));
    if (policy.testKeys === "allow") return ok(true);
    const thumbprint = await key.thumbprint();
    return ok(thumbprint.ok && !testKeys.has(thumbprint.value));
  }));
  ensure(trusted, "test_key_rejected", "profile");
  return { key, principal, issuedFor: purpose, ...(typeof credentialId === "string" ? { credentialId } : {}) };
}

export async function signWire(
  message: HttpMessage, label: string, signatureInput: string, signer: KeyHandle,
  purpose: string | null, deny: DenySet | null, context: Context, schemas: Readonly<Record<string, Schema>> = {},
): Promise<HttpMessage> {
  const signed = value(await sign(message, {
    label, signatureInput, algorithm: "ed25519", issuedFor: purpose, deny,
  }, signer, { context, signingTimeout: TIMEOUT_MAX_MS, fieldSchemas: schemas }));
  const [, signatures] = value(Profile.dictionaries(signed, 1));
  ensure(canonicalSignature(signatures[label], one(signed, "signature"), label), "signer_failed", "crypto");
  return signed;
}

type RequestFacts = Pick<BoundedAuthorityReplayFacts, "profile" | "identifier">;
export async function verifyWire(
  message: HttpMessage, label: string, signature: Parsed, components: string, keyid: string,
  fresh: ReturnType<typeof checkWindow>, policy: ProfilePolicy, stamp: ProfileStamp,
  principalKind: ProfileStampKind, context: Context, request?: RequestFacts,
  schemas: Readonly<Record<string, Schema>> = {},
): Promise<Verification> {
  const resolved = await resolve(policy, keyid, context);
  const generic = value(Policy.create({
    algorithms: ["ed25519"], components,
    keyResolver: () => ok({ algorithm: "ed25519", key: resolved.key, issuedFor: resolved.issuedFor }),
    requireIssuedFor: resolved.issuedFor,
    freshness: { clock: () => fresh.now, maxAge: windowSeconds, skew: fresh.skew, requireExpires: true },
    content: { kind: "content", algorithms: ["sha-256"], section: "headers" },
    replay: "not_required", extraComponents: "reject", maxSignatures: 1, fieldSchemas: schemas,
  }));
  const verified = value(await verifyLabel(message, generic, { label, context }, signature, stamp));
  let replay = verified.replay;
  if (request && "replay" in policy && policy.replay !== "not_required") {
    ensure(fresh.created !== null && fresh.expires !== null, "invalid_clock", "freshness");
    const { created, expires } = fresh;
    const settings = policy.replay;
    const facts: BoundedAuthorityReplayFacts = Object.freeze({
      ...request, keyid, principal: resolved.principal, created, expires,
      ...(resolved.credentialId === undefined ? {} : { credentialId: resolved.credentialId, issuedFor: resolved.issuedFor }),
    });
    if ("commitment" in settings) {
      const retention = value(claimRetention("signature", [fresh], windowSeconds));
      replay = await completeReplay(callbackKey(settings, facts), retention, settings, context, [policy.freshness.clock], [fresh]);
    } else {
      const scope = replayScope(settings.scope, resolved);
      const operation = settings.identifier === "nonce" ? undefined
        : signedLines(message, signature.input, settings.identifier.operation, {});
      if (operation === null) fail("missing_replay_identifier", "replay");
      const use = operation === undefined ? { nonce: facts.identifier } : { operation };
      const retention = value(claimRetention(settings.retainUntil ?? "policy", [fresh], windowSeconds));
      markAtomKind(stamp);
      replay = await completeReplay(libraryKey(settings, stamp, scope, use),
        retention, settings, context, [policy.freshness.clock], [fresh]);
    }
  }
  const principal: BoundedAuthorityPrincipal = Object.freeze({
    kind: Object.freeze(["baselabs", principalKind] as const), value: resolved.principal,
  });
  return markBoundedAuthority(value(completed({ ...verified, replay, principal })));
}

function replayScope(scope: "key" | "principal" | "credential", resolved: Resolved): KeyScope {
  if (scope === "principal") return { kind: scope, value: identifierBytes(resolved.principal) };
  if (scope === "key") {
    const identity = KeyIdentity.fromPublic(resolved.key);
    ensure(identity.ok, "ambiguous_replay_scope", "replay");
    return { kind: scope, identity: identity.value };
  }
  ensure(resolved.credentialId !== undefined, "ambiguous_replay_scope", "replay");
  return { kind: scope, purpose: resolved.issuedFor, value: identifierBytes(resolved.credentialId) };
}

export function requestMessage(message: unknown, retained: boolean): HttpMessage {
  ensure(isMessage(message) && message.kind === "request" &&
    (!retained || message.body.state === "retained"), "invalid_message", "input");
  return message;
}

export function signerHandle(signer: unknown): KeyHandle {
  ensure(isKeyHandle(signer), "invalid_options", "input");
  return signer;
}
