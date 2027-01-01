import type { Context } from "../context.ts";
import type { DenySet } from "../deny_set.ts";
import type { KeyHandle } from "../key_handle.ts";
import { isMessage, type Message } from "../message/index.ts";
import { Profile } from "../profile.ts";
import type { Result } from "../result.ts";
import { ensure } from "../signature-fields.ts";
import type { Verification } from "../verification.ts";
import { authorityLabel, isAuthorityResponsePolicy, responseLabel, type AuthorityResponsePolicy } from "./policy.ts";
import {
  absent, append, authorityKeyId, bodyDigest, canonicalSignature, checkWindow, digestHeader, headerError,
  inContext, match, noTrailers, occurrences, one, optional, optionContext, own, protect, rawParameters,
  signatureAt, signatureDictionary, signerHandle, signingKeyId, signingOptions, signingSpec, signTimes,
  signWire, timeWire, unsigned, uuid, verifyWire, version,
  type AuthorityResponseSignOptions, type BoundedAuthorityVerifyOptions,
} from "./wire.ts";

/** Operation and build facts covered by the authority response signature. */
export type AuthorityResponseProvenance = Readonly<{
  operation: string;
  tenant: string;
  consumerIdentity: string;
  consumerCredential: string;
  build: string;
  contract: string;
}>;
/** Metadata added by the signer of a request-bound decision response. */
export type AuthorityResponseSpec = Readonly<{
  keyid: string;
  version: string;
  requestId: string;
  provenance: AuthorityResponseProvenance;
  location: string | null;
  retryAfter: number | null;
  issuedFor?: string | null;
  deny?: DenySet | null;
}>;

const owned = ["bounded-authority-version", "request-id", "bounded-authority-provenance", "location",
  "retry-after", "content-digest", "signature-input", "signature"];
const base = '"@status" "content-type" "content-digest" "bounded-authority-version" "request-id" "bounded-authority-provenance"';
const related = '"@method";req "@target-uri";req "content-digest";req "signature";req;key="ba-authority"';
const schemas = Object.freeze({ signature: signatureDictionary });
const params = new RegExp(`^created=${timeWire};expires=${timeWire};keyid="(${authorityKeyId.source.slice(1, -1)})";alg="ed25519";tag="${responseLabel}"$`);
const specs = ["keyid", "version", "requestId", "provenance", "location", "retryAfter"] as const;
const uuidGrammar = new RegExp(`^${uuid}$`);
const provenance = [
  ["operation", "operation", /^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*$/, 128],
  ["tenant", "tenant", uuidGrammar, 36],
  ["consumerIdentity", "consumer_identity", uuidGrammar, 36],
  ["consumerCredential", "consumer_credential", uuidGrammar, 36],
  ["build", "build", /^[0-9a-f]{40}$/, 40],
  ["contract", "contract", /^current-v[0-9]+\.[0-9]+\.[0-9]+$/, 64],
] as const;
const provenanceError = () => headerError("bounded-authority-provenance");

function components(location: string | null, retryAfter: string | null): string {
  return `(${base}${location === null ? "" : ' "location"'}${retryAfter === null ? "" : ' "retry-after"'} ${related})`;
}
function responseMessage(message: unknown): Message {
  ensure(isMessage(message) && message.kind === "response" && message.body.state === "retained", "invalid_message", "input");
  ensure(message.body.bytes?.length, "body_required", "profile");
  noTrailers(message, ["content-type", ...owned]);
  one(message, "content-type", 65_536);
  return message;
}

async function relatedRequest(request: Message | null, context: Context): Promise<void> {
  ensure(request?.kind === "request" && request.body.state === "retained", "invalid_related_request", "profile");
  const signatures = occurrences(request, "signature");
  ensure(signatures.length === 1 && occurrences(request, "signature-input").length === 1,
    "invalid_related_request", "profile");
  const pair = Profile.dictionaries(request, 1);
  ensure(pair.ok && pair.value[0].length === 1 && pair.value[0][0]?.[0] === authorityLabel &&
    canonicalSignature(pair.value[1][authorityLabel], signatures[0]!, authorityLabel),
    "invalid_related_request", "profile");
  noTrailers(request, ["content-digest", "signature", "signature-input"]);
  ensure(digestHeader(request) === await bodyDigest(request, context), "digest_mismatch", "content");
}
function requestId(value: string): void {
  if (!match(value, /^req_[a-z2-7]{26}$/)) headerError("request-id");
}
function location(value: string | null): void {
  if (value !== null && (value.length > 2048 || !match(value, /^\/api\/operations\/[A-Za-z0-9._~-]+$/)))
    headerError("location");
}
function retryAfter(value: string | null): void {
  if (value !== null && !match(value, /^(?:0|[1-9][0-9]{0,9})$/)) headerError("retry-after");
}

function encodeProvenance(input: unknown): string {
  const fields = provenance.map(([key]) => key);
  const record = ownProvenance(input, fields);
  return provenance.map(([key, name, grammar, max]) => {
    const value = record[key];
    if (!match(value, grammar) || value.length > max) return provenanceError();
    return `${name}="${value}"`;
  }).join(", ");
}
function ownProvenance<K extends string>(input: unknown, keys: readonly K[]) {
  try { return own(input, keys, keys); } catch { return provenanceError(); }
}
function decodeProvenance(wire: string): AuthorityResponseProvenance {
  const members = wire.split(", ");
  if (members.length !== provenance.length) return provenanceError();
  const out = Object.create(null) as Record<keyof AuthorityResponseProvenance, string>;
  for (const [index, [key, name, grammar, max]] of provenance.entries()) {
    const member = members[index]!;
    const prefix = `${name}="`;
    if (!member.startsWith(prefix) || !member.endsWith('"')) return provenanceError();
    const value = member.slice(prefix.length, -1);
    if (value.length > max || !match(value, grammar)) return provenanceError();
    out[key] = value;
  }
  return Object.freeze(out);
}

/** Sign a decision response linked to the signed Authority request it answers. */
export function signAuthorityResponse(
  message: Message, input: AuthorityResponseSpec, signer: KeyHandle, options?: AuthorityResponseSignOptions,
): Promise<Result<Message>>;
/** The same call for values that are not typed yet. Every argument is checked at run time. */
export function signAuthorityResponse(message: unknown, input: unknown, signer: unknown, options?: unknown): Promise<Result<Message>>;
export function signAuthorityResponse(message: unknown, input: unknown, signer: unknown, options: unknown = {}): Promise<Result<Message>> {
  return protect(async () => {
    const handle = signerHandle(signer);
    const { spec, issuedFor, deny } = signingSpec(input, specs);
    const { version: revision, requestId: id, location: at, retryAfter: delay } = spec;
    ensure(typeof spec.keyid === "string" && typeof revision === "string" && typeof id === "string" &&
      spec.provenance !== null && typeof spec.provenance === "object" && !Array.isArray(spec.provenance) &&
      (at === null || typeof at === "string") &&
      (delay === null || typeof delay === "number" && Number.isInteger(delay) && delay >= 0), "invalid_options", "input");
    const times = signingOptions(options, false);
    return inContext(times.context, async context => {
      const keyid = signingKeyId(spec.keyid, authorityKeyId);
      const response = responseMessage(message);
      unsigned(response, responseLabel);
      absent(response, owned);
      version(revision);
      requestId(id);
      const provenanceWire = encodeProvenance(spec.provenance);
      location(at);
      const after = delay === null ? null : String(delay);
      retryAfter(after);
      await relatedRequest(response.relatedRequest, context);
      const [created, expires] = signTimes(times);
      let signed = append(response, "bounded-authority-version", revision);
      signed = append(signed, "request-id", id);
      signed = append(signed, "bounded-authority-provenance", provenanceWire);
      if (at !== null) signed = append(signed, "location", at);
      if (after !== null) signed = append(signed, "retry-after", after);
      signed = append(signed, "content-digest", await bodyDigest(signed, context));
      const wire = `${components(at, after)};created=${created};expires=${expires};keyid="${keyid}";alg="ed25519";tag="${responseLabel}"`;
      return signWire(signed, responseLabel, wire, handle, issuedFor, deny, context, schemas);
    });
  });
}

/** Verify a decision response against the exact signed Authority request it answers. */
export function verifyAuthorityResponse(message: Message, policy: AuthorityResponsePolicy, options?: BoundedAuthorityVerifyOptions): Promise<Result<Verification>>;
/** The same call for values that are not typed yet. Every argument is checked at run time. */
export function verifyAuthorityResponse(message: unknown, policy: unknown, options?: unknown): Promise<Result<Verification>>;
export function verifyAuthorityResponse(message: unknown, policy: unknown, options: unknown = {}): Promise<Result<Verification>> {
  return protect(async () => {
    ensure(isAuthorityResponsePolicy(policy), "invalid_policy", "input");
    const context = optionContext(own(options, ["context"]));
    return inContext(context, async c => {
      const response = responseMessage(message);
      await relatedRequest(response.relatedRequest, c);
      version(one(response, "bounded-authority-version", 65_536));
      requestId(one(response, "request-id"));
      const facts = decodeProvenance(one(response, "bounded-authority-provenance", 512));
      const at = optional(response, "location", 2048);
      const after = optional(response, "retry-after", 10);
      location(at);
      retryAfter(after);
      digestHeader(response);
      const raw = one(response, "signature-input");
      const signature = signatureAt(response, responseLabel, one(response, "signature"));
      const covered = components(at, after);
      const [created, expires, keyid] = rawParameters(raw, responseLabel, covered, params);
      const profile = Object.freeze({
        name: Object.freeze(["baselabs", "authority_response"] as const), ...facts, status: response.status!,
      });
      return verifyWire(response, responseLabel, signature, covered, keyid!, checkWindow(policy, created!, expires!),
        policy, profile, "authority_response_principal", c, undefined, schemas);
    });
  });
}
