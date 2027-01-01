import type { DenySet } from "../deny_set.ts";
import type { KeyHandle } from "../key_handle.ts";
import type { Message } from "../message/index.ts";
import type { Result } from "../result.ts";
import { ensure, fail } from "../signature-fields.ts";
import {
  authorityLabel, authorityRead, isAuthorityPolicy, isServicePolicy, serviceLabel, serviceRead,
  type AuthorityPolicy, type ServicePolicy,
} from "./policy.ts";
import {
  absent, append, atOrigin, authorityKeyId, bodyDigest, checkWindow, digestHeader, headerError,
  inContext, match, noTrailers, occurrences, one, optional, optionContext, own, protect, rawParameters,
  requestMessage, requestNonce, requestSpec, serviceKeyId, signatureAt, signerHandle, signingKeyId,
  signingOptions, signingSpec, signTimes, signWire, timeWire, token, unsigned, uuid, verifyWire, version,
  type AuthorityRequestSignOptions, type BoundedAuthorityVerifyOptions,
} from "./wire.ts";
import type { Verification } from "../verification.ts";

/** Management request origin, credential, and mutation idempotency key. */
export type ServiceRequestSpec = Readonly<{
  origin: string;
  keyid: string;
  idempotencyKey: string | null;
  issuedFor?: string | null;
  deny?: DenySet | null;
}>;
/** Decision request fields. A grant and proof travel as an opaque pair. */
export type AuthorityRequestSpec = ServiceRequestSpec & Readonly<{
  version: string;
  installation: string;
  grant: Readonly<{ grant: string; proof: string }> | null;
}>;

const serviceMutation = '("@method" "@target-uri" "content-digest" "idempotency-key")';
const authorityMutation = '"@method" "@target-uri" "content-type" "content-digest" "bounded-authority-version" "bounded-authority-installation" "idempotency-key"';
const serviceFields = ["content-digest", "idempotency-key", "signature-input", "signature"];
const authorityFields = ["bounded-authority-version", "bounded-authority-installation", "idempotency-key",
  "ba-grant", "ba-proof", "content-digest", "signature-input", "signature"];
const commonSpec = ["origin", "keyid", "idempotencyKey"] as const;
const authoritySpec = [...commonSpec, "version", "installation", "grant"] as const;
const installationGrammar = new RegExp(`^${uuid}\\.[1-9][0-9]{0,17}$`);
const idempotencyGrammar = /^[\x21-\x7e](?:[\x20-\x7e]{0,253}[\x21-\x7e])?$/;
const grants = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const serviceParameters = parameters(serviceLabel, serviceKeyId);
const authorityParameters = parameters(authorityLabel, authorityKeyId);
type Kind = "read" | "mutation";

function parameters(tag: string, keyId: RegExp): RegExp {
  return new RegExp(`^created=${timeWire};expires=${timeWire};nonce="([A-Za-z0-9._~-]{1,128})";keyid="(${keyId.source.slice(1, -1)})";alg="ed25519";tag="${tag}"$`);
}

function wire(kind: string, created: number, expires: number, nonce: string, keyid: string, tag: string): string {
  return `${kind};created=${created};expires=${expires};nonce="${nonce}";keyid="${keyid}";alg="ed25519";tag="${tag}"`;
}

function requestKind(message: Message, origin: string, allowPatch: boolean): Kind {
  const method = message.method;
  ensure(method === "GET" || method === "POST" || allowPatch && method === "PATCH", "method_not_permitted", "profile");
  atOrigin(message, origin);
  return method === "GET" ? "read" : "mutation";
}

function authorityComponents(kind: Kind, grant: boolean): string {
  if (kind === "read") return authorityRead;
  return `(${authorityMutation}${grant ? ' "ba-grant" "ba-proof"' : ""})`;
}

function readIdempotency(message: Message, kind: Kind): string | null {
  const values = occurrences(message, "idempotency-key");
  if (kind === "read") {
    ensure(values.length === 0, "unexpected_idempotency_key", "profile");
    return null;
  }
  ensure(values.length !== 0, "idempotency_key_required", "profile");
  if (values.length !== 1) return headerError("idempotency-key");
  return values[0]!;
}

function checkIdempotency(kind: Kind, key: unknown, grammar: RegExp): string | null {
  if (kind === "read") {
    ensure(key === null, "unexpected_idempotency_key", "profile");
    return null;
  }
  ensure(key !== null, "idempotency_key_required", "profile");
  ensure(match(key, grammar), "invalid_idempotency_key", "profile");
  return key;
}

function emptyBody(message: Message): void {
  ensure(message.body.state === "retained" && message.body.bytes?.length === 0, "body_not_empty", "profile");
}

function authorityContent(message: Message, kind: Kind): void {
  if (kind === "read") emptyBody(message);
  else one(message, "content-type");
}

function installation(value: string): string {
  if (!match(value, installationGrammar)) headerError("bounded-authority-installation");
  return value;
}

function checkGrant(kind: Kind, grant: string | null, proof: string | null): boolean {
  if (grant === null && proof === null) return false;
  ensure(kind !== "read", "unexpected_grant", "profile");
  ensure(grant !== null && proof !== null, "incomplete_grant", "profile");
  if (grant.length > 65_536 || !match(grant, grants)) headerError("ba-grant");
  if (proof.length > 65_536 || !match(proof, grants)) headerError("ba-proof");
  return true;
}

function readGrant(message: Message, kind: Kind): boolean {
  if (kind === "read") {
    ensure(occurrences(message, "ba-grant").length === 0 && occurrences(message, "ba-proof").length === 0,
      "unexpected_grant", "profile");
    return false;
  }
  return checkGrant(kind, optional(message, "ba-grant", 65_536), optional(message, "ba-proof", 65_536));
}

/** Sign a management request with its canonical digest and the caller's Ed25519 handle. */
export function signServiceRequest(
  message: Message, input: ServiceRequestSpec, signer: KeyHandle, options?: AuthorityRequestSignOptions,
): Promise<Result<Message>>;
/** The same call for values that are not typed yet. Every argument is checked at run time. */
export function signServiceRequest(message: unknown, input: unknown, signer: unknown, options?: unknown): Promise<Result<Message>>;
export function signServiceRequest(message: unknown, input: unknown, signer: unknown, options: unknown = {}): Promise<Result<Message>> {
  return protect(async () => {
    const handle = signerHandle(signer);
    const { spec, issuedFor, deny } = signingSpec(input, commonSpec);
    const { origin, keyid: candidate, idempotencyKey } = spec;
    requestSpec(origin, candidate, idempotencyKey);
    const times = signingOptions(options, true);
    return inContext(times.context, async context => {
      const nonce = requestNonce(times.nonce);
      const keyid = signingKeyId(candidate, serviceKeyId);
      const request = requestMessage(message, false);
      const kind = requestKind(request, origin, false);
      noTrailers(request, serviceFields);
      unsigned(request, serviceLabel);
      const key = checkIdempotency(kind, idempotencyKey, token);
      if (kind === "read") emptyBody(request);
      absent(request, ["idempotency-key"]);
      const [created, expires] = signTimes(times);
      let signed = request;
      if (occurrences(request, "content-digest").length === 0)
        signed = append(request, "content-digest", await bodyDigest(request, context));
      else
        ensure(digestHeader(request) === await bodyDigest(request, context), "digest_mismatch", "content");
      if (key !== null) signed = append(signed, "idempotency-key", key);
      const params = wire(kind === "read" ? serviceRead : serviceMutation, created, expires, nonce, keyid, serviceLabel);
      return signWire(signed, serviceLabel, params, handle, issuedFor, deny, context);
    });
  });
}

/** Verify a management request's signature, content, principal, and replay policy. */
export function verifyServiceRequest(message: Message, policy: ServicePolicy, options?: BoundedAuthorityVerifyOptions): Promise<Result<Verification>>;
/** The same call for values that are not typed yet. Every argument is checked at run time. */
export function verifyServiceRequest(message: unknown, policy: unknown, options?: unknown): Promise<Result<Verification>>;
export function verifyServiceRequest(message: unknown, policy: unknown, options: unknown = {}): Promise<Result<Verification>> {
  return protect(async () => {
    ensure(isServicePolicy(policy), "invalid_policy", "input");
    const context = optionContext(own(options, ["context"]));
    return inContext(context, c => {
      const request = requestMessage(message, false);
      const kind = requestKind(request, policy.origin, false);
      noTrailers(request, serviceFields);
      digestHeader(request);
      const raw = one(request, "signature-input");
      const signature = one(request, "signature");
      checkIdempotency(kind, readIdempotency(request, kind), token);
      if (kind === "read") emptyBody(request);
      const parsed = signatureAt(request, serviceLabel, signature);
      const components = kind === "read" ? serviceRead : serviceMutation;
      const [created, expires, identifier, keyid] = rawParameters(raw, serviceLabel, components, serviceParameters);
      const profile = Object.freeze({ name: Object.freeze(["baselabs", "service"] as const), kind });
      return verifyWire(request, serviceLabel, parsed, components, keyid!,
      checkWindow(policy, created!, expires!), policy, profile, "service_principal", c, { profile, identifier: identifier! });
    });
  });
}

/** Sign a decision request with its installation, version, and optional grant pair. */
export function signAuthorityRequest(
  message: Message, input: AuthorityRequestSpec, signer: KeyHandle, options?: AuthorityRequestSignOptions,
): Promise<Result<Message>>;
/** The same call for values that are not typed yet. Every argument is checked at run time. */
export function signAuthorityRequest(message: unknown, input: unknown, signer: unknown, options?: unknown): Promise<Result<Message>>;
export function signAuthorityRequest(message: unknown, input: unknown, signer: unknown, options: unknown = {}): Promise<Result<Message>> {
  return protect(async () => {
    const handle = signerHandle(signer);
    const { spec, issuedFor, deny } = signingSpec(input, authoritySpec);
    const { origin, keyid: candidate, idempotencyKey, version: revision, installation: installed } = spec;
    requestSpec(origin, candidate, idempotencyKey);
    ensure(typeof revision === "string" && typeof installed === "string", "invalid_options", "input");
    let grant: string | null = null, proof: string | null = null;
    if (spec.grant !== null) {
      const pair = own(spec.grant, ["grant", "proof"], ["grant", "proof"]);
      ensure(typeof pair.grant === "string" && typeof pair.proof === "string", "invalid_options", "input");
      grant = pair.grant;
      proof = pair.proof;
    }
    const times = signingOptions(options, true);
    return inContext(times.context, async context => {
      const nonce = requestNonce(times.nonce);
      const keyid = signingKeyId(candidate, authorityKeyId);
      const request = requestMessage(message, true);
      const kind = requestKind(request, origin, true);
      unsigned(request, authorityLabel);
      absent(request, authorityFields);
      noTrailers(request, kind === "read" ? authorityFields : ["content-type", ...authorityFields]);
      version(revision);
      installation(installed);
      const key = checkIdempotency(kind, idempotencyKey, idempotencyGrammar);
      authorityContent(request, kind);
      const components = authorityComponents(kind, checkGrant(kind, grant, proof));
      const [created, expires] = signTimes(times);
      let signed = append(request, "bounded-authority-version", revision);
      signed = append(signed, "bounded-authority-installation", installed);
      if (key !== null) signed = append(signed, "idempotency-key", key);
      if (grant !== null && proof !== null) {
        signed = append(signed, "ba-grant", grant);
        signed = append(signed, "ba-proof", proof);
      }
      signed = append(signed, "content-digest", await bodyDigest(signed, context));
      return signWire(signed, authorityLabel, wire(components, created, expires, nonce, keyid, authorityLabel),
        handle, issuedFor, deny, context);
    });
  });
}

/** Verify a decision request's content, covered profile fields, principal, and replay policy. */
export function verifyAuthorityRequest(message: Message, policy: AuthorityPolicy, options?: BoundedAuthorityVerifyOptions): Promise<Result<Verification>>;
/** The same call for values that are not typed yet. Every argument is checked at run time. */
export function verifyAuthorityRequest(message: unknown, policy: unknown, options?: unknown): Promise<Result<Verification>>;
export function verifyAuthorityRequest(message: unknown, policy: unknown, options: unknown = {}): Promise<Result<Verification>> {
  return protect(async () => {
    ensure(isAuthorityPolicy(policy), "invalid_policy", "input");
    const context = optionContext(own(options, ["context"]));
    return inContext(context, c => {
      const request = requestMessage(message, true);
      const kind = requestKind(request, policy.origin, true);
      noTrailers(request, kind === "read" ? authorityFields : ["content-type", ...authorityFields]);
      version(one(request, "bounded-authority-version", 65_536));
      const installed = installation(one(request, "bounded-authority-installation", 55));
      checkIdempotency(kind, readIdempotency(request, kind), idempotencyGrammar);
      const grant = readGrant(request, kind);
      authorityContent(request, kind);
      digestHeader(request);
      const raw = one(request, "signature-input");
      const parsed = signatureAt(request, authorityLabel, one(request, "signature"));
      const components = authorityComponents(kind, grant);
      const [created, expires, identifier, keyid] = rawParameters(raw, authorityLabel, components, authorityParameters);
      const profile = Object.freeze({ name: Object.freeze(["baselabs", "authority"] as const), kind, grant, installation: installed });
      return verifyWire(request, authorityLabel, parsed, components, keyid!,
      checkWindow(policy, created!, expires!), policy, profile, "authority_principal", c, { profile, identifier: identifier! });
    });
  });
}
