import {Buffer} from 'node:buffer';

// Hand-built replay keys: the layout from docs/reference/replay.md without any library helper.
export const text = (value: string): Uint8Array => new TextEncoder().encode(value);
export function join(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let at = 0;
  for (const part of parts) {bytes.set(part, at); at += part.length;}
  return bytes;
}
export function lp(value: Uint8Array | string): Uint8Array {
  const bytes = typeof value === 'string' ? text(value) : value;
  return join(Uint8Array.of(bytes.length >>> 24, bytes.length >>> 16 & 255, bytes.length >>> 8 & 255, bytes.length & 255), bytes);
}
export const sha256 = async (bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
type Part = Uint8Array | string;
export const digestKey = (profile: Part, scope: Part, identity: Part): Promise<Uint8Array> =>
  sha256(join(text('request-seal replay v1'), lp(profile), lp(scope), lp(identity)));
export const framedKey = (namespace: Part, profile: Part, scope: Part, identity: Part): Uint8Array =>
  join(text('request-seal replay framed v1'), lp(namespace), lp(profile), lp(scope), lp(identity));

export const principal = (id: Part): Uint8Array => join(text('principal'), lp(id));
/** The scope of a quorum claim: every configured principal, in the byte order that the caller writes here. */
export const principals = (...ids: readonly Part[]): Uint8Array => join(text('principals'), ...ids.map(lp));
export const credential = (id: Part, purpose: string | null = null): Uint8Array =>
  join(text('credential'), lp(purpose === null ? Uint8Array.of(0) : join(Uint8Array.of(1), text(purpose))), lp(id));
export const symmetric = (id: Part): Uint8Array => join(text('key'), lp('symmetric'), lp(id));
/** The key scope of a shared secret identified by its tag under a policy salt. */
export const salted = (salt: Uint8Array, tag: Uint8Array): Uint8Array => join(text('key'), lp('symmetric'), lp(salt), lp(tag));
export const thumbprintScope = (thumbprint: string): Uint8Array => join(text('key'), lp('public'), lp(thumbprint));
export const spkiScope = (der: Uint8Array): Uint8Array => join(text('key'), lp('public'), lp(der));
export const nonce = (value: Part): Uint8Array => join(text('nonce'), lp(value));
type Lines = readonly (readonly [string, string])[];
export const operationDigest = (lines: Lines): Uint8Array => join(text('operation'), ...lines.map(([id, value]) => lp(id + ': ' + value)));
export const operationFramed = (lines: Lines): Uint8Array => join(text('operation'), ...lines.flatMap(([id, value]) => [lp(id), lp(value)]));

/** SubjectPublicKeyInfo bytes of a public PEM file. */
export const spkiDer = (pem: string): Uint8Array => new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64'));
const base64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
/** RFC 7638 thumbprint computed from the trailing point bytes of an Ed25519 or P-256 SPKI. */
export async function thumbprint(der: Uint8Array, kind: 'Ed25519' | 'P-256'): Promise<string> {
  const members = kind === 'Ed25519'
    ? {crv: kind, kty: 'OKP', x: base64url(der.subarray(-32))}
    : {crv: kind, kty: 'EC', x: base64url(der.subarray(-64, -32)), y: base64url(der.subarray(-32))};
  return base64url(await sha256(join(text(JSON.stringify(members)))));
}
