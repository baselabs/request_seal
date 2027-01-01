import {generateKeyPairSync, sign, type KeyObject} from 'node:crypto';

/** Compact tokens built and changed without the library, so a test controls every byte. */
export const b64 = (data: string | Uint8Array): string => (typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data)).toString('base64url');
export const unb64 = (segment: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(segment, 'base64url'));
export const utf8 = (data: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(data, 'utf8'));
/** Replace one segment. */
export const segment = (token: string, index: number, replacement: string): string =>
  token.split('.').map((part, at) => at === index ? replacement : part).join('.');
/** Flip the lowest bit of the first byte. */
export function flipped(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const changed = new Uint8Array(data);
  changed[0]! ^= 1;
  return changed;
}
export type Members = Record<string, unknown>;
export const headerOf = (token: string): Members => JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString()) as Members;
/** Replace the protected header without signing or encrypting again. */
export const withHeader = (token: string, change: (header: Members) => Members | string): string => {
  const changed = change(headerOf(token));
  return segment(token, 0, b64(typeof changed === 'string' ? changed : JSON.stringify(changed)));
};
export const without = (members: Members, name: string): Members => Object.fromEntries(Object.entries(members).filter(([other]) => other !== name));

/** An Ed25519 signer outside the library. */
export type Signer = Readonly<{key: KeyObject; jwk: Readonly<{kty: string; crv: string; x: string}>}>;
export function signer(): Signer {
  const pair = generateKeyPairSync('ed25519'), {x} = pair.publicKey.export({format: 'jwk'});
  return {key: pair.privateKey, jwk: {kty: 'OKP', crv: 'Ed25519', x: String(x)}};
}
/** Sign one compact token. Text is used as the exact header, and an object becomes its JSON. */
export function signed({key}: Signer, header: string | Members, payload: string | Uint8Array): string {
  const base = `${b64(typeof header === 'string' ? header : JSON.stringify(header))}.${b64(payload)}`;
  return `${base}.${b64(sign(null, Buffer.from(base), key))}`;
}
