import {createHash, createPublicKey, generateKeyPairSync, sign, type KeyObject} from 'node:crypto';
import * as api from '../../src/index.ts';
import {message, now, text, value, type Cleanup} from './custody.ts';

/** Real keys, signed key directories and crawler requests for the Web Bot Auth key tests. */
export type Keys = Readonly<{secret: KeyObject; jwk: object; key: api.PublicKey; kid: string}>;
export const agent = 'https://crawler.example';

export async function keys(secret: KeyObject = generateKeyPairSync('ed25519').privateKey): Promise<Keys> {
  const jwk = createPublicKey(secret).export({format: 'jwk'}), key = value(await api.PublicKey.import(jwk));
  return {secret, jwk, key, kid: value(await key.thumbprint())};
}
/** The body and response fields of a directory that serves `served` and that each of `signers` signed. */
export function response(authority: string, served: readonly Keys[], signers: readonly Keys[], created = now) {
  const body = text(JSON.stringify({keys: served.map(({jwk}) => jwk)})), digest = `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
  const inputs: string[] = [], signatures: string[] = [];
  for (const [i, {secret, kid}] of signers.entries()) {
    const parameters = `("@authority";req "content-digest");created=${created};expires=${created + 120 + i};keyid="${kid}";tag="http-message-signatures-directory"`;
    const base = `"@authority";req: ${authority}\n"content-digest": ${digest}\n"@signature-params": ${parameters}`;
    inputs.push(`s${i}=${parameters}`);
    signatures.push(`s${i}=:${sign(null, Buffer.from(base), secret).toString('base64')}:`);
  }
  const fields: readonly (readonly [string, string])[] = [
    ['content-type', 'application/http-message-signatures-directory+json'], ['cache-control', 'max-age=600'], ['content-digest', digest],
    ...(signers.length > 0 ? [['signature-input', inputs.join(', ')], ['signature', signatures.join(', ')]] as const : []),
  ];
  return {body, fields};
}
/** The same directory as a snapshot that arrived at `fetchedAt`. */
export async function directory(served: readonly Keys[], signers: readonly Keys[], fetchedAt = now): Promise<api.Result<api.KeySet>> {
  const {body, fields} = response('crawler.example', served, signers);
  return api.Discovery.resolver.fromSnapshot({type: 'directory', location: agent, requireSignedDirectory: signers.length > 0}, body, fetchedAt, fields);
}
/** One crawler request that names the directory and is signed by `by`. */
export async function crawl(t: Cleanup, by: Keys, nonce: string | null = null): Promise<api.Message> {
  const handle = value(await api.Custody.local('ed25519', by.secret.export({format: 'jwk'})));
  t.after(() => handle.release());
  return value(await api.WebBotAuth.sign(await message(), {
    label: 'agent', agent: {location: agent, type: 'directory'}, key: by.key, algorithm: 'ed25519', created: now, expires: now + 60, nonce,
  }, handle));
}
/** The attributes of a policy that trusts what `agents` answers and rejects published test keys. */
export const rules = (agents: unknown, changes: object = {}): object => ({
  algorithms: ['ed25519'], agents, cache: null, freshness: {clock: () => now, maxAge: null, skew: 0}, content: 'not_required', replay: 'not_required', ...changes,
});
export const trusting = (agents: unknown, changes: object = {}): api.WebBotAuthPolicy => value(api.WebBotAuth.Policy.create(rules(agents, changes)));
