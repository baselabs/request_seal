import assert from 'node:assert/strict';
import {generateKeyPairSync, randomBytes} from 'node:crypto';
import * as api from '../../src/index.ts';
import {text} from './replay-frames.ts';

/** Real keys, custody handles, signatures and the memory store for quorum tests. */
export const now = 1_760_000_000;
export const components = '("@method" "@target-uri")';
/** The identifier of a claim on the signed method and target. */
export const operation = {operation: ['"@method"', '"@target-uri"']};
export type Attributes = Readonly<Record<string, unknown>>;
/** A test that can release its keys when it ends. */
export type Cleanup = Readonly<{after: (release: () => unknown) => void}>;
export type Signer = Readonly<{handle: api.KeyHandle; key: api.PublicKey}>;
export type KeyFacts = Parameters<api.KeyResolver>[0];

export function value<T>(result: api.Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
/** Require one core error with its layer and detail. */
export function refused(result: api.Result<unknown>, reason: string, layer: string, detail: string | null = null, name = reason): void {
  const error = result.ok ? null : result.error;
  assert.ok(error?.kind === 'core', `${name}: ${JSON.stringify(result)}`);
  assert.deepEqual([error.reason, error.layer, error.detail], [reason, layer, detail], name);
}

export async function ed25519(t: Cleanup): Promise<Signer> {
  const pem = generateKeyPairSync('ed25519').privateKey.export({type: 'pkcs8', format: 'pem'}).toString();
  const handle = value(await api.Custody.local('ed25519', pem));
  t.after(() => handle.release());
  return {handle, key: value(await handle.publicKey())};
}
/** An HMAC handle. Without an identity, custody cannot tell its key from another one. */
export async function hmac(t: Cleanup, identity?: string, secret: Uint8Array = randomBytes(32)): Promise<api.KeyHandle> {
  const handle = value(await api.Custody.local('hmac-sha256', {hmac: secret, ...(identity === undefined ? {} : {identity})}));
  t.after(() => handle.release());
  return handle;
}
/** A handle that keeps the real key and replaces chosen custodian operations. */
export function custodian(handle: api.KeyHandle, change: Partial<api.Custodian>): api.KeyHandle {
  const port: api.Custodian = {
    sign: handle.sign.bind(handle), verify: handle.verify.bind(handle), publicKey: handle.publicKey.bind(handle),
    identity: handle.identity.bind(handle), unwrap: handle.unwrap.bind(handle), release: async () => api.ok(true as const),
  };
  return value(api.createKeyHandle(handle.algorithm, {...port, ...change}));
}

export type SignatureChoices = Readonly<{
  nonce?: string; keyid?: string; tag?: string; created?: number; expires?: number; covered?: string; fieldSchemas?: object;
}>;
/** Add one signature. It lasts 60 seconds from `now` unless the test chooses other times. */
export async function signed(message: api.Message, handle: api.KeyHandle, label: string, choices: SignatureChoices = {}): Promise<api.Message> {
  const {created = now, expires = now + 60, covered = components, fieldSchemas = {}} = choices;
  const named = (['nonce', 'keyid', 'tag'] as const).map(name => choices[name] === undefined ? '' : `;${name}="${choices[name]}"`);
  const signatureInput = `${covered};created=${created};expires=${expires}${named.join('')}`;
  return value(await api.sign(message, {label, algorithm: handle.algorithm, signatureInput}, handle, {fieldSchemas}));
}
/** A slot policy with a 120-second age limit, a required expiry and no claim of its own. */
export function policy(keyResolver: unknown, changes: Attributes = {}): api.Policy {
  return value(api.Policy.create({
    algorithms: ['ed25519'], components, keyResolver,
    freshness: freshness(() => now), content: 'not_required', replay: 'not_required', ...changes,
  }));
}
export const freshness = (clock: () => unknown) => ({clock, maxAge: 120, skew: 0, requireExpires: true});
/** A slot filled by one shared-secret handle. Its label, principal and role are its ID. */
export const sharedSlot = (id: string, handle: api.KeyHandle, required: boolean, changes: Attributes = {}): Attributes => ({
  id, required, label: id, principal: id, role: id,
  policy: policy(() => api.ok({algorithm: 'hmac-sha256', key: handle}), {algorithms: ['hmac-sha256']}), ...changes,
});
/** One request, its named Ed25519 signers and a recording store over the memory store. */
export async function fixture(t: Cleanup, names: readonly string[] = ['primary', 'optional', 'third', 'fourth']) {
  const signers = new Map<string, Signer>();
  for (const name of names) signers.set(name, await ed25519(t));
  const signer = (name: string): Signer => {
    const found = signers.get(name);
    assert.ok(found, name);
    return found;
  };
  const claims: api.ReplayClaim[] = [], memory = value(api.createMemoryStore({maxEntries: 16}));
  const store: api.ReplayStore = {
    identity: 'recording', sweep: memory.sweep,
    claim: (claim, context) => {claims.push(claim); return memory.claim(claim, context);},
  };
  /** Accept signatures of one named signer, or of every signer. */
  const resolve = (keyid: string | null) => (facts: KeyFacts) => {
    const found = facts.keyid !== null && (keyid === null || keyid === facts.keyid) ? signers.get(facts.keyid) : undefined;
    return api.ok(found ? {algorithm: 'ed25519' as const, key: found.key} : null);
  };
  return {
    claims, store, signer, resolve,
    message: value(await api.Message.request('GET', 'https://example.test/operation', [], '')),
    sign: (message: api.Message, keyid: string, label: string, nonce: string, choices: SignatureChoices = {}) =>
      signed(message, signer(keyid).handle, label, {nonce, keyid, ...choices}),
    slot: (id: string, keyid: string | null, required: boolean, changes: Attributes = {}, rules: Attributes = {}): Attributes =>
      ({id, required, policy: policy(resolve(keyid), rules), ...changes}),
    claim: (identifier: unknown, changes: Attributes = {}): Attributes =>
      ({identifier, scope: 'namespace', namespace: text('operation'), store, timeoutMs: 5000, retainUntil: now + 120, ...changes}),
    sweep: async (at: number) => value(await api.Replay.sweep(memory, at, value(api.withDeadline()))),
  };
}
/** Quorum attributes where every required slot must be filled and other signatures are ignored. */
export const attributes = (slots: unknown, replay: unknown, changes: Attributes = {}): Attributes =>
  ({mode: 'all', unit: 'key', slots, unexpected: 'ignore', invalid: 'ignore', replay, ...changes});
export const quorum = (slots: unknown, replay: unknown, changes: Attributes = {}): api.Quorum =>
  value(api.Quorum.create(attributes(slots, replay, changes)));
