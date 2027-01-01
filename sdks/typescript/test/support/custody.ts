import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import * as api from '../../src/index.ts';

/** Real keys, custodians and approvals for the key-custody tests. */
export const now = 1_700_000_000;
export const gateInput = '("@method" "@path");created=1700000000;expires=1700000030;nonce="one";tag="release";keyid="local"';
export const http = {issuedFor: 'release', operation: 'http'} as const;
/** A test that can release its keys when it ends. */
export type Cleanup = Readonly<{after: (release: () => unknown) => void}>;

export function value<T>(result: api.Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
export const context = (timeoutMs = 10_000): api.Context => value(api.withDeadline({timeoutMs}));
/** Require one error by its rule ID. */
export function refused(result: api.Result<unknown>, rule: string, name = rule): void {
  assert.equal(result.ok ? 'accepted' : api.ruleId(result.error), rule, name);
}
export const text = (input: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(input, 'latin1'));
export const sha256 = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(createHash('sha256').update(bytes).digest());
export const message = async (url = 'https://example.test/items'): Promise<api.Message> => value(await api.Message.request('GET', url, [], ''));
export const baseOf = (request: api.Message, signatureInput: string): Uint8Array<ArrayBuffer> => new Uint8Array(value(api.buildSignatureBase(request, signatureInput)));

/** Import one new Ed25519 key as often as a test needs it. */
export function ed25519(t: Cleanup): (options?: object, algorithm?: unknown) => Promise<api.KeyHandle> {
  const pem = generateKeyPairSync('ed25519').privateKey.export({type: 'pkcs8', format: 'pem'}).toString();
  return async (options = {}, algorithm = 'ed25519') => {
    const handle = value(await api.Custody.local(algorithm, pem, options));
    t.after(() => handle.release());
    return handle;
  };
}
export async function generated(t: Cleanup, algorithm: unknown, options: object = {}): Promise<api.KeyHandle> {
  const handle = value(await api.Custody.generate(algorithm, options));
  t.after(() => handle.release());
  return handle;
}

export type Queries = 'binding' | 'signingAssignment' | 'both' | 'none';
/**
 * A caller's custodian over a real key that can change. It passes every request on, so the key
 * that is current at the moment of use enforces its own purpose. `calls` records each operation.
 */
export function custodian(current: () => api.KeyHandle, queries: Queries, calls: string[] = [], change: Partial<api.Custodian> = {}): api.Custodian {
  const binding = async (c: api.Context): Promise<api.Result<api.CustodyBinding>> => {
    calls.push('binding');
    const held = current(), key = await held.publicKey(c);
    return key.ok ? api.ok({algorithm: held.algorithm, issuedFor: held.issuedFor, publicKey: key.value}) : key;
  };
  const signingAssignment = async (): Promise<api.Result<api.SigningAssignment>> => {
    calls.push('signingAssignment');
    return api.ok({algorithm: current().algorithm, issuedFor: current().issuedFor});
  };
  return {
    sign: (algorithm, data, c, request) => {calls.push('sign'); return current().sign(algorithm, data, c, request);},
    verify: (algorithm, signature, data, c, request) => {calls.push('verify'); return current().verify(algorithm, signature, data, c, request);},
    publicKey: c => {calls.push('publicKey'); return current().publicKey(c);},
    identity: c => current().identity(c),
    wrap: (algorithm, contentKey, c) => current().wrap(algorithm, contentKey, c),
    unwrap: (algorithm, wrapped, c, options) => current().unwrap(algorithm, wrapped, c, options),
    release: async () => api.ok(true as const),
    ...(queries === 'binding' || queries === 'both' ? {binding} : {}),
    ...(queries === 'signingAssignment' || queries === 'both' ? {signingAssignment} : {}),
    ...change,
  };
}

export type Approval = Readonly<{
  request: api.Message; base: Uint8Array<ArrayBuffer>; store: api.ReplayStore; admission: api.GateAdmission; config: api.GateConfig;
}>;
/** One approved request, and a configuration that spends its decision in a memory store. */
export async function approval(maxEntries = 10): Promise<Approval> {
  const request = await message(), store = value(api.createMemoryStore({maxEntries}));
  const admission: api.GateAdmission = {
    decision: 'decision-1', commitment: value(await api.Gate.commitment(request, '("@method" "@path")')), nonce: 'one', notAfter: now + 30,
  };
  const config: api.GateConfig = {
    port: () => ({ok: true, value: admission}), once: {store, namespace: text('release-keys')},
    requiredComponents: ['"@method"', '"@path"'], maxLifetime: 30, clock: () => now, skew: 0, tag: 'release', keyid: 'local',
  };
  return {request, base: baseOf(request, gateInput), store, admission, config};
}
/** How many spent decisions the store still holds at this time. Counting removes them. */
export const spent = async (store: api.ReplayStore, at = now + 31): Promise<number> => value(await api.Replay.sweep(store, at, context()));
