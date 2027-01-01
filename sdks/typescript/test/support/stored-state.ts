import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import * as api from '../../src/index.ts';

/** Real keys, signed requests and records for the stored-response and journal tests. */
export const now = 1_760_000_000;
export const target = 'https://api.example.test/orders';
export const components = '("@method" "@target-uri" "content-digest" "idempotency-key")';
export type Fields = readonly (readonly [name: string, value: string | Uint8Array])[];
export type Choices = Readonly<Record<string, unknown>>;
/** A test that can release its keys when it ends. */
export type Cleanup = Readonly<{after: (release: () => unknown) => void}>;
export type Signer = Readonly<{handle: api.KeyHandle; key: api.PublicKey}>;
export type Verified = Readonly<{message: api.Message; verification: api.Verification}>;

export function value<T>(result: api.Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
export const context = (timeoutMs = 10_000): api.Context => value(api.withDeadline({timeoutMs}));
/** Require one error by its rule ID. */
export function refused(result: api.Result<unknown>, rule: string, name = rule): void {
  assert.equal(result.ok ? 'accepted' : api.ruleId(result.error), rule, name);
}
export const fieldsOf = (message: api.Message): Fields => message.fields.map(field => [field.name, field.value] as const);

export async function ed25519(t: Cleanup): Promise<Signer> {
  const pem = generateKeyPairSync('ed25519').privateKey.export({type: 'pkcs8', format: 'pem'}).toString();
  const handle = value(await api.Custody.local('ed25519', pem));
  t.after(() => handle.release());
  return {handle, key: value(await handle.publicKey())};
}
/** An unsigned POST with a key field and a content digest. */
export async function request(body: string | Uint8Array, fields: Fields = [['idempotency-key', '"create-1"']], digest: readonly string[] | null = ['sha-256']): Promise<api.Message> {
  return value(await api.Message.request('POST', target, fields, body, {digest}));
}
/** Sign with fresh parameters that last 60 seconds from `now`. */
export async function signed(message: api.Message, {handle}: Signer, choices: Choices = {}): Promise<api.Message> {
  return value(await api.sign(message, {label: 'sig', algorithm: 'ed25519', components, expiresIn: 60, ...choices}, handle, {clock: () => now}));
}
/** A policy that claims each nonce in a memory store. */
export function policy(key: api.PublicKey, changes: Choices = {}, replay: Choices = {}): api.Policy {
  return value(api.Policy.create({
    algorithms: ['ed25519'], components,
    keyResolver: () => api.ok({algorithm: 'ed25519', key, replayScope: {principal: 'account'}}),
    freshness: {clock: () => now, maxAge: 120, skew: 0, requireExpires: true},
    content: {kind: 'content', algorithms: ['sha-256'], section: 'headers'},
    replay: {
      namespace: new TextEncoder().encode('orders'), identifier: 'nonce', scope: 'principal',
      store: value(api.createMemoryStore({maxEntries: 16})), timeoutMs: 1000, retainUntil: now + 120, ...replay,
    },
    ...changes,
  }));
}
export async function verified(signer: Signer, key = '"create-1"', body: string | Uint8Array = 'first'): Promise<Verified> {
  const message = await signed(await request(body, [['idempotency-key', key]]), signer);
  return {message, verification: value(await api.verify(message, policy(signer.key, {replay: 'not_required'}), {label: 'sig'}))};
}
/** A record prepared at `now` with a 5-second lease and 10 seconds of retention. */
export async function record({message, verification}: Verified, changes: Choices = {}): Promise<api.IdempotencyRecord> {
  return value(await api.Idempotency.facts(message, verification,
    {namespace: 'orders', principal: 'account', now, lease: 5, retention: 10, ...changes}));
}
/** The reservation of an admitted record. */
export function reservation(result: api.Result<api.IdempotencyReserveResult>): api.IdempotencyReservation | api.IdempotencyRecord {
  const answer = value(result);
  assert.ok(answer.state === 'reserved', JSON.stringify(answer));
  return answer.reservation;
}
/** Sign a rebuilt journal request with its operation key and a content digest. */
export const attemptSigner = (signer: Signer, operationKey: string, choices: Choices = {}) => async (rebuilt: api.Message): Promise<api.Result<api.Message>> =>
  api.ok(await signed(await request(rebuilt.body.bytes ?? '', [...fieldsOf(rebuilt), ['idempotency-key', operationKey]]), signer, choices));
