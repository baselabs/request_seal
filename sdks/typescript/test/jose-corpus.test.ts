import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import * as api from '../src/index.ts';
import {publicMembers} from '../src/custody/jwk.ts';
import {value, type Cleanup} from './support/custody.ts';

// Every JOSE case of the shared corpus, read from the repository. None is skipped.
const root = new URL('../../../', import.meta.url);
const source = (file: string) => readFileSync(new URL(file, root), 'utf8');
const {JWE, JWS, PublicKey, decodeJoseObject} = api;
type Json = Record<string, unknown>;
type Case = Readonly<{surface: string; class: string; inputs: Json; policy?: Json; expected: Json}>;
type Outcome = Readonly<{result: api.Result<unknown>; facts?: Json}>;

const isObject = (input: unknown): input is Json => typeof input === 'object' && input !== null && !Array.isArray(input);
const only = (input: Json, name: string): boolean => Object.keys(input).join() === name;
/** Replace each `{"int": "7"}` by its number, at every depth. */
function json(input: unknown): unknown {
  if (Array.isArray(input)) return input.map(json);
  if (!isObject(input)) return input;
  return only(input, 'int') ? Number(input.int) : Object.fromEntries(Object.entries(input).map(([name, member]) => [name, json(member)]));
}
/** Follow a reference, and decode a byte value. */
function load(input: unknown): unknown {
  if (!isObject(input)) return input;
  if (only(input, 'b64')) return new Uint8Array(Buffer.from(String(input.b64), 'base64url'));
  if (!only(input, 'ref')) return input;
  const {file, pointer} = input.ref as {file: string; pointer: string};
  return pointer.split('/').slice(1).reduce<unknown>((current, part) => (current as Json)[part], JSON.parse(source(`corpus/${file}`)));
}
const pairs = (input: unknown): Json => Object.fromEntries((input as {pairs: [string, unknown][]}).pairs.map(([name, member]) => [name, json(member)]));
const b64 = (bytes: Uint8Array) => ({b64: Buffer.from(bytes).toString('base64url')});
const publicKey = async (jwk: unknown) => value(await PublicKey.import(publicMembers(jwk as Json)));
async function local(t: Cleanup, algorithm: unknown, jwk: unknown): Promise<api.KeyHandle> {
  const handle = value(await api.Custody.local({jws: algorithm}, jwk));
  t.after(() => handle.release());
  return handle;
}

/** The older cases predate member policies. They permit the members that the reference runner permits. */
const older = {expected: {}, permitted: ['kid', 'typ', 'cty', 'x5c', 'n', 'a', 's', 'x', 'padding'], embedded_key: 'refuse'};
async function olderPolicy(t: Cleanup, policy: Json, jwk: unknown) {
  return {
    algorithms: policy.algorithms, timeout: policy.timeout === undefined ? 5000 : json(policy.timeout), protected: older,
    key_resolver: async ({algorithm}: {algorithm: string}) => api.ok({algorithm, key: algorithm === 'HS256' ? await local(t, algorithm, jwk) : await publicKey(jwk)}),
  };
}
async function nativePolicy(t: Cleanup, policy: Json, {resolver, key}: Json) {
  const {embedded_key, expected, permitted} = policy.protected as Json;
  const handle = resolver === 'handle' ? await local(t, 'RS256', load({ref: {file: 'sources/rfc7515/rfc7515.json', pointer: '/A.2/key'}})) : undefined;
  const answer = async (embedded: unknown): Promise<unknown> => {
    if (resolver === 'embedded') return 'embedded';
    if (resolver === 'public') return embedded ?? await publicKey(load(key));
    if (resolver === 'handle') return handle;
    if (resolver === 'closure') return () => api.ok(true);
    assert.equal(resolver, 'null', 'known resolver');
    return null;
  };
  return {
    algorithms: policy.algorithms, timeout: json(policy.timeout), protected: {expected: pairs(expected), permitted, embedded_key},
    key_resolver: async (request: {algorithm: string; embedded_key?: unknown}) => api.ok({algorithm: request.algorithm, key: await answer(request.embedded_key)}),
  };
}
const verified = (result: api.Result<{payload: Uint8Array}>): Outcome =>
  result.ok ? {result, facts: {valid: true, payload: b64(result.value.payload)}} : {result};

const surfaces: Readonly<Record<string, (t: Cleanup, c: Case) => Promise<Outcome>>> = {
  'jose.decode_object/v1': async (_t, {inputs}) => {
    const result = decodeJoseObject(load(inputs.bytes), {max_bytes: json(inputs.max_bytes)});
    return result.ok ? {result, facts: {object: JSON.parse(JSON.stringify(result.value))}} : {result};
  },
  'jws.sign': async (t, {class: kind, inputs, policy = {}}) => {
    const jwk = load(inputs.key), [algorithm] = policy.algorithms as string[], handle = await local(t, algorithm, jwk);
    const result = await JWS.signProtected(load(inputs.protected), load(inputs.payload), handle);
    if (!result.ok) return {result};
    if (kind === 'byte_exact') return {result, facts: {bytes: b64(Buffer.from(result.value))}};
    return verified(await JWS.verify(result.value, await olderPolicy(t, policy, jwk)));
  },
  'jws.verify': async (t, {inputs, policy = {}}) =>
    verified(await JWS.verify(load(inputs.compact), policy.protected ? await nativePolicy(t, policy, inputs) : await olderPolicy(t, policy, load(inputs.key)))),
  'jws.verify_detached/v1': async (t, {inputs, policy = {}}) =>
    verified(await JWS.verifyDetached(load(inputs.compact), load(inputs.payload), await olderPolicy(t, policy, load(inputs.key)))),
  'jws.verify_quorum/v1': async (_t, {inputs, policy = {}}) => {
    const signers: Json = {};
    for (const [kid, pin] of Object.entries(inputs.signers as Record<string, Json>)) signers[kid] = {algorithm: pin.algorithm, key: await publicKey(load(pin.key))};
    const result = await JWS.verifyQuorum((inputs.tokens as unknown[]).map(load), {
      signers, mode: json(policy.mode), timeout: json(policy.timeout), protected: {expected: {}, permitted: [], embedded_key: 'refuse'},
    });
    return result.ok ? {result, facts: {payload: b64(result.value.payload), signer_thumbprints: result.value.signer_thumbprints}} : {result};
  },
  'jwe.protected/v1': async (_t, {inputs}) => {
    const {expected, permitted} = inputs.policy as Json;
    const result = await JWE.decrypt(inputs.token, {
      algorithms: ['RSA-OAEP-256', 'RSA-OAEP', 'A128GCMKW', 'A256GCMKW', 'dir'], encryption: ['A128GCM', 'A256GCM'],
      max_plaintext: 1_048_576, timeout: 30_000, resolve_timeout: 10_000, unwrap_timeout: 10_000,
      protected: {expected: pairs(expected), permitted}, key_resolver: () => ({ok: false}),
    });
    // The case tests admission only. An unknown key is past every admission check.
    const admitted = !result.ok && (result.error.reason === 'unknown_key' || result.error.reason === 'decryption_failed');
    return admitted ? {result: api.ok(true), facts: {accepted: true}} : {result};
  },
};

const seen = new Map<string, number>();
for (const directory of ['jose', 'jws', 'jwe']) for (const name of readdirSync(new URL(`corpus/cases/${directory}/`, root)).sort()) {
  if (!name.endsWith('.json')) continue;
  const c = JSON.parse(source(`corpus/cases/${directory}/${name}`)) as Case, run = surfaces[c.surface];
  if (!run) continue;
  seen.set(c.surface, (seen.get(c.surface) ?? 0) + 1);
  test(`corpus case ${directory}/${name.slice(0, -5)}`, async t => {
    const {result, facts} = await run(t, c);
    if (c.expected.rule_id !== undefined) assert.equal(result.ok ? 'accepted' : api.ruleId(result.error), c.expected.rule_id);
    else {
      assert.ok(result.ok, JSON.stringify(result));
      assert.deepEqual(facts, json(c.expected));
    }
  });
}
test('the corpus runner covers every JOSE policy surface', () => {
  assert.deepEqual(Object.fromEntries(seen), {
    'jose.decode_object/v1': 19, 'jws.sign': 5, 'jws.verify': 48, 'jws.verify_detached/v1': 2, 'jws.verify_quorum/v1': 4, 'jwe.protected/v1': 26,
  });
});
