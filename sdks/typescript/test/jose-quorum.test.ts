import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {inspect} from 'node:util';
import fc from 'fast-check';
import * as api from '../src/index.ts';
import {publicMembers} from '../src/custody/jwk.ts';
import {context, refused, value} from './support/custody.ts';
import {b64, flipped, segment, signed, signer, unb64, without, type Members, type Signer} from './support/jose-tokens.ts';

const root = new URL('../../../', import.meta.url);
const source = (file: string) => readFileSync(new URL(file, root), 'utf8');
const {JWS, PublicKey} = api;
const members = {expected: {}, permitted: [], embedded_key: 'refuse'};
const bad = 'jose/input.invalid_policy', unmet = 'jose/crypto.quorum_not_met';
const imported = async (jwk: unknown) => value(await PublicKey.import(jwk));
const pin = async (key: Signer) => ({algorithm: 'EdDSA', key: await imported(key.jwk)});

/** The RFC 7520 Section 4.1 signature, and an Ed25519 key that signs the same payload under two names. */
async function signers() {
  const vector = JSON.parse(source('corpus/sources/rfc7520/4_1.rsa_v15_signature.json')) as {
    input: {payload: string; key: Members}; signing: {protected: {kid: string}}; output: {compact: string};
  };
  const ed = signer(), payload = new TextEncoder().encode(vector.input.payload), rsaKey = await imported(publicMembers(vector.input.key)), current = await pin(ed);
  const pins: Record<string, unknown> = {
    [vector.signing.protected.kid]: {algorithm: 'RS256', key: rsaKey}, current,
    alias: {algorithm: 'EdDSA', key: await imported({...ed.jwk, alg: 'EdDSA', use: 'sig', key_ops: ['verify']})},
  };
  const policy = {signers: pins, mode: 'all', timeout: 5000, protected: members};
  const named = (kid: string) => signed(ed, {alg: 'EdDSA', kid}, payload);
  return {
    policy, payload, ed, current, rsa: vector.output.compact, first: named('current'), second: named('alias'),
    thumbprints: {rsa: value(await rsaKey.thumbprint()), ed: value(await current.key.thumbprint())},
    quorum: (tokens: unknown, changes: object = {}) => JWS.verifyQuorum(tokens, {...policy, ...changes}),
  };
}

test('all, any and thresholds count distinct verified keys', async () => {
  const {quorum, rsa, first, second, payload, thumbprints} = await signers(), both = [thumbprints.rsa, thumbprints.ed].sort();
  const result = value(await quorum([rsa, first]));
  assert.ok(api.isJwsQuorumResult(result) && Object.isFrozen(result) && Object.isFrozen(result.signer_thumbprints));
  assert.equal(api.isJwsResult(result as unknown), false);
  assert.deepEqual([result.payload, result.signer_thumbprints, result.crypto, result.principal, result.authorization], [payload, both, 'valid', 'unattributed', 'not_evaluated']);
  result.payload.fill(0);
  assert.deepEqual(result.payload, payload);
  assert.deepEqual(JSON.parse(JSON.stringify(result)), {crypto: 'valid', principal: 'unattributed', authorization: 'not_evaluated'});
  for (const hidden of both) assert.ok(!inspect(result, {depth: 9, showHidden: true}).includes(hidden));
  for (const [tokens, mode] of [[[second, rsa, first], 'all'], [[first, rsa], {threshold: 2}], [[new Uint8Array(Buffer.from(first)), rsa], 'all']] as const)
    assert.deepEqual(value(await quorum(tokens, {mode})).signer_thumbprints, both);
  for (const mode of ['any', {threshold: 1}]) assert.deepEqual(value(await quorum([first, second, first], {mode})).signer_thumbprints, [thumbprints.ed]);
});

test('one key under two names and a repeated token count once', async () => {
  const {quorum, rsa, first, second} = await signers();
  for (const mode of ['all', {threshold: 2}]) for (const tokens of [[first, second, first], [first], [first, first]]) {
    const result = await quorum(tokens, {mode});
    refused(result, unmet);
    assert.deepEqual(Object.keys(result).sort(), ['error', 'ok'], 'a failure carries no payload and no thumbprint');
  }
  refused(await quorum([rsa, first], {mode: {threshold: 3}}), bad, 'three names hold two keys');
});

test('every presented token must verify over the same bytes, in every mode', async () => {
  const {quorum, rsa, first, payload, ed} = await signers(), other = signer(), by = (key: Signer, header: Members, data: Uint8Array = payload) => signed(key, {alg: 'EdDSA', ...header}, data);
  for (const [presented, rule] of [
    [by(other, {kid: 'unknown'}), 'key.unknown_key'], [by(ed, {}), 'key.unknown_key'], [by(ed, {kid: 7}), 'key.unknown_key'],
    [by(ed, {kid: 'current'}, new Uint8Array([...payload, 0])), 'input.payload_mismatch'], [by(other, {kid: 'current'}), 'crypto.invalid_signature'],
    [segment(first, 2, b64(flipped(unb64(first.split('.')[2]!)))), 'crypto.invalid_signature'], [by(ed, {alg: 'RS256', kid: 'current'}), 'key.algorithm_mismatch'],
    [segment(first, 1, ''), 'input.detached_payload'], [by(ed, {kid: 'current', jwk: ed.jwk}), 'input.unsupported_header'], [by(ed, {kid: 'current', typ: 'x'}), 'input.unexpected_member'],
    [by(ed, {alg: 'none', kid: 'current'}), 'input.algorithm_not_permitted'],
  ] as const) for (const tokens of [[rsa, first, presented], [presented, first, rsa]]) refused(await quorum(tokens, {mode: 'any'}), `jose/${rule}`, rule);
});

test('member and deny rules apply to every token', async () => {
  const {quorum, rsa, first, second, payload, ed, thumbprints} = await signers(), typed = signed(ed, {alg: 'EdDSA', kid: 'current', typ: 'JOSE'}, payload);
  const expected = {mode: 'any', protected: {...members, expected: {typ: 'JOSE'}}};
  value(await quorum([typed], expected));
  refused(await quorum([typed, first], expected), 'jose/input.protected_mismatch');
  const deny = value(api.DenySet.create([thumbprints.ed]));
  refused(await quorum([rsa, second], {mode: 'any', deny}), 'jose/key.key_denied');
  value(await quorum([rsa], {mode: 'any', deny}));
});

test('the token list and the policy are judged in two stages', async () => {
  const {quorum, policy, rsa, first, current} = await signers(), half = 'a'.repeat(524_289), serialization = 'jose/input.invalid_serialization', limit = 'jose/input.limit';
  const sparse: unknown[] = [first, rsa];
  delete sparse[1];
  for (const tokens of [[], null, 'token', {length: 1}, [first, null], [first, 7], sparse]) refused(await quorum(tokens), serialization);
  for (const tokens of [Array.from({length: 33}, () => first), [half, half], ['a'.repeat(1_048_577)]]) refused(await quorum(tokens), limit);
  // The first stage precedes the token bounds.
  const pins = (count: number) => Object.fromEntries(Array.from({length: count}, (_, i) => [`k${i}`, current])), named = (count: number) => Array.from({length: count}, (_, i) => `x${i}`);
  for (const changes of [
    {resolver: () => ({ok: false})}, {context: context()}, {timeout: 0}, {timeout: 300_001}, {signers: {}}, {signers: pins(33)}, {signers: []}, {signers: new Map([['current', current]])}, {signers: null},
    {deny: []}, {protected: null}, {protected: {...members, embedded_key: 'require'}}, {protected: {...members, permitted: ['kid']}}, {protected: {...members, permitted: ['alg']}},
    {protected: {...members, expected: {kid: 'current'}}}, {protected: {...members, expected: {alg: 'EdDSA'}}}, {protected: {...members, permitted: named(2049)}},
  ]) refused(await quorum([], changes), bad, Object.keys(changes).join());
  for (const name of Object.keys(policy)) refused(await JWS.verifyQuorum([], without(policy, name)), bad, name);
  // The pins and the mode follow them.
  const pinning = (kid: string, change: object = {}) => ({signers: {...policy.signers, [kid]: {...current, ...change}}});
  for (const changes of [
    {mode: 'most'}, {mode: null}, {mode: {threshold: 0}}, {mode: {threshold: 1.5}}, {mode: {threshold: '1'}}, {mode: {threshold: 1, extra: 1}}, {mode: {}}, {mode: 1},
    pinning(''), pinning('\ud800'), pinning('x'.repeat(16_385)), pinning('mac', {algorithm: 'HS256'}), pinning('wrong', {algorithm: 'RS256'}), pinning('wrong', {algorithm: 'ES256'}),
    pinning('callback', {key: () => api.ok(true)}), pinning('jwk', {key: {}}), pinning('extra', {extra: 1}), {signers: {current: null}},
  ]) {
    refused(await quorum([], changes), serialization);
    refused(await quorum([first], changes), bad, Object.keys(changes).join());
  }
  value(await quorum([first], {...pinning('x'.repeat(16_384)), mode: 'any'}));
});

test('names of object built-ins are ordinary signer names', async () => {
  const {quorum, ed, payload, current} = await signers(), pins: unknown = Object.fromEntries([['__proto__', current], ['constructor', current]]);
  for (const kid of ['__proto__', 'constructor']) value(await quorum([signed(ed, {alg: 'EdDSA', kid}, payload)], {signers: pins}));
  for (const kid of ['__proto__', 'constructor', 'toString']) refused(await quorum([signed(ed, {alg: 'EdDSA', kid}, payload)], {mode: 'any'}), 'jose/key.unknown_key', kid);
});

test('a quorum permits 2,048 member names', async () => {
  const {quorum, ed, payload} = await signers(), compact = signed(ed, {alg: 'EdDSA', kid: 'current', x2048: true}, payload);
  value(await quorum([compact], {mode: 'any', protected: {...members, permitted: Array.from({length: 2048}, (_, i) => `x${i + 1}`)}}));
  refused(await quorum([compact], {mode: 'any'}), 'jose/input.unexpected_member');
});

test('32 pinned keys and 32 tokens can fill exactly one mebibyte', async () => {
  const payload = new Uint8Array(24_478).fill(112), pins: Record<string, unknown> = {}, tokens: string[] = [];
  let over = '';
  for (let i = 1; i <= 32; i++) {
    const key = signer(), kid = `pin-${String(i).padStart(2, '0')}`, header = `{"alg":"EdDSA","kid":"${kid}"} `;
    pins[kid] = await pin(key);
    tokens.push(signed(key, header, payload));
    if (i === 1) over = signed(key, `${header} `, payload);
  }
  const policy = {signers: pins, mode: 'all', timeout: 30_000, protected: members}, size = (list: readonly string[]) => list.reduce((total, entry) => total + entry.length, 0);
  assert.equal(size(tokens), 1_048_576);
  assert.equal(value(await JWS.verifyQuorum(tokens, policy)).signer_thumbprints.length, 32);
  const larger = [over, ...tokens.slice(1)];
  assert.equal(size(larger), 1_048_577);
  refused(await JWS.verifyQuorum(larger, policy), 'jose/input.limit');
});

test('one deadline and the caller context cover the whole quorum', async () => {
  const {policy, rsa, first} = await signers(), controller = new AbortController();
  const pending = JWS.verifyQuorum([rsa, first], policy, {context: value(api.withDeadline({signal: controller.signal}))});
  controller.abort();
  refused(await pending, 'jose/crypto.deadline_exceeded');
  const late = JWS.verifyQuorum([rsa, first], {...policy, timeout: 20}), until = performance.now() + 60;
  while (performance.now() < until);
  refused(await late, 'jose/crypto.deadline_exceeded');
});

test('the caller can change its tokens and policy after the call starts', async () => {
  const {policy, rsa, first} = await signers(), tokens = [rsa, first], owned: Members = {...policy};
  const pending = JWS.verifyQuorum(tokens, owned);
  tokens.length = 0;
  for (const name of Object.keys(policy.signers)) delete policy.signers[name];
  Object.assign(owned, {mode: {threshold: 9}, timeout: 0});
  assert.equal(value(await pending).signer_thumbprints.length, 2);
});

test('a quorum does not depend on names or on the token order', async () => {
  const keys = [signer(), signer(), signer()], pinned = await Promise.all(keys.map(pin));
  const expected = (await Promise.all(pinned.map(async ({key}) => value(await key.thumbprint())))).sort();
  await fc.assert(fc.asyncProperty(
    fc.uint8Array({minLength: 1, maxLength: 64}), fc.array(fc.integer({min: 2, max: 4}), {minLength: 3, maxLength: 3}), fc.array(fc.integer(), {minLength: 12, maxLength: 12}),
    fc.integer({min: 0, max: 2}), fc.nat(), async (payload, counts, ranks, missing, change) => {
      const entries = counts.flatMap((count, id) => Array.from({length: count}, (_, alias) => ({id, kid: `key-${id}-${alias}`})))
        .map((entry, index) => ({...entry, rank: ranks[index]!})).sort((a, b) => a.rank - b.rank);
      const policy = {signers: Object.fromEntries(entries.map(({id, kid}) => [kid, pinned[id]])), mode: {threshold: 3}, timeout: 5000, protected: members};
      const by = ({id, kid}: {id: number; kid: string}, data: Uint8Array) => signed(keys[id]!, {alg: 'EdDSA', kid}, data), tokens = entries.map(entry => by(entry, payload));
      for (const list of [tokens, [...tokens].reverse()]) {
        const result = value(await JWS.verifyQuorum(list, policy));
        assert.deepEqual([[...result.payload], result.signer_thumbprints], [[...payload], expected]);
      }
      refused(await JWS.verifyQuorum(tokens.filter((_, index) => entries[index]!.id !== missing), policy), unmet);
      const at = change % tokens.length, changed = tokens.with(at, by(entries[at]!, new Uint8Array([...payload, 0])));
      refused(await JWS.verifyQuorum(changed, {...policy, mode: 'any'}), 'jose/input.payload_mismatch');
    },
  ), {seed: 7515, numRuns: 24});
});
