import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {generated, refused, text, value} from './support/custody.ts';
import {b64, flipped, segment, signed, signer, unb64, withHeader, type Signer} from './support/jose-tokens.ts';

const root = new URL('../../../', import.meta.url);
const source = (file: string) => readFileSync(new URL(file, root), 'utf8');
const {JWS} = api;
const invalid = 'jose/crypto.invalid_signature';
type Request = Readonly<{algorithm: string; header: api.JoseProtectedHeader}>;
/** A policy for one Ed25519 key that records each resolver request. */
async function policyFor(key: Signer) {
  const imported = value(await api.PublicKey.import(key.jwk)), requests: Request[] = [];
  return {imported, requests, policy: {
    algorithms: ['EdDSA'], timeout: 5000, protected: {expected: {}, permitted: ['kid', 'typ'], embedded_key: 'refuse'},
    key_resolver: (request: Request) => {requests.push(request); return api.ok({algorithm: 'EdDSA', key: imported});},
  }};
}
const names = (header: api.JoseProtectedHeader) => header.map(([name]) => name);
/** The same token with one changed signature bit. */
const forge = (compact: string): string => segment(compact, 2, b64(flipped(unb64(compact.split('.')[2]!))));

test('peek reads a token without calling it verified', async () => {
  const key = signer(), compact = signed(key, {alg: 'EdDSA', kid: 'header-marker', jwk: key.jwk}, 'payload-marker'), peeked = value(JWS.peek(compact));
  assert.equal(peeked.unverified, true);
  assert.ok(api.isUnverifiedJws(peeked) && Object.isFrozen(peeked));
  assert.deepEqual(names(peeked.header), ['alg', 'kid', 'jwk']);
  assert.deepEqual(peeked.untrusted_payload, text('payload-marker'));
  peeked.untrusted_payload.fill(0);
  assert.deepEqual(peeked.untrusted_payload, text('payload-marker'), 'each read is a fresh copy');
  // A wrong signature changes nothing, because nothing checks it.
  const forged = value(JWS.peek(forge(compact)));
  assert.deepEqual([forged.header, forged.untrusted_payload], [peeked.header, peeked.untrusted_payload]);
  for (const shown of [inspect(peeked, {depth: 9, showHidden: true}), JSON.stringify(peeked), String(peeked)]) assert.doesNotMatch(shown, /marker|Ed25519|kid/);
  // It cannot stand in for a verified result.
  for (const check of [JWS.isResult, api.isJwsResult, api.isJwsQuorumResult, api.JWE.isResult]) assert.equal(check(peeked), false);
  for (const name of ['payload', 'crypto', 'principal', 'authorization', 'algorithm']) assert.equal(name in peeked, false, name);
  const copied: unknown = {...peeked};
  assert.equal(api.isUnverifiedJws(copied), false);
  const {policy} = await policyFor(key);
  for (const input of [peeked, copied]) refused(await JWS.verify(input, policy), 'jose/input.invalid_serialization');
  assert.equal(api.isUnverifiedJws(value(await JWS.verify(signed(key, {alg: 'EdDSA'}, 'x'), policy))), false);
});

test('peek applies the bounds and refusals of verification', () => {
  const compact = signed(signer(), {alg: 'EdDSA'}, 'payload'), header = (json: string) => withHeader(compact, () => json);
  for (const [input, rule] of [
    [null, 'input.invalid_serialization'], ['{}', 'input.unsupported_serialization'], [compact + '.x', 'input.invalid_serialization'],
    [segment(compact, 1, ''), 'input.detached_payload'], [segment(compact, 1, 'aA='), 'input.invalid_base64'], [segment(compact, 2, 'aA='), 'input.invalid_base64'],
    [segment(compact, 2, ''), 'crypto.invalid_signature'],
    [header('{"alg":"EdDSA","alg":"EdDSA"}'), 'input.duplicate_member'], [header('{"alg":42}'), 'input.invalid_header'],
    [header('{"alg":"EdDSA","crit":["x"]}'), 'input.unsupported_critical_header'], [header('{"alg":"EdDSA","zip":"DEF"}'), 'input.compression_unsupported'],
    [header('{"alg":"EdDSA","jku":"https://example.org"}'), 'input.unsupported_header'], [header('{"alg":"EdDSA","x5u":"https://example.org"}'), 'input.unsupported_header'],
    [header('{"alg":"EdDSA","b64":false}'), 'input.unsupported_header'],
    [segment(compact, 0, 'a'.repeat(21_847)), 'input.limit'], ['a'.repeat(1_048_577), 'input.limit'],
  ] as const) refused(JWS.peek(input), `jose/${rule}`, rule);
});

test('the RFC 7520 detached signature covers the exact payload bytes', async t => {
  const {input, output} = JSON.parse(source('corpus/sources/rfc7520/4_5.signature_with_detached_content.json')) as {input: {payload: string; key: unknown}; output: {compact: string}};
  const held = value(await api.Custody.local({jws: 'HS256'}, input.key)), payload = new TextEncoder().encode(input.payload), {compact} = output;
  t.after(() => held.release());
  let calls = 0;
  const policy = {
    algorithms: ['HS256'], timeout: 5000, protected: {expected: {}, permitted: ['kid'], embedded_key: 'refuse'},
    key_resolver: () => {calls++; return api.ok({algorithm: 'HS256', key: held});},
  };
  const result = value(await JWS.verifyDetached(compact, payload, policy));
  assert.ok(JWS.isResult(result));
  assert.deepEqual([result.payload, result.protected, result.crypto], [payload, compact.split('.')[0], 'valid']);
  refused(await JWS.verifyDetached(compact, flipped(payload), policy), invalid);
  refused(await JWS.verifyDetached(compact, new Uint8Array(), policy), invalid);
  refused(await JWS.verifyDetached(forge(compact), payload, policy), invalid);
  assert.equal(calls, 4);
  // Serialization and size are checked before a key is looked up.
  refused(await JWS.verify(compact, policy), 'jose/input.detached_payload');
  for (const [presented, external, reason] of [
    [segment(compact, 1, b64(payload)), payload, 'unexpected_payload'], [compact, new Uint8Array(1_048_577), 'limit'], [compact, new Uint8Array(786_432), 'limit'],
    ['a'.repeat(1_048_577), payload, 'limit'], [compact, null, 'invalid_serialization'], [compact, {}, 'invalid_serialization'], [segment(compact, 2, 'aA='), payload, 'invalid_base64'],
  ] as const) refused(await JWS.verifyDetached(presented, external, policy), `jose/input.${reason}`, reason);
  refused(await JWS.verifyDetached(null, null, {...policy, timeout: 0}), 'jose/input.invalid_policy');
  assert.equal(calls, 4);
});

test('a detached payload can be empty and can fill one mebibyte with its token', async () => {
  const key = signer(), {policy, requests} = await policyFor(key), empty = signed(key, {alg: 'EdDSA'}, '');
  assert.equal(value(await JWS.verifyDetached(empty, '', policy)).payload.length, 0);
  refused(await JWS.verify(empty, policy), 'jose/input.detached_payload');
  // The 22-byte header segment, the 86-byte signature and two separators leave 1,048,466 bytes.
  const payload = new Uint8Array(786_349).fill(112), exact = signed(key, '{"alg":"EdDSA"} ', payload), over = signed(key, '{"alg":"EdDSA"}  ', payload);
  assert.deepEqual([exact.length, over.length], [1_048_576, 1_048_577]);
  const before = requests.length;
  assert.equal(value(await JWS.verifyDetached(segment(exact, 1, ''), payload, policy)).payload.length, payload.length);
  refused(await JWS.verifyDetached(segment(over, 1, ''), payload, policy), 'jose/input.limit');
  assert.equal(requests.length, before + 1);
});

test('the caller can change its payload after the call starts', async () => {
  const key = signer(), {policy} = await policyFor(key), payload = text('payload'), compact = segment(signed(key, {alg: 'EdDSA'}, payload), 1, '');
  const pending = JWS.verifyDetached(compact, payload, policy);
  payload.fill(0);
  assert.deepEqual(value(await pending).payload, text('payload'));
});

test('attached and detached resolvers run before the deny set, and the deny set before the signature', async () => {
  const key = signer(), {imported, policy, requests} = await policyFor(key), deny = value(api.DenySet.create([value(await imported.thumbprint())]));
  const compact = signed(key, {alg: 'EdDSA', kid: 'local'}, 'payload');
  for (const verify of [(input: string, p: unknown) => JWS.verify(input, p), (input: string, p: unknown) => JWS.verifyDetached(segment(input, 1, ''), 'payload', p)]) {
    requests.length = 0;
    assert.deepEqual(value(await verify(compact, policy)).payload, text('payload'));
    refused(await verify(forge(compact), policy), invalid);
    for (const input of [compact, forge(compact)]) refused(await verify(input, {...policy, deny}), 'jose/key.key_denied');
    assert.equal(requests.length, 4);
    for (const request of requests) assert.deepEqual([request.algorithm, names(request.header)], ['EdDSA', ['alg', 'kid']]);
  }
});

test('an expected type is exact for attached and detached verification', async () => {
  const key = signer(), {policy, requests} = await policyFor(key), payload = new Uint8Array([0, 255, 46, 10]);
  const typed = {...policy, protected: {expected: {typ: 'JOSE'}, permitted: ['kid'], embedded_key: 'refuse'}}, matching = signed(key, {alg: 'EdDSA', typ: 'JOSE'}, payload);
  assert.deepEqual(value(await JWS.verify(matching, typed)).payload, payload);
  assert.deepEqual(value(await JWS.verifyDetached(segment(matching, 1, ''), payload, typed)).payload, payload);
  for (const header of [{alg: 'EdDSA', typ: 'jose'}, {alg: 'EdDSA', typ: 'application/JOSE'}, {alg: 'EdDSA', typ: 42}, {alg: 'EdDSA'}]) {
    const compact = signed(key, header, payload);
    value(await JWS.verify(compact, policy));
    const before = requests.length;
    refused(await JWS.verify(compact, typed), 'jose/input.protected_mismatch');
    refused(await JWS.verifyDetached(segment(compact, 1, ''), payload, typed), 'jose/input.protected_mismatch');
    assert.equal(requests.length, before);
  }
});

test('detached verification keeps the purpose of a handle', async t => {
  const handle = await generated(t, {jws: 'EdDSA'}, {issuedFor: 'artifact'});
  const compact = segment(value(await JWS.sign([['alg', 'EdDSA']], 'payload', handle, {issuedFor: 'artifact'})), 1, '');
  const policy = {
    algorithms: ['EdDSA'], timeout: 5000, protected: {expected: {}, permitted: [], embedded_key: 'refuse'}, key_resolver: () => api.ok({algorithm: 'EdDSA', key: handle}),
  };
  value(await JWS.verifyDetached(compact, 'payload', {...policy, requireIssuedFor: 'artifact'}));
  refused(await JWS.verifyDetached(compact, 'payload', policy), 'jose/key.issued_for_mismatch');
});
