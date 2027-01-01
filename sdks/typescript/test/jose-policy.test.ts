import test from 'node:test';
import assert from 'node:assert/strict';
import * as api from '../src/index.ts';
import {context, generated, refused, text, value, type Cleanup} from './support/custody.ts';
import {b64, headerOf, segment, signed, signer, utf8, withHeader, without, type Members} from './support/jose-tokens.ts';

const {JWE, JWS} = api;
type Request = Readonly<{algorithm: string; header: api.JoseProtectedHeader; embedded_key?: api.PublicKey}>;
/** One AES key-wrapping key, a token for it, and a policy that records each resolver request. */
async function wrapped(t: Cleanup, members: Members = {typ: 'test'}) {
  const owner = await generated(t, {jwe: 'A256KW'}), requests: unknown[] = [];
  const token = value(await JWE.encrypt([['alg', 'A256KW'], ['enc', 'A256GCM'], ...Object.entries(members)], text('payload'), owner));
  const policy = {
    algorithms: ['A256KW'], encryption: ['A256GCM'], max_plaintext: 1_048_576, timeout: 5000, resolve_timeout: 2000, unwrap_timeout: 2000,
    protected: {expected: {typ: 'test'} as unknown, permitted: [] as unknown},
    key_resolver: (request: unknown): unknown => {
      requests.push(request);
      return api.ok({algorithm: 'A256KW', key: owner});
    },
  };
  const opening = (changes: object = {}, input: unknown = token) => JWE.decrypt(input, {...policy, ...changes});
  return {token, policy, requests, opening, members: (expected: unknown, permitted: unknown = [], input: unknown = token) => opening({protected: {expected, permitted}}, input)};
}
const numbered = (count: number): Members => Object.fromEntries(Array.from({length: count}, (_, i) => [`x${i + 1}`, 0]));

test('a JWE policy has an exact key set and bounded budgets', async t => {
  const {policy, opening, requests} = await wrapped(t), bad = 'jose/input.invalid_policy';
  for (const name of Object.keys(policy)) refused(await JWE.decrypt(null, without(policy, name)), bad, name);
  refused(await opening({extra: true}), bad);
  for (const name of ['timeout', 'resolve_timeout', 'unwrap_timeout']) for (const limit of [0, 300_001, Infinity, 1.5, '1000', null])
    refused(await opening({[name]: limit}), bad, `${name} ${String(limit)}`);
  // The two phases must leave time for content decryption.
  for (const timeout of [3999, 4000]) refused(await opening({timeout}), bad);
  for (const content of ['json', null, true]) refused(await opening({content}), bad);
  assert.equal(requests.length, 0);
  assert.deepEqual(value(await opening({timeout: 4001})).plaintext, text('payload'));
  assert.equal(value(await opening({content: 'binary'})).object, null);
  value(await opening({timeout: 300_000, resolve_timeout: 149_999, unwrap_timeout: 150_000}));
});

test('member policies of both envelopes refuse every malformed form', async t => {
  const {members, opening, requests} = await wrapped(t), bad = 'jose/input.invalid_policy', key = signer(), token = signed(key, {alg: 'EdDSA', typ: 'test'}, 'payload');
  const verifying = (protectedPolicy: unknown) => JWS.verify(token, {
    algorithms: ['EdDSA'], timeout: 5000, protected: protectedPolicy, key_resolver: (request: unknown) => {requests.push(request); return {ok: false};},
  });
  const accessor = Object.defineProperty({}, 'typ', {enumerable: true, get: () => 'test'}), cyclic: Members = {};
  cyclic.self = cyclic;
  class Named {typ = 'test';}
  const sparse: unknown[] = ['a', 'b', 'c'];
  delete sparse[1];
  for (const [name, expected, permitted] of [
    ['expected list', [], []], ['expected null', null, []], ['expected text', 'typ', []], ['undefined member', {x: undefined}, []],
    ['function member', {x: () => 1}, []], ['float', {x: 1.5}, []], ['large integer', {x: 1_000_000_000_000_000}, []], ['lone surrogate', {x: '\ud800'}, []],
    ['oversized', {x: 'x'.repeat(16_384)}, []], ['too many expected', numbered(65), []], ['too many permitted', {}, Object.keys(numbered(65))],
    ['duplicate permitted', {}, ['x', 'x']], ['overlap', {x: 1}, ['x']], ['permitted number', {}, [7]], ['permitted text', {}, 'typ'], ['permitted null', {}, null],
    ['sparse permitted', {}, sparse], ['accessor', accessor, []], ['class instance', new Named(), []], ['nested instance', {x: new Named()}, []],
    ['bytes', {x: new Uint8Array(1)}, []], ['cycle', cyclic, []], ['symbol', {[Symbol('x')]: 1}, []], ['permitted surrogate', {}, ['\udc00']],
  ] as const) {
    refused(await members(expected, permitted), bad, `JWE ${name}`);
    refused(await verifying({expected, permitted, embedded_key: 'refuse'}), bad, `JWS ${name}`);
  }
  for (const other of [undefined, null, [], {expected: {}}, {permitted: []}, {expected: {}, permitted: [], extra: 1}]) {
    refused(await opening({protected: other}), bad);
    refused(await verifying({...(Array.isArray(other) ? {list: other} : other), embedded_key: 'refuse'}), bad);
  }
  // Each envelope has its own field set, reserved names and bounds.
  refused(await opening({protected: {expected: {}, permitted: ['typ'], embedded_key: 'refuse'}}), bad);
  for (const mode of [undefined, 'allow', 'inspect', null, true]) refused(await verifying({expected: {}, permitted: ['typ'], embedded_key: mode}), bad);
  refused(await verifying({expected: {}, permitted: ['typ']}), bad);
  for (const name of ['alg', 'enc', 'iv', 'tag', 'epk', 'apu', 'apv']) for (const [expected, permitted] of [[{[name]: 'x'}, []], [{}, [name]]] as const) {
    refused(await members(expected, permitted), bad, name);
    refused(await verifying({expected, permitted, embedded_key: 'refuse'}), name === 'alg' ? bad : 'jose/input.unexpected_member', name);
  }
  for (const [expected, permitted] of [[{jwk: {}}, []], [{}, ['jwk']]] as const) refused(await verifying({expected, permitted, embedded_key: 'refuse'}), bad);
  const long = 'x'.repeat(16_385), deep = {x: {x: {x: {x: 1}}}}, mismatch = 'jose/input.protected_mismatch';
  refused(await members({}, ['typ', long]), bad);
  refused(await verifying({expected: {}, permitted: ['typ', long], embedded_key: 'refuse'}), 'jose/key.unknown_key');
  refused(await members(deep, ['typ']), mismatch);
  refused(await members({x: deep}, ['typ']), bad);
  refused(await verifying({expected: {x: deep}, permitted: ['typ'], embedded_key: 'refuse'}), mismatch);
  assert.equal(requests.length, 1, 'only the admitted token reached a resolver');
});

test('the largest member policies are accepted', async t => {
  const {members, requests} = await wrapped(t), mismatch = 'jose/input.protected_mismatch';
  refused(await members({...numbered(63), typ: 'test'}), mismatch);
  // `{"typ":"..."}` has ten bytes of JSON framing.
  refused(await members({typ: 'x'.repeat(16_374)}), mismatch);
  refused(await members({typ: 'x'.repeat(16_375)}), 'jose/input.invalid_policy');
  assert.equal(requests.length, 0);
  value(await members({}, ['typ', ...Object.keys(numbered(63))]));
});

test('an expected value is exact JSON whatever the member order', async t => {
  const nested = {counter: 7, enabled: true, list: [1, {a: null, b: 'x'}]};
  const {members, requests, token} = await wrapped(t, {context: nested}), mismatch = 'jose/input.protected_mismatch';
  value(await members({context: {list: [1, {b: 'x', a: null}], enabled: true, counter: 7n}}));
  value(await members({context: Object.assign(Object.create(null), nested)}));
  for (const context of [
    {...nested, counter: '7'}, {...nested, counter: 8}, {...nested, counter: true}, {...nested, enabled: 1}, {...nested, list: [{a: null, b: 'x'}, 1]},
    {...nested, list: [1]}, {...nested, extra: null}, {counter: 7, enabled: true}, null, [7], 'context',
  ]) refused(await members({context}), mismatch, JSON.stringify(context));
  const before = requests.length;
  const missing = await members({context: nested, typ: 'test'}), different = await members({context: nested, typ: null}, [], withHeader(token, h => ({...h, typ: 'test'})));
  refused(missing, mismatch);
  assert.deepEqual(missing, different, 'an absent member and a different value are not told apart');
  assert.doesNotMatch(JSON.stringify(missing), /typ|test/);
  assert.equal(requests.length, before);
});

test('names of object built-ins are ordinary members', async t => {
  const key = signer(), names = ['__proto__', 'constructor', 'toString'], imported = value(await api.PublicKey.import(key.jwk));
  const token = signed(key, '{"alg":"EdDSA","__proto__":{"a":1},"constructor":"c","toString":2}', 'payload');
  const verifying = (expected: unknown, permitted: readonly string[], input = token) => JWS.verify(input, {
    algorithms: ['EdDSA'], timeout: 5000, protected: {expected, permitted, embedded_key: 'refuse'}, key_resolver: () => api.ok({algorithm: 'EdDSA', key: imported}),
  });
  value(await verifying({}, names));
  value(await verifying(JSON.parse('{"__proto__":{"a":1},"constructor":"c"}'), ['toString']));
  refused(await verifying(JSON.parse('{"__proto__":{"a":2}}'), ['constructor', 'toString']), 'jose/input.protected_mismatch');
  for (const name of names) refused(await verifying({}, names.filter(other => other !== name)), 'jose/input.unexpected_member', name);
  const plain = signed(key, {alg: 'EdDSA'}, 'payload');
  for (const name of names) refused(await verifying(JSON.parse(`{${JSON.stringify(name)}:null}`), [], plain), 'jose/input.protected_mismatch', name);
  const {members} = await wrapped(t, JSON.parse('{"__proto__":"p"}') as Members);
  value(await members({}, ['__proto__']));
  refused(await members({}), 'jose/input.unexpected_member');
});

test('a JWE is judged in a fixed order and no refused token reaches the resolver', async t => {
  const {token, policy, opening, requests} = await wrapped(t);
  const refusing = async (input: unknown, reason: string, changes: object = {}) => refused(await opening(changes, input), `jose/input.${reason}`, reason);
  // A bad policy is refused before the token is read.
  await refusing(null, 'invalid_policy', {timeout: 0});
  await refusing(null, 'invalid_serialization');
  for (const [name, reason] of [
    ['crit', 'unsupported_critical_header'], ['zip', 'compression_unsupported'], ['jku', 'unsupported_header'], ['x5u', 'unsupported_header'],
    ['jwk', 'unsupported_header'], ['b64', 'unsupported_header'],
  ] as const) await refusing(withHeader(token, h => ({...h, alg: 'none', [name]: null})), reason);
  await refusing(segment(withHeader(token, h => ({...h, alg: 'none'})), 2, '!'), 'algorithm_not_permitted');
  const extra = withHeader(token, h => ({...h, extra: true}));
  for (const [index, replacement, reason] of [[1, '!', 'invalid_base64'], [2, b64(new Uint8Array(1)), 'invalid_iv'], [4, b64(new Uint8Array(1)), 'invalid_tag'], [3, '!', 'invalid_base64']] as const)
    await refusing(segment(extra, index, replacement), reason);
  await refusing(extra, 'limit', {max_plaintext: 1});
  // The algorithm's own parameters precede the members, even beside an impossible encrypted key.
  for (const [name, member, reason] of [['iv', 'AA', 'invalid_iv'], ['tag', 'AA', 'invalid_tag'], ['iv', '!', 'invalid_base64'], ['tag', '!', 'invalid_base64']] as const)
    await refusing(segment(withHeader(extra, h => ({...h, alg: 'A256GCMKW', iv: b64(new Uint8Array(12)), tag: b64(new Uint8Array(16)), [name]: member})), 1, 'AA'), reason, {algorithms: ['A256GCMKW']});
  await refusing(segment(withHeader(extra, h => ({...h, alg: 'ECDH-ES'})), 1, 'AA'), 'invalid_header', {algorithms: ['ECDH-ES']});
  for (const index of [undefined, 1]) {
    const narrow = (input: string) => index === undefined ? input : segment(input, index, 'AA');
    await refusing(narrow(withHeader(token, h => ({...h, extra: true, typ: 'wrong'}))), 'unexpected_member');
    await refusing(narrow(withHeader(token, h => ({...h, typ: 'wrong'}))), 'protected_mismatch');
    await refusing(narrow(withHeader(token, h => without(h, 'typ'))), 'protected_mismatch');
  }
  assert.equal(requests.length, 0);
  refused(await opening({}, segment(token, 1, 'AA')), 'jose/crypto.decryption_failed');
  assert.equal(requests.length, 0, 'an encrypted key of impossible width needs no resolver');
  value(await JWE.decrypt(token, policy));
  assert.deepEqual(requests.map(request => Object.keys(request as object)), [['algorithm', 'encryption', 'header']]);
});

test('a JWS is judged in a fixed order and no refused token reaches the resolver', async () => {
  const key = signer(), imported = value(await api.PublicKey.import(key.jwk)), requests: unknown[] = [];
  const policy = {
    algorithms: ['EdDSA'], timeout: 5000, protected: {expected: {typ: 'test'}, permitted: ['kid'], embedded_key: 'refuse'},
    key_resolver: (request: unknown) => {requests.push(request); return api.ok({algorithm: 'EdDSA', key: imported});},
  };
  const token = signed(key, {alg: 'EdDSA', typ: 'test'}, 'payload');
  for (const name of Object.keys(policy)) refused(await JWS.verify(null, without(policy, name)), 'jose/input.invalid_policy', name);
  const broken = segment(segment(withHeader(token, h => ({...h, extra: 1, typ: 'wrong'})), 1, '!'), 2, '!');
  for (const [input, rule] of [
    [null, 'input.invalid_serialization'],
    [withHeader(broken, h => ({...h, alg: 'none', crit: ['x']})), 'input.unsupported_critical_header'],
    [withHeader(broken, h => ({...h, alg: 'none'})), 'input.algorithm_not_permitted'],
    [broken, 'input.unexpected_member'],
    [withHeader(broken, h => without(h, 'extra')), 'input.protected_mismatch'],
    [segment(segment(token, 1, ''), 2, '!'), 'input.detached_payload'],
    [segment(segment(token, 1, '!'), 2, ''), 'input.invalid_base64'],
    [segment(token, 2, '!'), 'input.invalid_base64'],
    [segment(token, 2, ''), 'crypto.invalid_signature'],
  ] as const) refused(await JWS.verify(input, policy), `jose/${rule}`, rule);
  assert.equal(requests.length, 0);
  assert.deepEqual(value(await JWS.verify(token, policy)).payload, text('payload'));
  assert.deepEqual(requests.map(request => Object.keys(request as object)), [['algorithm', 'header']]);
  refused(await JWS.verify(withHeader(token, h => ({...h, kid: 'later'})), policy), 'jose/crypto.invalid_signature');
});

test('a resolver answer names the algorithm of the token', async t => {
  const key = signer(), imported = value(await api.PublicKey.import(key.jwk)), {opening} = await wrapped(t);
  const verifying = (answer: unknown) => JWS.verify(signed(key, {alg: 'EdDSA'}, 'payload'), {
    algorithms: ['EdDSA'], timeout: 5000, protected: {expected: {}, permitted: [], embedded_key: 'refuse'}, key_resolver: () => answer,
  });
  for (const run of [verifying, (answer: unknown) => opening({key_resolver: () => answer})]) {
    refused(await run(api.ok({key: imported})), 'jose/key.key_resolver_failed');
    refused(await run(api.ok({algorithm: 'RS256', key: imported})), 'jose/key.algorithm_mismatch');
    refused(await run({ok: false}), 'jose/key.unknown_key');
    for (const answer of [undefined, null, imported, {ok: true}, api.ok(null)]) refused(await run(answer), 'jose/key.key_resolver_failed');
  }
  value(await verifying(api.ok({algorithm: 'EdDSA', key: imported})));
  refused(await opening({key_resolver: () => api.ok({algorithm: 'A256KW', key: imported})}), 'jose/key.key_resolver_failed');
  // Only a handle under `key` is an answer, and a different algorithm is named first.
  const handle = await generated(t, {jwe: 'A256KW'}), unwrap = () => api.ok(new Uint8Array(32));
  for (const entry of [{unwrap}, {unwrap: handle}, {key: handle, unwrap}, {key: handle, extra: true}, {key: unwrap}]) {
    refused(await opening({key_resolver: () => api.ok({algorithm: 'A256KW', ...entry})}), 'jose/key.key_resolver_failed');
    if (!('extra' in entry)) refused(await opening({key_resolver: () => api.ok({algorithm: 'A128KW', ...entry})}), 'jose/key.algorithm_mismatch');
  }
});

test('a policy is copied once, so its owner cannot change a running call', async t => {
  const {token, policy} = await wrapped(t), key = signer(), imported = value(await api.PublicKey.import(key.jwk));
  const expected: Members = {typ: 'test'}, permitted = ['other'], algorithms = ['A256KW'], encryption = ['A256GCM'];
  const owned: Members = {...policy, algorithms, encryption, protected: {expected, permitted}};
  const spoil = () => {
    expected.typ = 'changed'; expected.more = 1; permitted.length = 0; algorithms.length = 0; encryption.length = 0;
    Object.assign(owned, {max_plaintext: 1, timeout: 0, unwrap_timeout: 0, content: 'object', protected: null});
  };
  owned.key_resolver = (request: unknown) => {spoil(); return policy.key_resolver(request);};
  assert.equal(value(await JWE.decrypt(token, owned)).object, null);

  const names = ['typ'], jws: Members = {algorithms: ['EdDSA'], timeout: 5000, protected: {expected: {}, permitted: names, embedded_key: 'refuse'}};
  jws.key_resolver = () => api.ok({algorithm: 'EdDSA', key: imported});
  const pending = JWS.verify(signed(key, {alg: 'EdDSA', typ: 'test'}, 'payload'), jws);
  names.length = 0;
  Object.assign(jws, {algorithms: [], key_resolver: () => ({ok: false}), requireIssuedFor: 'other'});
  value(await pending);
});

test('the inner nested policy is fixed at entry and judged after the outer token opens', async t => {
  const key = signer(), imported = value(await api.PublicKey.import(key.jwk)), recipient = await generated(t, {jwe: 'RSA-OAEP-256'}, {bits: 2048});
  const outer = value(await JWE.encrypt([['alg', 'RSA-OAEP-256'], ['enc', 'A256GCM'], ['cty', 'JWT']], signed(key, {alg: 'EdDSA', typ: 'JWT'}, 'payload'), value(await recipient.publicKey())));
  const good = (): Members => ({
    algorithms: ['EdDSA'], timeout: 5000, protected: {expected: {typ: 'JWT'}, permitted: [], embedded_key: 'refuse'}, key_resolver: () => api.ok({algorithm: 'EdDSA', key: imported}),
  });
  const opening = (input: string, jws: Members, resolving: () => void = () => {}) => api.Nested.decrypt(input, {jws, jwe: {
    algorithms: ['RSA-OAEP-256'], encryption: ['A256GCM'], max_plaintext: 1_048_576, timeout: 5000, resolve_timeout: 2000, unwrap_timeout: 2000,
    protected: {expected: {cty: 'JWT'}, permitted: []}, key_resolver: () => {resolving(); return api.ok({algorithm: 'RSA-OAEP-256', key: recipient});},
  }}, {content_types: ['JWT']});
  const jws = good();
  assert.deepEqual(value(await opening(outer, jws, () => Object.assign(jws, {protected: null, key_resolver: () => ({ok: false})}))).jws.payload, text('payload'));
  refused(await opening(outer, without(good(), 'protected')), 'jose/input.invalid_policy');
  refused(await opening(segment(outer, 4, b64(new Uint8Array(16))), without(good(), 'protected')), 'jose/crypto.decryption_failed');
  refused(await opening(outer, {...good(), protected: {expected: {}, permitted: [], embedded_key: 'refuse'}}), 'jose/input.unexpected_member');
});

// RFC 9449 Section 4.1 Figure 2, without its RFC 8792 line wrapping.
const proof = 'eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR' +
  'nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj' +
  'oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg' +
  '4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg';
const embedding = (algorithm: string, answer: (request: Request) => unknown, changes: object = {}) => ({
  algorithms: [algorithm], timeout: 5000, protected: {expected: {typ: 'dpop+jwt'}, permitted: [], embedded_key: 'require'}, key_resolver: answer, ...changes,
});
const own = ({algorithm}: Request) => api.ok({algorithm, key: 'embedded'});

test('the published RFC 9449 proof verifies with the key that it carries', async () => {
  const requests: Request[] = [], policy = embedding('ES256', request => {requests.push(request); return own(request);});
  const result = value(await JWS.verify(proof, policy));
  assert.equal(JSON.parse(Buffer.from(result.payload).toString()).htm, 'POST');
  const embedded = requests[0]?.embedded_key;
  assert.ok(api.isPublicKey(embedded));
  assert.deepEqual({...value(embedded.jwk())}, headerOf(proof).jwk);
  refused(await JWS.verify(segment(proof, 2, b64(new Uint8Array(64).fill(1))), policy), 'jose/crypto.invalid_signature');
});

test('an embedded key has the exact public members of a supported type', async t => {
  const key = signer(), handle = await generated(t, {jws: 'RS256'}, {bits: 2048}), rsa = {...value(value(await handle.publicKey()).jwk())} as Members;
  const requests: unknown[] = [], ec = headerOf(proof).jwk as Members;
  const verifying = (algorithm: string, jwk: unknown, absent = false) => JWS.verify(
    signed(key, {alg: algorithm, typ: 'dpop+jwt', ...(absent ? {} : {jwk})}, 'claims'), embedding(algorithm, request => {requests.push(request); return own(request);}));
  value(await verifying('EdDSA', key.jwk));
  assert.equal(requests.length, 1);
  const base = `${b64(JSON.stringify({alg: 'RS256', typ: 'dpop+jwt', jwk: {n: rsa.n, e: rsa.e, kty: 'RSA'}}))}.${b64('claims')}`;
  const signature = value(await handle.sign({jws: 'RS256'}, text(base), context()));
  assert.deepEqual(value(await JWS.verify(`${base}.${b64(signature)}`, embedding('RS256', own))).payload, text('claims'));
  const shape = 'jose/input.invalid_header';
  refused(await verifying('EdDSA', undefined, true), shape, 'missing');
  for (const jwk of [null, true, 7, 'key', [], {}, {kty: 'oct', k: 'AA'}, {...key.jwk, crv: 'X25519'}, {...key.jwk, crv: 'Ed448'}, {...key.jwk, x: 'AA'}, {...key.jwk, x: 7},
    {...ec, x: 'AA', y: 'AA'}, {...ec, crv: 'P-521'}, {...ec, crv: 'secp256k1'}, without(ec, 'y'), without(rsa, 'e'), {...rsa, n: '!'}, {kty: 'RSA', n: 'AQ', e: 'Aw'},
    {kty: 'RSA', n: b64(new Uint8Array(1025).fill(255)), e: 'AQAB'}])
    refused(await verifying('EdDSA', jwk), shape, JSON.stringify(jwk)?.slice(0, 80));
  for (const name of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'kid', 'use', 'key_ops', 'alg', 'x5c']) refused(await verifying('EdDSA', {...key.jwk, [name]: 'AA'}), shape, name);
  // A sound key that does not fit `alg` is a different fault.
  for (const [algorithm, jwk] of [['RS256', key.jwk], ['EdDSA', ec], ['ES384', ec], ['HS256', key.jwk]] as const)
    refused(await verifying(algorithm, jwk), 'jose/key.algorithm_mismatch', algorithm);
  // Members, then values, then the key's shape.
  const changed = (header: Members) => JWS.verify(signed(key, header, 'claims'), embedding('EdDSA', own));
  refused(await changed({alg: 'EdDSA', typ: 'wrong', jwk: null, extra: 1}), 'jose/input.unexpected_member');
  refused(await changed({alg: 'EdDSA', typ: 'wrong', jwk: null}), 'jose/input.protected_mismatch');
  refused(await JWS.verify(segment(signed(key, {alg: 'EdDSA', typ: 'dpop+jwt', jwk: null}, 'claims'), 1, '!'), embedding('EdDSA', own)), shape);
  assert.equal(requests.length, 1, 'no refused token reached the resolver');
});

test('only the embedded key answers for a token that must carry one', async t => {
  const key = signer(), imported = value(await api.PublicKey.import(key.jwk)), handle = await generated(t, {jws: 'EdDSA'}), failed = 'jose/key.key_resolver_failed';
  const token = signed(key, {alg: 'EdDSA', typ: 'dpop+jwt', jwk: key.jwk}, 'claims'), plain = signed(key, {alg: 'EdDSA', typ: 'dpop+jwt'}, 'claims');
  const refuse = {protected: {expected: {typ: 'dpop+jwt'}, permitted: [], embedded_key: 'refuse'}};
  for (const other of [imported, handle, () => api.ok(true), null, undefined, 'Embedded'])
    refused(await JWS.verify(token, embedding('EdDSA', ({algorithm}) => api.ok({algorithm, key: other}))), failed);
  refused(await JWS.verify(token, embedding('EdDSA', ({algorithm, embedded_key}) => api.ok({algorithm, key: embedded_key}))), failed);
  refused(await JWS.verify(token, embedding('EdDSA', own, refuse)), 'jose/input.unsupported_header');
  refused(await JWS.verify(plain, embedding('EdDSA', own, refuse)), failed);
  value(await JWS.verify(plain, embedding('EdDSA', ({algorithm}) => api.ok({algorithm, key: imported}), refuse)));
  let calls = 0;
  const counted = (request: Request) => {calls++; return own(request);};
  const deny = value(api.DenySet.create([value(await imported.thumbprint())])), forged = segment(token, 2, b64(new Uint8Array(64)));
  refused(await JWS.verify(token, embedding('EdDSA', counted, {requireIssuedFor: 'build', deny})), 'jose/key.issued_for_mismatch');
  assert.equal(calls, 1);
  // The set compares thumbprints, so another member order is the same key. It precedes the signature check.
  const reordered = signed(key, {alg: 'EdDSA', typ: 'dpop+jwt', jwk: {x: key.jwk.x, crv: 'Ed25519', kty: 'OKP'}}, 'claims');
  for (const input of [token, forged, reordered]) refused(await JWS.verify(input, embedding('EdDSA', counted, {deny})), 'jose/key.key_denied');
  refused(await JWS.verify(forged, embedding('EdDSA', counted)), 'jose/crypto.invalid_signature');
  refused(await JWS.verify(segment(token, 2, '!'), embedding('EdDSA', counted, {deny})), 'jose/input.invalid_base64');
  assert.equal(calls, 5);
  assert.deepEqual(value(await JWS.verifyDetached(segment(token, 1, ''), 'claims', embedding('EdDSA', own))).payload, text('claims'));
});

test('signing and encryption still refuse a jwk member, and a certificate chain is opt-in', async t => {
  const key = signer(), handle = await generated(t, {jws: 'EdDSA'}), recipient = await generated(t, {jwe: 'RSA-OAEP-256'}, {bits: 2048});
  refused(await JWS.sign([['alg', 'EdDSA'], ['jwk', key.jwk]], 'claims', handle), 'jose/input.unsupported_header');
  refused(await JWS.signProtected(JSON.stringify({alg: 'EdDSA', jwk: key.jwk}), 'claims', handle), 'jose/input.unsupported_header');
  refused(await JWE.encrypt([['alg', 'RSA-OAEP-256'], ['enc', 'A256GCM'], ['jwk', key.jwk]], 'claims', value(await recipient.publicKey())), 'jose/input.unsupported_header');
  const token = signed(key, {alg: 'EdDSA', x5c: ['uninterpreted']}, 'claims'), chains: unknown[] = [];
  const verifying = (permitted: readonly string[]) => JWS.verify(token, {
    algorithms: ['EdDSA'], timeout: 5000, protected: {expected: {}, permitted, embedded_key: 'refuse'},
    key_resolver: ({header}: Request) => {chains.push(header.find(([name]) => name === 'x5c')?.[1]); return {ok: false};},
  });
  refused(await verifying([]), 'jose/input.unexpected_member');
  refused(await verifying(['x5c']), 'jose/key.unknown_key');
  assert.deepEqual(chains, [{kind: 'array', items: ['uninterpreted']}]);
});

test('authenticated content decodes as an object on request', async t => {
  const recipient = await generated(t, {jwe: 'RSA-OAEP-256'}, {bits: 2048});
  const policy = {
    algorithms: ['RSA-OAEP-256'], encryption: ['A256GCM'], max_plaintext: 65_536, timeout: 5000, resolve_timeout: 2000, unwrap_timeout: 2000, content: 'object',
    protected: {expected: {}, permitted: []}, key_resolver: () => api.ok({algorithm: 'RSA-OAEP-256', key: recipient}),
  };
  const sealed = async (plaintext: string) => value(await JWE.encrypt([['alg', 'RSA-OAEP-256'], ['enc', 'A256GCM']], utf8(plaintext), value(await recipient.publicKey())));
  for (const plaintext of ['{"a":1,"a":2}', '[]', '{"a":1000000000000000}', '{"a":[[[[]]]]}', 'private marker']) {
    const token = await sealed(plaintext), direct = api.decodeJoseObject(utf8(plaintext), {max_bytes: policy.max_plaintext}), opened = await JWE.decrypt(token, policy);
    assert.equal(direct.ok, false);
    assert.deepEqual(opened, direct);
    assert.doesNotMatch(JSON.stringify(opened), /private marker|"a"/);
    refused(await JWE.decrypt(segment(token, 4, b64(new Uint8Array(16))), policy), 'jose/crypto.decryption_failed');
  }
  const token = await sealed('{"ok":true,"list":[1]}'), opened = value(await JWE.decrypt(token, policy));
  assert.deepEqual(JSON.parse(JSON.stringify(opened.object)), {ok: true, list: [1]});
  assert.ok(Object.isFrozen(opened.object) && Object.isFrozen(opened.object?.list));
  assert.deepEqual(opened.plaintext, utf8('{"ok":true,"list":[1]}'));
  assert.doesNotMatch(JSON.stringify(opened), /list/);
  assert.equal(value(await JWE.decrypt(token, {...policy, content: 'binary'})).object, null);
});
