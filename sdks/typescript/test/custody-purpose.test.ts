import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac, createPublicKey, createVerify} from 'node:crypto';
import {createServer, request as httpRequest} from 'node:http';
import {once} from 'node:events';
import type {AddressInfo} from 'node:net';
import * as api from '../src/index.ts';
import {signRequest} from '../src/adapters/fetch/index.ts';
import {signResponse} from '../src/adapters/node-http/index.ts';
import {nodeAdapterTest} from './support/node-adapter-test.ts';
import {baseOf, context, custodian, ed25519, generated, message, now, refused, sha256, text, value, type Queries} from './support/custody.ts';
import {jwsMembers} from './support/jose-policy.ts';

const socketTest = nodeAdapterTest(import.meta.url);
const build = {issuedFor: 'build', operation: 'http'} as const;
const input = '("@method" "@path");created=1700000000';
const signBase = (handle: api.KeyHandle, bytes: unknown, options: object = build) => handle.sign(handle.algorithm, bytes, context(), options);
const verifyBase = (handle: api.KeyHandle, signature: unknown, bytes: unknown, options: object = build) => handle.verify(handle.algorithm, signature, bytes, context(), options);
/** A policy whose resolver gives one answer. */
function policy(answer: object, requireIssuedFor?: string | null, changes: object = {}): api.Policy {
  return value(api.Policy.create({
    algorithms: ['ed25519', {jws: 'EdDSA'}], components: '("@method" "@path")', keyResolver: () => api.ok({algorithm: 'ed25519', ...answer}),
    freshness: 'not_evaluated', content: 'not_required', replay: 'not_required',
    ...(requireIssuedFor === undefined ? {} : {requireIssuedFor}), ...changes,
  }));
}
/** The custody reason behind a failed HTTP signature. */
function source(result: api.Result<unknown>): string | undefined {
  refused(result, 'core/crypto.signing_failed');
  return !result.ok && result.error.kind === 'core' ? result.error.source?.reason : undefined;
}

test('an assigned key serves only its own purpose, protocol and input', async t => {
  const local = ed25519(t), handle = await local({issuedFor: 'build'}), plain = await local();
  const base = baseOf(await message(), input), key = value(await handle.publicKey());
  assert.equal(handle.issuedFor, 'build');
  assert.equal(handle.operationFamily, 'http');
  assert.throws(() => {(handle as {operationFamily: string}).operationFamily = 'jws';}, TypeError, 'the protocol follows the algorithm');
  assert.deepEqual(value(await handle.binding()), {
    algorithm: 'ed25519', operationFamily: 'http', issuedFor: 'build', thumbprint: value(await key.thumbprint()),
  });
  const signature = value(await signBase(handle, base));
  assert.equal(value(await verifyBase(handle, signature, base)), true);
  assert.equal(value(await api.Crypto.verify('ed25519', key, signature, base)), true);
  for (const wrong of [{operation: 'http'}, {operation: 'http', issuedFor: null}, {operation: 'http', issuedFor: 'audit'}, {}]) {
    refused(await signBase(handle, base, wrong), 'custody/issued_for_mismatch');
    refused(await verifyBase(handle, signature, base, wrong), 'custody/issued_for_mismatch');
  }
  for (const wrong of [{issuedFor: 'build'}, {issuedFor: 'build', operation: 'raw'}, {issuedFor: 'build', operation: 'jws'}]) {
    refused(await signBase(handle, base, wrong), 'custody/unsupported_operation');
    refused(await verifyBase(handle, signature, base, wrong), 'custody/unsupported_operation');
  }
  const named = (alg: string) => baseOfParameters(alg);
  for (const bytes of [text('arbitrary bytes'), text('"@method": GET \n"@signature-params": ("@method")'), named('ecdsa-p256-sha256')]) {
    const real = value(await plain.sign('ed25519', bytes, context()));
    refused(await signBase(handle, bytes), 'custody/invalid_data');
    refused(await verifyBase(handle, real, bytes), 'custody/invalid_data');
  }
  value(await signBase(handle, named('ed25519')));
  for (const wrong of [{...build, operation: 'confirm'}, {...build, issuedFor: true}, {...build, issuedFor: 'nil'}, {...build, purpose: 'build'},
    {...build, declaredDigest: new Uint8Array(31)}, {...build, declaredDigest: undefined}])
    refused(await signBase(handle, base, wrong), 'custody/invalid_options');
  refused(await verifyBase(handle, signature, base, {...build, declaredDigest: sha256(base)}), 'custody/invalid_options');
  for (const options of [{}, {issuedFor: null}, {operation: 'jws'}])
    assert.equal(value(await plain.verify('ed25519', value(await plain.sign('ed25519', text('payload'), context(), options)), text('payload'), context(), options)), true);
  value(await handle.release());
  refused(await handle.binding(), 'custody/key_not_found');
});
/** A base whose parameters name an algorithm. Only its bytes matter here. */
function baseOfParameters(alg: string): Uint8Array<ArrayBuffer> {
  return text(`"@method": GET\n"@signature-params": ("@method");alg="${alg}"`);
}

test('purposes are names, and custody refuses every other value', async t => {
  const local = ed25519(t);
  assert.equal((await local({issuedFor: null})).issuedFor, null);
  const empty = await local({issuedFor: ''}), base = baseOf(await message(), input);
  value(await signBase(empty, base, {...build, issuedFor: ''}));
  for (const wrong of [{operation: 'http'}, {...build, issuedFor: null}]) refused(await signBase(empty, base, wrong), 'custody/issued_for_mismatch', 'an empty name is still a purpose');
  for (const issuedFor of [true, 7, 'nil', 'true', 'x'.repeat(256), '\ud800', undefined]) {
    refused(await api.Custody.generate('ed25519', {issuedFor}), 'custody/invalid_options');
    refused(await api.Custody.local('ed25519', 'not read', {issuedFor}), 'custody/invalid_options');
    refused(api.createKeyHandle('ed25519', custodian(() => {throw new Error('not called');}, 'binding'), undefined, {issuedFor}), 'custody/invalid_handle');
  }
});

test('an assigned JWS key signs only its own compact input and accepts an empty payload for verification', async t => {
  const local = ed25519(t), algorithm = {jws: 'EdDSA'} as const, jws = {issuedFor: 'build', operation: 'jws'} as const;
  const handle = await local({issuedFor: 'build'}, algorithm), plain = await local({}, algorithm);
  const part = (input: string) => api.encodeBase64Url(text(input));
  const header = part('{"alg":"EdDSA"}'), full = text(`${header}.${part('manifest')}`), empty = text(`${header}.`);
  assert.equal(handle.operationFamily, 'jws');
  assert.equal(value(await verifyBase(handle, value(await signBase(handle, full, jws)), full, jws)), true);
  const signature = value(await plain.sign(algorithm, empty, context()));
  refused(await signBase(handle, empty, jws), 'custody/invalid_data');
  assert.equal(value(await verifyBase(handle, signature, empty, jws)), true);
  for (const bytes of [text(`${part('{"alg":"ES256"}')}.${part('manifest')}`), text(`${header}.!`), text('manifest'), baseOf(await message(), input)]) {
    refused(await signBase(handle, bytes, jws), 'custody/invalid_data');
    refused(await verifyBase(handle, signature, bytes, jws), 'custody/invalid_data');
  }
  refused(await signBase(handle, full, build), 'custody/unsupported_operation');
  for (const spec of [{signatureInput: input}, {components: '("@method")', expiresIn: 60}])
    assert.equal(source(await api.sign(await message(), {label: 'sig', algorithm, issuedFor: 'build', ...spec}, handle)), 'unsupported_operation');
});

test('JWS signing and verification require the exact purpose of the handle', async t => {
  const local = ed25519(t), algorithm = {jws: 'EdDSA'} as const, handle = await local({issuedFor: 'build'}, algorithm), plain = await local({}, algorithm);
  const other = await generated(t, {jws: 'ES256'}, {issuedFor: 'build'}), key = value(await handle.publicKey()), pairs = [['alg', 'EdDSA']], payload = text('manifest');
  const compact = value(await api.JWS.sign(pairs, payload, handle, {issuedFor: 'build'}));
  assert.equal(value(await api.JWS.signProtected(text('{"alg":"EdDSA"}'), payload, handle, {issuedFor: 'build'})), compact);
  const callback = (selector: unknown, bytes: Uint8Array) => plain.sign(selector, bytes, context());
  assert.equal(value(await api.JWS.sign(pairs, payload, callback, {issuedFor: null})), compact);
  for (const [signer, options] of [[handle, {}], [handle, {issuedFor: null}], [handle, {issuedFor: 'audit'}], [plain, {issuedFor: 'build'}], [callback, {issuedFor: 'build'}]] as const) {
    refused(await api.JWS.sign(pairs, payload, signer, options), 'jose/key.issued_for_mismatch');
    refused(await api.JWS.signProtected(text('{"alg":"EdDSA"}'), payload, signer, options), 'jose/key.issued_for_mismatch');
  }
  refused(await api.JWS.sign(pairs, payload, handle, {issuedFor: true}), 'jose/input.invalid_options');
  const verify = (answer: object, extra: object = {requireIssuedFor: 'build'}) => api.JWS.verify(compact, {
    algorithms: ['EdDSA'], timeout: 5000, ...jwsMembers(), key_resolver: () => api.ok({algorithm: 'EdDSA', ...answer}), ...extra,
  });
  assert.deepEqual(value(await verify({key: handle})).payload, payload);
  for (const answer of [{key: plain}, {key}]) for (const extra of [{}, {requireIssuedFor: null}]) value(await verify(answer, extra));
  for (const [answer, extra] of [[{key: handle}, {}], [{key: handle}, {requireIssuedFor: 'audit'}], [{key: plain}, undefined], [{key}, undefined]] as const)
    refused(await verify(answer, extra), 'jose/key.issued_for_mismatch');
  refused(await verify({key: other}), 'jose/key.algorithm_mismatch');
  refused(await verify({key: handle}, {requireIssuedFor: 7}), 'jose/input.invalid_policy');
  let calls = 0;
  const verifier = async () => {calls++; return api.ok(true);};
  for (const answer of [{verify: verifier}, {key: plain, verify: verifier}, {}]) refused(await verify(answer, {}), 'jose/key.key_resolver_failed');
  assert.equal(calls, 0, 'a callback is never a verification key');
});

test('both HTTP signing forms and verification use the assigned purpose', async t => {
  const local = ed25519(t), handle = await local({issuedFor: 'build'}), plain = await local(), key = value(await handle.publicKey()), request = await message();
  for (const form of [{signatureInput: input}, {components: '("@method" "@path")', expiresIn: 60}]) {
    const spec = {label: 'sig', algorithm: 'ed25519', ...form}, signed = value(await api.sign(request, {...spec, issuedFor: 'build'}, handle));
    for (const wrong of [spec, {...spec, issuedFor: null}, {...spec, issuedFor: 'audit'}])
      refused(await api.sign(request, wrong, handle), 'core/input.issued_for_mismatch');
    refused(await api.sign(request, {...spec, issuedFor: 'build'}, plain), 'core/input.issued_for_mismatch');
    refused(await api.sign(request, {...spec, issuedFor: 'build'}, (a: unknown, b: unknown, c: api.Context) => plain.sign(a, b, c)), 'core/input.issued_for_mismatch');
    refused(await api.sign(request, {...spec, issuedFor: 7}, handle), 'core/input.invalid_options');
    const verify = (answer: object, required?: string | null) => api.verify(signed, policy(answer, required), {label: 'sig'});
    for (const answer of [{key: handle}, {key: handle, issuedFor: 'build'}, {key, issuedFor: 'build'}]) value(await verify(answer, 'build'));
    for (const [answer, required] of [[{key: handle}, undefined], [{key: handle}, null], [{key: handle}, 'audit'], [{key: handle, issuedFor: 'audit'}, 'audit'],
      [{key: handle, issuedFor: null}, null], [{key}, 'build'], [{key, issuedFor: 'build'}, null], [{key: plain, issuedFor: 'build'}, 'build']] as const)
      refused(await verify(answer, required), 'core/key.key_issued_for_mismatch');
  }
});

test('an assigned JWS key never verifies an HTTP signature', async t => {
  const local = ed25519(t), algorithm = {jws: 'EdDSA'} as const, plain = await local({}, algorithm), handle = await local({issuedFor: 'build'}, algorithm);
  const key = value(await plain.publicKey()), signed = value(await api.sign(await message(), {label: 'sig', algorithm, signatureInput: input}, plain));
  for (const answer of [{key: handle}, {key, issuedFor: 'build'}])
    refused(await api.verify(signed, policy({algorithm, ...answer}, 'build'), {label: 'sig'}), 'core/key.algorithm_mismatch');
  for (const answer of [{key: plain}, {key}]) value(await api.verify(signed, policy({algorithm, ...answer}), {label: 'sig'}));
});

test('negotiation and Web Bot Auth take the purpose from trusted local choices', async t => {
  const local = ed25519(t), handle = await local({issuedFor: 'build'}), plain = await local(), request = await message();
  const requests = value(api.AcceptSignature.parse('sig=("@method" "@path");tag="audit"', {target: 'request'}));
  const fulfill = (signer: unknown, choice: object) => api.AcceptSignature.fulfill(request, requests,
    () => api.ok({algorithm: 'ed25519', created: null, expires: null, ...choice}), signer);
  const signed = value(await fulfill(handle, {issuedFor: 'build'}));
  value(await api.verify(signed, policy({key: handle}, 'build'), {label: 'sig'}));
  for (const choice of [{}, {issuedFor: null}]) value(await fulfill(plain, choice));
  for (const [signer, choice] of [[handle, {}], [handle, {issuedFor: null}], [handle, {issuedFor: 'audit'}], [plain, {issuedFor: 'build'}], [handle, {issuedFor: 'build', extra: 1}]] as const)
    refused(await fulfill(signer, choice), 'core/negotiation.negotiation_unfulfillable');
  const spec = {
    label: 'sig', agent: {location: 'https://crawler.example', type: 'directory'}, key: value(await handle.publicKey()), algorithm: 'ed25519',
    created: now, expires: now + 60, nonce: 'once',
  };
  value(await api.WebBotAuth.sign(request, {...spec, issuedFor: 'build'}, handle));
  value(await api.WebBotAuth.sign(request, spec, plain));
  for (const wrong of [spec, {...spec, issuedFor: null}, {...spec, issuedFor: 'audit'}])
    refused(await api.WebBotAuth.sign(request, wrong, handle), 'core/input.issued_for_mismatch');
});

test('the Fetch adapter passes the purpose on', async t => {
  const handle = await ed25519(t)({issuedFor: 'build'}), spec = {label: 'sig', algorithm: 'ed25519', components: '("@method" "@path")', expiresIn: 60};
  const sign = (issuedFor: object) => signRequest(new Request('https://example.test/items'), {...spec, ...issuedFor}, handle);
  value(await api.verify(value(await sign({issuedFor: 'build'})).message, policy({key: handle}, 'build'), {label: 'sig'}));
  for (const wrong of [{}, {issuedFor: 'audit'}]) {
    const result = await sign(wrong);
    refused(result, 'adapter/signing_failed');
    assert.equal(!result.ok && result.error.kind === 'adapter' ? result.error.source?.reason : null, 'issued_for_mismatch');
  }
});
socketTest('the Node HTTP adapter passes the purpose on', async t => {
  const handle = await ed25519(t)({issuedFor: 'build'}), spec = {label: 'sig', algorithm: 'ed25519', components: '("@status")', expiresIn: 60};
  const results: api.Result<unknown>[] = [];
  const server = createServer((_request, response) => {
    void (async () => {
      const body = text('ready');
      results.push(await signResponse(response, spec, handle, {body}), await signResponse(response, {...spec, issuedFor: 'build'}, handle, {body}));
      if (!response.writableEnded) response.end();
    })();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const sent = httpRequest({host: '127.0.0.1', port: (server.address() as AddressInfo).port, agent: false});
    sent.end();
    const [response] = await once(sent, 'response') as [import('node:http').IncomingMessage];
    response.resume();
    await once(response, 'end');
    assert.ok(response.headers['signature-input']?.includes('sig=("@status")'));
    refused(results[0]!, 'adapter/signing_failed');
    value(results[1]!);
  } finally {await new Promise<void>(done => {server.close(() => done());});}
});

test('confirmation proves the private half with a fresh challenge and no purpose bypass', async t => {
  const local = ed25519(t), stranger = await generated(t, 'ed25519'), strangerKey = value(await stranger.publicKey());
  for (const algorithm of ['ed25519', {jws: 'EdDSA'}]) {
    const handle = await local({issuedFor: 'build'}, algorithm), key = value(await handle.publicKey());
    assert.equal(value(await handle.confirm(key, context(), {issuedFor: 'build'})), true);
    refused(await handle.confirm(strangerKey, context(), {issuedFor: 'build'}), 'custody/key_mismatch');
    for (const options of [{}, {issuedFor: 'audit'}]) refused(await handle.confirm(key, context(), options), 'custody/issued_for_mismatch');
    refused(await handle.confirm('key', context(), {issuedFor: 'build'}), 'custody/invalid_key');
    refused(await handle.confirm(key, context(), {issuedFor: 'build', operation: 'raw'}), 'custody/invalid_options');
    value(await handle.release());
    refused(await handle.confirm(key, context(), {issuedFor: 'build'}), 'custody/key_not_found');
  }
  // The same public key under another private key: the thumbprint matches and the signature does not.
  const inner = await local(), key = value(await inner.publicKey());
  const impostor = value(api.createKeyHandle('ed25519', custodian(() => stranger, 'none', [], {publicKey: c => inner.publicKey(c)})));
  refused(await impostor.confirm(key, context()), 'custody/invalid_signature');
  const challenges: string[] = [], operations: string[] = [];
  const observed = value(api.createKeyHandle('ed25519', custodian(() => inner, 'none', [], {
    sign: (algorithm, data, c, request) => {challenges.push(Buffer.from(data).toString('latin1')); operations.push(request.operation); return inner.sign(algorithm, data, c);},
  })));
  for (let i = 0; i < 2; i++) value(await observed.confirm(key, context()));
  value(await value(api.createKeyHandle('ed25519', observed)).confirm(key, context()));
  assert.equal(new Set(challenges).size, 3);
  for (const challenge of challenges) {
    assert.equal(challenge.length, 69);
    assert.ok(challenge.startsWith('request-seal custody confirmation v1\0'));
  }
  assert.deepEqual(operations, ['raw', 'raw', 'raw'], 'a custodian without an assignment signs ordinary bytes');
  const pending = value(api.createKeyHandle('ed25519', custodian(() => inner, 'none', [], {sign: () => new Promise(() => {})})));
  refused(await pending.confirm(key, context(50)), 'custody/deadline_exceeded');
  refused(await (await generated(t, 'hmac-sha256')).confirm(key, context()), 'custody/no_public_key');
  refused(await (await generated(t, 'hmac-sha256', {capabilities: ['mac']})).confirm(key, context()), 'custody/unsupported_operation');
});

test('confirmation works for a signing-only JWK', async t => {
  const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign', 'verify']);
  const {kty, crv, x, y, d} = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const handle = value(await api.Custody.local('ecdsa-p256-sha256', {kty, crv, x, y, d, key_ops: ['sign']}));
  t.after(() => handle.release());
  const key = value(await handle.publicKey()), data = text('manifest');
  assert.deepEqual(handle.capabilities, ['sign']);
  assert.equal(value(await handle.confirm(key, context())), true);
  refused(await handle.verify('ecdsa-p256-sha256', value(await handle.sign('ecdsa-p256-sha256', data, context())), data, context()), 'custody/unsupported_operation');
});

test('a declared digest binds the signed bytes before the key is used', async t => {
  const local = ed25519(t), inner = await local({issuedFor: 'build'}), calls: string[] = [], base = baseOf(await message(), input);
  const custom = value(api.createKeyHandle('ed25519', custodian(() => inner, 'signingAssignment', calls), undefined, {issuedFor: 'build'}));
  for (const handle of [inner, custom]) refused(await signBase(handle, base, {...build, declaredDigest: new Uint8Array(32)}), 'custody/digest_mismatch');
  assert.deepEqual(calls, [], 'the custodian saw nothing');
  const declaredDigest = sha256(base), data = new Uint8Array(base);
  const pending = [inner, custom].map(handle => signBase(handle, data, {...build, declaredDigest}));
  declaredDigest.fill(0);
  data.fill(0);
  for (const result of await Promise.all(pending)) assert.equal(value(await verifyBase(inner, value(result), base)), true, 'bytes and digest are copied at the call');
  assert.deepEqual(calls, ['signingAssignment', 'sign']);
});

for (const queries of ['binding', 'signingAssignment', 'both', 'none'] as const satisfies readonly Queries[])
  for (const purpose of [null, 'build']) test(`a custodian with ${queries} queries and purpose ${purpose} is asked before each use`, async t => {
    const local = ed25519(t), inner = await local({issuedFor: purpose}), calls: string[] = [], base = baseOf(await message(), input);
    const made = api.createKeyHandle('ed25519', custodian(() => inner, queries, calls), undefined, {issuedFor: purpose});
    if (queries === 'none' && purpose !== null) {refused(made, 'custody/invalid_handle'); return;}
    const handle = value(made), use = {issuedFor: purpose, operation: 'http'}, query = queries === 'none' ? [] : [queries === 'both' ? 'binding' : queries];
    const signature = value(await signBase(handle, base, use));
    assert.deepEqual(calls.splice(0), [...query, 'sign']);
    value(await verifyBase(handle, signature, base, use));
    assert.deepEqual(calls.splice(0), [...query, 'verify']);
    if (query[0] === 'binding') assert.equal(value(await handle.binding()).issuedFor, purpose);
    else refused(await handle.binding(), 'custody/unsupported_operation');
    calls.length = 0;
    if (query.length === 0) return;
    // The custodian retains another purpose than the handle states.
    const claimed = purpose === null ? 'audit' : null, other = {issuedFor: claimed, operation: 'http'};
    const forged = value(api.createKeyHandle('ed25519', custodian(() => inner, queries, calls), undefined, {issuedFor: claimed}));
    refused(await signBase(forged, base, other), 'custody/key_mismatch');
    refused(await verifyBase(forged, signature, base, other), 'custody/key_mismatch');
    assert.deepEqual(calls, [...query, ...query], 'the key was not used');
  });

test('a malformed assignment never reaches the key', async t => {
  const local = ed25519(t), inner = await local({issuedFor: 'build'}), other = await generated(t, 'ecdsa-p256-sha256', {issuedFor: 'build'});
  const base = baseOf(await message(), input), publicKey = value(await inner.publicKey()), answer = {algorithm: 'ed25519', issuedFor: 'build', publicKey};
  const run = async (binding: () => unknown) => {
    const calls: string[] = [], change = {binding: async () => binding() as api.Result<api.CustodyBinding>};
    const result = await signBase(value(api.createKeyHandle('ed25519', custodian(() => inner, 'none', calls, change), undefined, {issuedFor: 'build'})), base);
    assert.equal(calls.includes('sign'), result.ok);
    return result;
  };
  value(await run(() => api.ok(answer)));
  for (const bad of [undefined, {...answer, extra: 1}, {algorithm: 'ed25519', issuedFor: 'build'}, {...answer, algorithm: 'none'}, {...answer, issuedFor: true},
    {...answer, publicKey: undefined}, {...answer, publicKey: {}}, Object.defineProperty({...answer}, 'issuedFor', {get: () => 'build', enumerable: true})])
    refused(await run(() => api.ok(bad)), 'custody/custodian_failure');
  refused(await run(() => {throw new Error('private');}), 'custody/custodian_failure');
  refused(await run(() => ({ok: 1, value: answer})), 'custody/custodian_failure');
  refused(await run(() => api.ok({...answer, algorithm: other.algorithm})), 'custody/key_mismatch');
});

test('a custodian refuses when its assignment changes between the query and the use', async t => {
  const local = ed25519(t), first = await local({issuedFor: 'build'}), second = await local({issuedFor: 'audit'}), base = baseOf(await message(), input);
  const signature = value(await signBase(first, base));
  for (const use of [(handle: api.KeyHandle) => signBase(handle, base), (handle: api.KeyHandle) => verifyBase(handle, signature, base)]) {
    let held = first;
    const calls: string[] = [], port = custodian(() => held, 'binding', calls);
    const handle = value(api.createKeyHandle('ed25519', {...port, binding: async c => {
      const stated = await port.binding!(c);
      held = second;
      return stated;
    }}, undefined, {issuedFor: 'build'}));
    refused(await use(handle), 'custody/issued_for_mismatch');
    assert.equal(calls.length, 2, 'the query succeeded and the key itself refused');
  }
});

test('the custodian receives the exact request', async t => {
  const local = ed25519(t), inner = await local({issuedFor: 'build'}), twin = await local(), base = baseOf(await message(), input), requests: api.CustodyRequest[] = [];
  const port = custodian(() => inner, 'binding');
  const handle = value(api.createKeyHandle('ed25519', {
    ...port,
    sign: (algorithm, data, c, request) => {
      requests.push(request);
      // The confirmation challenge is the one input outside the key's protocol.
      return request.operation === 'confirm' ? twin.sign(algorithm, data, c) : inner.sign(algorithm, data, c, request);
    },
  }, undefined, {issuedFor: 'build'}));
  value(await signBase(handle, base, {...build, declaredDigest: sha256(base), maxBytes: 4096}));
  value(await signBase(handle, base));
  value(await handle.confirm(value(await inner.publicKey()), context(), {issuedFor: 'build'}));
  const maxBytes = api.Crypto.maxBytesCeiling();
  assert.deepEqual(requests.map(request => ({...request})), [
    {maxBytes, ...build, declaredDigest: sha256(base)}, {maxBytes, ...build}, {maxBytes, issuedFor: 'build', operation: 'confirm'},
  ]);
  assert.ok(requests.every(request => Object.isFrozen(request)));
  // A handle can stand behind another one and keeps its own checks.
  const nested = value(api.createKeyHandle('ed25519', inner, undefined, {issuedFor: 'build'}));
  value(await nested.confirm(value(await inner.publicKey()), context(), {issuedFor: 'build'}));
  value(await verifyBase(nested, value(await signBase(nested, base)), base));
  refused(await signBase(value(api.createKeyHandle('ed25519', inner)), base, {operation: 'http'}), 'custody/key_mismatch');
});

test('exact-key verification uses the key from the answer that stated the assignment', async t => {
  const a = ed25519(t), b = ed25519(t), signer = await a({issuedFor: 'build'}), other = await b({issuedFor: 'build'}), request = await message();
  const spec = {label: 'sig', algorithm: 'ed25519', signatureInput: `${input};expires=1700000060;nonce="one"`};
  const signed = value(await api.sign(request, {...spec, issuedFor: 'build'}, signer));
  const replay = (key: api.KeyHandle, required: string | null = 'build', message = signed) => api.verify(message, policy({key}, required, {
    freshness: {clock: () => now, maxAge: 60, skew: 0, requireExpires: true},
    replay: {namespace: text('orders'), identifier: 'nonce', scope: 'key', store: value(api.createMemoryStore({maxEntries: 4})), timeoutMs: 1000},
  }), {label: 'sig'});
  const calls: string[] = [];
  const wrap = (queries: Queries, change: Partial<api.Custodian>, issuedFor: string | null = 'build', held = signer) =>
    value(api.createKeyHandle('ed25519', custodian(() => held, queries, calls, change), undefined, {issuedFor}));
  // Key A is bound. Key B comes from the separate read, which must not be used.
  value(await replay(wrap('binding', {publicKey: c => {calls.push('publicKey'); return other.publicKey(c);}})));
  assert.deepEqual(calls.splice(0), ['binding', 'verify']);
  const bound = value(await other.publicKey());
  refused(await replay(wrap('none', {binding: async () => api.ok({algorithm: 'ed25519', issuedFor: 'build', publicKey: bound})})), 'core/crypto.invalid_signature');
  calls.length = 0;
  refused(await replay(wrap('signingAssignment', {})), 'core/crypto.verifier_failed');
  refused(await replay(wrap('none', {binding: async () => api.ok({algorithm: 'ed25519', issuedFor: 'build', publicKey: null})})), 'core/crypto.verifier_failed');
  assert.equal(calls.includes('verify'), false);
  calls.length = 0;
  // Without replay, an assignment alone is enough.
  value(await api.verify(signed, policy({key: wrap('signingAssignment', {})}, 'build'), {label: 'sig'}));
  calls.length = 0;
  const plain = await a(), unassigned = value(await api.sign(request, spec, plain));
  value(await replay(wrap('none', {}, null, plain), null, unassigned));
  assert.deepEqual(calls, ['publicKey', 'verify'], 'one public key read');
});

const secret = new Uint8Array(32).fill(7), label = 'ledger operation v1', fields = [text('POST'), text('/items')];
const expected = () => new Uint8Array(createHmac('sha256', secret).update(Buffer.from('ledger operation v1\0\0\0\x04POST\0\0\0\x06/items', 'latin1')).digest());
test('a MAC-only key computes the framed tag and grants nothing else', async t => {
  const options = {capabilities: ['mac'], issuedFor: 'ledger'}, use = {issuedFor: 'ledger'}, material = () => ({hmac: new Uint8Array(secret)});
  const jwk = {kty: 'oct', k: api.encodeBase64Url(secret)};
  const raw = value(await api.Custody.local('hmac-sha256', material(), options)), imported = value(await api.Custody.local({jws: 'HS256'}, jwk, options));
  const unassigned = value(await api.Custody.local('hmac-sha256', material(), {capabilities: ['mac']})), signing = value(await api.Custody.local('hmac-sha256', material(), use));
  t.after(() => Promise.all([raw, imported, unassigned, signing].map(handle => handle.release())));
  for (const handle of [raw, imported]) assert.deepEqual(value(await handle.mac(label, fields, context(), use)), expected());
  assert.deepEqual(value(await unassigned.mac(label, fields, context())), expected());
  const owned = fields.map(field => new Uint8Array(field)), pending = raw.mac(label, owned, context(), use);
  for (const field of owned) field.fill(0);
  assert.deepEqual(value(await pending), expected(), 'fields are copied at the call');
  for (const handle of [raw, await generated(t, 'hmac-sha256', options)]) {
    assert.deepEqual(handle.capabilities, ['mac']);
    assert.equal(value(await handle.mac(label, fields, context(), use)).length, 32);
    for (const wrong of [{}, {issuedFor: 'audit'}]) refused(await handle.mac(label, fields, context(), wrong), 'custody/issued_for_mismatch');
    const base = baseOf(await message(), input), asked = {issuedFor: 'ledger', operation: 'http'};
    refused(await signBase(handle, base, asked), 'custody/unsupported_operation');
    refused(await verifyBase(handle, new Uint8Array(32), base, asked), 'custody/unsupported_operation');
    refused(await handle.saltedIdentity(new Uint8Array(32)), 'custody/unsupported_operation');
    refused(await handle.publicKey(), 'custody/no_public_key');
  }
  refused(await unassigned.mac(label, fields, context(), use), 'custody/issued_for_mismatch');
  refused(await signing.mac(label, fields, context(), use), 'custody/unsupported_operation');
  for (const bad of ['single', '', 'x '.repeat(33), '"quoted label', 'request-seal label', 'tab\tlabel one', 7]) refused(await unassigned.mac(bad, fields, context()), 'custody/invalid_options');
  for (const bad of [[], 'fields', [text('a'), 'b'], Array.from({length: 257}, () => text('a')), [new Uint8Array(1_048_577)], [new Uint8Array(1_048_576), text('a')]])
    refused(await unassigned.mac(label, bad, context()), 'custody/invalid_data');
  value(await unassigned.mac(label, [new Uint8Array(1_048_576)], context()));
  value(await unassigned.release());
  refused(await unassigned.mac(label, fields, context()), 'custody/key_not_found');
});

test('a custom MAC custodian returns one exact tag under its own purpose', async t => {
  const inner = value(await api.Custody.local('hmac-sha256', {hmac: new Uint8Array(secret)}, {capabilities: ['mac'], issuedFor: 'ledger'}));
  t.after(() => inner.release());
  const seen: unknown[] = [], use = {issuedFor: 'ledger'};
  const make = (mac: api.Custodian['mac'], capabilities: readonly api.KeyCapability[] = ['mac']) =>
    api.createKeyHandle('hmac-sha256', {...custodian(() => inner, 'signingAssignment'), ...(mac ? {mac} : {})}, capabilities, use);
  const handle = value(make((name, parts, c, request) => {seen.push(name, parts.length, {...request}); return inner.mac(name, parts, c, {issuedFor: request.issuedFor});}));
  assert.deepEqual(value(await handle.mac(label, fields, context(), use)), expected());
  assert.deepEqual(seen, [label, 2, {maxBytes: 1_048_576, issuedFor: 'ledger', operation: 'raw'}]);
  for (const size of [31, 33]) refused(await value(make(async () => api.ok(new Uint8Array(size)))).mac(label, fields, context(), use), 'custody/custodian_failure');
  refused(make(undefined), 'custody/invalid_handle');
  refused(make(async () => api.ok(new Uint8Array(32)), ['sign', 'mac']), 'custody/invalid_handle');
});

test('an imported key must have the expected thumbprint', async t => {
  const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign', 'verify']);
  const {kty, crv, x, y, d} = await crypto.subtle.exportKey('jwk', pair.privateKey), jwk = {kty, crv, x, y, d};
  const expectedThumbprint = value(await value(await api.PublicKey.import({kty, crv, x, y})).thumbprint());
  const handle = value(await api.Custody.local('ecdsa-p256-sha256', jwk, {expectedThumbprint}));
  t.after(() => handle.release());
  refused(await api.Custody.local('ecdsa-p256-sha256', jwk, {expectedThumbprint: 'A'.repeat(43)}), 'custody/key_mismatch');
  // A public half of another key fails the pin before the possession proof can report the bad pair.
  const stranger = await crypto.subtle.exportKey('jwk', (await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign', 'verify'])).publicKey);
  refused(await api.Custody.local('ecdsa-p256-sha256', {...jwk, x: stranger.x, y: stranger.y}, {expectedThumbprint}), 'custody/key_mismatch');
  refused(await api.Custody.local('hmac-sha256', {hmac: new Uint8Array(secret)}, {expectedThumbprint}), 'custody/key_fingerprint_unknown');
  for (const bad of ['short', 7, undefined]) refused(await api.Custody.local('ecdsa-p256-sha256', jwk, {expectedThumbprint: bad}), 'custody/invalid_options');
  const spki = createPublicKey({key: {kty, crv, x, y} as import('node:crypto').webcrypto.JsonWebKey, format: 'jwk'}), data = text('independent check');
  // The one-shot verify of Deno 2.5 ignores dsaEncoding.
  const signature = value(await handle.sign('ecdsa-p256-sha256', data, context()));
  assert.equal(createVerify('sha256').update(data).verify({key: spki, dsaEncoding: 'ieee-p1363'}, signature), true);
});

test('capability, purpose and approval options belong to matching keys only', async () => {
  const pem = 'not read', hmac = () => ({hmac: new Uint8Array(secret)});
  refused(await api.Custody.local('ed25519', pem, {capabilities: ['mac']}), 'custody/invalid_options');
  for (const capabilities of [['sign'], ['sign', 'mac'], [], 'mac', ['mac', 'mac']]) refused(await api.Custody.local('hmac-sha256', hmac(), {capabilities}), 'custody/invalid_options');
  refused(await api.Custody.local('hmac-sha256', hmac(), {capabilities: ['mac'], admission: {}}), 'custody/invalid_options');
  refused(await api.Custody.local({jwe: 'RSA-OAEP'}, pem, {issuedFor: 'build'}), 'custody/invalid_options');
  refused(await api.Custody.local({jwe: 'RSA-OAEP'}, pem, {admission: {}}), 'custody/unsupported_algorithm');
});
