import test from 'node:test';
import assert from 'node:assert/strict';
import {createPrivateKey, generateKeyPairSync, randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {signRequest, signedFetch} from '../src/adapters/fetch/index.ts';
import {createSshAgent} from '../src/custody/ssh-agent/index.ts';
import {verifyCase} from './support/corpus-verify.ts';
import {approval, context, custodian, ed25519, gateInput, generated, message, now, refused, spent, text, value, type Queries} from './support/custody.ts';
import {agent, crawl, directory, keys, rules, trusting} from './support/directory.ts';
import {jweMembers, jwsMembers} from './support/jose-policy.ts';

const source = (file: string) => readFileSync(new URL(file, new URL('../../../', import.meta.url)), 'utf8');
const other = 'A'.repeat(43);
const empty = value(api.DenySet.create([]));
const input = '("@method" "@path");created=1700000000';
const data = text('payload');
const publicKey = async (handle: api.KeyHandle) => value(await handle.publicKey());
const thumbprint = async (key: api.PublicKey) => value(await key.thumbprint());
const denying = async (...keys: api.PublicKey[]) => value(api.DenySet.create(await Promise.all(keys.map(thumbprint))));
/** The published key of RFC 8037 Appendix A, and its thumbprint from Appendix A.3. */
const listed = 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k';
async function publishedKey(): Promise<api.PublicKey> {
  const {kty, crv, x} = JSON.parse(source('corpus/sources/rfc8037/rfc8037.json')) as Record<string, unknown>;
  return value(await api.PublicKey.import({kty, crv, x}));
}
/** A handle over a real key whose custodian advertises another public key and records its calls. */
function observed(held: api.KeyHandle, advertised: api.PublicKey, queries: Queries, calls: string[], change: Partial<api.Custodian> = {}): api.KeyHandle {
  return value(api.createKeyHandle(held.algorithm, custodian(() => held, queries, calls, {
    publicKey: async () => {calls.push('publicKey'); return api.ok(advertised);}, ...change,
  })));
}
const verify = (handle: api.KeyHandle, signature: unknown, options: object) => handle.verify(handle.algorithm, signature, data, context(), options);
function policy(key: unknown, changes: object = {}): api.Policy {
  return value(api.Policy.create({
    algorithms: ['ed25519', 'hmac-sha256'], components: '("@method" "@path")', keyResolver: () => api.ok({algorithm: 'ed25519', key}),
    freshness: 'not_evaluated', content: 'not_required', replay: 'not_required', ...changes,
  }));
}
/** Values that look like a set and do not have its brand. */
const forged = (): readonly unknown[] => [[], [listed], {}, {entries: new Set([listed])}, new Set([listed]), Object.create(empty), undefined, true, 'deny'];

test('a set admits only canonical SHA-256 thumbprints and hides them', async () => {
  const key = await publishedKey(), entries = [listed, listed], set = value(api.DenySet.create(entries));
  assert.equal(await thumbprint(key), listed);
  entries[0] = other;
  entries.pop();
  refused(await api.DenySet.check(set, key), 'core/key.key_denied');
  assert.equal(value(await api.DenySet.check(empty, key)), true);
  for (const unknown of [null, listed, {...key}]) refused(await api.DenySet.check(empty, unknown), 'core/key.key_fingerprint_unknown');
  for (const bad of forged()) refused(await api.DenySet.check(bad, key), 'core/input.invalid_options');
  assert.equal(value(await api.DenySet.check(null, null)), true);

  let reads = 0;
  const accessor: unknown[] = [];
  Object.defineProperty(accessor, 0, {enumerable: true, get: () => {reads++; return listed;}});
  const sparse: unknown[] = [];
  sparse[1] = listed;
  // The last character of a canonical thumbprint has two unused zero bits.
  for (const bad of [null, listed, {0: listed, length: 1}, new Set([listed]), [listed.slice(0, 42) + 'l'], [listed + '='], [listed + 'A'], [listed.slice(0, 42)],
    [new Uint8Array(32)], [listed, 7], accessor, sparse, Array.from({length: 65_537}, () => listed)])
    refused(api.DenySet.create(bad), 'core/input.invalid_options');
  assert.equal(reads, 0);

  assert.ok(api.isDenySet(set) && Object.isFrozen(set));
  assert.equal(api.isDenySet({...set}), false);
  assert.equal(JSON.stringify(set), '{"kind":"DenySet"}');
  assert.ok(!inspect(set).includes(listed.slice(0, 8)));
  const published = api.DenySet.publishedTestKeys();
  assert.equal(published.length, 4);
  assert.ok(Object.isFrozen(published));
  value(api.DenySet.create(published));
});

test('direct verification refuses a denied key before it reads the signature', async t => {
  const handle = await ed25519(t)(), key = await publicKey(handle), deny = await denying(key);
  const signature = value(await handle.sign('ed25519', data, context()));
  for (const options of [{}, {deny: null}, {deny: empty}]) {
    value(await api.Crypto.verify('ed25519', key, signature, data, options));
    value(await api.Crypto.verify('ed25519', handle, signature, data, options));
    value(await verify(handle, signature, options));
  }
  for (const bytes of [signature, new Uint8Array(1)]) {
    refused(await api.Crypto.verify('ed25519', key, bytes, data, {deny}), 'crypto/key_denied');
    refused(await api.Crypto.verify('ed25519', handle, bytes, data, {deny}), 'crypto/key_denied');
    refused(await verify(handle, bytes, {deny}), 'custody/key_denied');
  }
  refused(await api.Crypto.verify('ed25519', key, new Uint8Array(1), data, {deny: empty}), 'crypto/invalid_signature');
  for (const bad of forged()) {
    refused(await api.Crypto.verify('ed25519', key, signature, data, {deny: bad}), 'crypto/invalid_options');
    refused(await verify(handle, signature, {deny: bad}), 'custody/invalid_options');
  }
  refused(await handle.sign('ed25519', data, context(), {deny: empty}), 'custody/invalid_options');

  const secret = await generated(t, 'hmac-sha256'), tag = value(await secret.sign('hmac-sha256', data, context()));
  value(await verify(secret, tag, {}));
  refused(await verify(secret, tag, {deny: empty}), 'custody/key_fingerprint_unknown');
  refused(await api.Crypto.verify('hmac-sha256', secret, tag, data, {deny: empty}), 'crypto/key_fingerprint_unknown');
});

test('screening uses the key of the custodian\'s own assignment and keeps its approval', async t => {
  const first = await generated(t, 'ed25519'), second = await generated(t, 'ed25519');
  const advertised = await publicKey(first), bound = await publicKey(second);
  const byFirst = value(await first.sign('ed25519', data, context())), bySecond = value(await second.sign('ed25519', data, context()));
  const calls: string[] = [], took = () => calls.splice(0);
  const legacy = observed(second, advertised, 'none', calls), stated = observed(second, advertised, 'binding', calls);

  value(await verify(legacy, bySecond, {}));
  assert.deepEqual(took(), ['verify']);
  refused(await verify(legacy, byFirst, {deny: await denying(advertised)}), 'custody/key_denied');
  assert.deepEqual(took(), ['publicKey'], 'the custodian is not asked about a denied key');
  // Custody approves only its own key, and the advertised key must then prove the same signature.
  for (const signature of [byFirst, bySecond]) {
    refused(await verify(legacy, signature, {deny: empty}), 'custody/invalid_signature');
    assert.deepEqual(took(), ['publicKey', 'verify']);
  }
  value(await verify(stated, bySecond, {deny: await denying(advertised)}));
  assert.deepEqual(took(), ['binding', 'verify'], 'a stated key is never read again');
  refused(await verify(stated, bySecond, {deny: await denying(bound)}), 'custody/key_denied');
  assert.deepEqual(took(), ['binding']);

  const silent = observed(second, bound, 'signingAssignment', calls);
  refused(await verify(silent, bySecond, {deny: empty}), 'custody/unsupported_operation');
  assert.ok(!took().some(call => call === 'verify' || call === 'publicKey'));
  const unreadable = observed(second, bound, 'none', calls, {publicKey: async () => {throw new Error('private');}});
  refused(await verify(unreadable, bySecond, {deny: empty}), 'custody/key_fingerprint_unknown');
  assert.deepEqual(took(), []);
});

test('wrappers and approvals pass the question to the innermost custodian', async t => {
  const held = await generated(t, 'ed25519'), key = await publicKey(held), deny = await denying(key), request = await message();
  const signature = value(await held.sign('ed25519', data, context()));
  for (const [queries, asked] of [['none', 'publicKey'], ['binding', 'binding']] as const) {
    const a = await approval(), calls: string[] = [], ports: string[] = [];
    const inner = observed(held, key, queries, calls);
    const nested = value(api.createKeyHandle('ed25519', value(api.createKeyHandle('ed25519', inner))));
    calls.length = 0;
    value(await verify(nested, signature, {deny: empty}));
    assert.equal(calls.filter(call => call === asked).length >= 1 && calls.includes('verify'), true);
    calls.length = 0;
    refused(await verify(nested, signature, {deny}), 'custody/key_denied');
    assert.deepEqual(calls, [asked]);

    const gate = value(await api.Gate.wrap(nested, {...a.config, port: () => {ports.push('port'); return {ok: true, value: a.admission};}}));
    const wrapped = value(api.createKeyHandle('ed25519', gate, ['sign'])), spec = {label: 'sig', algorithm: 'ed25519', signatureInput: gateInput};
    for (const signer of [gate, wrapped]) {
      calls.length = 0;
      refused(await api.sign(a.request, {...spec, deny}, signer), 'core/input.key_denied');
      assert.deepEqual(calls, [asked], 'one question and no signature');
    }
    assert.deepEqual(ports, [], 'no approval is asked for');
    value(await api.sign(a.request, {...spec, deny: empty}, wrapped));
    assert.deepEqual(ports, ['port']);
    assert.equal(await spent(a.store), 1, 'only the accepted signature spends the decision');
  }
  const silent = value(api.createKeyHandle('ed25519', observed(held, key, 'signingAssignment', [])));
  const result = await api.sign(request, {label: 'sig', algorithm: 'ed25519', signatureInput: input, deny: empty}, silent);
  refused(result, 'core/crypto.signing_failed');
  assert.equal(!result.ok && result.error.kind === 'core' ? result.error.source?.reason : null, 'unsupported_operation');
});

test('HTTP and Web Bot Auth signing refuse the bound signer before it signs', async t => {
  const held = await generated(t, 'ed25519'), key = await publicKey(held), declared = await publicKey(await generated(t, 'ed25519'));
  const calls: string[] = [], signer = observed(held, declared, 'binding', calls), deny = await denying(key), request = await message();
  const signatures = () => calls.splice(0).filter(call => call === 'sign').length, clock = {clock: () => now}, components = '("@method" "@path")';
  const callback = (algorithm: unknown, bytes: unknown, c: api.Context) => {calls.push('sign'); return held.sign(algorithm, bytes, c);};
  for (const [form, options] of [[{signatureInput: input}, {}], [{components, expiresIn: 60}, clock], [{components, parameters: {expiresIn: 60}}, clock]] as const) {
    const spec = {label: 'sig', algorithm: 'ed25519', ...form};
    refused(await api.sign(request, {...spec, deny}, signer, options), 'core/input.key_denied');
    refused(await api.sign(request, {...spec, deny: empty}, callback, options), 'core/input.key_fingerprint_unknown');
    for (const bad of forged()) refused(await api.sign(request, {...spec, deny: bad}, signer, options), 'core/input.invalid_options');
    assert.equal(signatures(), 0);
    for (const allowed of [{}, {deny: null}, {deny: await denying(declared)}]) value(await api.sign(request, {...spec, ...allowed}, signer, options));
    value(await api.sign(request, spec, callback, options));
    assert.equal(signatures(), 4);
  }
  const secret = await generated(t, 'hmac-sha256');
  refused(await api.sign(request, {label: 'sig', algorithm: 'hmac-sha256', signatureInput: input, deny: empty}, secret), 'core/input.key_fingerprint_unknown');

  const spec = {label: 'agent', agent: {location: 'https://crawler.example', type: 'directory'}, algorithm: 'ed25519', created: now, expires: now + 60, nonce: 'crawl'};
  // The declared key is screened first, even when it does not fit the algorithm.
  for (const change of [{}, {algorithm: 'rsa-pss-sha512'}])
    refused(await api.WebBotAuth.sign(request, {...spec, ...change, key: declared, deny: await denying(declared)}, signer), 'core/input.key_denied');
  assert.deepEqual(calls, [], 'the signer is not asked about a denied declared key');
  refused(await api.WebBotAuth.sign(request, {...spec, key: declared, deny}, signer), 'core/input.key_denied');
  refused(await api.WebBotAuth.sign(request, {...spec, key, deny: empty}, callback), 'core/input.key_fingerprint_unknown');
  refused(await api.WebBotAuth.sign(request, {...spec, key, deny: [listed]}, signer), 'core/input.invalid_options');
  assert.equal(signatures(), 0);
  value(await api.WebBotAuth.sign(request, {...spec, key, deny: empty}, signer));
  assert.equal(signatures(), 1);
});

test('the Fetch adapter keeps the branded set beside its copied choices', async t => {
  const handle = await ed25519(t)(), deny = await denying(await publicKey(handle)), url = 'https://example.test/items';
  const spec = {label: 'sig', algorithm: 'ed25519', components: '("@method" "@path")', expiresIn: 60};
  value(await signRequest(new Request(url), {...spec, deny: empty}, handle));
  const denied = await signRequest(new Request(url), {...spec, deny}, handle);
  refused(denied, 'adapter/signing_failed');
  assert.equal(!denied.ok && denied.error.kind === 'adapter' ? denied.error.source?.reason : null, 'key_denied');
  for (const bad of forged()) refused(await signRequest(new Request(url), {...spec, deny: bad}, handle), 'adapter/invalid_options');
  // The spec passes through the adapter twice here. The address is never contacted.
  const sent = await signedFetch('https://127.0.0.1:1/items', {}, {spec: {...spec, deny}, signer: handle});
  refused(sent, 'adapter/signing_failed');
});

test('HTTP verification screens the resolved key before the cryptography and the claim', async t => {
  const handle = await ed25519(t)(), key = await publicKey(handle), deny = await denying(key), request = await message();
  const signatureInput = `${input};expires=${now + 60};nonce="one"`;
  const signed = value(await api.sign(request, {label: 'sig', algorithm: 'ed25519', signatureInput}, handle));
  const store = value(api.createMemoryStore({maxEntries: 4}));
  const checked = {
    freshness: {clock: () => now, maxAge: 60, skew: 0, requireExpires: true},
    replay: {identifier: 'nonce', scope: 'key', namespace: text('orders'), store, timeoutMs: 5000},
  };
  const run = (resolved: unknown, changes: object, given = signed) => api.verify(given, policy(resolved, changes), {label: 'sig'});
  const broken = value(api.Message.create({...signed, fields: signed.fields.map(field => field.name.toLowerCase() === 'signature'
    ? value(api.FieldOccurrence.create({name: field.name, section: 'headers', value: `sig=:${Buffer.alloc(64, 1).toString('base64')}:`})) : field)}));
  for (const resolved of [key, handle]) {
    refused(await run(resolved, {...checked, deny}), 'core/key.key_denied');
    refused(await run(resolved, {deny}, broken), 'core/key.key_denied');
    refused(await run(resolved, {deny: empty}, broken), 'core/crypto.invalid_signature');
    value(await run(resolved, {deny: empty}));
  }
  value(await run(handle, {...checked, deny: empty}));
  refused(await run(key, {...checked, deny: empty}), 'core/replay.replayed', 'the refused attempts had spent no claim');

  // The caller's handle claims verification. Its custodian still grants signing only.
  const signing = value(api.createKeyHandle('ed25519', custodian(() => handle, 'binding'), ['sign']));
  const claiming = value(api.createKeyHandle('ed25519', custodian(() => signing, 'binding')));
  refused(await run(claiming, {deny: empty}), 'core/crypto.verifier_failed');
  const secret = await generated(t, 'hmac-sha256');
  const tagged = value(await api.sign(request, {label: 'sig', algorithm: 'hmac-sha256', signatureInput}, secret));
  const shared = {keyResolver: () => api.ok({algorithm: 'hmac-sha256', key: secret})};
  value(await run(secret, shared, tagged));
  refused(await run(secret, {...shared, deny: empty}, tagged), 'core/key.key_fingerprint_unknown');
  for (const bad of forged()) refused(api.Policy.create({
    algorithms: ['ed25519'], components: '()', keyResolver: () => api.ok(null), freshness: 'not_evaluated', content: 'not_required', replay: 'not_required', deny: bad,
  }), 'core/input.invalid_policy');
  assert.equal(policy(key).deny, null);
});

test('a slot\'s set disqualifies one signature and leaves another slot free to count it', async t => {
  const local = ed25519(t), handle = await local(), key = await publicKey(handle), deny = await denying(key);
  const signed = value(await api.sign(await message(), {label: 'sig', algorithm: 'ed25519', signatureInput: input}, handle));
  const run = async (slots: readonly Readonly<{id: string; deny: api.DenySet | null}>[]) => api.verifyQuorum(signed, value(api.Quorum.create({
    mode: {threshold: 1}, unit: 'key', unexpected: 'ignore', invalid: 'ignore', replay: 'not_required',
    slots: slots.map(slot => ({id: slot.id, required: false, policy: policy(key, {deny: slot.deny})})),
  })));
  const verdict = value(await run([{id: 'closed', deny}, {id: 'open', deny: empty}]));
  assert.deepEqual(verdict.qualifying.map(({slot, label}) => [slot, label]), [['open', 'sig']]);
  const none = await run([{id: 'closed', deny}]);
  refused(none, 'core/quorum.quorum_not_met');
});

test('both JWS signing forms and JWS verification screen the key', async t => {
  const algorithm = {jws: 'EdDSA'} as const, held = await generated(t, algorithm), key = await publicKey(held), deny = await denying(key);
  const calls: string[] = [], signer = observed(held, key, 'binding', calls);
  const signatures = () => calls.splice(0).filter(call => call === 'sign').length;
  const callback = (selector: unknown, bytes: unknown) => {calls.push('sign'); return held.sign(selector, bytes, context());};
  const verifying = (compact: string, resolved: unknown, extra: object = {}, name = 'EdDSA') =>
    api.JWS.verify(compact, {algorithms: [name], timeout: 5000, ...jwsMembers(), key_resolver: () => api.ok({algorithm: name, key: resolved}), ...extra});
  for (const sign of [
    (signing: unknown, options: object) => api.JWS.sign([['alg', 'EdDSA']], data, signing, options),
    (signing: unknown, options: object) => api.JWS.signProtected(text('{"alg":"EdDSA"}'), data, signing, options),
  ]) {
    refused(await sign(signer, {deny}), 'jose/input.key_denied');
    refused(await sign(callback, {deny: empty}), 'jose/input.key_fingerprint_unknown');
    for (const bad of forged()) refused(await sign(signer, {deny: bad}), 'jose/input.invalid_options');
    assert.equal(signatures(), 0);
    const compact = value(await sign(signer, {}));
    assert.equal(value(await sign(signer, {deny: empty})), compact);
    assert.equal(value(await sign(callback, {deny: null})), compact);
    assert.equal(signatures(), 3);
    for (const resolved of [key, held]) {
      value(await verifying(compact, resolved, {deny: empty}));
      for (const wire of [compact, compact.slice(0, -8) + 'AAAAAAAA']) refused(await verifying(wire, resolved, {deny}), 'jose/key.key_denied');
      refused(await verifying(compact, resolved, {deny: [listed]}), 'jose/input.invalid_policy');
    }
  }
  const secret = value(await api.Custody.local({jws: 'HS256'}, {hmac: new Uint8Array(randomBytes(32))}));
  t.after(() => secret.release());
  const shared = value(await api.JWS.sign([['alg', 'HS256']], data, secret));
  refused(await api.JWS.sign([['alg', 'HS256']], data, secret, {deny: empty}), 'jose/input.key_fingerprint_unknown');
  value(await verifying(shared, secret, {}, 'HS256'));
  refused(await verifying(shared, secret, {deny: empty}, 'HS256'), 'jose/key.key_fingerprint_unknown');
});

test('a set of 65,536 entries screens signing and verification', async t => {
  const held = await generated(t, {jws: 'EdDSA'}), key = await publicKey(held), pairs = [['alg', 'EdDSA']];
  const entries = Array.from({length: 65_535}, (_, i) => {
    const bytes = Buffer.alloc(32);
    bytes.writeUInt32BE(i + 1, 28);
    return bytes.toString('base64url');
  });
  const compact = value(await api.JWS.sign(pairs, data, held, {deny: value(api.DenySet.create(entries))}));
  const full = value(api.DenySet.create([...entries, await thumbprint(key)]));
  refused(await api.JWS.sign(pairs, data, held, {deny: full}), 'jose/input.key_denied');
  refused(await api.JWS.verify(compact, {algorithms: ['EdDSA'], timeout: 5000, ...jwsMembers(), key_resolver: () => api.ok({algorithm: 'EdDSA', key}), deny: full}), 'jose/key.key_denied');
});

test('JWE encryption under a set needs an allowed public key', async t => {
  const handle = await generated(t, {jwe: 'RSA-OAEP-256'}, {bits: 2048}), key = await publicKey(handle), pairs = [['alg', 'RSA-OAEP-256'], ['enc', 'A128GCM']];
  refused(await api.JWE.encrypt(pairs, data, key, {deny: await denying(key)}), 'jose/input.key_denied');
  refused(await api.JWE.encrypt(pairs, data, handle, {deny: empty}), 'jose/input.key_fingerprint_unknown');
  for (const bad of forged()) refused(await api.JWE.encrypt(pairs, data, key, {deny: bad}), 'jose/input.invalid_options');
  for (const options of [{}, {deny: null}, {deny: empty}]) {
    const compact = value(await api.JWE.encrypt(pairs, data, key, options));
    const opened = value(await api.JWE.decrypt(compact, {
      algorithms: ['RSA-OAEP-256'], encryption: ['A128GCM'], timeout: 5000, max_plaintext: 1024, ...jweMembers(), key_resolver: () => api.ok({algorithm: 'RSA-OAEP-256', key: handle}),
    }));
    assert.deepEqual(opened.plaintext, data);
  }
});

for (const name of ['deny-allow-other-key', 'deny-resolved-key', 'deny-symmetric-key']) test(`corpus case verify/${name}`, async t => {
  const {message: signed, label, policy: configured, expected} = await verifyCase(t, source, `corpus/cases/verify/${name}.json`);
  const result = await api.verify(signed, configured(), {label});
  if (expected.rule_id) refused(result, expected.rule_id);
  else assert.equal(value(result).signature.crypto, 'valid');
});

type SeedCheck = Readonly<{inputs: Readonly<{deny: readonly string[]; expected_thumbprint: string}>; expected: Readonly<{rule_id?: string; thumbprint?: string}>}>;
for (const name of ['seed-check-match', 'seed-check-mismatch', 'seed-check-denied']) test(`the inputs of corpus case custody/${name} load a local key`, async t => {
  const {inputs, expected} = JSON.parse(source(`corpus/cases/custody/${name}.json`)) as SeedCheck;
  const jwk: unknown = JSON.parse(source('corpus/sources/rfc8037/rfc8037.json'));
  const loaded = await api.Custody.local('ed25519', jwk, {deny: value(api.DenySet.create(inputs.deny)), expectedThumbprint: inputs.expected_thumbprint});
  if (expected.rule_id) {refused(loaded, expected.rule_id); return;}
  const handle = value(loaded);
  t.after(() => handle.release());
  assert.equal(await thumbprint(await publicKey(handle)), expected.thumbprint);
});

test('a key is screened before its private half is proved or the agent is contacted', async t => {
  const pair = () => generateKeyPairSync('ed25519').privateKey.export({format: 'jwk'}), {kty, crv, d} = pair(), {x} = pair();
  const mixed = {kty, crv, d, x}, stated = value(await api.PublicKey.import({kty, crv, x})), deny = await denying(stated), expectedThumbprint = await thumbprint(stated);
  // The private half does not belong to this public key. Only a screened key hides that.
  refused(await api.Custody.local('ed25519', mixed), 'custody/invalid_key');
  refused(await api.Custody.local('ed25519', mixed, {deny: empty}), 'custody/invalid_key');
  refused(await api.Custody.local('ed25519', mixed, {deny}), 'custody/key_denied');
  for (const expected of [expectedThumbprint, other]) refused(await api.Custody.local('ed25519', mixed, {deny, expectedThumbprint: expected}), 'custody/key_denied');
  refused(await api.Custody.local('ed25519', mixed, {deny: empty, expectedThumbprint: other}), 'custody/key_mismatch');
  refused(await api.Custody.local('ed25519', mixed, {expectedThumbprint: listed.slice(0, 42) + 'l'}), 'custody/invalid_options');
  refused(await api.Custody.local('hmac-sha256', {hmac: new Uint8Array(randomBytes(32))}, {deny: empty}), 'custody/key_fingerprint_unknown');
  for (const bad of forged()) refused(await api.Custody.local('ed25519', mixed, {deny: bad}), 'custody/invalid_options');
  refused(await api.Custody.generate('ed25519', {deny: empty}), 'custody/invalid_options');
  refused(await createSshAgent('ed25519', '/unused-agent.sock', stated, {deny}), 'custody/key_denied');
  refused(await createSshAgent('ed25519', '/unused-agent.sock', stated, {deny: [listed]}), 'custody/invalid_options');
  const loaded = value(await api.Custody.local('ed25519', pair(), {deny}));
  t.after(() => loaded.release());
});

test('a denied directory signer refuses the keys that the directory introduced', async t => {
  const [a, b, c] = [await keys(), await keys(), await keys()], signed = await crawl(t, c);
  const set = value(await directory([a, b, c], [a, b])), only = value(await directory([a, c], [a])), open = value(await directory([c], []));
  for (const entry of Object.values(set.keys)) {
    assert.deepEqual(entry.proofSigners, [a.kid, b.kid].sort(), 'every entry carries the complete list');
    assert.ok(Object.isFrozen(entry.proofSigners));
  }
  assert.deepEqual(value(await set.lookup(c.kid, ['ed25519'], now)).proofSigners, [a.kid, b.kid].sort());
  assert.deepEqual(Object.values(open.keys).map(entry => entry.proofSigners), [[]]);

  let fallbacks = 0;
  const unresolved = {heldKeys: () => {fallbacks++; return api.ok({algorithm: 'ed25519', key: c.key});}};
  const run = async (agents: unknown, changes: object) => api.WebBotAuth.verify(signed, trusting(agents, {unresolved, ...changes}));
  const deny = await denying(b.key);
  refused(await run(() => api.ok(set), {deny}), 'core/key.key_denied');
  refused(await run(() => api.ok(set), {deny: await denying(c.key)}), 'core/key.key_denied', 'the serving key itself');
  for (const [served, changes] of [[set, {}], [set, {deny: null}], [set, {deny: empty}], [only, {deny}], [open, {deny}]] as const) {
    const result = value(await run(() => api.ok(served), changes));
    assert.equal(result.signatures.agent!.principal.kind, 'agent');
  }
  assert.equal(fallbacks, 0, 'a refusal does not fall back to a held key');
  // A held key is screened too.
  const held = (changes: object) => run(() => api.ok(null), changes);
  value(await held({deny}));
  refused(await held({deny: await denying(c.key)}), 'core/key.key_denied');
  for (const bad of forged()) refused(api.WebBotAuth.Policy.create(rules(() => api.ok(null), {deny: bad})), 'core/input.invalid_policy');
});

test('a cached directory keeps its signers, and each policy applies its own set', async t => {
  const [a, b, c] = [await keys(), await keys(), await keys()], signed = await crawl(t, c);
  let fetches = 0;
  const cache = value(api.createCache({clock: () => now, fetch: () => {fetches++; return directory([a, b, c], [a, b]);}}));
  t.after(() => cache.close());
  const configured = value(api.DiscoverySource.create({type: 'directory', location: agent}));
  const run = async (deny: api.DenySet | null) => api.WebBotAuth.verify(signed, trusting(() => api.ok(configured), {cache, deny}));
  value(await run(null));
  refused(await run(await denying(b.key)), 'core/key.key_denied');
  value(await run(empty));
  assert.equal(fetches, 1);
});

test('a published test key that signed a directory is refused before a denied one', async t => {
  // RFC 9421 Appendix B.1.4.
  const published = await keys(createPrivateKey(source('corpus/sources/rfc9421/keys/ed25519_private.pem'))), c = await keys();
  assert.ok(api.DenySet.publishedTestKeys().includes(published.kid));
  const set = value(await directory([published, c], [published])), signed = await crawl(t, c), deny = await denying(published.key);
  const run = async (changes: object) => api.WebBotAuth.verify(signed, trusting(() => api.ok(set), changes));
  for (const changes of [{}, {deny: empty}, {deny}]) refused(await run(changes), 'core/policy.test_key_rejected');
  refused(await run({testKeys: 'allow', deny}), 'core/key.key_denied');
  value(await run({testKeys: 'allow', deny: empty}));
});
