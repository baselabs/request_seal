import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {digestKey, framedKey, join, lp, nonce, salted, symmetric, text, spkiDer, thumbprint, thumbprintScope} from './support/replay-frames.ts';

function value<T>(result: api.Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
function refused(result: api.Result<unknown>, kind: string, reason: string, name = reason): void {
  assert.ok(!result.ok, `${name}: expected ${reason}`);
  assert.equal(result.error.kind, kind, name);
  assert.equal(result.error.reason, reason, name);
}
const secret = new Uint8Array(32).fill(7), otherSecret = new Uint8Array(32).fill(8);
const salt = Uint8Array.from({length: 32}, (_, i) => i), otherSalt = new Uint8Array(32).fill(9);
const NAMESPACE = new Uint8Array([0, 255, 128]);
/** HMAC-SHA256 over the documented domain and length-prefixed salt, computed by Node. */
const tagOf = (key: Uint8Array, under: Uint8Array) =>
  new Uint8Array(createHmac('sha256', key).update(join(text('request-seal key-identity v1'), lp(under))).digest());
const local = async (hmac: Uint8Array, options: object = {}, algorithm: unknown = 'hmac-sha256') =>
  value(await api.Custody.local(algorithm, {hmac: new Uint8Array(hmac), ...options}));
const identityOf = (tag: Uint8Array, under: Uint8Array) => value(api.KeyIdentity.symmetric(tag, {salt: under}));
const same = (a: api.KeyIdentity, b: api.KeyIdentity) => value(api.KeyIdentity.same(a, b));
const crypt = (name: string) => readFile('test/fixtures/upstream/crypto/' + name, 'utf8');

/** The operations of a real handle, without the optional salted one. */
function port(handle: api.KeyHandle): api.Custodian {
  return {sign: handle.sign.bind(handle), verify: handle.verify.bind(handle), publicKey: handle.publicKey.bind(handle),
    identity: handle.identity.bind(handle), unwrap: handle.unwrap.bind(handle), release: async () => api.ok(true as const)};
}
/** A handle that verifies with the real key and replaces chosen custodian operations. */
const custodian = (handle: api.KeyHandle, change: Partial<api.Custodian>): api.KeyHandle =>
  value(api.createKeyHandle(handle.algorithm, {...port(handle), ...change}));
function setup() {
  const claims: api.ReplayClaim[] = [], memory = value(api.createMemoryStore({maxEntries: 100}));
  const store: api.ReplayStore = {identity: 'recording', sweep: memory.sweep, claim: (claim, c) => {claims.push(claim); return memory.claim(claim, c);}};
  const signed = async (signer: api.KeyHandle, algorithm: string = 'hmac-sha256') => value(await api.sign(
    value(await api.Message.request('GET', 'https://example.com/', [], '')),
    {label: 's', algorithm, signatureInput: '("@method");created=100;expires=110;nonce="one"'}, signer));
  const run = (request: api.Message, key: unknown, options: Readonly<{salt?: Uint8Array | null; answer?: object; replay?: object; context?: api.Context; algorithm?: string}> = {}) =>
    api.verify(request, value(api.Policy.create({
      algorithms: ['hmac-sha256', 'ed25519'], components: '("@method")',
      keyResolver: () => api.ok({algorithm: options.algorithm ?? 'hmac-sha256', key, ...options.answer}),
      freshness: {clock: () => 100, maxAge: 60, skew: 0, requireExpires: true}, content: 'not_required',
      replay: {scope: 'key', identifier: 'nonce', namespace: NAMESPACE, store, timeoutMs: 5000, ...options.replay},
      ...(options.salt === undefined ? {keyIdentitySalt: salt} : options.salt === null ? {} : {keyIdentitySalt: options.salt}),
    })), {label: 's', ...(options.context ? {context: options.context} : {})});
  return {claims, signed, run};
}

test('a local HMAC handle computes the documented tag inside custody', async () => {
  const one = await local(secret), jose = await local(secret, {identity: 'named'}, {jws: 'HS256'}), different = await local(otherSecret);
  const asymmetric = value(await api.Custody.local('ed25519', await crypt('ed25519_private.pem')));
  try {
    const expected = identityOf(tagOf(secret, salt), salt), tag = value(await one.saltedIdentity(salt));
    assert.equal(tag.kind, 'symmetric');
    assert.equal(same(tag, expected), true);
    assert.equal(same(value(await jose.saltedIdentity(salt)), expected), true, 'a stated identity and another algorithm name change nothing');
    assert.equal(same(value(await different.saltedIdentity(salt)), expected), false);
    assert.equal(same(value(await different.saltedIdentity(salt)), identityOf(tagOf(otherSecret, salt), salt)), true);
    assert.equal(same(value(await one.saltedIdentity(otherSalt)), expected), false);
    const owned = new Uint8Array(salt), pending = one.saltedIdentity(owned);
    owned.fill(0);
    assert.equal(same(value(await pending), expected), true, 'the salt is copied at the call');
    for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(), 'x'.repeat(32), Array.from(salt), null, undefined])
      refused(await one.saltedIdentity(bad), 'custody', 'invalid_options');
    refused(await asymmetric.saltedIdentity(salt), 'custody', 'unsupported_operation');
    await one.release();
    refused(await one.saltedIdentity(salt), 'custody', 'key_not_found');
  } finally {for (const handle of [one, jose, different, asymmetric]) await handle.release();}
});

test('identities match only with equal values under equal salts', () => {
  const tag = tagOf(secret, salt), salted = identityOf(tag, salt), plain = value(api.KeyIdentity.symmetric(tag));
  assert.equal(same(salted, identityOf(tag, salt)), true);
  assert.equal(same(plain, value(api.KeyIdentity.symmetric(tag))), true);
  for (const other of [identityOf(tag, otherSalt), identityOf(tagOf(otherSecret, salt), salt), plain, value(api.KeyIdentity.unknown())]) {
    assert.equal(same(salted, other), false);
    assert.equal(same(other, salted), false);
  }
  for (const [bytes, options] of [[tag.subarray(1), {salt}], [join(tag, tag), {salt}], ['name', {salt}], [tag, {salt: salt.subarray(1)}], [tag, {salt: null}], [tag, {salt: undefined}], [tag, {pepper: salt}]] as const)
    refused(api.KeyIdentity.symmetric(bytes, options), 'custody', 'invalid_options');
  const owned = new Uint8Array(salt), copied = identityOf(tag, owned);
  owned.fill(0);
  assert.equal(same(copied, salted), true);
  assert.equal(JSON.stringify(salted), '{"kind":"symmetric"}');
  const printed = inspect(salted, {showHidden: true, depth: 8});
  for (const bytes of [tag, salt]) for (const form of [Buffer.from(bytes).toString('hex'), Buffer.from(bytes).toString('base64'), String(bytes), Array.from(bytes).join(', ')])
    assert.equal(printed.includes(form), false);
});

test('a policy copies its salt in and out, keeps it out of inspection, and refuses another size', () => {
  const attributes = (extra: object) => ({
    algorithms: ['hmac-sha256'], components: '("@method")', keyResolver: () => api.ok(null),
    freshness: 'not_evaluated', content: 'not_required', replay: 'not_required', ...extra,
  });
  const owned = new Uint8Array(salt), policy = value(api.Policy.create(attributes({keyIdentitySalt: owned})));
  owned.fill(0);
  assert.deepEqual(policy.keyIdentitySalt, salt);
  policy.keyIdentitySalt!.fill(0);
  assert.deepEqual(policy.keyIdentitySalt, salt);
  for (const printed of [JSON.stringify(policy), inspect(policy)]) assert.equal(/salt/i.test(printed), false);
  for (const extra of [{}, {keyIdentitySalt: null}]) assert.equal(value(api.Policy.create(attributes(extra))).keyIdentitySalt, null);
  for (const bad of [salt.subarray(1), new Uint8Array(33), 'x'.repeat(32), Array.from(salt), undefined])
    refused(api.Policy.create(attributes({keyIdentitySalt: bad})), 'core', 'invalid_policy');
  const agent = (extra: object) => api.WebBotAuth.Policy.create({
    algorithms: ['ed25519'], agents: () => api.ok(null), cache: null, freshness: {clock: () => 100, maxAge: null, skew: 0},
    content: 'not_required', replay: 'not_required', ...extra,
  });
  value(agent({}));
  refused(agent({keyIdentitySalt: salt}), 'core', 'invalid_policy');
});

test('two handles with one secret share a claim only under one salt', async () => {
  const s = setup(), one = await local(secret), two = await local(secret, {identity: 'another name'}), different = await local(otherSecret);
  try {
    const request = await s.signed(one), foreign = await s.signed(different);
    const scope = salted(salt, tagOf(secret, salt));
    for (const [encoding, expected] of [
      ['digest', await digestKey('rfc9421', scope, nonce('one'))],
      ['framed', framedKey(NAMESPACE, 'rfc9421', scope, nonce('one'))],
    ] as const) {
      const replay = {encoding};
      s.claims.length = 0;
      value(await s.run(request, one, {replay}));
      refused(await s.run(request, two, {replay}), 'core', 'replayed');
      assert.deepEqual(s.claims.map(claim => claim.key), [expected, expected]);
      // Another salt, another secret and an unsalted identity are other claims.
      value(await s.run(request, two, {replay, salt: otherSalt}));
      value(await s.run(foreign, different, {replay}));
      value(await s.run(request, two, {replay, salt: null}));
      assert.equal(new Set(s.claims.map(claim => Buffer.from(claim.key).toString('hex'))).size, 4);
    }
    const unsalted = s.claims.at(-1)!;
    assert.deepEqual(unsalted.key, framedKey(NAMESPACE, 'rfc9421', symmetric('another name'), nonce('one')));
    // Without a salt, a handle with no stated identity has no key scope.
    refused(await s.run(request, one, {salt: null}), 'core', 'ambiguous_replay_scope');
  } finally {for (const handle of [one, two, different]) await handle.release();}
});

test('a stated identity must be the tag under the policy salt', async () => {
  const s = setup(), handle = await local(secret);
  try {
    const request = await s.signed(handle), run = (identity: api.KeyIdentity, key = handle) =>
      s.run(request, key, {answer: {identity}, replay: {namespace: crypto.getRandomValues(new Uint8Array(8))}});
    const expected = await digestKey('rfc9421', salted(salt, tagOf(secret, salt)), nonce('one'));
    for (const identity of [identityOf(tagOf(secret, salt), salt), value(api.KeyIdentity.unknown())]) {
      value(await run(identity));
      assert.deepEqual(s.claims.at(-1)!.key, expected);
    }
    s.claims.length = 0;
    const changed = await run(identityOf(tagOf(otherSecret, salt), salt));
    refused(changed, 'core', 'key_identity_changed');
    assert.ok(!changed.ok && changed.error.kind === 'core');
    assert.equal(changed.error.layer, 'key');
    assert.equal(changed.error.retryable, false);
    for (const identity of [identityOf(tagOf(secret, otherSalt), otherSalt), value(api.KeyIdentity.symmetric('shared-1')), value(api.KeyIdentity.symmetric(tagOf(secret, salt)))])
      refused(await run(identity), 'core', 'key_resolver_failed');
    // Custody that cannot compute the tag cannot confirm a stated one.
    const silent = custodian(handle, {});
    refused(await run(identityOf(tagOf(secret, salt), salt), silent), 'core', 'key_identity_changed');
    // The reverse also fails: a salted identity means nothing to a policy without a salt.
    refused(await s.run(request, handle, {salt: null, answer: {identity: identityOf(tagOf(secret, salt), salt)}}), 'core', 'key_resolver_failed');
    assert.equal(s.claims.length, 0);
    const tag = Buffer.from(tagOf(otherSecret, salt));
    for (const form of ['hex', 'base64', 'base64url'] as const) assert.equal(JSON.stringify(changed).includes(tag.toString(form)), false);
  } finally {await handle.release();}
});

test('a custodian must return a 32-byte tag under the requested salt', async () => {
  const s = setup(), handle = await local(secret);
  try {
    const request = await s.signed(handle), tag = tagOf(secret, salt);
    const correct = custodian(handle, {saltedIdentity: async given => api.ok(identityOf(tagOf(secret, given as Uint8Array), given as Uint8Array))});
    value(await s.run(request, correct));
    assert.deepEqual(s.claims.at(-1)!.key, await digestKey('rfc9421', salted(salt, tag), nonce('one')));
    s.claims.length = 0;
    const silent = custodian(handle, {});
    assert.equal(value(await silent.saltedIdentity(salt)).kind, 'unknown');
    refused(await silent.saltedIdentity(salt.subarray(1)), 'custody', 'invalid_options');
    refused(await s.run(request, silent), 'core', 'ambiguous_replay_scope');
    const answers: readonly (readonly [string, () => unknown])[] = [
      ['31 raw bytes', () => api.ok(tag.subarray(1))], ['32 raw bytes', () => api.ok(tag)],
      ['31 unsalted bytes', () => api.KeyIdentity.symmetric(tag.subarray(1))], ['unsalted tag', () => api.KeyIdentity.symmetric(tag)],
      ['wrong salt', () => api.ok(identityOf(tag, otherSalt))], ['copied shape', () => api.ok({kind: 'symmetric'})], ['no result', () => undefined],
      ['throw', () => {throw new Error('CUSTODIAN-CANARY');}],
    ];
    for (const [name, answer] of answers) {
      const faulty = custodian(handle, {saltedIdentity: async () => answer() as api.Result<api.KeyIdentity>});
      const direct = await faulty.saltedIdentity(salt);
      refused(direct, 'custody', 'custodian_failure', name);
      assert.equal(JSON.stringify(direct).includes('CANARY'), false);
      refused(await s.run(request, faulty), 'core', 'ambiguous_replay_scope', name);
    }
    // A salted tag cannot answer the plain identity operation either.
    const confused = custodian(handle, {identity: async () => api.ok(identityOf(tag, salt))});
    refused(await confused.identity(), 'custody', 'custodian_failure');
    const pending = custodian(handle, {saltedIdentity: () => new Promise(() => {})});
    refused(await pending.saltedIdentity(salt, value(api.withDeadline({timeoutMs: 50}))), 'custody', 'deadline_exceeded');
    refused(await s.run(request, pending, {context: value(api.withDeadline({timeoutMs: 500}))}), 'custody', 'deadline_exceeded');
    assert.equal(s.claims.length, 0);
    refused(api.createKeyHandle('hmac-sha256', {...port(handle), saltedIdentity: 'text'} as unknown as api.Custodian), 'custody', 'invalid_handle');
  } finally {await handle.release();}
});

test('a public key keeps its identity under a policy salt', async () => {
  const s = setup(), handle = value(await api.Custody.local('ed25519', await crypt('ed25519_private.pem')));
  const pem = await crypt('ed25519_public.pem'), key = value(await api.PublicKey.import(pem, 'pem'));
  try {
    const request = await s.signed(handle, 'ed25519');
    const expected = await digestKey('rfc9421', thumbprintScope(await thumbprint(spkiDer(pem), 'Ed25519')), nonce('one'));
    for (const held of [key, handle]) for (const under of [salt, otherSalt, null]) {
      value(await s.run(request, held, {algorithm: 'ed25519', salt: under, replay: {namespace: crypto.getRandomValues(new Uint8Array(8))}}));
      assert.deepEqual(s.claims.at(-1)!.key, expected);
    }
  } finally {await handle.release();}
});
