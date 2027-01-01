import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect} from 'node:util';
import {generateKeyPairSync} from 'node:crypto';
import * as api from '../src/index.ts';
import {approval, baseOf, context, custodian, ed25519, gateInput, generated, http, now, refused, sha256, spent, text, value, type Approval, type Cleanup} from './support/custody.ts';

const sign = (handle: api.KeyHandle, bytes: unknown, options: object = http, c = context()) => handle.sign(handle.algorithm, bytes, c, options);
async function gated(t: Cleanup, admission: object, options: object = {issuedFor: 'release'}): Promise<api.KeyHandle> {
  return ed25519(t)({admission, ...options});
}
/** A promise, and the function that settles it. */
function latch(): Readonly<{wait: Promise<void>; open: () => void}> {
  let open!: () => void;
  const wait = new Promise<void>(resolve => {open = resolve;});
  return {wait, open};
}
/** The claim of the library key for one decision. */
async function claimOf({store}: Approval, decision = 'decision-1'): Promise<string> {
  const key = value(await api.Fingerprint.digest('request-seal signing-gate', [text(decision)]));
  return value(await api.Replay.claim(store, value(api.createClaim({namespace: text('release-keys'), key, retainUntil: now + 31})), context()));
}

test('concurrent signatures spend one decision once and are recorded before release', async t => {
  const a = await approval(), signed: api.GateSigned[] = [], contexts: api.Context[] = [];
  const handle = await gated(t, {...a.config, record: (event: api.GateSigned, c: api.Context) => {signed.push(event); contexts.push(c); return api.ok(true);}});
  const results = await Promise.all(Array.from({length: 4}, () => sign(handle, a.base))), won = results.filter(result => result.ok);
  assert.equal(won.length, 1);
  for (const result of results) if (!result.ok) refused(result, 'custody/gate_spent');
  const signature = value(won[0]!), key = value(await handle.publicKey());
  assert.equal(value(await api.Crypto.verify('ed25519', key, signature, a.base)), true);
  assert.equal(signed.length, 1);
  assert.equal(signed[0]!.decision, 'decision-1');
  assert.deepEqual(signed[0]!.baseSha256, sha256(a.base));
  assert.deepEqual(signed[0]!.signatureSha256, sha256(signature));
  assert.ok(api.isContext(contexts[0]));
  assert.equal(await claimOf(a), 'already_claimed', 'the claim key is the documented digest');
});

test('the port gets the exact request, and no view of a value shows its secrets', async t => {
  const a = await approval(), seen: unknown[] = [], requests: api.GateRequest[] = [];
  const handle = await gated(t, {...a.config,
    port: (request: api.GateRequest) => {requests.push(request); seen.push(request); return {ok: true, value: a.admission};},
    record: (event: api.GateSigned) => {seen.push(event); return api.ok(true);}});
  value(await sign(handle, a.base));
  const [request] = requests;
  assert.ok(request);
  assert.deepEqual({...request}, {
    algorithm: 'ed25519', baseSha256: sha256(a.base), commitment: a.admission.commitment, lines: [['"@method"', 'GET'], ['"@path"', '/items']],
    created: now, expires: now + 30, nonce: 'one', keyid: 'local', tag: 'release',
  });
  const second = await approval();
  seen.push(value(await api.Gate.check(second.base, {...second.config, algorithm: 'ed25519'}, context())), await sign(handle, a.base));
  for (const item of seen) for (const shown of [JSON.stringify(item), inspect(item, {depth: 8})])
    for (const hidden of ['decision-1', '/items', '"one"', "'one'", 'local', Buffer.from(sha256(a.base)).toString('hex').slice(0, 12), String(sha256(a.base)[0]) + ', ' + String(sha256(a.base)[1]) + ', ' + String(sha256(a.base)[2])])
      assert.equal(shown.includes(hidden), false, `${shown} shows ${hidden}`);
});

test('a malformed base or wrong coverage refuses before every callback', async t => {
  const a = await approval(), calls: string[] = [];
  const config = {...a.config, clock: () => {calls.push('clock'); return now;}, port: () => {calls.push('port'); return {ok: true, value: a.admission};},
    record: () => {calls.push('record'); return api.ok(true);}};
  const handle = await gated(t, config), swap = (from: string, to: string) => text(Buffer.from(a.base).toString('latin1').replace(from, to));
  for (const bytes of [text('invalid'), swap('tag="release"', 'tag=release'), swap('nonce="one"', 'nonce=one'), swap('keyid="local"', 'keyid=local'),
    swap('created=1700000000', 'created="1700000000"'), swap('"@method": GET', '"@method": GET '), swap('"@path": /items', '"@path": /items?query')]) {
    refused(api.parseSignatureBase(bytes), 'signature_base/malformed');
    refused(await sign(handle, bytes), 'custody/gate_malformed_base');
  }
  for (const input of [gateInput.replace(' "@path"', ''), gateInput.replace(';nonce="one"', ''), gateInput.replace('"release"', '"other"'),
    gateInput.replace('"local"', '"other"'), gateInput.replace(';keyid="local"', ''), gateInput.replace(';created=1700000000', ''),
    gateInput.replace(';expires=1700000030', ''), gateInput + ';alg="ecdsa-p256-sha256"'])
    refused(await sign(handle, baseOf(a.request, input)), 'custody/gate_coverage', input);
  assert.deepEqual(calls, []);
  value(await sign(handle, a.base));
  assert.deepEqual(calls, ['clock', 'port', 'clock', 'clock', 'clock', 'record', 'clock'], 'each step runs once and in order');
});

test('a base may name the gate algorithm, and an unpinned key ID is free', async t => {
  const a = await approval(), {keyid: _keyid, ...config} = a.config;
  value(await sign(await gated(t, a.config), baseOf(a.request, gateInput + ';alg="ed25519"')));
  const b = await approval();
  value(await sign(await gated(t, {...config, once: b.config.once}), baseOf(a.request, gateInput.replace(';keyid="local"', ''))));
});

test('a gated key refuses raw use and another protocol and verifies only signature bases', async t => {
  const a = await approval(), local = ed25519(t), plain = await local(), handle = await local({admission: a.config}), use = {operation: 'http'};
  refused(await sign(handle, a.base, {}), 'custody/unsupported_operation');
  refused(await sign(handle, a.base, {operation: 'jws'}), 'custody/unsupported_operation');
  refused(await api.Crypto.sign('ed25519', handle, a.base), 'crypto/invalid_key');
  const signature = value(await sign(handle, a.base, use)), verify = (bytes: Uint8Array, sig: Uint8Array, options: object) => handle.verify('ed25519', sig, bytes, context(), options);
  refused(await verify(a.base, signature, {}), 'custody/unsupported_operation');
  assert.equal(value(await verify(a.base, signature, use)), true);
  const malformed = text('not a signature base'), real = value(await plain.sign('ed25519', malformed, context()));
  refused(await verify(malformed, real, use), 'custody/invalid_data');
});

test('each port answer has one closed refusal and spends nothing', async t => {
  const a = await approval(), allow = (change: object) => ({ok: true, value: {...a.admission, ...change}});
  const getter = Object.defineProperty({...a.admission}, 'decision', {get: () => 'decision-1', enumerable: true});
  for (const [answer, reason] of [
    [{ok: false, error: 'deny'}, 'gate_denied'], [{ok: false, error: 'unavailable'}, 'gate_unavailable'], [{ok: false, error: 'other'}, 'gate_unavailable'],
    [allow({decision: ''}), 'gate_unavailable'], [allow({decision: 'x'.repeat(257)}), 'gate_unavailable'], [allow({decision: new Uint8Array()}), 'gate_unavailable'],
    [allow({commitment: new Uint8Array(31)}), 'gate_unavailable'], [allow({notAfter: -1}), 'gate_unavailable'], [allow({nonce: ''}), 'gate_unavailable'],
    [allow({extra: 1}), 'gate_unavailable'], [{ok: true, value: getter}, 'gate_unavailable'], [{ok: true, value: a.admission, error: 'deny'}, 'gate_unavailable'],
    [{ok: 1, value: a.admission}, 'gate_unavailable'], [true, 'gate_unavailable'], [undefined, 'gate_unavailable'],
    [allow({commitment: new Uint8Array(32)}), 'gate_mismatch'], [allow({nonce: 'two'}), 'gate_mismatch'], [allow({notAfter: now + 29}), 'gate_window'],
  ] as const) {
    const result = await sign(await gated(t, {...a.config, port: async () => answer}), a.base);
    refused(result, 'custody/' + reason);
    assert.equal(!result.ok && result.error.kind === 'custody' && result.error.retryable, reason === 'gate_unavailable');
  }
  for (const port of [() => {throw new Error('private');}, () => Promise.reject(new Error('private'))]) refused(await sign(await gated(t, {...a.config, port}), a.base), 'custody/gate_unavailable');
  assert.equal(await spent(a.store), 0);
  const free = await approval(), {nonce: _nonce, ...anyNonce} = free.admission;
  value(await sign(await gated(t, {...free.config, port: () => ({ok: true, value: {...anyNonce, decision: text('decision-1')}})}), free.base));
  assert.equal(await claimOf(free), 'already_claimed', 'text and its bytes name one decision');
});

test('time bounds are exact', async t => {
  const a = await approval(), bound = (change: object) => gated(t, {...a.config, once: 'port_owned', ...change});
  for (const change of [{clock: () => now + 30}, {clock: () => now + 1}, {clock: () => now - 1}, {clock: () => 'late'}, {clock: () => now + 0.5}, {clock: () => {throw new Error('private');}}, {maxLifetime: 29},
    {skew: 4, clock: () => now - 5}])
    refused(await sign(await bound(change), a.base), 'custody/gate_window');
  for (const change of [{}, {skew: 5, clock: () => now + 5}, {skew: 5, clock: async () => now - 5}, {skew: 300, clock: () => now + 29}]) value(await sign(await bound(change), a.base));
});

test('a clock that passes the expiry stops at the next check and keeps what was spent', async t => {
  // The calls are: first window, answer, before the key, after the key, after the recorder.
  for (const [passes, trace, kept] of [[1, [], 0], [2, ['port'], 0], [3, ['port'], 1], [4, ['port', 'key'], 1], [5, ['port', 'key', 'record'], 1]] as const) {
    const a = await approval(), inner = await ed25519(t)({issuedFor: 'release'}), calls: string[] = [];
    let reads = 0;
    const port = custodian(() => inner, 'signingAssignment', [], {sign: (...args) => {calls.push('key'); return inner.sign(...args);}});
    const wrapper = value(await api.Gate.wrap(value(api.createKeyHandle('ed25519', port, undefined, {issuedFor: 'release'})), {
      ...a.config, clock: () => ++reads >= passes ? now + 30 : now,
      port: () => {calls.push('port'); return {ok: true, value: a.admission};}, record: () => {calls.push('record'); return api.ok(true);},
    }));
    refused(await sign(wrapper, a.base), 'custody/gate_window', `read ${passes}`);
    assert.deepEqual(calls, trace);
    assert.equal(reads, passes);
    assert.equal(await spent(a.store), kept);
  }
});

test('a recorder failure withholds the signature and keeps the decision spent', async t => {
  for (const record of [() => ({ok: false, error: 'unavailable'}), () => true, () => api.ok(false), () => undefined, () => {throw new Error('private');}, async () => Promise.reject(new Error('private'))]) {
    const a = await approval(), handle = await gated(t, {...a.config, record});
    refused(await sign(handle, a.base), 'custody/gate_unrecorded');
    refused(await sign(handle, a.base), 'custody/gate_spent');
  }
});

test('a store failure refuses before the key, and a late store counts as failed', async t => {
  const a = await approval(), namespace = text('release-keys');
  const through = (claim: api.ReplayStore['claim']) => gated(t, {...a.config, once: {store: {claim, sweep: a.store.sweep}, namespace}});
  for (const claim of [() => ({ok: false, error: 'unavailable'} as const), () => ({ok: false, error: 'full'} as const), () => {throw new Error('private');}])
    refused(await sign(await through(claim), a.base), 'custody/gate_store_failed');
  const full = await approval(1);
  value(await api.Replay.claim(full.store, value(api.createClaim({namespace, key: text('other'), retainUntil: now + 31})), context()));
  refused(await sign(await gated(t, full.config), full.base), 'custody/gate_store_failed');
  const settled = latch(), committed = latch();
  const late: api.ReplayStore = {sweep: a.store.sweep, claim: async claim => {
    const result = await a.store.claim(claim, context());
    committed.open();
    await settled.wait;
    return result;
  }};
  refused(await api.Gate.check(a.base, {...a.config, algorithm: 'ed25519', once: {store: late, namespace}}, context(60)), 'custody/gate_store_failed');
  await committed.wait;
  settled.open();
  assert.equal(await spent(a.store), 1, 'the late claim had committed');
  // Inside a handle the operation's own deadline answers.
  const pending = await gated(t, {...a.config, once: {store: {claim: () => new Promise(() => {}), sweep: a.store.sweep}, namespace}});
  refused(await sign(pending, a.base, http, context(60)), 'custody/deadline_exceeded');
});

test('a wrong digest and confirmation leave the decision available', async t => {
  const a = await approval();
  let asked = 0;
  const config = {...a.config, port: () => {asked++; return {ok: true, value: a.admission} as const;}}, handle = await gated(t, config), key = value(await handle.publicKey());
  refused(await handle.confirm(key, context(), {issuedFor: 'release'}), 'custody/unsupported_operation');
  refused(await sign(handle, a.base, {...http, declaredDigest: new Uint8Array(32)}), 'custody/digest_mismatch');
  const wrapped = value(await api.Gate.wrap(handle, {...config, once: 'port_owned', port: () => ({ok: false, error: 'deny'})}));
  refused(await wrapped.confirm(key, context(), {issuedFor: 'release'}), 'custody/unsupported_operation');
  refused(await sign(wrapped, a.base, {...http, declaredDigest: new Uint8Array(32)}), 'custody/digest_mismatch');
  refused(await sign(wrapped, a.base), 'custody/gate_denied');
  assert.equal(asked, 0);
  value(await sign(handle, a.base, {...http, declaredDigest: sha256(a.base)}));
  refused(await sign(handle, a.base), 'custody/gate_spent');
});

test('a wrapper grants only signing, keeps the purpose, and leaves the inner key alive', async t => {
  const a = await approval(), inner = await generated(t, 'ed25519', {issuedFor: 'release'}), calls: string[] = [];
  for (const queries of ['signingAssignment', 'binding'] as const) {
    const fresh = await approval(), held = value(api.createKeyHandle('ed25519', custodian(() => inner, queries, calls), undefined, {issuedFor: 'release'}));
    const wrapper = value(await api.Gate.wrap(held, fresh.config)), key = value(await wrapper.publicKey());
    assert.deepEqual([wrapper.capabilities, wrapper.algorithm, wrapper.issuedFor, wrapper.operationFamily], [['sign'], 'ed25519', 'release', 'http']);
    if (queries === 'binding') assert.equal(value(await wrapper.binding()).thumbprint, value(await key.thumbprint()));
    else refused(await wrapper.binding(), 'custody/unsupported_operation');
    assert.equal(value(api.KeyIdentity.same(value(await wrapper.identity()), value(await inner.identity()))), true);
    calls.length = 0;
    const signature = value(await sign(wrapper, fresh.base));
    assert.deepEqual(calls, [queries, queries, 'sign'], 'the assignment is read before the admission and again before the key');
    refused(await wrapper.verify('ed25519', signature, fresh.base, context(), http), 'custody/unsupported_operation');
    refused(await sign(wrapper, fresh.base, {operation: 'http'}), 'custody/issued_for_mismatch');
    value(await wrapper.release());
    refused(await sign(wrapper, fresh.base), 'custody/key_not_found');
    assert.deepEqual(value(await sign(inner, fresh.base)), signature, 'whoever holds the inner handle can sign');
  }
  // A custodian without an assignment keeps its null purpose.
  const plain = await generated(t, 'ed25519'), wrapper = value(await api.Gate.wrap(value(api.createKeyHandle('ed25519', custodian(() => plain, 'none'))), a.config));
  value(await sign(wrapper, a.base, {operation: 'http'}));
});

test('a changed inner assignment refuses before the decision is asked for', async t => {
  const a = await approval(), local = ed25519(t), first = await local({issuedFor: 'release'}), second = await local({issuedFor: 'audit'});
  let held = first, asked = 0;
  const handle = value(api.createKeyHandle('ed25519', custodian(() => held, 'binding'), undefined, {issuedFor: 'release'}));
  const wrapper = value(await api.Gate.wrap(handle, {...a.config, port: () => {asked++; return {ok: true, value: a.admission};}}));
  held = second;
  refused(await sign(wrapper, a.base), 'custody/key_mismatch');
  refused(await api.Gate.wrap(handle, a.config), 'custody/key_mismatch');
  assert.equal(asked, 0);
});

test('releasing or aborting during any step withholds the signature and starts no later step', async t => {
  const steps = ['clock', 'port', 'claim', 'key', 'record'] as const;
  for (const end of ['release', 'abort'] as const) for (const at of steps) {
    const a = await approval(), inner = await ed25519(t)({issuedFor: 'release'}), calls: string[] = [], reached = latch(), resume = latch();
    const pause = async <T>(name: typeof steps[number], result: () => T | Promise<T>): Promise<T> => {
      calls.push(name);
      if (name === at) {reached.open(); await resume.wait;}
      return result();
    };
    const port = custodian(() => inner, 'signingAssignment', [], {sign: (...args) => pause('key', () => inner.sign(...args))});
    const wrapper = value(await api.Gate.wrap(value(api.createKeyHandle('ed25519', port, undefined, {issuedFor: 'release'})), {
      ...a.config, clock: () => pause('clock', () => now), port: () => pause('port', () => ({ok: true, value: a.admission} as const)),
      once: {namespace: text('release-keys'), store: {sweep: a.store.sweep, claim: (claim: api.ReplayClaim, c: api.Context) => pause('claim', () => a.store.claim(claim, c))}},
      record: () => pause('record', () => api.ok(true as const)),
    }));
    const controller = new AbortController(), c = value(api.withDeadline({timeoutMs: 10_000, signal: controller.signal}));
    const pending = sign(wrapper, a.base, http, c);
    await reached.wait;
    const before = [...calls];
    if (end === 'release') value(await wrapper.release());
    else controller.abort();
    refused(await pending, end === 'release' ? 'custody/key_not_found' : 'custody/deadline_exceeded', `${end} at ${at}`);
    resume.open();
    // Let the abandoned callback settle. It must not continue the operation.
    await new Promise(resolve => setTimeout(resolve, 5));
    assert.deepEqual(calls, before, `${end} at ${at}`);
    assert.equal(await spent(a.store), at === 'key' || at === 'record' ? 1 : at === 'claim' && end === 'release' ? 1 : 0, `${end} at ${at}`);
    value(await sign(inner, a.base));
  }
});

test('releasing a gated local key cancels its admission', async t => {
  const a = await approval(), reached = latch(), handle = await gated(t, {...a.config, port: () => {reached.open(); return new Promise(() => {});}});
  const pending = sign(handle, a.base);
  await reached.wait;
  value(await handle.release());
  refused(await pending, 'custody/key_not_found');
  assert.equal(await spent(a.store), 0);
});

test('the base, the digest and the configuration are copied when the call starts', async t => {
  const a = await approval(), namespace = text('release-keys'), requiredComponents = ['"@method"', '"@path"'], once = {store: a.store, namespace};
  const config: Record<string, unknown> = {...a.config, once, requiredComponents}, making = gated(t, config);
  namespace.fill(0);
  requiredComponents.push('"@query"');
  config.port = () => ({ok: false, error: 'deny'});
  const handle = await making, base = new Uint8Array(a.base), declaredDigest = sha256(base), pending = sign(handle, base, {...http, declaredDigest});
  base.fill(0);
  declaredDigest.fill(0);
  assert.equal(value(await api.Crypto.verify('ed25519', value(await handle.publicKey()), value(await pending), a.base)), true);
  assert.equal(await claimOf(a), 'already_claimed', 'under the original namespace');
  const b = await approval(), owned = new Uint8Array(b.base), checking = api.Gate.check(owned, {...b.config, algorithm: 'ed25519'}, context());
  owned.fill(0);
  assert.deepEqual(value(await checking).baseSha256, sha256(b.base));
  // A port that changes what it got cannot change what its answer is compared with.
  const c = await approval(), edited = {...c.config, algorithm: 'ed25519', port: (request: api.GateRequest) => {
    request.commitment.fill(0);
    return {ok: true, value: {...c.admission, commitment: request.commitment}};
  }};
  refused(await api.Gate.check(c.base, edited, context()), 'custody/gate_mismatch');
});

test('an external signer gets the exact digest and expiry of a spent decision', async () => {
  const a = await approval(), config = {...a.config, algorithm: 'ed25519', port: () => ({ok: true, value: {...a.admission, notAfter: now + 45}})};
  const admitted = value(await api.Gate.check(a.base, config, context()));
  assert.deepEqual({...admitted}, {decision: 'decision-1', baseSha256: sha256(a.base), notAfter: now + 30});
  refused(await api.Gate.check(a.base, config, context()), 'custody/gate_spent');
  assert.equal(await spent(a.store, now + 45), 0);
  assert.equal(await spent(a.store, now + 46), 1);
  const ended = new AbortController();
  ended.abort();
  refused(await api.Gate.check(a.base, config, value(api.withDeadline({timeoutMs: 1000, signal: ended.signal}))), 'custody/deadline_exceeded');
  refused(await api.Gate.check(a.base, a.config, context()), 'custody/invalid_options');
  refused(await api.Gate.check(a.base, config, {deadline: 1}), 'custody/invalid_options');
  refused(await api.Gate.check('base', config, context()), 'custody/gate_malformed_base');
});

test('a claim is kept until the approval ends, not the signature', async () => {
  const request = value(await api.Message.request('GET', 'https://example.test/items', [], '')), store = value(api.createMemoryStore({maxEntries: 4}));
  const base = baseOf(request, '("@method");created=90;expires=100;nonce="one";tag="release"'), commitment = value(await api.Gate.commitment(request, '("@method")'));
  const config = (notAfter: number) => ({
    algorithm: 'ed25519', port: () => ({ok: true, value: {decision: 'd', commitment, notAfter}}), once: {store, namespace: text('n')},
    requiredComponents: ['"@method"'], maxLifetime: 10, clock: () => 90, skew: 5, tag: 'release',
  });
  value(await api.Gate.check(base, config(200), context()));
  assert.equal(await spent(store, 205), 0);
  assert.equal(await spent(store, 206), 1);
  refused(await api.Gate.check(base, config(253_402_300_799), context()), 'custody/gate_window');
  assert.equal(await spent(store, 253_402_300_799), 0, 'an approval that cannot be kept is not claimed');
});

test('the commitment covers ordered components and their values, not the parameters', async () => {
  const a = await approval(), commit = (components: unknown, request: unknown = a.request, options?: unknown) => api.Gate.commitment(request, components, options);
  const frame = (input: string) => {const size = new Uint8Array(4); new DataView(size.buffer).setUint32(0, input.length); return Buffer.concat([size, text(input)]);};
  const fields = [['"@method"', 'GET'], ['"@path"', '/items']].map(line => new Uint8Array(Buffer.concat(line.map(frame))));
  assert.deepEqual(a.admission.commitment, value(await api.Fingerprint.digest('request-seal signing-commitment', fields)));
  assert.notDeepEqual(value(await commit('("@path" "@method")')), a.admission.commitment);
  for (const components of ['("@method");created=1', '("@missing")', '("x-absent")', 7]) refused(await commit(components), 'custody/invalid_data');
  refused(await commit('("@method")', {}), 'custody/invalid_data');
  refused(await commit('("@method")', a.request, {unknown: true}), 'custody/invalid_options');
});

test('a configuration is closed and belongs to an HTTP signing key', async t => {
  const a = await approval(), pem = generateKeyPairSync('ed25519').privateKey.export({type: 'pkcs8', format: 'pem'}).toString(), inner = await generated(t, 'ed25519');
  const without = (name: keyof api.GateConfig) => Object.fromEntries(Object.entries(a.config).filter(([key]) => key !== name));
  for (const config of [{...a.config, skew: -1}, {...a.config, skew: 301}, {...a.config, maxLifetime: 0}, {...a.config, maxLifetime: 86_401}, {...a.config, tag: ''}, {...a.config, tag: 'x'.repeat(1025)},
    {...a.config, keyid: 'é'}, {...a.config, extra: 1}, {...a.config, once: 'store'}, {...a.config, once: {store: null, namespace: text('n')}}, {...a.config, once: {store: a.store, namespace: new Uint8Array()}},
    {...a.config, once: {store: a.store, namespace: new Uint8Array(257)}}, {...a.config, requiredComponents: []}, {...a.config, requiredComponents: ['"@path"', '"@path"']}, {...a.config, requiredComponents: ['@path']},
    {...a.config, requiredComponents: ['"@path" "@method"']}, {...a.config, record: true}, {...a.config, algorithm: 'hmac-sha256'}, without('port'), without('clock'), without('once'), null, 'gate']) {
    refused(await api.Custody.local('ed25519', pem, {admission: config}), 'custody/invalid_options');
    refused(await api.Custody.generate('ed25519', {admission: config}), 'custody/invalid_options');
    refused(await api.Gate.wrap(inner, config), 'custody/invalid_options');
  }
  refused(await api.Custody.local({jws: 'EdDSA'}, pem, {admission: a.config}), 'custody/unsupported_algorithm');
  refused(await api.Gate.wrap(await generated(t, {jws: 'EdDSA'}), a.config), 'custody/unsupported_algorithm');
  refused(await api.Gate.wrap({}, a.config), 'custody/invalid_handle');
  refused(await api.Gate.wrap(await generated(t, 'ed25519', {capabilities: ['verify']}), a.config), 'custody/unsupported_operation');
});

test('an HTTP signature through an approval reports its refusal once', async t => {
  const a = await approval(), events: api.TelemetryEvent[] = [], telemetry = value(api.Telemetry.attach((event: api.TelemetryEvent) => {events.push(event);}));
  t.after(() => telemetry.detach());
  const wrapper = value(await api.Gate.wrap(await generated(t, 'ed25519', {issuedFor: 'release'}), a.config));
  const spec = {label: 'sig', algorithm: 'ed25519', signatureInput: gateInput, issuedFor: 'release'};
  value(await api.sign(a.request, spec, wrapper));
  const again = await api.sign(a.request, spec, wrapper);
  refused(again, 'core/crypto.signing_failed');
  assert.equal(!again.ok && again.error.kind === 'core' ? again.error.source?.reason : null, 'gate_spent');
  const signing = events.filter(event => event.event === 'custodySign');
  assert.deepEqual(signing.map(event => [event.outcome, event.reason]), [['ok', null], ['error', 'custody/gate_spent']]);
  assert.doesNotMatch(JSON.stringify(events), /decision-1|items|"one"|local/);
});
