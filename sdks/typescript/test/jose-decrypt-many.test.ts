import test from 'node:test';
import assert from 'node:assert/strict';
import {createCipheriv} from 'node:crypto';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {custodyError} from '../src/errors/types.ts';
import {unwrapHeld} from '../src/key_handle.ts';
import {context, generated, refused, text, value, type Cleanup} from './support/custody.ts';
import {b64, flipped, segment, unb64} from './support/jose-tokens.ts';

// One call for many JWEs. Every key is real, and a custodian here controls only when and how it answers.
const {JWE, Custody, createKeyHandle} = api, KW = {jwe: 'A256KW'} as const;
const failed = 'jose/crypto.decryption_failed', expired = 'jose/crypto.deadline_exceeded', resolver = 'jose/key.key_resolver_failed';
const shape = 'jose/input.invalid_serialization', policyRule = 'jose/input.invalid_policy', limit = 'jose/input.limit';
const WRAPPING = Uint8Array.from({length: 32}, (_, index) => index), TOTAL = 67_108_864;
const pause = (ms: number): Promise<void> => new Promise(done => {setTimeout(done, ms);});
const never = new Promise<never>(() => {});
/** Hold the thread, so that no timer can fire. */
function block(ms: number): void {
  const until = performance.now() + ms;
  while (performance.now() < until);
}
type Item = Readonly<{token: string; expected: Readonly<Record<string, unknown>>}>;
type Request = Readonly<{algorithm: string; header: readonly (readonly [string, unknown])[]}>;
type Answer = (request: Request) => unknown;
type UnwrapMany = NonNullable<api.Custodian['unwrapMany']>;
type Facts = Readonly<Record<string, unknown>>;
const using = (key: api.KeyHandle): Answer => ({algorithm}) => api.ok({algorithm, key});
const pageOf = ({header}: Request): unknown => header.find(([name]) => name === 'page')?.[1];
/** Use another handle for the second page. */
const splitting = (second: api.KeyHandle, others: api.KeyHandle): Answer => request => using(pageOf(request) === 'p1' ? second : others)(request);
const policy = (answer: Answer, changes: object = {}) => ({
  algorithms: ['A256KW'], encryption: ['A256GCM'], max_plaintext: 1_048_576, max_tokens: 10_000, max_total_input: TOTAL, max_total_plaintext: TOTAL,
  timeout: 10_000, resolve_timeout: 4000, unwrap_timeout: 4000, protected: {permitted: []}, key_resolver: answer, ...changes,
});
/** The policy of `decrypt` for one item of a batch. */
function single(batch: ReturnType<typeof policy>, expected: unknown): object {
  const {max_tokens: _tokens, max_total_input: _input, max_total_plaintext: _plaintext, ...rest} = batch;
  return {...rest, protected: {expected, permitted: batch.protected.permitted}};
}
async function wrapping(t: Cleanup, bytes: Uint8Array = WRAPPING): Promise<api.KeyHandle> {
  const handle = value(await Custody.local(KW, {aes: bytes}));
  t.after(() => handle.release());
  return handle;
}
const sealed = async (key: unknown, page: string, payload = `payload-${page}`): Promise<Item> => ({
  token: value(await JWE.encrypt([['alg', 'A256KW'], ['enc', 'A256GCM'], ['page', page]], text(payload), key)),
  expected: {page},
});
/** One key and three tokens for it. */
async function three(t: Cleanup) {
  const owner = await wrapping(t), first = await sealed(owner, 'p0'), second = await sealed(owner, 'p1'), third = await sealed(owner, 'p2');
  const items: readonly Item[] = [first, second, third];
  return {owner, first, second, third, items};
}
const forged = ({token, expected}: Item): Item => ({token: segment(token, 4, b64(flipped(unb64(token.split('.')[4]!)))), expected});
const show = (result: api.Result<api.JweResult>): string => result.ok ? Buffer.from(result.value.plaintext).toString('latin1') : api.ruleId(result.error);
const many = async (items: unknown, p: unknown, options: unknown = {}) => value(await JWE.decryptMany(items, p, options));
const opened = async (items: unknown, p: unknown, options: unknown = {}) => (await many(items, p, options)).map(show);
/** A key service with the method for batches, in front of a real key. */
function service(owner: api.KeyHandle, unwrapMany: UnwrapMany): api.KeyHandle {
  const port: api.KeyManagementCustodian = {
    publicKey: c => owner.publicKey(c), identity: c => owner.identity(c), release: async () => api.ok(true as const),
    unwrap: async () => assert.fail('the batch method serves every item'), unwrapMany,
  };
  return value(createKeyHandle(KW, port, ['unwrap']));
}
/** Unwrap one item without an event, so that a test sees only the events of the batch. */
const keyOf = async (owner: api.KeyHandle, {encryptedKey, request}: api.UnwrapItem): Promise<api.UnwrappedKey> =>
  value(await unwrapHeld(owner, KW, encryptedKey, context(), request));
/** The raw content key of an item, which a remote key service would answer. */
async function rawKey({encryptedKey}: api.UnwrapItem): Promise<Uint8Array<ArrayBuffer>> {
  const unwrapping = await crypto.subtle.importKey('raw', WRAPPING, 'AES-KW', false, ['unwrapKey']);
  const key = await crypto.subtle.unwrapKey('raw', encryptedKey, unwrapping, 'AES-KW', 'AES-GCM', true, ['decrypt']);
  return new Uint8Array(await crypto.subtle.exportKey('raw', key));
}
/** Whether a confined key still works. A released one answers `key_not_found`. */
async function live(key: api.UnwrappedKey): Promise<boolean> {
  const result = await key.decrypt(new Uint8Array(16), {iv: new Uint8Array(12)}, context());
  return result.ok || api.ruleId(result.error) !== 'custody/key_not_found';
}
async function released(key: api.UnwrappedKey): Promise<void> {
  for (let left = 200; await live(key); left--) {
    assert.ok(left > 0, 'the key is released');
    await pause(10);
  }
}
/** The events of a call, without their durations. */
async function observed(run: () => Promise<unknown>): Promise<readonly Facts[]> {
  const seen: Facts[] = [];
  const attached = value(api.Telemetry.attach((event: api.TelemetryEvent) => {
    assert.ok(Object.isFrozen(event));
    const facts: Record<string, unknown> = {...event};
    if (event.event === 'custodyUnwrap') {
      assert.ok(event.durationMs >= 0);
      delete facts.durationMs;
    }
    seen.push(facts);
  }));
  try {await run();} finally {attached.detach();}
  return seen;
}
const authentications = (events: readonly Facts[]) => events.filter(({event}) => event === 'joseContentAuthentication').map(({outcome}) => String(outcome)).sort();
const unwraps = (events: readonly Facts[]) => events.filter(({event}) => event === 'custodyUnwrap').map(({items}) => items);
const summary = (count: number, groups: number, failures: number, late = 0) => ({event: 'joseDecryptMany', count, groups, failed: failures, deadlineExceeded: late});

test('a batch gives one result for each token, in order', async t => {
  const {owner, items, first} = await three(t), results = await many(items, policy(using(owner)));
  assert.deepEqual(results.map(show), ['payload-p0', 'payload-p1', 'payload-p2']);
  assert.ok(Object.isFrozen(results) && results.every(result => result.ok && api.isJweResult(result.value)));
  assert.deepEqual(await many([], policy(using(owner))), []);
  const bytes = {token: text(first.token), expected: first.expected}, pending = JWE.decryptMany([bytes, first, first], policy(using(owner)));
  bytes.token.fill(0);
  assert.deepEqual(value(await pending).map(show), ['payload-p0', 'payload-p0', 'payload-p0'], 'byte tokens are copied, and a token can repeat');
});

test('a value that is not a list, and a policy that is not exact, fail the whole call', async t => {
  const {owner, items} = await three(t), p = policy(using(owner));
  for (const input of [null, undefined, {}, 'token', {length: 1, 0: items[0]}, new Set(items)]) refused(await JWE.decryptMany(input, p), shape);
  for (const name of Object.keys(p)) refused(await JWE.decryptMany(items, Object.fromEntries(Object.entries(p).filter(([other]) => other !== name))), policyRule, name);
  refused(await JWE.decryptMany(items, {...p, extra: true}), policyRule);
  refused(await JWE.decryptMany(null, {...p, extra: true}), policyRule, 'the policy comes first');
  for (const [name, upper] of [['max_tokens', 10_000], ['max_total_input', TOTAL], ['max_total_plaintext', TOTAL]] as const)
    for (const wrong of [0, upper + 1, 1.5, Infinity, '1', null]) refused(await JWE.decryptMany(items, {...p, [name]: wrong}), policyRule, `${name} ${wrong}`);
  for (const wrong of [null, {}, {permitted: [], expected: {}}, {permitted: ['x', 'x']}, {permitted: ['epk']}, {permitted: [1]}])
    refused(await JWE.decryptMany(items, {...p, protected: wrong}), policyRule, JSON.stringify(wrong));
  for (const timeout of [7999, 8000]) refused(await JWE.decryptMany(items, {...p, timeout}), policyRule);
  assert.deepEqual(await opened(items, {...p, timeout: 300_000, resolve_timeout: 149_999, unwrap_timeout: 150_000}), ['payload-p0', 'payload-p1', 'payload-p2']);
  refused(await JWE.decryptMany(items, p, {extra: true}), 'jose/input.invalid_options');
});

test('the three totals are exact and come before any resolver', async t => {
  const {owner, items, first} = await three(t);
  let asked = 0;
  const counting = (changes: object) => policy(request => {asked++; return using(owner)(request);}, changes);
  const size = first.token.length, expectedBytes = JSON.stringify(first.expected).length, plaintext = 'payload-p0'.length;
  const long = {token: 'A'.repeat(1_048_577), expected: {}}, unsplit = {token: 'no token', expected: {}};
  const broken = [first, {...first, extra: 1}, {token: first.token, expected: []}, null, {token: first.token}];
  const refusedExpected = [first, {token: first.token, expected: []}, unsplit, long];
  const cases: readonly (readonly [readonly unknown[], string, number])[] = [
    [items, 'max_tokens', 3],
    [items, 'max_total_input', 3 * (size + expectedBytes)],
    [items, 'max_total_plaintext', 3 * plaintext],
    [broken, 'max_total_input', 3 * size + expectedBytes],
    [refusedExpected, 'max_total_plaintext', 2 * plaintext],
  ];
  for (const [list, name, total] of cases) {
    const before = asked;
    refused(await JWE.decryptMany(list, counting({[name]: total - 1})), limit, `${name} ${total - 1}`);
    assert.ok(asked === before, 'no resolver ran');
    assert.equal((await many(list, counting({[name]: total}))).length, list.length, `${name} ${total}`);
    assert.ok(asked > before);
  }
  const before = asked;
  refused(await JWE.decryptMany(Array.from({length: 10_001}, () => null), counting({})), limit);
  assert.ok(asked === before);
  assert.deepEqual(await opened(refusedExpected, counting({})), ['payload-p0', policyRule, shape, limit]);
});

test('a wrong item or a wrong expectation fails only itself', async t => {
  const {owner, first, second, third} = await three(t), p = policy(using(owner)), {token} = first;
  const holed: unknown[] = [first];
  holed[2] = third;
  assert.deepEqual(await opened(holed, p), ['payload-p0', shape, 'payload-p2']);
  const trapped: unknown[] = [first, second, third];
  Object.defineProperty(trapped, 1, {get: () => assert.fail('no accessor runs')});
  assert.deepEqual(await opened(trapped, p), ['payload-p0', shape, 'payload-p2']);
  const shapes: readonly unknown[] = [
    null, 'token', [], {token}, {expected: {}}, {...first, extra: 1}, {token, get expected() {return assert.fail('no accessor runs');}}, {token: 1, expected: {}},
  ];
  assert.deepEqual(await opened([...shapes, first], p), [...shapes.map(() => shape), 'payload-p0']);
  const expectations: readonly unknown[] = [
    [], null, 'page', {alg: 'A256KW'}, {page: undefined}, {page: 1.5}, {page: new Date(0)}, {get page() {return assert.fail('no accessor runs');}},
    Object.fromEntries(Array.from({length: 65}, (_, index) => [`x${index}`, 0])), {page: 'x'.repeat(16_384)}, {page: {a: {b: {c: {}}}}},
  ];
  assert.deepEqual(await opened([...expectations.map(expected => ({token, expected})), first], p), [...expectations.map(() => policyRule), 'payload-p0']);
  const permitting = policy(using(owner), {protected: {permitted: ['page']}});
  assert.deepEqual(await opened([first, {token, expected: {}}], permitting), [policyRule, 'payload-p0'], 'a name is expected or permitted');
});

test('each result is the one that decrypt gives', async t => {
  const {owner, first, second, third} = await three(t), foreign = await sealed(await wrapping(t, new Uint8Array(32).fill(9)), 'p0');
  const object = await sealed(owner, 'p0', '{"a":1}'), {token, expected} = first;
  const items: readonly Item[] = [
    first, forged(second), {token: third.token, expected: {page: 'p0'}}, {token, expected: {}}, {token, expected: {page: 'p0', more: 1}}, foreign, object,
    {token: segment(token, 0, '!'), expected: {}}, {token: segment(token, 1, 'AA'), expected}, {token: segment(token, 2, 'AA'), expected},
    {token: segment(token, 4, 'AA'), expected}, {token: token + '.', expected: {}}, {token: '{}', expected: {}},
  ];
  for (const changes of [{}, {content: 'object'}, {max_plaintext: 9}, {algorithms: ['A128KW']}, {encryption: ['A128GCM']}]) {
    const p = policy(using(owner), changes), results = await many(items, p), alone = await Promise.all(items.map(item => JWE.decrypt(item.token, single(p, item.expected))));
    assert.deepEqual(results.map(show), alone.map(show), JSON.stringify(changes));
    results.forEach((result, index) => {if (!result.ok) assert.deepEqual(result, alone[index]);});
  }
  const [decoded] = await many([object], policy(using(owner), {content: 'object'}));
  assert.ok(decoded?.ok && decoded.value.object !== null);
});

test('one custody call serves every item of a handle, and the events count them', async t => {
  const {owner, first, second, third} = await three(t), calls: (readonly api.UnwrapItem[])[] = [];
  const handle = service(owner, async (algorithm, items, _c, deliver) => {
    assert.deepEqual(algorithm, KW);
    for (const item of items) assert.deepEqual([Object.keys(item).sort(), item.request.length], [['encryptedKey', 'request'], 256]);
    calls.push(items);
    // The order of delivery does not matter.
    for (const index of items.map((_, position) => position).reverse()) deliver(index, await keyOf(owner, items[index]!));
    return api.ok(true);
  });
  const events = await observed(async () => assert.deepEqual(await opened([first, forged(second), third], policy(using(handle))), ['payload-p0', failed, 'payload-p2']));
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0]!.map(({encryptedKey}) => b64(encryptedKey)), [first, second, third].map(({token}) => token.split('.')[1]));
  assert.deepEqual(authentications(events), ['failed', 'ok', 'ok']);
  assert.deepEqual(events.slice(3), [{event: 'custodyUnwrap', items: 3}, summary(3, 1, 1)]);
  // A handle in front of a handle still makes one call.
  const outer = value(createKeyHandle(KW, value(createKeyHandle(KW, handle, ['unwrap'])), ['unwrap']));
  assert.deepEqual(await opened([first, second, third], policy(using(outer))), ['payload-p0', 'payload-p1', 'payload-p2']);
  // A refused item joins no group, and the position counts only the items of the group.
  assert.deepEqual(await opened([null, first, {...second, expected: {}}, second, third], policy(using(handle))),
    [shape, 'payload-p0', 'jose/input.unexpected_member', 'payload-p1', 'payload-p2']);
  assert.deepEqual(calls.map(items => items.length), [3, 3, 3]);
});

test('only a call with a valid policy reports an event', async t => {
  const {owner, items} = await three(t), p = policy(using(owner));
  assert.deepEqual(await observed(() => JWE.decryptMany(items, {...p, max_tokens: 0})), []);
  assert.deepEqual(await observed(() => JWE.decryptMany([], p)), [summary(0, 0, 0)]);
  assert.deepEqual(await observed(() => JWE.decryptMany(null, p)), [summary(0, 0, 0)]);
  assert.deepEqual(await observed(() => JWE.decryptMany([null, null], p)), [summary(2, 0, 2)]);
});

test('a handle of another algorithm joins no group, although its key could open the token', async t => {
  const {owner, first} = await three(t), cek = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(12));
  const header = b64('{"alg":"A128KW","enc":"A256GCM","page":"p1"}'), cipher = createCipheriv('aes-256-gcm', cek, iv).setAAD(Buffer.from(header));
  const ciphertext = Buffer.concat([cipher.update('wrong binding', 'utf8'), cipher.final()]), {encrypted_key} = value(await owner.wrap(KW, cek, context()));
  const bad: Item = {token: [header, b64(encrypted_key), b64(iv), b64(ciphertext), b64(cipher.getAuthTag())].join('.'), expected: {page: 'p1'}};
  const p = policy(using(owner), {algorithms: ['A128KW', 'A256KW']});
  refused(await JWE.decrypt(bad.token, single(p, bad.expected)), failed);
  for (const items of [[first, bad], [bad, first]]) {
    const events = await observed(async () => assert.deepEqual(await opened(items, p), items.map(item => item === bad ? failed : 'payload-p0')));
    assert.deepEqual(authentications(events), ['failed', 'ok']);
    assert.deepEqual(events.slice(2), [{event: 'custodyUnwrap', items: 1}, summary(2, 1, 1)]);
  }
  const wraps = value(createKeyHandle(KW, owner, ['wrap']));
  const events = await observed(async () => assert.deepEqual(await opened([first], policy(using(wraps))), [failed]));
  assert.deepEqual(events, [{event: 'joseContentAuthentication', outcome: 'failed'}, summary(1, 0, 1)]);
});

test('an impossible width asks no resolver', async t => {
  const {owner, first, second, third} = await three(t), agreement = await generated(t, {jwe: 'ECDH-ES'}, {curve: 'X25519'}), asked: unknown[] = [];
  const direct = value(await JWE.encrypt([['alg', 'ECDH-ES'], ['enc', 'A256GCM']], text('direct'), value(await agreement.publicKey())));
  const algorithms = ['A256KW', 'ECDH-ES'], p = policy(async request => {
    asked.push(pageOf(request));
    await pause(50);
    return using(owner)(request);
  }, {algorithms});
  const items: readonly Item[] = [first, {...second, token: segment(second.token, 1, b64(new Uint8Array(32)))}, {token: segment(direct, 1, 'AA'), expected: {}}, third];
  const events = await observed(async () => assert.deepEqual(await opened(items, p), ['payload-p0', failed, failed, 'payload-p2']));
  assert.deepEqual(asked, ['p0', 'p2']);
  assert.deepEqual(authentications(events), ['failed', 'failed', 'ok', 'ok']);
  const both = policy(request => using(request.algorithm === 'ECDH-ES' ? agreement : owner)(request), {algorithms});
  assert.deepEqual(await opened([{token: direct, expected: {}}, first], both), ['direct', 'payload-p0']);
});

test('a resolver that fails or never answers costs only its own item', async t => {
  const {owner, items} = await three(t);
  const answers: readonly (readonly [string, Answer])[] = [
    [resolver, () => never], [resolver, () => {throw new Error('The lookup stopped');}], [resolver, () => undefined], [resolver, () => api.ok({algorithm: 'A256KW'})],
    [resolver, () => api.ok({algorithm: 'A256KW', key: {...owner}})], ['jose/key.algorithm_mismatch', () => api.ok({algorithm: 'A128KW', key: owner})],
    ['jose/key.unknown_key', () => ({ok: false})],
  ];
  for (const [rule, answer] of answers) {
    const asked: unknown[] = [], p = policy(request => {
      asked.push(pageOf(request));
      return pageOf(request) === 'p1' ? answer(request) : using(owner)(request);
    }, {resolve_timeout: 400});
    assert.deepEqual(await opened(items, p), ['payload-p0', rule, 'payload-p2']);
    assert.deepEqual(asked, ['p0', 'p1', 'p2'], 'each resolver ran once');
  }
  // All resolvers run at the same time: each waits until the last one has started.
  let waiting = 0, start = (): void => undefined;
  const all = new Promise<void>(resolve => {start = resolve;});
  assert.deepEqual(await opened(items, policy(async request => {
    if (++waiting === 3) start();
    await all;
    return using(owner)(request);
  })), ['payload-p0', 'payload-p1', 'payload-p2']);
});

test('a handle that is released during the call leaves the other group alone', async t => {
  const {owner, items} = await three(t), keys: api.UnwrappedKey[] = [];
  const doomed: api.KeyHandle = service(owner, async (_algorithm, group, _c, deliver) => {
    value(await doomed.release());
    const key = await keyOf(owner, group[0]!);
    keys.push(key);
    deliver(0, key);
    return api.ok(true);
  });
  const events = await observed(async () => assert.deepEqual(await opened(items, policy(splitting(doomed, owner))), ['payload-p0', failed, 'payload-p2']));
  assert.deepEqual(events.at(-1), summary(3, 2, 1));
  await released(keys[0]!);
});

test('every failure of a key looks the same', async t => {
  const {owner, items, first, second, third} = await three(t), other = await wrapping(t, new Uint8Array(32).fill(9)), gone = await wrapping(t);
  value(await gone.release());
  const deliveries: Readonly<Record<string, UnwrapMany>> = {
    nothing: async () => api.ok(true),
    refusal: async () => api.err(custodyError('custodian_rejected')),
    fault: () => {throw new Error('The custodian stopped');},
    'malformed answer': async () => undefined as never,
    hang: () => never,
    'odd width': async (_algorithm, _group, _c, deliver) => {deliver(0, new Uint8Array(31)); return api.ok(true);},
    'width of another cipher': async (_algorithm, _group, _c, deliver) => {deliver(0, new Uint8Array(16)); return api.ok(true);},
    'no key': async (_algorithm, _group, _c, deliver) => {deliver(0, {length: 256} as never); return api.ok(true);},
    'a result around the key': async (_algorithm, group, _c, deliver) => {deliver(0, api.ok(await rawKey(group[0]!)) as never); return api.ok(true);},
    'wrong key bytes': async (_algorithm, _group, _c, deliver) => {deliver(0, new Uint8Array(32)); return api.ok(true);},
  };
  const handles: readonly (readonly [string, api.KeyHandle])[] = [
    ['wrong key', other], ['released', gone], ...Object.entries(deliveries).map(([name, unwrapMany]) => [name, service(owner, unwrapMany)] as const),
  ];
  const [, reference] = await many([first, forged(second), third], policy(using(owner)));
  for (const [name, handle] of handles) {
    const seen: api.Result<api.JweResult>[] = [];
    const events = await observed(async () => seen.push(...await many(items, policy(splitting(handle, owner), {unwrap_timeout: 400}))));
    assert.deepEqual(seen.map(show), ['payload-p0', failed, 'payload-p2'], name);
    assert.deepEqual(seen[1], reference, name);
    assert.deepEqual(authentications(events), ['failed', 'ok', 'ok'], name);
    assert.deepEqual(unwraps(events), [2, 1], name);
    assert.deepEqual(events.at(-1), summary(3, 2, 1), name);
  }
});

test('the first delivery of an item settles it', async t => {
  const {owner, items} = await three(t), dropped: api.UnwrappedKey[] = [], kept: {deliver?: Parameters<UnwrapMany>[3]} = {};
  const extra = async (item: api.UnwrapItem) => {
    const key = await keyOf(owner, item);
    dropped.push(key);
    return key;
  };
  const handle = service(owner, async (_algorithm, group, _c, deliver) => {
    const [first, second, third] = group as readonly [api.UnwrapItem, api.UnwrapItem, api.UnwrapItem];
    for (const index of [-1, 3, 0.5, NaN, '0']) deliver(index as number, await extra(first));
    const key = await keyOf(owner, first);
    deliver(0, key);
    deliver(0, key);
    deliver(0, await extra(first));
    deliver(0, new Uint8Array(32));
    // A wrong width settles the second item, and the right key after it comes too late.
    deliver(1, new Uint8Array(16));
    deliver(1, await extra(second));
    const raw = await rawKey(third);
    deliver(2, raw);
    raw.fill(0);
    kept.deliver = deliver;
    return api.ok(true);
  });
  assert.deepEqual(await opened(items, policy(using(handle))), ['payload-p0', failed, 'payload-p2']);
  kept.deliver!(1, await extra({encryptedKey: unb64(items[1]!.token.split('.')[1]!), request: {length: 256}}));
  assert.equal(dropped.length, 8);
  for (const key of dropped) await released(key);
});

test('one confined key serves only the first item that gets it', async t => {
  const {owner, first} = await three(t);
  const handle = service(owner, async (_algorithm, group, _c, deliver) => {
    const key = await keyOf(owner, group[0]!);
    deliver(0, key);
    deliver(1, key);
    return api.ok(true);
  });
  // Both items are the same token, so the key would open either of them.
  assert.deepEqual(await opened([first, first], policy(using(handle))), ['payload-p0', failed]);
});

test('delivered items keep their keys when custody then fails or runs out of time', async t => {
  const {owner, items} = await three(t), late: api.UnwrappedKey[] = [];
  const endings: readonly (() => Promise<api.Result<true>>)[] = [
    async () => {throw new Error('The custodian stopped');}, async () => api.err(custodyError('custodian_unavailable')), () => never,
  ];
  for (const ending of endings) {
    const handle = service(owner, async (_algorithm, group, _c, deliver) => {
      deliver(0, await keyOf(owner, group[0]!));
      return ending();
    });
    const events = await observed(async () => assert.deepEqual(await opened(items, policy(using(handle), {unwrap_timeout: 400})), ['payload-p0', failed, failed]));
    assert.deepEqual(authentications(events), ['failed', 'failed', 'ok']);
    assert.deepEqual(events.slice(3), [{event: 'custodyUnwrap', items: 3}, summary(3, 1, 2)]);
  }
  const slow = service(owner, async (_algorithm, group, _c, deliver) => {
    deliver(0, await keyOf(owner, group[0]!));
    await pause(900);
    const key = await keyOf(owner, group[1]!);
    deliver(1, key);
    late.push(key);
    return api.ok(true);
  });
  assert.deepEqual(await opened(items, policy(using(slow), {unwrap_timeout: 400})), ['payload-p0', failed, failed]);
  for (let left = 300; late.length === 0; left--) {
    assert.ok(left > 0, 'the late delivery came');
    await pause(10);
  }
  await released(late[0]!);
});

test('what is unfinished at the end of the call is late, and finished items stay', async t => {
  const {owner, items} = await three(t), controller = new AbortController();
  const ending = (end: () => void) => service(owner, async (_algorithm, group, _c, deliver) => {
    deliver(0, await keyOf(owner, group[0]!));
    await pause(300);
    end();
    return never;
  });
  const cancelled = value(api.withDeadline({signal: controller.signal, timeoutMs: 20_000})), stopping = policy(using(ending(() => {controller.abort();})));
  const events = await observed(async () => assert.deepEqual(await opened(items, stopping, {context: cancelled}), ['payload-p0', expired, expired]));
  assert.deepEqual(events.at(-1), summary(3, 1, 2, 2));
  assert.deepEqual(unwraps(events), [3]);
  const blocking = policy(using(ending(() => {block(2000);})), {timeout: 2000, resolve_timeout: 900, unwrap_timeout: 1000});
  assert.deepEqual(await opened(items, blocking), ['payload-p0', expired, expired]);
  refused(await JWE.decryptMany(items, policy(using(owner)), {context: cancelled}), expired);
  const passed = JWE.decryptMany(items, policy(using(owner), {timeout: 30, resolve_timeout: 10, unwrap_timeout: 10}));
  block(100);
  assert.deepEqual(value(await passed).map(show), [expired, expired, expired], 'the items were counted before the budget ended');
  const mixed: unknown[] = [];
  const late = await observed(async () => {
    const pending = JWE.decryptMany([null, ...items], policy(() => assert.fail('no resolver runs'), {timeout: 30, resolve_timeout: 10, unwrap_timeout: 10}));
    block(100);
    mixed.push(...value(await pending).map(show));
  });
  assert.deepEqual(mixed, [shape, expired, expired, expired]);
  assert.deepEqual(late, [summary(4, 0, 4, 3)]);
});

test('a custodian without the batch method gets at most 32 unwraps at a time', async t => {
  const owner = await wrapping(t), item = await sealed(owner, 'p0'), facts = {calls: 0, running: 0, peak: 0};
  const port: api.KeyManagementCustodian = {
    publicKey: c => owner.publicKey(c), identity: c => owner.identity(c), release: async () => api.ok(true as const),
    unwrap: async (...args) => {
      const position = facts.calls++;
      facts.running++;
      facts.peak = Math.max(facts.peak, facts.running);
      await pause(5);
      facts.running--;
      if (position === 7) throw new Error('One unwrap stopped');
      return owner.unwrap(...args);
    },
  };
  const handle = value(createKeyHandle(KW, port, ['unwrap'])), results = await opened(Array.from({length: 100}, () => item), policy(using(handle)));
  assert.deepEqual(results, results.map((_, index) => index === 7 ? failed : 'payload-p0'));
  assert.deepEqual(facts, {calls: 100, running: 0, peak: 32});
});

test('10,000 tokens finish without a listener warning and without holding the event loop', {timeout: 240_000}, async t => {
  const owner = await wrapping(t), item = await sealed(owner, 'p0'), items = Array.from({length: 10_000}, () => item), warnings: string[] = [], counts = {turns: 0, asked: 0};
  const warned = (warning: Error): void => {warnings.push(warning.name);};
  process.on('warning', warned);
  const timer = setInterval(() => {counts.turns++;}, 1);
  t.after(() => {clearInterval(timer); process.off('warning', warned);});
  const results = await opened(items, policy(using(owner), {timeout: 200_000, resolve_timeout: 90_000, unwrap_timeout: 90_000}));
  assert.ok(results.length === 10_000 && results.every(result => result === 'payload-p0'));
  await pause(20);
  assert.deepEqual(warnings, []);
  assert.ok(counts.turns > 3, 'other work ran during the call');
  // An item that is not checked before the resolve budget ends has that reason, and no resolver runs for it.
  const hurried = await opened(items, policy(request => {counts.asked++; return using(owner)(request);}, {timeout: 60_000, resolve_timeout: 1, unwrap_timeout: 30_000}));
  const unchecked = hurried.filter(result => result === 'jose/input.deadline_exceeded').length;
  assert.ok(unchecked > 0);
  assert.ok(counts.asked <= 10_000 - unchecked);
});

test('errors and events show no key, plaintext, or header value', async t => {
  const owner = await wrapping(t), item = await sealed(owner, 'page-that-must-not-appear', 'plaintext-that-must-not-appear');
  const handle = service(owner, async () => {throw new Error('plaintext-that-must-not-appear');}), results: unknown[] = [];
  const events = await observed(async () => {
    results.push(...await many([item, {...item, expected: {page: 'other-that-must-not-appear'}}], policy(using(handle))));
    results.push(await JWE.decryptMany([item], policy(using(owner), {max_total_input: 1})));
  });
  assert.equal(results.length, 3);
  const shown = [results, events].flatMap(object => [JSON.stringify(object), inspect(object, {depth: 9, showHidden: true})]).join('\n');
  const bytes = Buffer.from(WRAPPING);
  for (const hidden of ['that-must-not-appear', item.token.slice(0, 40), bytes.toString('hex'), bytes.toString('base64url'), bytes.subarray(0, 8).join(', ')])
    assert.ok(!shown.includes(hidden));
});
