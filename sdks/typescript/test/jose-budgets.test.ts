import test from 'node:test';
import assert from 'node:assert/strict';
import * as api from '../src/index.ts';
import {context, custodian, generated, refused, text, value, type Cleanup} from './support/custody.ts';
import {b64, segment, unb64, withHeader} from './support/jose-tokens.ts';

// A phase is late when the clock has passed its budget, whether or not a timer fired.
const {JWE} = api;
const failed = 'jose/crypto.decryption_failed', expired = 'jose/crypto.deadline_exceeded', resolver = 'jose/key.key_resolver_failed';
const pause = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms));
/** Hold the thread, so that no timer can fire. */
function block(ms: number): void {
  const until = performance.now() + ms;
  while (performance.now() < until);
}
type Unwrap = (ek: Uint8Array, header: api.JoseProtectedHeader, c: api.Context) => unknown;
/** One token for a caller's unwrap function, and a policy that counts its callbacks. */
async function wrapped(t: Cleanup) {
  const key = async () => {
    const owner = value(await api.KeyManagement.local('A256GCMKW', crypto.getRandomValues(new Uint8Array(32))));
    t.after(() => owner.release());
    return owner;
  };
  const owner = await key(), other = await key(), calls = {resolver: 0, unwrap: 0};
  const token = value(await JWE.encrypt([['alg', 'A256GCMKW'], ['enc', 'A256GCM']], text('payload'),
    (algorithm: string, cek: Uint8Array, c: api.Context) => owner.wrap(algorithm, cek, c)));
  const answer = (unwrap: Unwrap) => api.ok({algorithm: 'A256GCMKW', unwrap: (ek: Uint8Array, h: api.JoseProtectedHeader, c: api.Context) => {calls.unwrap++; return unwrap(ek, h, c);}});
  const right: Unwrap = (ek, h) => owner.unwrap(ek, h, context()), wrong: Unwrap = (ek, h) => other.unwrap(ek, h, context());
  type Changes = Readonly<Record<string, unknown>> & Readonly<{key_resolver?: () => unknown}>;
  const opening = ({key_resolver = () => answer(right), ...changes}: Changes = {}, options: object = {}, input = token) => JWE.decrypt(input, {
    algorithms: ['A256GCMKW'], encryption: ['A256GCM'], max_plaintext: 1_048_576, timeout: 10_000, resolve_timeout: 4000, unwrap_timeout: 4000,
    protected: {expected: {}, permitted: []}, key_resolver: () => {calls.resolver++; return key_resolver();}, ...changes,
  }, options);
  return {token, calls, answer, right, wrong, opening, unwrapping: (unwrap: Unwrap, changes: Changes = {}, options: object = {}) =>
    opening({key_resolver: () => answer(unwrap), ...changes}, options)};
}
/** Events that JWE decryption and unwrapping emit, without their durations. */
async function observed(run: () => Promise<unknown>): Promise<readonly unknown[]> {
  const seen: unknown[] = [];
  const handle = value(api.Telemetry.attach((event: api.TelemetryEvent) => {
    assert.ok(Object.isFrozen(event));
    if (event.event !== 'custodyUnwrap') {seen.push({...event}); return;}
    const {durationMs, ...facts} = event;
    assert.ok(durationMs >= 0);
    seen.push(facts);
  }));
  try {await run();} finally {handle.detach();}
  return seen;
}

test('admission that ends after the resolve budget looks up no key', async t => {
  const {opening, calls} = await wrapped(t);
  const late = opening({resolve_timeout: 20});
  block(60);
  refused(await late, 'jose/input.deadline_exceeded');
  // The total deadline wins when it has passed too.
  const over = opening({timeout: 50, resolve_timeout: 20, unwrap_timeout: 20});
  block(120);
  refused(await over, expired);
  const admitted = await opening({resolve_timeout: 20}, {}, 'not a token');
  assert.ok(!admitted.ok && ['invalid_serialization', 'deadline_exceeded'].includes(admitted.error.reason));
  assert.deepEqual(calls, {resolver: 0, unwrap: 0});
  value(await opening());
  assert.deepEqual(calls, {resolver: 1, unwrap: 1});
});

test('a resolver that misses its budget cannot supply a key', async t => {
  const {opening, calls, answer, right} = await wrapped(t);
  let settled = 0;
  for (const key_resolver of [
    async () => {await pause(400); settled++; return answer(right);},
    async () => {await pause(400); settled++; throw new Error('late');},
    async () => {block(400); settled++; return answer(right);},
    () => {block(400); settled++; return answer(right);},
  ]) refused(await opening({key_resolver, resolve_timeout: 200}), resolver);
  await pause(450);
  assert.equal(settled, 4, 'every late resolver settled without changing its result');
  assert.deepEqual(calls, {resolver: 4, unwrap: 0});
  // Each phase has its own budget: a slow resolver takes nothing from custody.
  value(await opening({
    resolve_timeout: 2000, unwrap_timeout: 1000,
    key_resolver: async () => {await pause(700); return answer(async (ek, h, c) => {await pause(500); return right(ek, h, c);});},
  }));
});

test('every custody failure and a forged tag give deeply equal errors', async t => {
  const {opening, unwrapping, token, right, wrong} = await wrapped(t), short = {unwrap_timeout: 200};
  const results = [
    await opening({}, {}, segment(token, 4, b64(new Uint8Array(16)))), await unwrapping(wrong), await opening({}, {}, segment(token, 1, 'AA')),
    await unwrapping(async (ek, h, c) => {await pause(500); return right(ek, h, c);}, short), await unwrapping(async (ek, h, c) => {block(500); return right(ek, h, c);}, short),
    await unwrapping(() => new Promise(() => {}), short), await unwrapping(async () => {await pause(500); throw new Error('private marker');}, short),
    await unwrapping(() => {throw new Error('private marker');}), await unwrapping(() => ({ok: false})), await unwrapping(() => undefined),
    await unwrapping(() => api.ok(new Uint8Array(32))), await unwrapping(() => api.ok(new Uint8Array(16))),
    await unwrapping(async () => {await pause(500); return api.ok(new Uint8Array(32));}, short),
  ];
  for (const [index, result] of results.entries()) {
    refused(result, failed, String(index));
    assert.deepEqual(result, results[0], String(index));
    assert.ok(!result.ok && Object.isFrozen(result.error));
  }
  await pause(550);
});

test('a parent abort ends the call in every phase', async t => {
  const {opening, unwrapping, answer, right} = await wrapped(t);
  const aborting = async (run: (abort: () => void, options: object) => Promise<api.Result<unknown>>, name: string) => {
    const controller = new AbortController(), options = {context: value(api.withDeadline({timeoutMs: 20_000, signal: controller.signal}))};
    refused(await run(() => controller.abort(), options), expired, name);
  };
  await aborting((abort, options) => {const pending = opening({}, options); abort(); return pending;}, 'admission');
  await aborting((abort, options) => opening({key_resolver: async () => {abort(); await pause(50); return answer(right);}}, options), 'resolver');
  await aborting((abort, options) => opening({key_resolver: () => {abort(); return new Promise(() => {});}}, options), 'pending resolver');
  await aborting((abort, options) => unwrapping(async (ek, h, c) => {abort(); return right(ek, h, c);}, {}, options), 'custody');
  await aborting((abort, options) => unwrapping(() => {abort(); return new Promise(() => {});}, {}, options), 'pending custody');
  // An earlier parent deadline is the total deadline, also when a callback blocks past it.
  const ending = () => ({context: context(300)});
  refused(await unwrapping(() => new Promise(() => {}), {}, ending()), expired);
  refused(await opening({key_resolver: () => new Promise(() => {})}, ending()), expired);
  refused(await unwrapping(async (ek, h, c) => {block(600); return right(ek, h, c);}, {}, ending()), expired);
  refused(await opening({key_resolver: () => {block(600); return answer(right);}}, ending()), expired);
  await pause(60);
});

test('a content key from a caller stays usable after it arrived late', async t => {
  const {unwrapping, token, right} = await wrapped(t), [header, ek] = token.split('.');
  const parsed: api.JoseProtectedHeader = Object.entries(JSON.parse(Buffer.from(header!, 'base64url').toString()) as Record<string, string>);
  const held = value(await right(unb64(ek!), parsed, context()) as api.Result<api.UnwrappedKey>);
  t.after(() => held.release());
  refused(await unwrapping(async () => {await pause(500); return api.ok(held);}, {unwrap_timeout: 200}), failed);
  await pause(350);
  for (let i = 0; i < 2; i++) assert.deepEqual(value(await unwrapping(() => api.ok(held))).plaintext, text('payload'));
});

/** An RSA recipient whose custodian can wait, and every content key that it produced. */
async function recipient(t: Cleanup) {
  const held = await generated(t, {jwe: 'RSA-OAEP-256'}, {bits: 2048}), produced: api.UnwrappedKey[] = [], delay = {ms: 0};
  const handle = value(api.createKeyHandle({jwe: 'RSA-OAEP-256'}, custodian(() => held, 'none', [], {unwrap: async (algorithm, wrappedKey, _c, options) => {
    const result = await held.unwrap(algorithm, wrappedKey, context(), options);
    if (result.ok) produced.push(result.value);
    await pause(delay.ms);
    return result;
  }})));
  const sealed = async (plaintext: string) => value(await JWE.encrypt([['alg', 'RSA-OAEP-256'], ['enc', 'A256GCM']], text(plaintext), held));
  const opening = (input: string, changes: object = {}) => JWE.decrypt(input, {
    algorithms: ['RSA-OAEP-256'], encryption: ['A256GCM'], max_plaintext: 1_048_576, timeout: 10_000, resolve_timeout: 4000, unwrap_timeout: 4000,
    protected: {expected: {}, permitted: []}, key_resolver: () => api.ok({algorithm: 'RSA-OAEP-256', key: handle}), ...changes,
  });
  return {held, handle, produced, delay, sealed, opening};
}

test('a content key from a handle is released, also when it arrives late', async t => {
  const {produced, delay, sealed, opening} = await recipient(t), token = await sealed('payload');
  assert.deepEqual(value(await opening(token)).plaintext, text('payload'));
  delay.ms = 500;
  refused(await opening(token, {unwrap_timeout: 200}), failed);
  await pause(600);
  assert.equal(produced.length, 2);
  for (const key of produced)
    refused(await key.decrypt(new Uint8Array(16), {iv: new Uint8Array(12)}, context()), 'custody/key_not_found');
});

test('telemetry reports content authentication, then one unwrap without an outcome', async t => {
  const {held, sealed, opening} = await recipient(t), token = await sealed('payload'), duplicate = await sealed('{"a":1,"a":2}');
  const authenticated = {event: 'joseContentAuthentication', outcome: 'ok'}, forged = {event: 'joseContentAuthentication', outcome: 'failed'}, unwrap = {event: 'custodyUnwrap', items: 1};
  const handle = () => ({key_resolver: () => api.ok({algorithm: 'RSA-OAEP-256', key: held})});
  assert.deepEqual(await observed(() => opening(token, handle())), [authenticated, unwrap]);
  const front = value(api.createKeyHandle({jwe: 'RSA-OAEP-256'}, held));
  assert.deepEqual(await observed(() => opening(token, {key_resolver: () => api.ok({algorithm: 'RSA-OAEP-256', key: front})})), [authenticated, unwrap], 'a handle in front of a handle reports once');
  assert.deepEqual(await observed(() => opening(segment(token, 4, b64(new Uint8Array(16))), handle())), [forged, unwrap]);
  assert.deepEqual(await observed(() => opening(segment(token, 1, b64(new Uint8Array(256).fill(1))), handle())), [forged, unwrap]);
  assert.deepEqual(await observed(() => opening(segment(token, 1, 'AA'), handle())), [forged], 'no custody ran');
  const object = await opening(duplicate, {...handle(), content: 'object'});
  refused(object, 'jose/input.duplicate_member');
  assert.deepEqual(await observed(() => opening(duplicate, {...handle(), content: 'object'})), [authenticated, unwrap]);
  // Nothing ran for a token that was refused before custody.
  assert.deepEqual(await observed(() => opening(withHeader(token, h => ({...h, extra: 1})), handle())), []);
  assert.deepEqual(await observed(() => opening(token, {key_resolver: () => ({ok: false})})), []);
  const ek = unb64(token.split('.')[1]!);
  assert.deepEqual(await observed(async () => value(await held.unwrap({jwe: 'RSA-OAEP-256'}, ek, context(), {length: 256}))), [unwrap]);
  assert.deepEqual(await observed(async () => refused(await held.unwrap({jwe: 'RSA-OAEP'}, ek, context()), 'custody/key_mismatch')), [unwrap]);
  // A caller's function is not library custody.
  const other = await wrapped(t);
  assert.deepEqual(await observed(() => other.opening()), [authenticated]);
  assert.deepEqual(await observed(() => other.unwrapping(other.wrong)), [forged]);
});

test('a subscriber runs after the operation ends', async t => {
  const {opening} = await wrapped(t);
  const handle = value(api.Telemetry.attach((_event: api.TelemetryEvent) => block(700)));
  try {assert.deepEqual(value(await opening({timeout: 600, resolve_timeout: 250, unwrap_timeout: 250})).plaintext, text('payload'));} finally {handle.detach();}
});
