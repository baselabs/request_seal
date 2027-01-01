import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import * as api from '../src/index.ts';

function value<T>(result: api.Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
function refused(result: api.Result<unknown>, reason: string, layer: string, name = reason): void {
  assert.ok(!result.ok, `${name}: expected ${reason}`);
  assert.equal(result.error.reason, reason, name);
  assert.ok(result.error.kind === 'core', name);
  assert.equal(result.error.layer, layer, name);
  assert.equal(result.error.retryable, false, name);
}
const MAX = 253402300799;
const crypt = (name: string) => readFile('test/fixtures/upstream/crypto/' + name, 'utf8');
type Window = Readonly<{maxAge: number | null; skew: number}>;
async function setup() {
  const handle = value(await api.Custody.local('ed25519', await crypt('ed25519_private.pem')));
  const key = value(await api.PublicKey.import(await crypt('ed25519_public.pem'), 'pem'));
  const message = value(await api.Message.request('GET', 'https://example.com/', [], ''));
  const signed = async (parameters: string) =>
    value(await api.sign(message, {label: 's', algorithm: 'ed25519', signatureInput: '("@method")' + parameters}, handle));
  const policy = (clock: () => unknown, window: Window = {maxAge: null, skew: 0}, extra: object = {}) => value(api.Policy.create({
    algorithms: ['ed25519'], components: '("@method")', keyResolver: () => api.ok({algorithm: 'ed25519', key}),
    freshness: {clock, ...window, requireExpires: false}, content: 'not_required', replay: 'not_required', ...extra,
  }));
  const at = (request: api.Message, reading: unknown, window?: Window) => api.verify(request, policy(() => reading, window), {label: 's'});
  return {key, signed, policy, at, release: () => handle.release()};
}
function facts(result: api.Result<api.Verification>): api.FreshnessFacts {
  const {freshness} = value(result);
  assert.ok(freshness !== 'not_evaluated');
  return freshness;
}

/** Clocks whose reading is neither a second nor an ordered pair. */
function invalidClocks(): Readonly<{clocks: readonly (readonly [string, () => unknown])[]; reads: () => number}> {
  let reads = 0;
  const accessor: unknown[] = [0, 100];
  Object.defineProperty(accessor, 0, {get() {reads++; return 100;}, enumerable: true, configurable: true});
  const hole: unknown[] = new Array(2);
  hole[1] = 100;
  return {reads: () => reads, clocks: [
    ['reversed', () => [101, 100]], ['one element', () => [100]], ['three elements', () => [100, 100, 100]], ['empty', () => []],
    ['hole', () => hole], ['accessor', () => accessor], ['fractional lower', () => [99.5, 100]], ['fractional upper', () => [99, 100.5]],
    ['negative lower', () => [-1, 100]], ['upper too large', () => [100, MAX + 1]], ['string bound', () => ['100', 100]], ['missing bound', () => [100, undefined]],
    ['array-like', () => ({0: 100, 1: 100, length: 2})], ['typed array', () => new Uint8Array([100, 100])],
    ['string', () => '100'], ['bigint', () => 100n], ['fraction', () => 100.5], ['negative', () => -1], ['too large', () => MAX + 1], ['NaN', () => Number.NaN],
    ['null', () => null], ['undefined', () => undefined], ['promise', () => Promise.resolve(100)], ['promise of a pair', () => Promise.resolve([100, 100])],
    ['throw', () => {throw new Error('CLOCK-CANARY');}],
  ]};
}

test('a verification clock returns one second or an ordered pair of seconds', async () => {
  const s = await setup();
  try {
    // Without signed times and limits, only the clock can reject this signature.
    const request = await s.signed('');
    for (const [reading, now] of [[0, 0], [100, 100], [MAX, MAX], [[0, 0], 0], [[100, 100], 100], [[99, 100], 100], [[0, MAX], MAX], [Object.freeze([99, 100]), 100]] as const)
      assert.deepEqual({...facts(await s.at(request, reading))}, {now, created: null, expires: null, maxAge: null, skew: 0, checked: false});
    const {clocks, reads} = invalidClocks();
    for (const [name, clock] of clocks) {
      const result = await api.verify(request, s.policy(clock), {label: 's'});
      refused(result, 'invalid_clock', 'freshness', name);
      assert.equal(JSON.stringify(result).includes('CANARY'), false);
    }
    assert.equal(reads(), 0, 'an accessor bound never runs');
  } finally {await s.release();}
});

for (const skew of [0, 5]) test(`every freshness bound uses the upper second of the interval with skew ${skew}`, async () => {
  const s = await setup();
  try {
    const both = ';created=100;expires=200', created = ';created=100';
    // `accepted` and `rejected` are the two seconds on each side of one bound.
    const bounds = [
      {name: 'created', parameters: both, expires: 200, maxAge: null, accepted: 100 - skew, rejected: 99 - skew, reason: 'created_in_future'},
      {name: 'expires', parameters: both, expires: 200, maxAge: null, accepted: 199 + skew, rejected: 200 + skew, reason: 'expired'},
      {name: 'max age', parameters: created, expires: null, maxAge: 60, accepted: 160 + skew, rejected: 161 + skew, reason: 'too_old'},
    ] as const;
    for (const {name, parameters, expires, maxAge, accepted, rejected, reason} of bounds) {
      const request = await s.signed(parameters), window = {maxAge, skew};
      // The lower second changes nothing, even when it lies on the other side of the bound.
      for (const lower of [0, accepted - 1, accepted])
        assert.deepEqual({...facts(await s.at(request, [lower, accepted], window))}, {now: accepted, created: 100, expires, maxAge, skew, checked: true}, `${name} ${lower}`);
      assert.equal(facts(await s.at(request, accepted, window)).now, accepted);
      for (const lower of [0, rejected - 1, rejected]) refused(await s.at(request, [lower, rejected], window), reason, 'freshness', `${name} ${lower}`);
      refused(await s.at(request, rejected, window), reason, 'freshness', name);
    }
  } finally {await s.release();}
});

test('checked reports signed times, and the canonical verification omits it', async () => {
  const s = await setup();
  try {
    for (const [parameters, checked] of [['', false], [';nonce="n"', false], [';created=100', true], [';expires=200', true], [';created=100;expires=200', true]] as const) {
      const request = await s.signed(parameters);
      const exact = value(await s.at(request, 150)), interval = value(await s.at(request, [140, 150]));
      for (const verified of [exact, interval]) {
        assert.ok(verified.freshness !== 'not_evaluated');
        assert.equal(verified.freshness.checked, checked, parameters);
        assert.ok(Object.isFrozen(verified.freshness));
      }
      const canonical = value(api.serializeVerification(interval));
      assert.deepEqual(canonical, value(api.serializeVerification(exact)));
      const decoded = JSON.parse(new TextDecoder().decode(canonical)) as {freshness: object};
      assert.deepEqual(Object.keys(decoded.freshness).sort(), ['created', 'expires', 'max_age', 'now', 'skew']);
    }
  } finally {await s.release();}
});

test('spending a pending claim rereads the clock and rechecks at the new upper second', async () => {
  const s = await setup();
  try {
    let reading: () => unknown = () => [100, 105], claims = 0;
    const memory = value(api.createMemoryStore({maxEntries: 8}));
    const store: api.ReplayStore = {identity: 'counting', sweep: memory.sweep, claim: (claim, c) => {claims++; return memory.claim(claim, c);}};
    const policy = s.policy(() => reading(), {maxAge: 60, skew: 0}, {
      keyResolver: () => api.ok({algorithm: 'ed25519', key: s.key, replayScope: {principal: 'p'}}),
      replay: {scope: 'principal', identifier: 'nonce', namespace: new Uint8Array([1]), store, timeoutMs: 5000, spend: 'caller'},
    });
    const request = await s.signed(';created=100;expires=200;nonce="n"');
    const pending = async () => {
      const {replay} = value(await api.verify(request, policy, {label: 's'}));
      assert.ok(api.isReplayPending(replay));
      return replay;
    };
    const first = await pending();
    // Retention follows the signed times, not the reading.
    reading = () => [150, 160];
    assert.deepEqual((await pending()).claim, first.claim);
    const {clocks} = invalidClocks();
    for (const [name, clock] of clocks) {reading = clock; refused(await api.Replay.spend(first), 'invalid_clock', 'freshness', name);}
    for (const [now, reason] of [[[150, 161], 'too_old'], [[90, 99], 'created_in_future'], [[150, 200], 'expired']] as const) {
      reading = () => now;
      refused(await api.Replay.spend(first), reason, 'freshness');
    }
    assert.equal(claims, 0, 'a rejected reading never reaches the store');
    reading = () => [0, 160];
    assert.ok(api.isReplayReceipt(value(await api.Replay.spend(first))));
    refused(await api.Replay.spend(first), 'replayed', 'replay');
    assert.equal(claims, 2);
  } finally {await s.release();}
});
