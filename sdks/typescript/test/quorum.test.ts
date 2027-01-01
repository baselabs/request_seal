import assert from 'node:assert/strict';
import test from 'node:test';
import {randomBytes} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {pairedDictionaries} from '../src/signature-fields.ts';
import type {Item} from '../src/structured-fields/index.ts';
import {checkLabel, type SharedChecks} from '../src/verify.ts';
import {digestKey, framedKey, join, lp, nonce as nonceIdentity, operationDigest, operationFramed, text} from './support/replay-frames.ts';
import {
  attributes, components, custodian, fixture, freshness, hmac, now, operation, policy, quorum, refused, sharedSlot, signed, value,
  type Attributes, type KeyFacts,
} from './support/quorum.ts';

const verify = api.verifyQuorum;
const context = (timeoutMs: number) => value(api.withDeadline({timeoutMs}));
/** The counted units of an accepted message, or the reason of a refusal. */
const outcome = (result: api.Result<api.QuorumVerification>) => result.ok ? result.value.count : result.error.reason;
const requests = (wire: string) => value(api.AcceptSignature.parse(wire, {target: 'request'}));
function checkedAt(verdict: api.QuorumVerification, label: string): number | string | undefined {
  const facts = verdict.signatures[label]?.freshness;
  return facts === undefined || facts === 'not_evaluated' ? facts : facts.now;
}
function pendingOf(verdict: api.QuorumVerification): api.ReplayPending {
  const {replay} = verdict;
  assert.ok(api.isReplayPending(replay));
  return replay;
}
const target = (count: number) => ({threshold: count});

test('relabeling or deleting an optional signature does not open a new claim', async t => {
  const {message, sign, slot, claim, sweep} = await fixture(t);
  const required = await sign(message, 'primary', 'main', 'session');
  const both = await sign(required, 'optional', 'extra', 'other');
  const relabeled = await sign(message, 'primary', 'renamed', 'new');
  const rule = quorum([slot('main', 'primary', true), slot('optional', 'optional', false)], claim(operation));
  const verdict = value(await verify(both, rule));
  assert.equal(verdict.count, 2);
  assert.equal(verdict.authorization, 'not_evaluated');
  assert.equal(api.isReplayReceipt(verdict.replay), true);
  refused(await verify(required, rule), 'replayed', 'replay');
  refused(await verify(relabeled, rule), 'replayed', 'replay');
  assert.equal(await sweep(now + 120), 1);
});

test('an unassigned qualifying nonce disagreement never claims', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  const first = await sign(message, 'primary', 'main', 'first');
  const both = await sign(first, 'primary', 'extra', 'second'), matching = await sign(first, 'primary', 'extra', 'first');
  const rule = quorum([slot('main', 'primary', true)], claim('nonce'));
  refused(await verify(both, rule), 'replay_identity_mismatch', 'replay');
  assert.equal(claims.length, 0);
  assert.equal(value(await verify(matching, rule)).count, 1);
  refused(await verify(first, rule), 'replayed', 'replay');
});

test('caller spending claims the shared nonce once and honors the earliest signed expiry', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  let time = now, reads = 0;
  const clock = () => {reads++; return time;};
  const nonce = randomBytes(16).toString('base64url');
  const both = await sign(await sign(message, 'primary', 'one', nonce, {expires: now + 30}), 'optional', 'two', nonce);
  const slots = [slot('one', 'primary', true, {}, {freshness: freshness(clock)}), slot('two', 'optional', true, {}, {freshness: freshness(clock)})];
  const caller = quorum(slots, claim('nonce', {spend: 'caller'}));
  refused(api.Quorum.create(attributes(slots, claim('nonce', {spend: 'other'}))), 'invalid_quorum', 'input');

  const verdict = value(await verify(both, caller)), pending = pendingOf(verdict);
  assert.equal(verdict.count, 2);
  const again = pendingOf(value(await verify(both, caller)));
  const key = await digestKey('rfc9421', 'namespace', nonceIdentity(nonce));
  for (const {claim: made, retainUntil} of [pending, again]) {
    assert.deepEqual(made.key, key);
    assert.deepEqual(made.namespace, text('operation'));
    assert.deepEqual([made.retainUntil, retainUntil], [now + 120, now + 120]);
  }
  assert.equal(claims.length, 0);

  time = now + 30;
  refused(await api.Replay.spend(pending), 'expired', 'freshness');
  assert.equal(reads, 3, 'each verification and the spend read the shared clock once');
  time = now + 29;
  const spends = await Promise.all([api.Replay.spend(pending), api.Replay.spend(pending)]);
  assert.deepEqual(spends.map(spend => spend.ok ? 'spent' : spend.error.reason).sort(), ['replayed', 'spent']);
  refused(await api.Replay.spend(pending), 'replayed', 'replay');
  refused(await verify(both, quorum(slots, claim('nonce'))), 'replayed', 'replay');
});

test('a claim keeps repeated configured principals', async t => {
  const {message, sign, slot, claim} = await fixture(t);
  const both = await sign(await sign(message, 'primary', 'one', 'vector-nonce'), 'optional', 'two', 'vector-nonce');
  const slots = [slot('one', 'primary', true, {principal: 'same'}), slot('two', 'optional', true, {principal: 'same'})];
  const verdict = value(await verify(both, quorum(slots, claim('nonce', {scope: 'principals', spend: 'caller'}))));
  // SHA-256 over the rfc9421 domain and two separately framed principals, computed outside this library.
  const expected = 'e072ab97cd2410178279161cee27fa76' + 'd24b308350c0df6a7c52755f0e02a9e5';
  assert.equal(Buffer.from(pendingOf(verdict).claim.key).toString('hex'), expected);
});

test('principals are encoded in byte order with their repeats under both encodings', async t => {
  const {message, sign, slot, claim} = await fixture(t);
  const one = await sign(message, 'primary', 'one', 'attempt');
  // The third slot has no signature. Its principal is still part of the scope.
  const slots = [slot('one', 'primary', true, {principal: 'z'}), slot('two', 'optional', false, {principal: text('a')}), slot('three', 'third', false, {principal: 'a'})];
  const scope = join(text('principals'), lp('a'), lp('a'), lp('z'));
  const line = [['"@method"', 'GET'], ['"@target-uri"', 'https://example.test/operation']] as const;
  for (const [identifier, digest, framed] of [
    ['nonce', nonceIdentity('attempt'), nonceIdentity('attempt')], [operation, operationDigest(line), operationFramed(line)],
  ] as const) {
    const key = async (encoding: string) =>
      pendingOf(value(await verify(one, quorum(slots, claim(identifier, {scope: 'principals', spend: 'caller', encoding}))))).claim.key;
    assert.deepEqual(await key('digest'), await digestKey('rfc9421', scope, digest));
    assert.deepEqual(await key('framed'), framedKey('operation', 'rfc9421', scope, framed));
  }
});

test('two labels of one key cannot count twice and a rejected threshold leaves the store empty', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  const first = await sign(message, 'primary', 'one', 'session');
  const aliases = await sign(first, 'primary', 'two', 'session'), valid = await sign(first, 'optional', 'two', 'session');
  const rule = quorum([slot('one', null, true), slot('two', null, true)], claim(operation), {mode: target(2)});
  refused(await verify(aliases, rule), 'quorum_not_met', 'quorum');
  assert.equal(claims.length, 0);
  assert.equal(value(await verify(valid, rule)).count, 2);
});

test('bindings pass before a claim and compare the selected signed parameter', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  const first = await sign(message, 'primary', 'one', 'first');
  const mismatch = await sign(first, 'optional', 'two', 'second'), match = await sign(first, 'optional', 'two', 'first');
  const binding = {sameParameter: {name: 'nonce', slots: ['one', 'two']}};
  const rule = quorum([slot('one', 'primary', true), slot('two', 'optional', true)], claim(operation), {bindings: [binding]});
  refused(await verify(mismatch, rule), 'binding_unsatisfied', 'quorum');
  assert.equal(claims.length, 0);
  assert.deepEqual(value(await verify(match, rule)).bindings, [{binding, satisfied: true}]);
});

test('a nested binding needs both dictionary members of the assigned inner signature', async t => {
  const {message, sign, signer, slot, claim, claims} = await fixture(t);
  const inner = await sign(message, 'primary', 'inner', 'attempt'), decoy = await sign(inner, 'third', 'decoy', 'attempt');
  const fieldSchemas = {
    'signature-input': {revision: 'rfc8941', type: 'dictionary', itemTypes: ['string'], innerLists: true},
    signature: {revision: 'rfc8941', type: 'dictionary', itemTypes: ['bytes']},
  };
  const binding = {nested: {outer: 'outer', inner: 'inner'}};
  const rule = quorum([
    slot('inner', 'primary', true, {label: 'inner'}), slot('outer', 'optional', true, {label: 'outer'}, {fieldSchemas}),
  ], claim(operation), {bindings: [binding]});
  const outer = (base: api.Message, fields: readonly string[], label: string) => signed(base, signer('optional').handle, 'outer', {
    keyid: 'optional', fieldSchemas, covered: `("@method" "@target-uri" ${fields.map(field => `"${field}";key="${label}"`).join(' ')})`,
  });
  const both = ['signature-input', 'signature'];
  for (const [base, fields, label] of [[inner, ['signature-input'], 'inner'], [inner, ['signature'], 'inner'], [decoy, both, 'decoy']] as const) {
    refused(await verify(await outer(base, fields, label), rule), 'binding_unsatisfied', 'quorum');
    assert.equal(claims.length, 0);
  }
  const verdict = value(await verify(await outer(inner, both, 'inner'), rule));
  assert.equal(verdict.count, 2);
  assert.deepEqual(verdict.bindings, [{binding, satisfied: true}]);
  assert.equal(claims.length, 1);
});

test('an expired context refuses before any callback and claims nothing', async t => {
  const {message, sign, slot, claim, claims, resolve} = await fixture(t);
  const one = await sign(message, 'primary', 'main', 'session');
  let calls = 0;
  const counted = (facts: KeyFacts) => {calls++; return resolve('primary')(facts);};
  const rule = quorum([slot('main', null, true, {policy: policy(counted)})], claim(operation));
  const expired = context(1);
  await delay(20);
  refused(await verify(one, rule, {context: expired}), 'deadline', 'quorum');
  refused(await verify(one, rule, {context: expired, timeoutMs: 5000}), 'deadline', 'quorum');
  assert.deepEqual([calls, claims.length], [0, 0]);
  value(await verify(one, rule, {context: context(5000), timeoutMs: 5000}));
});

test('a fixed retention end refuses a signature that stays valid longer', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  const one = await sign(message, 'primary', 'main', 'session'), slots = [slot('main', 'primary', true)];
  refused(await verify(one, quorum(slots, claim(operation, {retainUntil: now + 59}))), 'retention_exceeded', 'replay');
  assert.equal(claims.length, 0);
  value(await verify(one, quorum(slots, claim(operation, {retainUntil: now + 60}))));
});

test('without a fixed end a claim lasts to the latest policy bound of its signatures', async t => {
  const {message, sign, slot, claim} = await fixture(t);
  const both = await sign(await sign(message, 'primary', 'one', 'n', {created: now - 5}), 'optional', 'two', 'n');
  const {retainUntil: _fixed, ...open} = claim(operation);
  const verdict = value(await verify(both, quorum([slot('one', 'primary', true), slot('two', 'optional', true)], open)));
  assert.deepEqual(verdict.replay, {store: 'recording', retainUntil: now + 121});
});

test('required signatures must be fresh at one trusted instant', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  let reads = 0;
  const clock = () => now + 10 * ++reads - 5;
  const two = slot('two', 'optional', true, {label: 'two'}, {freshness: freshness(clock)});
  const rule = quorum([slot('one', 'primary', true, {label: 'one'}, {freshness: freshness(clock)}), two], claim(operation));
  const first = await sign(message, 'primary', 'one', 'first', {expires: now + 10});
  const disjoint = await sign(first, 'optional', 'two', 'second', {created: now + 10, expires: now + 25});
  const intersecting = await sign(first, 'optional', 'two', 'second', {created: now + 4, expires: now + 25});
  refused(await verify(disjoint, rule), 'quorum_not_met', 'quorum');
  assert.deepEqual([reads, claims.length], [1, 0]);

  reads = 0;
  const verdict = value(await verify(intersecting, rule));
  assert.deepEqual([checkedAt(verdict, 'one'), checkedAt(verdict, 'two'), reads], [now + 5, now + 5, 1]);

  reads = 0;
  const distinct = quorum([slot('one', 'primary', true, {label: 'one'}), two], claim(operation, {spend: 'caller'}));
  const latest = value(await verify(intersecting, distinct));
  assert.deepEqual([checkedAt(latest, 'one'), checkedAt(latest, 'two'), reads], [now + 5, now + 5, 1]);
  refused(await api.Replay.spend(pendingOf(latest)), 'expired', 'freshness');
  assert.equal(reads, 2, 'spending reads every slot clock again');
});

test('one unusable clock refuses the whole quorum before any key is resolved', async t => {
  const {message, sign, slot, claim, claims, resolve} = await fixture(t);
  const one = await sign(message, 'primary', 'main', 'session');
  let resolved = 0;
  const counted = (facts: KeyFacts) => {resolved++; return resolve(null)(facts);};
  const broken = [() => {throw new Error('clock');}, () => now + 0.5, () => [now + 1, now], () => undefined];
  for (const clock of broken) {
    const unused = slot('unused', null, false, {label: 'absent'}, {freshness: freshness(clock)});
    refused(await verify(one, quorum([slot('main', null, true, {policy: policy(counted)}), unused], claim(operation))), 'invalid_clock', 'freshness');
  }
  assert.deepEqual([resolved, claims.length], [0, 0]);
});

test('freshness can stay unevaluated only without a claim', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  const both = await sign(await sign(message, 'primary', 'one', 'attempt'), 'optional', 'two', 'attempt');
  let reads = 0;
  const evaluated = slot('one', 'primary', true, {}, {freshness: freshness(() => {reads++; return [now, now + 5];})});
  const slots = [evaluated, slot('two', 'optional', true, {}, {freshness: 'not_evaluated'})];
  refused(api.Quorum.create(attributes(slots, claim(operation))), 'invalid_quorum', 'input');
  const unclaimed = quorum(slots, 'not_required');
  for (let i = 0; i < 2; i++) {
    const verdict = value(await verify(both, unclaimed));
    assert.deepEqual([verdict.count, verdict.replay], [2, 'not_required']);
    assert.deepEqual([checkedAt(verdict, 'one'), checkedAt(verdict, 'two')], [now + 5, 'not_evaluated']);
  }
  assert.deepEqual([reads, claims.length], [2, 0]);
  const claiming = quorum([evaluated, slot('two', 'optional', true)], claim(operation));
  assert.equal(api.isReplayReceipt(value(await verify(both, claiming)).replay), true);
  refused(await verify(both, claiming), 'replayed', 'replay');
});

test('a verdict keeps selected evidence and ignored failures, and prints neither', async t => {
  const {message, sign, signer, slot} = await fixture(t);
  const accepted = await sign(message, 'primary', 'accepted', 'attempt');
  const all = await sign(await sign(accepted, 'optional', 'bad', 'attempt'), 'third', 'unselected', 'attempt');
  const {key} = signer('primary'), salt = new Uint8Array(32).fill(7);
  const rule = quorum([
    slot('main', 'primary', true, {label: 'accepted', principal: 'review@example.test', role: 'review'}),
    slot('optional', null, false, {label: 'bad', policy: policy(() => api.ok({algorithm: 'ed25519', key}))}),
  ], 'not_required', {keyIdentitySalt: salt});
  const verdict = value(await verify(all, rule));
  assert.deepEqual(verdict.profile, {name: 'rfc9421'});
  assert.deepEqual([verdict.mode, verdict.unit, verdict.count], ['all', 'key', 1]);
  assert.deepEqual([verdict.required, verdict.satisfied], [['main'], ['main']]);
  const [qualifying, ...others] = verdict.qualifying;
  assert.ok(qualifying && others.length === 0);
  assert.deepEqual({...qualifying}, {label: 'accepted', slot: 'main', principal: 'review@example.test', role: 'review'});
  assert.deepEqual(Object.keys(verdict.signatures), ['accepted']);
  const evidence = verdict.signatures.accepted;
  assert.ok(evidence && api.isVerification(evidence));
  assert.deepEqual(evidence.signature.covered, [['@method', []], ['@target-uri', []]]);
  assert.deepEqual(verdict.nonqualifying, [
    {label: 'bad', slot: 'optional', reason: 'invalid_signature', layer: 'crypto'},
    {label: 'unselected', slot: null, reason: 'unexpected_signature', layer: 'quorum'},
  ]);
  assert.deepEqual([verdict.bindings, verdict.negotiation, verdict.replay], ['not_required', 'not_requested', 'not_required']);
  assert.deepEqual([verdict.principal, verdict.authorization], ['unattributed', 'not_evaluated']);

  const shown = {
    profile: {name: 'rfc9421'}, mode: 'all', unit: 'key', required: ['main'], satisfied: ['main'], count: 1,
    replay: 'not_required', principal: 'unattributed', authorization: 'not_evaluated',
  };
  assert.deepEqual(JSON.parse(JSON.stringify(verdict)), shown);
  const printed = inspect(verdict, {depth: 8});
  for (const hidden of ['accepted', 'review@example.test', 'unselected']) assert.equal(printed.includes(hidden), false, hidden);
  assert.deepEqual(JSON.parse(JSON.stringify(rule)), {mode: 'all', unit: 'key', maxSignatures: 16});
  assert.equal(/salt|review|slots|7, 7/.test(inspect(rule, {depth: 8})), false);

  assert.equal(api.isQuorumVerification(verdict), true);
  assert.equal(Object.isFrozen(verdict), true);
  for (const other of [{...verdict}, evidence, null, 'verdict']) assert.equal(api.isQuorumVerification(other), false);
});

test('principal scope reads every slot, and exclusive roles need distinct principals', async t => {
  const {message, sign, slot, claim} = await fixture(t);
  const both = await sign(await sign(message, 'primary', 'one', 'attempt'), 'optional', 'two', 'attempt');
  const slots = [slot('first', 'primary', true, {principal: 'same', role: 'writer'}), slot('second', 'optional', true, {principal: 'same', role: 'reviewer'})];
  const replay = claim('nonce', {scope: 'principals'}), unit = (sharedPrincipal: boolean) => ({unit: {role: {sharedPrincipal}}});
  refused(api.Quorum.create(attributes(slots, replay, unit(false))), 'invalid_quorum', 'input');
  refused(await verify(both, quorum(slots, 'not_required', unit(false))), 'quorum_not_met', 'quorum');
  const shared = quorum(slots, replay, unit(true));
  assert.equal(value(await verify(both, shared)).count, 2);
  refused(await verify(both, shared), 'replayed', 'replay');
});

test('negotiated requests are checked before the claim', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  const one = await sign(message, 'primary', 'main', 'session'), rule = quorum([slot('main', 'primary', true)], claim(operation));
  for (const wire of [
    `main=${components};nonce="bad"`, `other=${components}`, 'main=("@method")', `main=${components};tag="absent"`,
  ]) refused(await verify(one, rule, {acceptSignature: requests(wire)}), 'negotiation_unfulfilled', 'negotiation', null, wire);
  assert.equal(claims.length, 0);
  const verdict = value(await verify(one, rule, {acceptSignature: requests(`main=${components};nonce="session";created;expires`)}));
  assert.equal(verdict.negotiation, 'fulfilled');
});

test('requests are validated before the signature fields are read', async t => {
  const {message, slot, claim} = await fixture(t), rule = quorum([slot('main', 'primary', true)], claim(operation));
  const status = value(api.AcceptSignature.parse('main=("@status")', {target: 'response'}));
  refused(await verify(message, rule), 'missing_signature_input', 'fields');
  refused(await verify(message, rule, {acceptSignature: status}), 'inapplicable_component', 'negotiation');
  for (const unbranded of [null, undefined, [], [...status], `main=${components}`])
    refused(await verify(message, rule, {acceptSignature: unbranded}), 'invalid_accept_signature', 'negotiation');
});

test('a dropped unknown HMAC label cannot fulfill a request, and its nonce still counts', async t => {
  const {message, claim, claims} = await fixture(t), known = await hmac(t, 'known'), unknown = await hmac(t);
  const both = async (nonce: string) => signed(await signed(message, known, 'known', {nonce: 'shared'}), unknown, 'unknown', {nonce});
  const slots = [sharedSlot('known', known, true), sharedSlot('unknown', unknown, false)], rule = quorum(slots, claim('nonce'));
  refused(await verify(await both('other'), rule), 'replay_identity_mismatch', 'replay');
  const agreed = await both('shared');
  refused(await verify(agreed, rule, {acceptSignature: requests(`unknown=${components}`)}), 'negotiation_unfulfilled', 'negotiation');
  assert.equal(claims.length, 0);
  const verdict = value(await verify(agreed, rule, {acceptSignature: requests(`known=${components}`)}));
  assert.deepEqual([verdict.count, verdict.satisfied, verdict.negotiation], [1, ['known'], 'fulfilled']);
});

test('unexpected and invalid labels follow their own rules', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t);
  const rule = quorum([slot('main', 'primary', true, {label: 'one'})], claim(operation), {unexpected: 'reject', invalid: 'reject'});
  refused(await verify(await sign(message, 'optional', 'two', 'session'), rule), 'unexpected_signature', 'quorum');
  refused(await verify(await sign(message, 'optional', 'one', 'session'), rule), 'nonqualifying_signature', 'quorum', 'unknown_key');
  assert.equal(claims.length, 0);
  value(await verify(await sign(message, 'primary', 'one', 'session'), rule));
});

test('a rejected label names the reason of its last failed slot in slot-ID order', async t => {
  const {message, sign, signer, slot} = await fixture(t), one = await sign(message, 'optional', 'one', 'session');
  const unknown = () => api.ok(null), wrong = () => api.ok({algorithm: 'ed25519', key: signer('primary').key});
  const rule = (a: unknown, b: unknown, invalid: string) => quorum([
    slot('b', null, false, {policy: policy(b)}), slot('a', null, false, {policy: policy(a)}),
  ], 'not_required', {mode: 'any', invalid});
  refused(await verify(one, rule(unknown, wrong, 'reject')), 'nonqualifying_signature', 'quorum', 'invalid_signature');
  refused(await verify(one, rule(wrong, unknown, 'reject')), 'nonqualifying_signature', 'quorum', 'unknown_key');
  refused(await verify(one, rule(wrong, unknown, 'ignore')), 'quorum_not_met', 'quorum');
});

test('a label count above any slot limit refuses before a clock or resolver runs', async t => {
  const {message, sign, slot, claim, resolve} = await fixture(t);
  const one = await sign(message, 'primary', 'one', 'session'), both = await sign(one, 'optional', 'two', 'session');
  let calls = 0;
  const clock = () => {calls++; return now;}, resolver = (facts: KeyFacts) => {calls++; return resolve(null)(facts);};
  const main = slot('main', null, true, {policy: policy(resolver, {freshness: freshness(clock)})});
  const narrow = quorum([main, slot('narrow', null, false, {label: 'absent'}, {maxSignatures: 1})], claim(operation));
  refused(await verify(both, narrow), 'limit', 'input');
  refused(await verify(both, quorum([main], claim(operation), {maxSignatures: 1})), 'limit', 'input');
  assert.equal(calls, 0);
  value(await verify(one, narrow));
});

test('dense policies that cannot be met stop inside the work limit', async t => {
  const ids = ['one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'], nine = ids.slice(0, 9);
  const {message, sign, slot, claim, claims} = await fixture(t, nine);
  let all = message;
  for (const id of nine) all = await sign(all, id, id, 'session');
  const slots = ids.map(id => slot(id, null, true));
  refused(await verify(all, quorum(slots, claim(operation), {mode: target(10)})), 'quorum_not_met', 'quorum');
  // All nine signatures share a nonce, but none covers another one. The last two slots fail the
  // nested binding only after every prefix.
  const bindings = [{sameParameter: {name: 'nonce', slots: nine}}, {nested: {outer: 'two', inner: 'three'}}];
  refused(await verify(all, quorum(slots.slice(0, 9), claim(operation), {bindings})), 'limit', 'input');
  assert.equal(claims.length, 0);
  assert.equal(value(await verify(all, quorum(slots.slice(0, 1), claim(operation)))).count, 1);
});

test('an HMAC key of unknown identity cannot fill a required key slot', async t => {
  const {message, claim, claims} = await fixture(t), handle = await hmac(t), one = await signed(message, handle, 'main');
  for (const replay of ['not_required', claim(operation)])
    refused(await verify(one, quorum([sharedSlot('main', handle, true)], replay)), 'ambiguous_key_identity', 'quorum');
  assert.equal(claims.length, 0);
  const salted = quorum([sharedSlot('main', handle, true)], claim(operation), {keyIdentitySalt: randomBytes(32)});
  assert.equal(value(await verify(one, salted)).count, 1, 'the quorum salt applies to a slot without one');
});

test('the quorum salt finds one secret behind two handles and separates two secrets', async t => {
  const {message} = await fixture(t), secret = randomBytes(32);
  // No handle states an identity, so only the tags under the quorum salt can compare the keys.
  const first = await hmac(t, undefined, secret), twin = await hmac(t, undefined, secret), other = await hmac(t);
  const one = await signed(message, first, 'first');
  const rule = (second: api.KeyHandle) => quorum([sharedSlot('first', first, true), sharedSlot('second', second, true)], 'not_required', {
    mode: target(2), keyIdentitySalt: new Uint8Array(32).fill(3),
  });
  refused(await verify(await signed(one, twin, 'second'), rule(twin)), 'quorum_not_met', 'quorum');
  assert.equal(value(await verify(await signed(one, other, 'second'), rule(other))).count, 2);
});

test('concurrent disjoint signers with another field order share one operation', async t => {
  const {message, sign, slot, claim, resolve} = await fixture(t);
  const two = await sign(await sign(message, 'primary', 'one', 'attempt-a'), 'optional', 'two', 'attempt-b');
  const four = await sign(await sign(message, 'third', 'three', 'attempt-c'), 'fourth', 'four', 'attempt-d');
  const reversed = value(api.Message.create({...four, fields: [...four.fields].reverse()}));
  // Each verification resolves one key at a time, so the first two calls come from both of them.
  let arrivals = 0, open = () => {};
  const gate = new Promise<void>(release => {open = release;});
  const synchronized = async (facts: KeyFacts) => {
    if (++arrivals === 2) open();
    await gate;
    return resolve(null)(facts);
  };
  const second = slot('second', null, false), rule = (first: Attributes) => quorum([first, second], claim(operation), {mode: target(2)});
  const race = rule(slot('first', null, false, {policy: policy(synchronized)}));
  const results = await Promise.all([verify(two, race), verify(reversed, race)]);
  assert.deepEqual(results.map(result => String(outcome(result))).sort(), ['2', 'replayed']);

  const another = value(await api.Message.request('GET', 'https://example.test/another', [], ''));
  const distinct = await sign(await sign(another, 'primary', 'one', 'attempt-a'), 'optional', 'two', 'attempt-b');
  assert.equal(value(await verify(distinct, rule(slot('first', null, false)))).count, 2);
});

test('principal and role thresholds cannot count an unknown alias beside the known key', async t => {
  const {message, claim, claims} = await fixture(t), secret = randomBytes(32);
  const known = await hmac(t, 'configured', secret), unknown = await hmac(t, undefined, secret);
  const both = await signed(await signed(message, known, 'known'), unknown, 'unknown');
  const slots = [sharedSlot('known', known, false), sharedSlot('unknown', unknown, false)];
  for (const replay of ['not_required', claim(operation)]) {
    for (const unit of ['principal', {role: {sharedPrincipal: true}}, {role: {sharedPrincipal: false}}])
      refused(await verify(both, quorum(slots, replay, {mode: target(2), unit})), 'quorum_not_met', 'quorum', null, JSON.stringify(unit));
    assert.equal(claims.length, 0);
    assert.equal(value(await verify(both, quorum(slots, replay, {mode: 'any'}))).count, 1);
  }
});

test('unknown observations join labels and their known HMAC identities', async t => {
  const {message, claim} = await fixture(t);
  let both = message;
  const known: Attributes[] = [], bridges: Attributes[] = [];
  for (const id of ['first', 'second']) {
    const secret = randomBytes(32), stated = await hmac(t, id, secret), unknown = await hmac(t, undefined, secret);
    both = await signed(both, stated, id);
    known.push(sharedSlot(id, stated, true));
    bridges.push(sharedSlot(`unknown_${id}`, unknown, false, {label: id, principal: id}));
  }
  for (const replay of ['not_required', claim(operation, {spend: 'caller'})]) {
    assert.equal(value(await verify(both, quorum(known, replay, {mode: target(2)}))).count, 2);
    refused(await verify(both, quorum([...known, ...bridges], replay, {mode: target(2)})), 'quorum_not_met', 'quorum');
  }
});

test('unknown HMAC keys count once beside an Ed25519 key', async t => {
  const {message, sign, slot, claim} = await fixture(t), first = await hmac(t), second = await hmac(t);
  const shared = await signed(await signed(message, first, 'first'), second, 'second');
  const mixed = await sign(shared, 'primary', 'public', 'attempt');
  const slots = [sharedSlot('first', first, false), sharedSlot('second', second, false)];
  const known = slot('public', 'primary', false, {label: 'public', principal: 'public'}), choices = {mode: target(2), unit: 'principal'};
  for (const replay of ['not_required', claim(operation, {spend: 'caller'})]) {
    refused(await verify(shared, quorum(slots, replay, choices)), 'quorum_not_met', 'quorum');
    const verdict = value(await verify(mixed, quorum([...slots, known], replay, choices)));
    assert.equal(verdict.count, 2);
    assert.equal(Object.hasOwn(verdict.signatures, 'public'), true);
    assert.notEqual(Object.hasOwn(verdict.signatures, 'first'), Object.hasOwn(verdict.signatures, 'second'));
  }
});

test('two known symmetric classes count beside an unknown-only label', async t => {
  const {message, claim} = await fixture(t), first = await hmac(t, 'first'), second = await hmac(t, 'second'), unknown = await hmac(t);
  const all = await signed(await signed(await signed(message, first, 'first'), second, 'second'), unknown, 'unknown');
  const known = [sharedSlot('first', first, false), sharedSlot('second', second, false)], choices = {mode: target(2), unit: 'principal'};
  for (const replay of ['not_required', claim(operation, {spend: 'caller'})]) {
    const verdict = value(await verify(all, quorum([...known, sharedSlot('unknown', unknown, false)], replay, choices)));
    assert.equal(verdict.count, 2);
    assert.deepEqual(Object.keys(verdict.signatures).sort(), ['first', 'second']);
    refused(await verify(all, quorum([...known, sharedSlot('unknown', unknown, true)], replay, choices)), 'ambiguous_key_identity', 'quorum');
  }
});

test('eight flexible slots leave the first label to the one slot that needs it', async t => {
  const names = Array.from({length: 9}, (_, i) => `signer-${i + 1}`);
  const {message, sign, slot, claim} = await fixture(t, names);
  let all = message;
  for (const name of names) all = await sign(all, name, name, 'attempt');
  const ids = [...names.slice(1).map((_, i) => `flex_${i + 1}`), 'restricted'];
  const slots = ids.map(id => slot(id, null, true, id === 'restricted' ? {label: 'signer-1'} : {})), mode = target(9);
  for (const replay of ['not_required', claim(operation)]) {
    const verdict = value(await verify(all, quorum(slots, replay, {mode})));
    assert.deepEqual([verdict.count, verdict.satisfied], [9, ids]);
    assert.equal(verdict.qualifying.find(match => match.slot === 'restricted')?.label, 'signer-1');
  }
  const binding = {sameParameter: {name: 'nonce', slots: ['flex_1', 'restricted']}};
  const verdict = value(await verify(all, quorum(slots, 'not_required', {mode, bindings: [binding]})));
  assert.deepEqual([verdict.count, verdict.bindings], [9, [{binding, satisfied: true}]]);
});

test('custody that cannot confirm the verified key disqualifies the signature', async t => {
  const {message, sign, signer, slot, claim, claims} = await fixture(t), one = await sign(message, 'primary', 'main', 'attempt');
  const other = signer('optional').handle;
  const broken: readonly Partial<api.Custodian>[] = [
    {identity: async () => {throw new Error('custody');}},
    {identity: other.identity.bind(other)},
  ];
  for (const change of broken) for (const replay of ['not_required', claim(operation)]) {
    const key = custodian(signer('primary').handle, change);
    const main = slot('main', null, true, {policy: policy(() => api.ok({algorithm: 'ed25519', key}))});
    refused(await verify(one, quorum([main], replay, {invalid: 'reject'})), 'nonqualifying_signature', 'quorum', 'verifier_failed');
  }
  const exported = custodian(signer('primary').handle, {publicKey: other.publicKey.bind(other)});
  const main = slot('main', null, true, {policy: policy(() => api.ok({algorithm: 'ed25519', key: exported}))});
  refused(await verify(one, quorum([main], 'not_required', {invalid: 'reject'})), 'nonqualifying_signature', 'quorum', 'invalid_signature');
  assert.equal(claims.length, 0);
  const honest = slot('main', null, true, {policy: policy(() => api.ok({algorithm: 'ed25519', key: signer('primary').handle}))});
  value(await verify(one, quorum([honest], claim(operation))));
});

test('admission refuses too many eligible checks before any key is resolved', async t => {
  const {message, sign, slot, claim} = await fixture(t);
  let all = message, resolved = 0;
  for (let i = 1; i <= 8; i++) all = await sign(all, 'primary', `sig-${i}`, 'attempt');
  const over = await sign(all, 'primary', 'sig-9', 'attempt');
  const shared = policy(() => {resolved++; return api.ok(null);});
  const slots = Array.from({length: 16}, (_, i) => slot(`budget-${i + 1}`, null, false, {policy: shared}));
  const claiming = quorum(slots, claim(operation), {mode: 'any'});
  refused(await verify(over, claiming), 'limit', 'input');
  assert.equal(resolved, 0);
  refused(await verify(all, claiming), 'quorum_not_met', 'quorum');
  assert.equal(resolved, 128);
  resolved = 0;
  refused(await verify(over, quorum(slots, 'not_required', {mode: 'any'})), 'quorum_not_met', 'quorum');
  assert.equal(resolved, 144);
});

test('a resolver that never settles ends at the caller deadline', async t => {
  const {message, sign, slot, claim, claims} = await fixture(t), one = await sign(message, 'primary', 'main', 'attempt');
  const signals: AbortSignal[] = [];
  const blocked = (_facts: KeyFacts, c: api.Context) => {signals.push(c.signal); return new Promise<never>(() => {});};
  const slots = [slot('main', null, true, {policy: policy(blocked)})], rule = quorum(slots, claim(operation));
  for (const options of [{timeoutMs: 300_001}, {timeoutMs: 0}, {timeoutMs: 1.5}, {timeoutMs: undefined}, {context: {}}, {context: undefined}, {deadline: 1}, null])
    refused(await verify(one, rule, options), 'invalid_options', 'input');
  assert.equal(signals.length, 0);
  for (const replay of [claim(operation), 'not_required'])
    refused(await verify(one, quorum(slots, replay), {timeoutMs: 200}), 'deadline', 'quorum');
  // The earlier of the two deadlines applies, and a claim's own limit applies without either.
  refused(await verify(one, rule, {context: context(200), timeoutMs: 300_000}), 'deadline', 'quorum');
  refused(await verify(one, rule, {context: context(300_000), timeoutMs: 200}), 'deadline', 'quorum');
  refused(await verify(one, quorum(slots, claim(operation, {timeoutMs: 200}))), 'deadline', 'quorum');
  assert.equal(signals.length, 5);
  assert.equal(signals.every(signal => signal.aborted), true);
  assert.equal(claims.length, 0);
});

test('a resolver or custodian that settles after the deadline claims nothing', async t => {
  const {message, sign, signer, slot, claim, claims, resolve} = await fixture(t), one = await sign(message, 'primary', 'main', 'attempt');
  const {handle} = signer('primary');
  let settled = 0;
  const late = async <T>(work: () => T | Promise<T>): Promise<T> => {
    await delay(500);
    const result = await work();
    settled++;
    return result;
  };
  const slowKey = custodian(handle, {verify: (...args) => late(() => handle.verify(...args))});
  const slowIdentity = custodian(handle, {identity: c => late(() => handle.identity(c))});
  const resolvers = [
    (facts: KeyFacts) => late(() => resolve(null)(facts)),
    () => api.ok({algorithm: 'ed25519', key: slowKey}), () => api.ok({algorithm: 'ed25519', key: slowIdentity}),
  ];
  for (const resolver of resolvers)
    refused(await verify(one, quorum([slot('main', null, true, {policy: policy(resolver)})], claim(operation)), {timeoutMs: 250}), 'deadline', 'quorum');
  await delay(750);
  assert.deepEqual([settled, claims.length], [3, 0]);
  value(await verify(one, quorum([slot('main', 'primary', true)], claim(operation))));
});

test('a verification in flight cannot reclaim an operation after a sweep', async t => {
  const {message, sign, slot, claim, sweep, resolve} = await fixture(t), one = await sign(message, 'primary', 'main', 'attempt');
  const rule = quorum([slot('main', 'primary', true)], claim(operation));
  value(await verify(one, rule));
  assert.equal(await sweep(now + 119), 0);
  refused(await verify(one, rule), 'replayed', 'replay');

  let arrived = () => {}, open = () => {};
  const waiting = new Promise<void>(release => {arrived = release;}), gate = new Promise<void>(release => {open = release;});
  const blocked = async (facts: KeyFacts) => {arrived(); await gate; return resolve(null)(facts);};
  const flight = verify(one, quorum([slot('main', null, true, {policy: policy(blocked)})], claim(operation)));
  await waiting;
  assert.equal(await sweep(now + 120), 1);
  open();
  refused(await flight, 'store_failed', 'replay');
  assert.equal(await sweep(now + 120), 0);
});

test('every signer covers the digest, and equal digest rules check the body once', async t => {
  const {signer, slot, claim, claims, resolve} = await fixture(t);
  const request = value(await api.Message.request('POST', 'https://example.test/operation', [], 'data', {digest: ['sha-256', 'sha-512']}));
  const covered = '("@method" "@target-uri" "content-digest")';
  const add = (message: api.Message, keyid: string, label: string, fields: string) => signed(message, signer(keyid).handle, label, {keyid, covered: fields});
  const first = await add(request, 'primary', 'one', covered);
  const valid = await add(first, 'optional', 'two', covered), missing = await add(first, 'optional', 'two', components);
  const content = (...algorithms: readonly string[]) => ({content: {kind: 'content', section: 'headers', algorithms}});
  const rule = quorum([
    slot('main', 'primary', true, {label: 'one'}, content('sha-256', 'sha-512')), slot('other', 'optional', true, {label: 'two'}, content('sha-512', 'sha-256')),
  ], claim(operation), {invalid: 'reject'});
  refused(await verify(missing, rule), 'nonqualifying_signature', 'quorum', 'digest_not_covered');
  assert.equal(claims.length, 0);
  assert.equal(value(await verify(valid, rule)).count, 2);

  const altered = value(api.Message.create({...valid, body: value(api.Body.create({state: 'retained', bytes: 'other'}))}));
  refused(await verify(altered, rule), 'nonqualifying_signature', 'quorum', 'digest_mismatch');

  // A stored result for the rule is the one both signers receive, whatever the order of its algorithms.
  const [inputs, signatures] = pairedDictionaries(valid, 16);
  const shared: Omit<SharedChecks, 'bases'> = {now: [now, now], salt: null, digests: new Map()};
  const check = (label: string, ...algorithms: readonly string[]) => checkLabel(
    valid, policy(resolve(null), content(...algorithms)), label,
    {input: inputs.get(label)!, signature: signatures.get(label) as Item}, context(5000), {name: 'rfc9421'}, {}, {...shared, bases: new Map()},
  );
  const checked = await check('one', 'sha-256', 'sha-512');
  assert.notEqual(checked.verification.content, 'not_required');
  assert.equal(shared.digests.size, 1);
  const mismatch = await api.verify(altered, policy(resolve(null), content('sha-256', 'sha-512')), {label: 'one'}), [known] = shared.digests.keys();
  assert.ok(!mismatch.ok && known !== undefined);
  shared.digests.set(known, api.err(mismatch.error));
  await assert.rejects(check('two', 'sha-512', 'sha-256'), (error: unknown) => api.isRequestSealError(error) && error.reason === 'digest_mismatch');
});
