import assert from 'node:assert/strict';
import test from 'node:test';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {text} from './support/replay-frames.ts';
import {attributes, fixture, freshness, now, operation, policy, quorum, refused, value, type Attributes} from './support/quorum.ts';

const unresolved = policy(() => api.ok(null));
const slot = (id: unknown, required: unknown, changes: Attributes = {}): Attributes => ({id, required, policy: unresolved, ...changes});
/** A claim on the operation in a store that no test here reaches. */
function claiming(changes: Attributes = {}): Attributes {
  const store = value(api.createMemoryStore({maxEntries: 1}));
  return {identifier: operation, scope: 'namespace', namespace: text('operation'), store, timeoutMs: 1000, retainUntil: now + 120, ...changes};
}
const accepted = (slots: unknown, replay: unknown, changes: Attributes = {}) => value(api.Quorum.create(attributes(slots, replay, changes)));
const invalid = (slots: unknown, replay: unknown, changes: Attributes = {}, name = '') =>
  refused(api.Quorum.create(attributes(slots, replay, changes)), 'invalid_quorum', 'input', null, name);
const exclusive = {role: {sharedPrincipal: false}}, sharing = {role: {sharedPrincipal: true}};

test('a claiming quorum cannot need more than 128 label and slot checks', () => {
  const slots = Array.from({length: 16}, (_, i) => slot(`budget-slot-${i + 1}`, i < 8)), replay = claiming();
  accepted(slots, replay);
  invalid(slots, replay, {mode: {threshold: 9}});
  accepted(slots, 'not_required', {mode: {threshold: 9}});
  const required = slots.slice(0, 12).map((entry): Attributes => ({...entry, required: true}));
  accepted(required.slice(0, 11), replay);
  invalid(required, replay);
  accepted(required.map(entry => ({...entry, label: entry.id})), replay);
});

test('the check limit counts the principals and roles that the required slots lack', () => {
  const slots = Array.from({length: 16}, (_, i) =>
    slot(`counted-slot-${i + 1}`, i < 8, i < 8 ? {principal: 'first', role: 'writer'} : {principal: 'second', role: 'reviewer'}));
  const atLimit = slots.map((entry, i) => i === 7 ? {...entry, required: false} : entry), replay = claiming(), mode = {threshold: 2};
  for (const unit of ['principal', sharing, exclusive]) {
    invalid(slots, replay, {mode, unit});
    accepted(atLimit, replay, {mode, unit});
  }
  const samePrincipal = atLimit.map(entry => ({...entry, principal: 'first'}));
  accepted(samePrincipal, replay, {mode, unit: sharing});
  invalid(samePrincipal, replay, {mode, unit: exclusive});
  // The binding makes the eighth slot necessary, which leaves no checks for the second principal.
  const bindings = [{sameParameter: {name: 'nonce', slots: ['counted-slot-1', 'counted-slot-8']}}];
  invalid(atLimit, replay, {mode, unit: 'principal', bindings});
});

test('the check limit honors fixed label collisions and bound tags', () => {
  const first = slot('first', true, {label: 'fixed', tag: 'alpha', principal: 'a'});
  const other = slot('other', false, {label: 'fixed', tag: 'beta', principal: 'b'});
  const replay = claiming(), choices = {unit: 'principal', mode: {threshold: 2}};
  accepted([first, other], replay);
  invalid([first, other], replay, choices);
  const separate = {...other, label: 'other'}, bound = {...choices, bindings: [{sameParameter: {name: 'tag', slots: ['first', 'other']}}]};
  accepted([first, separate], replay, choices);
  invalid([first, separate], replay, bound);
  accepted([first, {...separate, tag: 'alpha'}], replay, bound);
});

test('a tag selector fits a printable Structured Fields String', () => {
  for (const tag of ['review priority', '" \\', 'a'.repeat(256), null]) assert.equal(accepted([slot('main', true, {tag})], claiming()).slots[0]?.tag, tag);
  for (const tag of ['café', '\u0000', '\u00ff', 'review\tpriority', '', 'a'.repeat(257), 7, text('tag')])
    invalid([slot('main', true, {tag})], claiming(), {}, String(tag));
});

test('operation components are mandatory and share one schema in every slot', () => {
  const schema = (type: string) => ({revision: 'rfc8941', type, itemTypes: ['token', 'boolean']});
  const structured = (id: string, type: string | null, component = '"flags";sf') => slot(id, false, {
    policy: policy(() => api.ok(null), {components: `(${component})`, ...(type === null ? {} : {fieldSchemas: {flags: schema(type)}})}),
  });
  const over = (component: string) => claiming({identifier: {operation: [component]}}), choices = {mode: 'any'};
  accepted([structured('first', 'list')], over('"flags";sf'), choices);
  accepted([structured('first', 'list'), structured('second', 'list')], over('"flags";sf'), choices);
  invalid([structured('first', 'list'), structured('second', 'dictionary')], over('"flags";sf'), choices);
  invalid([structured('first', 'list'), structured('second', null)], over('"flags";sf'), choices);
  const member = '"flags";key="a"';
  accepted([structured('first', 'dictionary', member)], over(member), choices);
  invalid([structured('first', 'list', member)], over(member), choices);
  invalid([slot('main', true)], over('"@authority"'));
  invalid([slot('main', true), structured('second', 'list')], over('"@method"'));
  for (const identifier of ['key', {operation: []}, {operation: ['"@method"', '"@method"']}, {operation: ['"signature"']}])
    invalid([slot('main', true)], claiming({identifier}), {}, JSON.stringify(identifier));
});

test('every required choice is explicit and every member is known', () => {
  const complete = attributes([slot('main', true)], 'not_required');
  value(api.Quorum.create(complete));
  for (const name of Object.keys(complete)) {
    const {[name]: _omitted, ...partial} = complete;
    refused(api.Quorum.create(partial), 'invalid_quorum', 'input', null, name);
  }
  for (const input of [null, undefined, 'quorum', [], [complete], {...complete, extra: true}, Object.create(complete), {...complete, [Symbol('extra')]: 1}])
    refused(api.Quorum.create(input), 'invalid_quorum', 'input');
});

test('modes, units, limits and bindings outside their bounds refuse', () => {
  const slots = [slot('one', true, {principal: 'a', role: 'x'}), slot('two', false, {principal: 'b', role: 'y'})];
  const nested = (outer: unknown, inner: unknown) => ({nested: {outer, inner}});
  const same = (name: unknown, ids: unknown) => ({sameParameter: {name, slots: ids}});
  const good: readonly Attributes[] = [
    {mode: 'any'}, {mode: {threshold: 1}}, {mode: {threshold: 2}}, {unit: 'principal'}, {unit: sharing}, {unit: exclusive},
    {unexpected: 'reject', invalid: 'reject'}, {maxSignatures: 1}, {maxSignatures: 64}, {bindings: []}, {keyIdentitySalt: null},
    {keyIdentitySalt: new Uint8Array(32)}, {bindings: [nested('one', 'two'), nested('two', 'one'), same('tag', ['one'])]},
    {bindings: [same('nonce', ['one', 'two']), same('created', ['two', 'one'])]},
  ];
  for (const choices of good) accepted(slots, 'not_required', choices);
  const bad: readonly Attributes[] = [
    {mode: 'some'}, {mode: null}, {mode: {threshold: 0}}, {mode: {threshold: 3}}, {mode: {threshold: 1.5}}, {mode: {threshold: '1'}},
    {mode: {threshold: 1, extra: 1}}, {mode: {threshold: 2}, maxSignatures: 1}, {unit: 'role'}, {unit: {role: {}}},
    {unit: {role: {sharedPrincipal: 1}}}, {unit: {role: {sharedPrincipal: true}, extra: 1}}, {unexpected: 'allow'}, {invalid: true},
    {maxSignatures: 0}, {maxSignatures: 65}, {maxSignatures: undefined}, {maxSignatures: 1.5}, {replay: null}, {replay: 'required'},
    {bindings: null}, {bindings: {}}, {bindings: [nested('one', 'one')]}, {bindings: [nested('one', 'three')]}, {bindings: [{}]},
    {bindings: [same('keyid', ['one'])]}, {bindings: [same('nonce', [])]}, {bindings: [same('nonce', ['one', 'one'])]},
    {bindings: [same('nonce', ['three'])]}, {bindings: [{...nested('one', 'two'), ...same('nonce', ['one'])}]},
    {bindings: [nested('one', 'two'), nested('one', 'two')]}, {bindings: Array.from({length: 65}, () => nested('one', 'two'))},
    {keyIdentitySalt: new Uint8Array(31)}, {keyIdentitySalt: 'x'.repeat(32)}, {keyIdentitySalt: undefined},
  ];
  for (const choices of bad) invalid(slots, 'not_required', choices, inspect(choices, {depth: 4}));
  invalid([slot('one', false)], 'not_required', {}, 'mode "all" needs a required slot');
  invalid([], 'not_required', {mode: 'any'});
  invalid(Array.from({length: 17}, (_, i) => slot(`s${i}`, true)), 'not_required');
});

test('slots need a unique name, an unclaimed content policy and the names their unit counts', () => {
  const replay = claiming();
  const claimed = policy(() => api.ok(null), {replay: claiming({scope: 'principal'})});
  const body = (kind: string) => policy(() => api.ok(null), {content: {kind, algorithms: ['sha-256'], section: 'headers'}});
  accepted([slot('main', true, {policy: body('content')})], replay);
  accepted([slot('x'.repeat(255), true, {label: null, tag: null, principal: null, role: null})], replay);
  const bad: readonly Attributes[] = [
    {id: 'nil'}, {id: 'true'}, {id: 'false'}, {id: null}, {id: 7}, {id: 'x'.repeat(256)}, {id: '\ud800'},
    {required: 1}, {policy: {...unresolved}}, {policy: null}, {policy: claimed}, {policy: body('representation')},
    {label: 'Upper'}, {label: ''}, {label: '__proto__'}, {principal: ''}, {principal: 'x'.repeat(257)}, {principal: new Uint8Array()},
    {principal: 7}, {role: 'nil'}, {role: 7}, {extra: 1},
  ];
  for (const change of bad) invalid([slot('main', true, change)], replay, {}, inspect(change, {depth: 1}));
  invalid([slot('main', true), slot('main', false)], replay);
  invalid([slot('main', true)], replay, {unit: 'principal'});
  invalid([slot('main', true, {principal: 'a'})], replay, {unit: sharing});
  invalid([slot('main', true, {role: 'x'})], replay, {unit: sharing});
  invalid([slot('main', true, {principal: 'a'}), slot('other', false)], claiming({scope: 'principals'}));
});

test('a slot salt is absent or equal to the quorum salt', () => {
  const salt = Uint8Array.from({length: 32}, (_, i) => i), salted = (keyIdentitySalt: Uint8Array) => slot('main', true, {policy: policy(() => api.ok(null), {keyIdentitySalt})});
  accepted([salted(salt)], 'not_required', {keyIdentitySalt: salt});
  accepted([slot('main', true)], 'not_required', {keyIdentitySalt: salt});
  invalid([salted(salt)], 'not_required');
  invalid([salted(salt)], 'not_required', {keyIdentitySalt: new Uint8Array(32)});
});

test('a claim needs bounded freshness in every slot and valid replay settings', () => {
  const open = (change: object) => slot('main', true, {policy: policy(() => api.ok(null), {freshness: {...freshness(() => now), ...change}})});
  accepted([open({maxAge: null})], claiming());
  accepted([open({requireExpires: false})], claiming());
  invalid([open({maxAge: null, requireExpires: false})], claiming());
  accepted([open({maxAge: null, requireExpires: false})], 'not_required');
  const main = [slot('main', true)];
  accepted(main, claiming({encoding: 'framed', spend: 'caller'}));
  const bad: readonly Attributes[] = [
    {scope: 'key'}, {scope: 'principal'}, {namespace: new Uint8Array()}, {namespace: new Uint8Array(257)}, {namespace: 'operation'}, {store: {}},
    {timeoutMs: 0}, {timeoutMs: 300_001}, {encoding: 'hex'}, {spend: 'other'}, {retainUntil: 0}, {retainUntil: null}, {extra: 1},
    {commitment: () => api.ok(new Uint8Array(1))},
  ];
  for (const change of bad) invalid(main, claiming(change), {}, inspect(change, {depth: 1}));
});

test('accessors, inherited members and sparse arrays refuse without running caller code', () => {
  let calls = 0;
  const getter = (target: object, name: PropertyKey, held: unknown) =>
    Object.defineProperty(target, name, {enumerable: true, configurable: true, get: () => {calls++; return held;}});
  const main = slot('main', true), replay = claiming();
  const sparse = <T>(first: T): T[] => {const list = [first]; list.length = 2; return list;};
  const hostile: readonly unknown[] = [
    getter({...attributes([main], replay)}, 'mode', 'all'),
    attributes([getter({...main}, 'id', 'main')], replay),
    attributes(getter([main], 0, main), replay),
    attributes([main], getter({...replay}, 'namespace', text('operation'))),
    attributes([main], replay, {mode: getter({}, 'threshold', 1)}),
    attributes([main], replay, {unit: {role: getter({}, 'sharedPrincipal', true)}}),
    attributes([main], replay, {bindings: [getter({}, 'nested', {outer: 'main', inner: 'main'})]}),
    attributes([Object.create(main)], replay),
    attributes([main], Object.create(replay)),
    attributes(sparse(main), replay),
    attributes([main], replay, {bindings: sparse({sameParameter: {name: 'nonce', slots: ['main']}})}),
    attributes([main], replay, {bindings: [{sameParameter: {name: 'nonce', slots: sparse('main')}}]}),
    new Proxy({...attributes([main], replay)}, {ownKeys: () => {throw new Error('caller');}}),
  ];
  hostile.forEach((input, i) => refused(api.Quorum.create(input), 'invalid_quorum', 'input', null, String(i)));
  assert.equal(calls, 0);
  const own = {...attributes([main], replay)};
  Object.defineProperty(own, '__proto__', {value: {mode: 'any'}, enumerable: true});
  refused(api.Quorum.create(own), 'invalid_quorum', 'input', null, '__proto__');
});

test('construction calls no callback and keeps no reference to the caller input', async t => {
  const {message, sign, resolve, claim, claims} = await fixture(t);
  let calls = 0;
  const main: Record<string, unknown> = {...slot('main', true, {
    label: 'one', principal: text('alice'),
    policy: policy((facts: Parameters<api.KeyResolver>[0]) => {calls++; return resolve(null)(facts);}, {freshness: freshness(() => {calls++; return now;})}),
  })};
  const principal = main.principal as Uint8Array, salt = new Uint8Array(32).fill(5), names = ['main'], namespace = text('operation');
  const slots = [main], replay: Record<string, unknown> = {...claim(operation, {scope: 'principals', namespace, spend: 'caller'})};
  const bindings = [{sameParameter: {name: 'nonce', slots: names}}], mode = {threshold: 1}, unit = {role: {sharedPrincipal: false}};
  main.role = 'approver';
  const input: Record<string, unknown> = {...attributes(slots, replay, {mode, unit, bindings, keyIdentitySalt: salt})};
  const rule = value(api.Quorum.create(input));
  assert.equal(calls, 0);
  const one = await sign(message, 'primary', 'one', 'session');
  const key = async () => {
    const {replay: made} = value(await api.verifyQuorum(one, rule));
    assert.ok(api.isReplayPending(made));
    return made.claim;
  };
  const before = await key();

  main.label = 'two'; main.required = false; main.role = 'other';
  principal.fill(0); salt.fill(0); namespace.fill(0);
  names.push('absent'); slots.length = 0; bindings.length = 0;
  mode.threshold = 9; unit.role.sharedPrincipal = true;
  replay.scope = 'namespace'; input.mode = 'any'; input.unexpected = 'reject';
  const after = await key();
  assert.deepEqual([after.key, after.namespace], [before.key, before.namespace]);
  assert.deepEqual(rule.mode, {threshold: 1});
  assert.deepEqual(rule.unit, {role: {sharedPrincipal: false}});
  assert.deepEqual(rule.bindings, [{sameParameter: {name: 'nonce', slots: ['main']}}]);
  assert.deepEqual(rule.keyIdentitySalt, new Uint8Array(32).fill(5));
  const kept = rule.slots[0];
  assert.ok(kept);
  assert.deepEqual([kept.label, kept.required, kept.role, kept.principal], ['one', true, 'approver', text('alice')]);
  // Reads return copies, so a caller cannot change the quorum through them.
  rule.keyIdentitySalt?.fill(9);
  (kept.principal as Uint8Array).fill(9);
  assert.deepEqual([rule.keyIdentitySalt, kept.principal], [new Uint8Array(32).fill(5), text('alice')]);
  for (const owned of [rule, rule.slots, kept, rule.mode, rule.unit, rule.bindings, rule.bindings[0], rule.replay]) assert.equal(Object.isFrozen(owned), true);
  assert.equal(claims.length, 0);
});

test('only created quorums carry the brand', async t => {
  const {message} = await fixture(t, []), rule = accepted([slot('main', true)], 'not_required');
  assert.equal(api.isQuorum(rule), true);
  for (const other of [{...rule}, Object.create(rule), attributes([slot('main', true)], 'not_required'), null, 'quorum']) {
    assert.equal(api.isQuorum(other), false);
    refused(await api.verifyQuorum(message, other), 'invalid_quorum', 'input');
  }
  refused(await api.verifyQuorum({...message}, rule), 'invalid_message', 'input');
});

test('slots are tried in code point order of their IDs', async t => {
  const {message, sign, slot: named} = await fixture(t), one = await sign(message, 'primary', 'one', 'session');
  // UTF-16 order would put the supplementary character first.
  const ids = ['\u{10000}', '\uff5e'];
  const verdict = value(await api.verifyQuorum(one, quorum(ids.map(id => named(id, null, false)), 'not_required', {mode: 'any'})));
  assert.deepEqual(verdict.satisfied, ['\uff5e']);
});

test('uncovered principals are filled in their own order before spare slots', async t => {
  const {message, sign, slot: named} = await fixture(t), one = await sign(message, 'primary', 'one', 'session');
  const slots = [named('a', null, false, {principal: 'z', role: 'z'}), named('b', null, false, {principal: 'a', role: 'a'})];
  for (const [unit, satisfied] of [['principal', 'b'], [sharing, 'b'], ['key', 'a']] as const) {
    const verdict = value(await api.verifyQuorum(one, quorum(slots, 'not_required', {mode: 'any', unit})));
    assert.deepEqual([verdict.count, verdict.satisfied], [1, [satisfied]], JSON.stringify(unit));
  }
});

test('a requested label is preferred, then labels follow their order', async t => {
  const {message, sign, slot: named} = await fixture(t);
  const both = await sign(await sign(message, 'optional', 'two', 'n'), 'primary', 'one', 'n'), rule = quorum([named('main', null, true)], 'not_required');
  const acceptSignature = value(api.AcceptSignature.parse('two=("@method" "@target-uri")', {target: 'request'}));
  assert.equal(value(await api.verifyQuorum(both, rule)).qualifying[0]?.label, 'one');
  assert.equal(value(await api.verifyQuorum(both, rule, {acceptSignature})).qualifying[0]?.label, 'two');
});

test('names of built-in properties are ordinary slot IDs and labels', async t => {
  const {message, sign, slot: named} = await fixture(t);
  const both = await sign(await sign(message, 'primary', 'constructor', 'n'), 'optional', 'valueof', 'n');
  const rule = quorum([named('__proto__', 'primary', true, {label: 'constructor'}), named('constructor', 'third', false)], 'not_required');
  const verdict = value(await api.verifyQuorum(both, rule));
  assert.deepEqual(verdict.satisfied, ['__proto__']);
  assert.deepEqual(Object.keys(verdict.signatures), ['constructor']);
  assert.equal(Object.getPrototypeOf(verdict.signatures), null);
  const other = value(await api.verifyQuorum(both, quorum([named('constructor', 'optional', true)], 'not_required')));
  assert.equal(other.signatures.constructor, undefined);
  assert.deepEqual(Object.keys(other.signatures), ['valueof']);

  // A dictionary key starts with a lowercase letter or an asterisk, so this label cannot arrive.
  const fields = [['Signature-Input', '__proto__=("@method")'], ['Signature', '__proto__=:AA==:']];
  const forged = value(await api.Message.request('GET', 'https://example.test/operation', fields, ''));
  refused(await api.verifyQuorum(forged, rule), 'invalid_signature_input', 'fields');
});
