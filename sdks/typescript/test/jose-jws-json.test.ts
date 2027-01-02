import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import * as api from '../src/index.ts';
import {custodian, ed25519, generated, refused, value, type Cleanup} from './support/custody.ts';
import {matches, resourcesFor, surfaceRegistry, type CorpusCase} from '../tools/conformance/loader.ts';

const root = new URL('../../../corpus/', import.meta.url);
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const text = new TextEncoder();
const flat = {serialization: 'flattened'} as const, general = {serialization: 'general'} as const;
const ed = {jws: 'EdDSA'} as const;
const cryptoRule = (reason: string) => 'jose/crypto.' + reason;
const inputRule = (reason: string) => 'jose/input.' + reason;

test('every indexed root JWS JSON case has matching bytes and passes in TypeScript', async () => {
  const bytes = readFileSync(new URL('index.json', root));
  const pin = readFileSync(new URL('../test/support/conformance_pin.ex', root), 'utf8');
  assert.equal(hash(bytes), /def sha256, do: "([a-f0-9]{64})"/.exec(pin)?.[1]);
  const index = JSON.parse(bytes.toString()) as {
    cases: {id: string; manifest: string; surface: string; class: string}[];
    files: {path: string; sha256: string}[];
  };
  const entries = index.cases.filter(entry => ['jws.sign_json/v1', 'jws.verify_json/v1'].includes(entry.surface));
  const listed = entries.map(entry => entry.manifest).sort();
  const present = readdirSync(new URL('cases/jws/', root))
    .filter(name => name.startsWith('json-')).sort().map(name => 'cases/jws/' + name);
  const files = new Map(index.files.map(({path, sha256}) => [path, sha256]));
  assert.deepEqual(listed, present);
  assert.deepEqual(listed, [...files.keys()].filter(name => name.startsWith('cases/jws/json-')).sort());
  for (const name of [
    'rfc7515-a6', 'rfc7515-a7', 'rfc7520-detached-flattened', 'rfc7520-detached-general',
    'sign-detached-flattened', 'sign-detached-general',
  ]) assert.ok(listed.includes('cases/jws/json-' + name + '.json'), name);

  const read = (name: string) => {
    const bytes = readFileSync(new URL(name, root));
    assert.equal(hash(bytes), files.get(name), name);
    return bytes;
  };
  const sources = [
    'sources/rfc7515/rfc7515.json', 'sources/rfc7520/4_5.signature_with_detached_content.json',
  ];
  const resources = resourcesFor(new Map(sources.map(name => [name, read(name)])));
  const surfaces = surfaceRegistry();
  for (const {id, manifest, surface, class: classification} of entries) {
    assert.equal(manifest, `cases/${id}.json`);
    const m = JSON.parse(read(manifest).toString()) as CorpusCase;
    assert.deepEqual([m.id, m.surface, m.class], [id, surface, classification]);
    const adapter = surfaces.get(surface);
    assert.ok(adapter, surface);
    const result = await adapter(m, resources);
    assert.ok(!('loaderReason' in result) && matches(m, result), id);
  }
});

function policy(key: api.PublicKey | api.KeyHandle, expected: Record<string, unknown> = {}) {
  return {
    algorithms: ['EdDSA'],
    protected: {expected, permitted: [], embedded_key: 'refuse'},
    key_resolver: () => api.ok({algorithm: 'EdDSA', key}),
  };
}

async function fixture(t: Cleanup) {
  const key = await generated(t, ed), publicKey = value(await key.publicKey());
  const slot = policy(publicKey);
  const protectedJson = '{ "alg" : "EdDSA" }';
  const signer = {key, protected: {json: protectedJson}};
  const payload = text.encode('original payload');
  const output = await api.JWS.signJson(payload, [signer], flat);
  const signed = value(output);
  const object = JSON.parse(signed) as {protected: string; signature: string; payload: string};
  return {key, signer, protectedJson, payload, signed, object, slot, input: {...slot, timeout: 5000}};
}

test('flattened preserves exact protected bytes and returns a branded defensive result', async t => {
  const {payload, protectedJson, signed, input} = await fixture(t);
  const result = value(await api.JWS.verifyJson(text.encode(signed), input, flat));
  assert.ok(api.isJwsJsonResult(result));
  assert.ok(!api.isJwsResult(result));
  assert.ok(!api.isJwsJsonResult({...result}));
  assert.deepEqual(result.payload, payload);
  const copy = result.payload;
  copy.fill(0);
  assert.deepEqual(result.payload, payload);
  assert.equal(result.signatures[0]?.protected, api.encodeBase64Url(text.encode(protectedJson)));
  assert.deepEqual(result.signatures[0]?.header, [['alg', 'EdDSA']]);
  assert.ok(Object.isFrozen(result.signatures[0]?.header));
  assert.deepEqual(JSON.parse(JSON.stringify(result)), {
    crypto: 'valid', principal: 'unattributed', authorization: 'not_evaluated',
  });
  refused(await api.JWS.verify(signed, input), inputRule('unsupported_serialization'));
});

test('attached and detached empty payloads are unambiguous, including assigned verification', async t => {
  const load = ed25519(t);
  const unassigned = await load({}, ed), assigned = await load({issuedFor: 'audit'}, ed);
  const signer = {key: unassigned, protected: {pairs: [['alg', 'EdDSA']]}};
  const input = {...policy(assigned), timeout: 5000, requireIssuedFor: 'audit'};
  for (const detached of [false, true]) {
    const empty = new Uint8Array();
    const wire = value(await api.JWS.signJson(empty, [signer], {...flat, detached}));
    const opts = detached ? {...flat, detachedPayload: empty} : flat;
    assert.deepEqual(value(await api.JWS.verifyJson(wire, input, opts)).payload, empty);
    if (detached) {
      refused(await api.JWS.verifyJson(wire, input, flat), inputRule('detached_payload'));
      refused(await api.JWS.verifyJson(JSON.stringify({...JSON.parse(wire), payload: ''}), input, opts), inputRule('unexpected_payload'));
    } else {
      refused(await api.JWS.verifyJson(wire, input, {...flat, detachedPayload: empty}), inputRule('unexpected_payload'));
    }
  }
  refused(await api.JWS.signJson(new Uint8Array(), [{...signer, key: assigned, issuedFor: 'audit'}], flat),
    cryptoRule('signer_failed'));
});

test('General admits all protected policies before resolution and requires all pinned slots in order', async t => {
  const {signer, payload, slot} = await fixture(t);
  const other = await generated(t, ed), otherKey = value(await other.publicKey());
  const right = {...signer, key: other, protected: {pairs: [['alg', 'EdDSA'], ['kid', 'right']]}};
  const signed = value(await api.JWS.signJson(payload, [signer, right], general));
  const wire = JSON.parse(signed) as {payload: string; signatures: {protected: string; signature: string}[]};
  let calls = 0;
  const left = {...slot, key_resolver: () => { calls++; return slot.key_resolver(); }};
  const rightPolicy = policy(otherKey, {kid: 'right'});
  const p = {timeout: 5000, signatures: [left, rightPolicy]};
  const good = value(await api.JWS.verifyJson(signed, p, general));
  assert.deepEqual(good.payload, payload);
  assert.deepEqual(good.signatures.map(x => x.protected), wire.signatures.map(x => x.protected));
  calls = 0;
  const reordered = {...wire, signatures: [...wire.signatures].reverse()};
  refused(await api.JWS.verifyJson(JSON.stringify(reordered), p, general), inputRule('unexpected_member'));
  assert.equal(calls, 0);
  const short = {...wire, signatures: wire.signatures.slice(0, 1)};
  const long = {...wire, signatures: [...wire.signatures, wire.signatures[0]!]};
  for (const invalid of [short, long]) {
    refused(await api.JWS.verifyJson(JSON.stringify(invalid), p, general), cryptoRule('quorum_not_met'));
  }
  assert.equal(calls, 0);
  const signature = value(api.decodeBase64Url(wire.signatures[1]!.signature));
  signature[0] = signature[0]! ^ 1;
  wire.signatures[1]!.signature = api.encodeBase64Url(signature);
  refused(await api.JWS.verifyJson(JSON.stringify(wire), p, general), cryptoRule('invalid_signature'));
  assert.equal(calls, 1);
});

test('protected and unprotected forbid JOSE controls and never route on an unprotected kid', async t => {
  const {object, signed, input} = await fixture(t);
  let calls = 0;
  const observing = {...input, key_resolver: (request: {header: api.JoseProtectedHeader}) => {
    calls++;
    assert.deepEqual(request.header, [['alg', 'EdDSA']]);
    return input.key_resolver();
  }};
  const kid = JSON.stringify({...object, header: {kid: 'inert'}});
  assert.ok((await api.JWS.verifyJson(kid, observing, flat)).ok);
  assert.equal(calls, 1);
  const expectKid = {...observing, protected: {...observing.protected, expected: {kid: 'inert'}}};
  refused(await api.JWS.verifyJson(kid, expectKid, flat), inputRule('protected_mismatch'));
  assert.equal(calls, 1);
  for (const [name, reason] of [
    ['crit', 'unsupported_critical_header'], ['zip', 'compression_unsupported'],
    ['b64', 'unsupported_header'], ['jku', 'unsupported_header'], ['x5u', 'unsupported_header'],
    ['enc', 'unsupported_header'], ['jwk', 'unsupported_header'],
  ]) {
    const protectedPart = api.encodeBase64Url(text.encode(JSON.stringify({alg: 'EdDSA', [name!]: null})));
    refused(await api.JWS.verifyJson(JSON.stringify({...object, protected: protectedPart}), observing, flat), inputRule(reason!));
    refused(await api.JWS.verifyJson(JSON.stringify({...object, header: {[name!]: null}}), observing, flat), inputRule(reason!));
  }
  refused(await api.JWS.verifyJson(JSON.stringify({...object, header: {alg: 'EdDSA'}}), observing, flat), inputRule('duplicate_member'));
  refused(await api.JWS.verifyJson(signed.slice(0, -1) + ',"payl\\u006fad":""}', observing, flat), inputRule('duplicate_member'));
  refused(await api.JWS.verifyJson(JSON.stringify({...object, signatures: []}), observing, flat), inputRule('invalid_serialization'));
  assert.equal(calls, 1);
});

test('JSON rejects callback signers and descriptors with accessors without running either', async t => {
  const {signer, payload, signed, input} = await fixture(t);
  let invoked = 0;
  const accessor = {get kid() { invoked++; return 'unexpected'; }};
  const getterPair = Object.defineProperty(['kid', null], 1, {get() { invoked++; return ''; }});
  for (const key of [() => { invoked++; }, Object.defineProperty({}, 'key', {get() { invoked++; }})]) {
    refused(await api.JWS.signJson(payload, [{...signer, key}], flat), inputRule('invalid_options'));
  }
  refused(await api.JWS.signJson(payload, [{...signer, header: [getterPair]}], flat), inputRule('invalid_header'));
  refused(await api.JWS.signJson(payload, [{...signer, header: [['metadata', accessor]]}], flat), inputRule('invalid_header'));
  const policyWithGetter = {...input, get key_resolver() { invoked++; return input.key_resolver; }};
  refused(await api.JWS.verifyJson(signed, policyWithGetter, flat), inputRule('invalid_policy'));
  const optionsWithGetter = {get serialization() { invoked++; return 'flattened'; }};
  refused(await api.JWS.verifyJson(signed, input, optionsWithGetter), inputRule('invalid_options'));
  const resolverWithGetter = {...input, key_resolver: () => api.ok({
    algorithm: 'EdDSA', get key() { invoked++; return signer.key; },
  })};
  refused(await api.JWS.verifyJson(signed, resolverWithGetter, flat), 'jose/key.key_resolver_failed');
  assert.equal(invoked, 0);
});

test('wrong signature width refuses both before resolution and from a real signing operation', async t => {
  const {key, signer, payload, object, input} = await fixture(t);
  let calls = 0;
  const observing = {...input, key_resolver: () => { calls++; return input.key_resolver(); }};
  const signature = value(api.decodeBase64Url(object.signature));
  const short = api.encodeBase64Url(signature.subarray(0, 63));
  refused(await api.JWS.verifyJson(JSON.stringify({...object, signature: short}), observing, flat), cryptoRule('invalid_signature'));
  assert.equal(calls, 0);
  const port = custodian(() => key, 'none', [], {sign: async (...args) => {
    const signed = await key.sign(...args);
    return signed.ok ? api.ok(signed.value.slice(0, 63)) : signed;
  }});
  const invalid = value(api.createKeyHandle(ed, port, ['sign']));
  t.after(() => invalid.release());
  refused(await api.JWS.signJson(payload, [{...signer, key: invalid}], flat), cryptoRule('invalid_signature'));
});

test('RSA signer output must match its disclosed modulus width', async t => {
  const vectors = JSON.parse(readFileSync(new URL('sources/rfc7515/rfc7515.json', root), 'utf8')) as {
    'A.2': {key: unknown};
  };
  const alg = {jws: 'RS256'} as const;
  const key = value(await api.Custody.local(alg, vectors['A.2'].key));
  t.after(() => key.release());
  const port = custodian(() => key, 'none', [], {sign: async (...args) => {
    const signed = await key.sign(...args);
    return signed.ok ? api.ok(signed.value.slice(1)) : signed;
  }});
  const short = value(api.createKeyHandle(alg, port, ['sign']));
  t.after(() => short.release());
  const signer = {key: short, protected: {pairs: [['alg', 'RS256']]}};
  refused(await api.JWS.signJson(text.encode('payload'), [signer], flat), cryptoRule('invalid_signature'));
});

test('bounds count actual UTF-8, extension bytes and depth, and producer header bytes', async t => {
  const {signer, payload, signed, object, input} = await fixture(t);
  const maximum = 1_048_576;
  const padded = signed + ' '.repeat(maximum - text.encode(signed).length);
  assert.ok((await api.JWS.verifyJson(padded, input, flat)).ok);
  refused(await api.JWS.verifyJson(padded + ' ', input, flat), inputRule('limit'));
  refused(await api.JWS.verifyJson(new Uint8Array([123, 34, 255, 34, 125]), input, flat), inputRule('invalid_serialization'));
  for (const containing of [
    (x: string) => ({extension: x}),
    (x: string) => ({[x]: null}),
  ]) {
    const bound = 'é'.repeat(8192);
    assert.ok((await api.JWS.verifyJson(JSON.stringify({...object, ...containing(bound)}), input, flat)).ok);
    refused(await api.JWS.verifyJson(JSON.stringify({...object, ...containing(bound + 'x')}), input, flat), inputRule('limit'));
  }
  for (const extension of ['['.repeat(6) + 'null' + ']'.repeat(6), '[' + '0,'.repeat(63) + '0]']) {
    assert.ok((await api.JWS.verifyJson(signed.slice(0, -1) + ',"extension":' + extension + '}', input, flat)).ok);
  }
  for (const extension of ['['.repeat(7) + 'null' + ']'.repeat(7), '[' + '0,'.repeat(64) + '0]']) {
    refused(await api.JWS.verifyJson(signed.slice(0, -1) + ',"extension":' + extension + '}', input, flat), inputRule('limit'));
  }
  const unprotected = 'é'.repeat(8188);
  assert.equal(text.encode(JSON.stringify({x: unprotected})).length, 16384);
  const admitted = { ...signer, header: [['x', unprotected]] };
  const wire = value(await api.JWS.signJson(payload, [admitted], flat));
  assert.ok((await api.JWS.verifyJson(wire, input, flat)).ok);
  refused(await api.JWS.signJson(payload, [{...signer, header: [['x', unprotected + 'x']]}], flat), inputRule('limit'));
  const p = {...input, protected: {...input.protected, permitted: ['a'.repeat(8192), 'b'.repeat(8192)]}};
  assert.ok((await api.JWS.verifyJson(signed, p, flat)).ok);
  refused(await api.JWS.verifyJson(signed, {...p, protected: {...p.protected, permitted: [...p.protected.permitted, 'x']}}, flat),
    inputRule('invalid_policy'));
});

test('every General signature uses the same absolute deadline', async t => {
  const {key, signer, payload, slot} = await fixture(t);
  const wire = value(await api.JWS.signJson(payload, [signer, signer], general));
  const seen: number[] = [];
  const slow = {...slot, key_resolver: async (_request: unknown, context: api.Context) => {
    seen.push(context.deadline);
    await new Promise<void>(resolve => setTimeout(resolve, 150));
    return api.ok({algorithm: 'EdDSA', key});
  }};
  refused(await api.JWS.verifyJson(wire, {timeout: 250, signatures: [slow, slow]}, general), cryptoRule('deadline_exceeded'));
  assert.equal(seen.length, 2);
  assert.equal(seen[0], seen[1]);
});

test('General signing sends every handle the same absolute deadline', async t => {
  const {key, signer, payload} = await fixture(t);
  const seen: number[] = [];
  const port = custodian(() => key, 'none', [], {sign: async (alg, data, context, request) => {
    seen.push(context.deadline);
    await new Promise<void>(resolve => setTimeout(resolve, 150));
    return key.sign(alg, data, context, request);
  }});
  const handle = value(api.createKeyHandle(ed, port, ['sign']));
  t.after(() => handle.release());
  const slow = {...signer, key: handle};
  refused(await api.JWS.signJson(payload, [slow, slow], {...general, timeout: 250}), cryptoRule('deadline_exceeded'));
  assert.equal(seen.length, 2);
  assert.equal(seen[0], seen[1]);
});

test('attached and detached producers share the same inclusive envelope byte ceiling', async t => {
  const {key, input} = await fixture(t);
  const signer = {key, protected: {pairs: [['alg', 'EdDSA']]}};
  const payload = new Uint8Array(786319), over = new Uint8Array(payload.length + 1);
  const attached = value(await api.JWS.signJson(payload, [signer], flat));
  assert.equal(text.encode(attached).length, 1_048_576);
  assert.deepEqual(value(await api.JWS.verifyJson(attached, input, flat)).payload, payload);
  refused(await api.JWS.signJson(over, [signer], flat), inputRule('limit'));
  const wire = value(await api.JWS.signJson(payload, [signer], {...flat, detached: true}));
  assert.deepEqual(value(await api.JWS.verifyJson(wire, input, {...flat, detachedPayload: payload})).payload, payload);
  refused(await api.JWS.verifyJson(wire, input, {...flat, detachedPayload: over}), inputRule('limit'));
});

test('protected header, collections, scalar lexemes and signature width caps are independent', async t => {
  const {key, input, payload, signer, object, signed} = await fixture(t);
  const protectedJson = '{"alg":"EdDSA"}'.padEnd(16384, ' ');
  const wire = value(await api.JWS.signJson(payload, [{key, protected: {json: protectedJson}}], flat));
  const at = JSON.parse(wire) as {protected: string};
  assert.equal(at.protected.length, 21846);
  assert.ok((await api.JWS.verifyJson(wire, input, flat)).ok);
  refused(await api.JWS.signJson(payload, [{key, protected: {json: protectedJson + ' '}}], flat), inputRule('limit'));
  refused(await api.JWS.verifyJson(JSON.stringify({...at, protected: api.encodeBase64Url(text.encode(protectedJson + ' '))}), input, flat), inputRule('limit'));

  for (const [size, expected] of [[1024, cryptoRule('invalid_signature')], [1025, inputRule('limit')]] as const) {
    refused(await api.JWS.verifyJson(JSON.stringify({...object, signature: api.encodeBase64Url(new Uint8Array(size))}), input, flat), expected);
  }
  for (const [header, over] of [
    [Array.from({length: 64}, (_, i) => [String(i), i]), Array.from({length: 65}, (_, i) => [String(i), i])],
    [[['x', [[[1]]]]], [['x', [[[[1]]]]]]],
    [[['x', 999999999999999]], [['x', 1000000000000000]]],
  ]) {
    const token = value(await api.JWS.signJson(payload, [{...signer, header}], flat));
    assert.ok((await api.JWS.verifyJson(token, input, flat)).ok);
    refused(await api.JWS.signJson(payload, [{...signer, header: over}], flat), inputRule('limit'));
  }
  const extension = signed.slice(0, -1) + ',"number":';
  assert.ok((await api.JWS.verifyJson(extension + '9'.repeat(16384) + '}', input, flat)).ok);
  refused(await api.JWS.verifyJson(extension + '9'.repeat(16385) + '}', input, flat), inputRule('limit'));
});

test('configured policy and producer slot counts have independent caps', async t => {
  const {signer, signed, payload, input, slot} = await fixture(t);
  const names = Array.from({length: 64}, (_, i) => String(i));
  const policy = {...input, protected: {...input.protected, permitted: names}};
  assert.ok((await api.JWS.verifyJson(signed, policy, flat)).ok);
  refused(await api.JWS.verifyJson(signed, {...policy, protected: {...policy.protected, permitted: [...names, 'extra']}}, flat),
    inputRule('invalid_policy'));
  const withExpected = (size: number) => ({...input, protected: {...input.protected, expected: {x: 'a'.repeat(size)}}});
  refused(await api.JWS.verifyJson(signed, withExpected(16376), flat), inputRule('protected_mismatch'));
  refused(await api.JWS.verifyJson(signed, withExpected(16377), flat), inputRule('invalid_policy'));
  const signers = Array.from({length: 32}, () => signer), slots = Array.from({length: 32}, () => slot);
  const wire = value(await api.JWS.signJson(payload, signers, general));
  assert.equal(value(await api.JWS.verifyJson(wire, {timeout: 5000, signatures: slots}, general)).signatures.length, 32);
  refused(await api.JWS.signJson(payload, [...signers, signer], general), inputRule('limit'));
  refused(await api.JWS.verifyJson(wire, {timeout: 5000, signatures: [...slots, slot]}, general), inputRule('invalid_policy'));
});
