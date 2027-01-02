import assert from 'node:assert/strict';
import {createHash, generateKeyPair, sign as cryptoSign} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import {inspect, promisify} from 'node:util';
import test from 'node:test';
import * as api from '../src/index.ts';
import {matches, resourcesFor, surfaceRegistry, type CorpusCase} from '../tools/conformance/loader.ts';
import {context, custodian, generated, refused, value, type Cleanup} from './support/custody.ts';

const root = new URL('../../../corpus/', import.meta.url);
const encode = (raw: string) => new Uint8Array(Buffer.from(raw));
const b64 = (raw: string | Uint8Array) => Buffer.from(raw).toString('base64url');
const hash = (raw: Uint8Array) => createHash('sha256').update(raw).digest('hex');

const claims = {iss: 'issuer.example', aud: 'reader', exp: 140};
const header = [['alg', 'EdDSA'], ['typ', 'example+jwt'], ['kid', 'enrolled']];
const exact = (value: string) => ({mode: 'exact', value});
const time = {
  clock: (): api.ClockReading => 100,
  maxClockWidth: 0, skew: 0, exp: 'required', nbf: 'optional', iat: 'optional',
  maxAge: 'not_required', maxFutureExp: 300,
};

function attrs(key: api.PublicKey | api.KeyHandle, algorithm = 'EdDSA') {
  return {
    profile: 'jwt', issuer: 'issuer.example', audience: {mode: 'sole', value: 'reader'},
    typ: exact('example+jwt'), algorithms: [algorithm], time: {...time},
    jti: 'not_required', subject: 'not_required', deny: 'none', timeout: 5000,
    keySource: {mode: 'single', key, kid: exact('enrolled'), purpose: 'unassigned', algorithm},
  };
}

function signingAttrs(p: ReturnType<typeof attrs>, handle: api.KeyHandle) {
  const {keySource: {kid, purpose, algorithm}, ...shared} = p;
  return {...shared, signer: {kid, purpose, algorithm, handle}};
}

async function setup(t: Cleanup) {
  const handle = await generated(t, {jws: 'EdDSA'});
  const key = value(await handle.publicKey());
  return {handle, key, p: attrs(key)};
}

async function compact(handle: api.KeyHandle, body: unknown = claims, h = header) {
  return value(await api.JWS.sign(h, encode(JSON.stringify(body)), handle));
}

async function wire(handle: api.KeyHandle, protectedJSON: string, claimsJSON: string) {
  const input = b64(protectedJSON) + '.' + b64(claimsJSON);
  const signature = value(await handle.sign({jws: 'EdDSA'}, encode(input), context(), {operation: 'jws'}));
  return input + '.' + b64(signature);
}

test('every indexed root JWT case runs with its recorded digest', async () => {
  const raw = readFileSync(new URL('index.json', root));
  const pin = readFileSync(new URL('../test/support/conformance_pin.ex', root), 'utf8');
  assert.equal(hash(raw), /def sha256, do: "([a-f0-9]{64})"/.exec(pin)?.[1]);
  const index = JSON.parse(raw.toString()) as {
    cases: {id: string; manifest: string; surface: string; class: string}[];
    files: {path: string; sha256: string}[];
  };
  const prefix = 'cases/jwt/';
  const cases = index.cases.filter(entry => entry.id.startsWith('jwt/'));
  const files = new Map(index.files.map(file => [file.path, file.sha256]));
  const indexed = cases.map(entry => entry.manifest).sort();
  assert.ok(cases.length > 0);
  assert.deepEqual(indexed, readdirSync(new URL(prefix, root)).map(name => prefix + name).sort());
  assert.deepEqual(indexed, [...files.keys()].filter(path => path.startsWith(prefix)).sort());
  const read = (path: string) => {
    const contents = readFileSync(new URL(path, root));
    assert.equal(hash(contents), files.get(path), path);
    return contents;
  };
  const source = 'sources/rfc7515/rfc7515.json';
  const resources = resourcesFor(new Map([[source, read(source)]]));
  const surfaces = surfaceRegistry();
  const disagreements: string[] = [];
  for (const {id, manifest, surface, class: classification} of cases) {
    assert.equal(manifest, `cases/${id}.json`);
    const vector = JSON.parse(read(manifest).toString()) as CorpusCase;
    assert.deepEqual([vector.id, vector.surface, vector.class], [id, surface, classification]);
    const run = surfaces.get(surface);
    assert.ok(run, surface);
    const result = await run(vector, resources);
    if ('loaderReason' in result || !matches(vector, result)) disagreements.push(id);
  }
  assert.deepEqual(disagreements, []);
});

test('JWT issuance snapshots owned data and verifies an immutable result safely', async t => {
  const {handle, p} = await setup(t);
  const body = {...claims, aud: ['reader'], private: {note: 'hidden-value'}};
  const signing = value(api.JWT.signingPolicy(signingAttrs(p, handle)));
  const enrollment = value(api.JWT.policy(p));
  const issued = api.JWT.sign(body, signing);
  body.iss = 'wrong';
  body.aud[0] = 'wrong';
  p.issuer = 'wrong';
  const result = value(await api.JWT.verify(value(await issued), enrollment));
  assert.equal(result.checkedAt, 100);
  assert.equal(result.crypto, 'valid');
  assert.equal(result.replay, 'not_required');
  assert.equal(result.authorization, 'not_evaluated');
  assert.equal(result.claims.iss, 'issuer.example');
  assert.deepEqual(result.claims.aud, ['reader']);
  assert.ok(Object.isFrozen(result.claims));
  assert.ok(Object.isFrozen(result.claims.private));
  assert.ok(api.isJwtVerification(result));
  assert.equal(api.isJwtVerification({...result}), false);
  assert.doesNotMatch(inspect(result), /hidden-value/);
  assert.doesNotMatch(JSON.stringify(result), /hidden-value/);
  assert.doesNotMatch(inspect(enrollment), /issuer\.example|enrolled/);
  assert.doesNotMatch(JSON.stringify(signing), /issuer\.example|enrolled/);
  refused(await api.JWT.verify(value(await issued), {...enrollment}), 'jose/input.invalid_policy');
});

test('accessors are refused without being called during policy construction or signing', async t => {
  const {p, handle} = await setup(t);
  let read = false;
  const descriptor = {get() { read = true; return 'issuer.example'; }};
  const unsafePolicy = Object.defineProperty({...p}, 'issuer', descriptor);
  const unsafeClaims = Object.defineProperty({...claims}, 'iss', descriptor);
  refused(api.JWT.policy(unsafePolicy), 'jose/input.invalid_policy');
  refused(await api.JWT.sign(unsafeClaims, value(api.JWT.signingPolicy(signingAttrs(p, handle)))), 'jose/input.invalid_claims');
  assert.equal(read, false);
});

test('the same kid under different issuers cannot select the other key', async t => {
  const a = await setup(t), b = await setup(t);
  const pin = (key: api.PublicKey) => ({key, algorithm: 'EdDSA', purpose: 'unassigned'});
  const alpha = value(api.JWT.policy({...a.p, keySource: {mode: 'pinned', entries: {enrolled: pin(a.key)}}}));
  const beta = value(api.JWT.policy({...b.p, issuer: 'other.example',
    keySource: {mode: 'pinned', entries: {enrolled: pin(b.key)}}}));
  const aToken = await compact(a.handle);
  value(await api.JWT.verify(aToken, alpha));
  refused(await api.JWT.verify(aToken, beta), 'jose/crypto.invalid_signature');
  refused(await api.JWT.verify(await compact(b.handle), beta), 'jose/input.issuer_mismatch');
  value(await api.JWT.verify(await compact(b.handle, {...claims, iss: 'other.example'}), beta));
});

test('a permitted algorithm different from the selected pin is refused', async t => {
  const {handle, key, p} = await setup(t);
  const ec = await generated(t, {jws: 'ES256'});
  const ecPublic = value(await ec.publicKey());
  const pins = {
    enrolled: {key, algorithm: 'EdDSA', purpose: 'unassigned'},
    alternative: {key: ecPublic, algorithm: 'ES256', purpose: 'unassigned'},
  };
  const enrolled = value(api.JWT.policy({...p, algorithms: ['EdDSA', 'ES256'],
    keySource: {mode: 'pinned', entries: pins}}));
  const wrong = await compact(ec, claims, [['alg', 'ES256'], ...header.slice(1)]);
  refused(await api.JWT.verify(wrong, enrolled), 'jose/key.algorithm_mismatch');
  value(await api.JWT.verify(await compact(handle), enrolled));
});

test('reserved protected types cannot be enrolled in any supported spelling', async t => {
  const {handle, p} = await setup(t);
  const enrolled = value(api.JWT.policy(p));
  for (const type of ['client-authentication+jwt', 'Client-Authentication+JWT',
    'APPLICATION/CLIENT-AUTHENTICATION+JWT', 'oauth-id-jag+jwt', 'Application/OAUTH-ID-JAG+JWT']) {
    refused(api.JWT.policy({...p, typ: exact(type)}), 'jose/input.invalid_policy', type);
    refused(await api.JWT.verify(await compact(handle, claims, [
      ...header.filter(([name]) => name !== 'typ'), ['typ', type],
    ]), enrolled), 'jose/input.protected_mismatch', type);
  }
  refused(await api.JWT.verify(await compact(handle), value(api.JWT.policy({...p, typ: 'absent'}))),
    'jose/input.protected_mismatch');
  value(api.JWT.policy({...p, typ: exact('a'.repeat(127))}));
  refused(api.JWT.policy({...p, typ: exact('a'.repeat(128))}), 'jose/input.invalid_policy');
});

test('unknown kid never trials the right key and an altered signature is refused', async t => {
  const {handle, p} = await setup(t);
  const enrolled = value(api.JWT.policy(p));
  const unknown = await compact(handle, claims, [
    ...header.filter(([name]) => name !== 'kid'), ['kid', 'unknown'],
  ]);
  refused(await api.JWT.verify(unknown, enrolled), 'jose/key.unknown_key');
  const [protectedPart, payload, signature] = (await compact(handle)).split('.');
  const changed = Buffer.from(signature!, 'base64url');
  changed[0] = changed[0]! ^ 1;
  refused(await api.JWT.verify(protectedPart + '.' + payload + '.' + b64(changed), enrolled),
    'jose/crypto.invalid_signature');
});

test('a deny set refuses the key on verification and issuance', async t => {
  const {handle, key, p} = await setup(t);
  const deny = value(api.DenySet.create([value(await key.thumbprint())]));
  refused(await api.JWT.verify(await compact(handle), value(api.JWT.policy({...p, deny}))),
    'jose/key.key_denied');
  refused(await api.JWT.sign(claims, value(api.JWT.signingPolicy({...signingAttrs(p, handle), deny}))),
    'jose/input.key_denied');
});

test('none is refused with a real signature over the declared protected header', async t => {
  const {handle, p} = await setup(t);
  const input = await wire(handle, '{"alg":"none","typ":"example+jwt","kid":"enrolled"}', JSON.stringify(claims));
  refused(await api.JWT.verify(input, value(api.JWT.policy(p))), 'jose/input.algorithm_not_permitted');
});

test('certificate thumbprints never select an issuer key and have a 128-byte bound', async t => {
  const {handle, p} = await setup(t);
  const enrolled = value(api.JWT.policy(p));
  for (const name of ['x5t', 'x5t#S256']) {
    value(await api.JWT.verify(await compact(handle, claims, [...header, [name, 'x'.repeat(128)]]), enrolled));
    refused(await api.JWT.verify(await compact(handle, claims, [...header, [name, 'x'.repeat(129)]]), enrolled),
      'jose/input.limit');
  }
});

test('key IDs accept spaces and the inclusive byte cap', async t => {
  const {handle, p} = await setup(t);
  const id = ' '.repeat(256), head = header.filter(([name]) => name !== 'kid');
  const enrolled = value(api.JWT.policy({...p, keySource: {...p.keySource, kid: exact(id)}}));
  value(await api.JWT.verify(await compact(handle, claims, [...head, ['kid', id]]), enrolled));
  refused(await api.JWT.verify(await compact(handle, claims, [...head, ['kid', id + ' ']]), enrolled),
    'jose/input.invalid_header');
});

test('protected and claims wire caps apply before decoding', async t => {
  const {handle, p} = await setup(t);
  const enrolled = value(api.JWT.policy(p));
  const h = JSON.stringify(Object.fromEntries(header)).padEnd(2048);
  const c = JSON.stringify(claims).padEnd(32_768);
  value(await api.JWT.verify(await wire(handle, h, c), enrolled));
  refused(await api.JWT.verify(await wire(handle, h + ' ', c), enrolled), 'jose/input.limit');
  refused(await api.JWT.verify(await wire(handle, h, c + ' '), enrolled), 'jose/input.limit');
  refused(await api.JWT.verify('A'.repeat(65_536), enrolled), 'jose/input.invalid_serialization');
  refused(await api.JWT.verify('A'.repeat(65_537), enrolled), 'jose/input.limit');
});

test('the signature cap admits a real 8192-bit RSA signature and refuses one byte past', {timeout: 120_000}, async () => {
  const rsa = await promisify(generateKeyPair)('rsa', {modulusLength: 8192});
  const key = value(await api.PublicKey.import(rsa.publicKey.export({format: 'jwk'})));
  const policy = attrs(key, 'RS256');
  const enrolled = value(api.JWT.policy(policy));
  const protectedJSON = JSON.stringify({alg: 'RS256', typ: 'example+jwt', kid: 'enrolled'});
  const base = b64(protectedJSON) + '.' + b64(JSON.stringify(claims));
  const signature = cryptoSign('sha256', encode(base), rsa.privateKey);
  assert.equal(signature.length, 1024);
  const verified = await api.JWT.verify(base + '.' + b64(signature), enrolled);
  // Deno's crypto refuses RSA public keys above 4,096 bits; the runtime matrix records the exact outcome.
  if (process.versions.deno) refused(verified, 'jose/crypto.invalid_signature');
  else value(verified);
  refused(await api.JWT.verify(base + '.' + b64(Buffer.concat([signature, Buffer.of(0)])), enrolled),
    'jose/input.limit');
  const pin = {algorithm: 'RS256', key, purpose: 'unassigned'};
  refused(api.JWT.policy({...policy, algorithms: ['RS256', 'PS256'],
    keySource: {mode: 'pinned', entries: {rs: pin, ps: {...pin, algorithm: 'PS256'}}}}),
  'jose/input.invalid_policy');
});

test('policies bind the exact assigned custody purpose', async t => {
  const {p} = await setup(t);
  const handle = await generated(t, {jws: 'EdDSA'}, {issuedFor: 'partner'});
  const base = signingAttrs(p, handle), purpose = exact('partner');
  refused(api.JWT.signingPolicy(base), 'jose/input.invalid_policy');
  const signing = value(api.JWT.signingPolicy({...base, signer: {...base.signer, purpose}}));
  const enrolled = value(api.JWT.policy({...p, keySource: {...p.keySource, key: handle, purpose}}));
  value(await api.JWT.verify(value(await api.JWT.sign(claims, signing)), enrolled));
});

test('pin and time policy bounds take their largest supported values', async t => {
  const {p, key} = await setup(t);
  const pin = {algorithm: 'EdDSA', key, purpose: 'unassigned'};
  const entries = Object.fromEntries(Array.from({length: 32}, (_, i) => [String(i), pin]));
  const base = {...p, timeout: 300_000, keySource: {mode: 'pinned', entries}};
  value(api.JWT.policy(base));
  refused(api.JWT.policy({...base, timeout: 300_001}), 'jose/input.invalid_policy');
  refused(api.JWT.policy({...base, keySource: {mode: 'pinned', entries: {...entries, extra: pin}}}),
    'jose/input.invalid_policy');

  for (const [field, at, past] of [['maxClockWidth', 300, 301], ['skew', 300, 301],
    ['maxAge', 2_592_000, 2_592_001], ['maxFutureExp', 2_592_000, 2_592_001]] as const) {
    value(api.JWT.policy({...base, time: {...time, iat: 'required', [field]: at}}));
    refused(api.JWT.policy({...base, time: {...time, iat: 'required', [field]: past}}),
      'jose/input.invalid_policy');
  }
});

test('the NumericDate and future expiration ceilings are inclusive', async t => {
  const {handle, p} = await setup(t);
  value(await api.JWT.verify(await compact(handle, {...claims, exp: 400}), value(api.JWT.policy(p))));
  const last = 253_402_300_799;
  const enrolled = value(api.JWT.policy({...p, time: {...time, clock: () => last - 1}}));
  value(await api.JWT.verify(await compact(handle, {...claims, exp: last}), enrolled));
  refused(await api.JWT.verify(await compact(handle, {...claims, exp: last + 1}), enrolled),
    'jose/input.invalid_claims');
});

test('JSON object, array, nesting, name, string and integer limits hold during sign and verify', async t => {
  const {handle, p} = await setup(t);
  const signing = value(api.JWT.signingPolicy(signingAttrs(p, handle)));
  const enrolled = value(api.JWT.policy(p));
  const members = (count: number) => Object.fromEntries(Array.from({length: count}, (_, i) => [String(i), true]));
  for (const [at, past] of [
    [{extra: Array(256).fill(null)}, {extra: Array(257).fill(null)}],
    [{extra: [{x: []}]}, {extra: [{x: [[]]}]}],
    [{extra: 'a'.repeat(16_384)}, {extra: 'a'.repeat(16_385)}],
    [{['a'.repeat(16_384)]: null}, {['a'.repeat(16_385)]: null}],
    [{extra: 999_999_999_999_999}, {extra: 1_000_000_000_000_000}],
    [members(61), members(62)],
  ] as const) {
    value(await api.JWT.sign({...claims, ...at}, signing));
    value(await api.JWT.verify(await compact(handle, {...claims, ...at}), enrolled));
    refused(await api.JWT.sign({...claims, ...past}, signing), 'jose/input.limit');
    refused(await api.JWT.verify(await compact(handle, {...claims, ...past}), enrolled), 'jose/input.limit');
  }
  refused(await api.JWT.sign({...claims, extra: '\0'.repeat(5500)}, signing), 'jose/input.limit');
});

test('audience membership and identifiers keep the authenticated spelling', async t => {
  const {handle, p} = await setup(t);
  const enrolled = value(api.JWT.policy({...p, audience: {mode: 'member', value: 'reader'}}));
  const aud = ['reader', ...Array.from({length: 15}, (_, i) => String(i + 1))];
  assert.deepEqual(value(await api.JWT.verify(await compact(handle, {...claims, aud}), enrolled)).claims.aud, aud);
  for (const bad of [['reader', ...aud], [...aud, 'sixteen'], [], ['reader', null]]) {
    refused(await api.JWT.verify(await compact(handle, {...claims, aud: bad}), enrolled), 'jose/input.invalid_claims');
  }
  const uri = 'https://User@[2001:db8::1]:443/a%2Fb#fragment';
  const exactSubject = value(api.JWT.policy({...p, subject: exact(uri)}));
  value(await api.JWT.verify(await compact(handle, {...claims, sub: uri}), exactSubject));
  for (const bad of ['https://host/%zz', 'urn:has space', 'x://[2001:::1]', 'x://[v1.host', 'https://a/#x#y']) {
    refused(await api.JWT.verify(await compact(handle, {...claims, sub: bad}), enrolled),
      'jose/input.invalid_claims');
  }
  for (const [name, length] of [['sub', 1024], ['jti', 256]] as const) {
    const largest = 'a'.repeat(length);
    value(await api.JWT.verify(await compact(handle, {...claims, [name]: largest}), enrolled));
    refused(await api.JWT.verify(await compact(handle, {...claims, [name]: largest + 'a'}), enrolled),
      'jose/input.invalid_claims');
  }
});

test('optional expiration has a finite max age with precise interval boundaries', async t => {
  const {handle, p} = await setup(t);
  refused(api.JWT.policy({...p, time: {...time, exp: 'optional'}}), 'jose/input.invalid_policy');
  const enrolled = value(api.JWT.policy({...p, time: {
    ...time, exp: 'optional', iat: 'required', clock: () => [97, 100], maxClockWidth: 3, maxAge: 10, skew: 2,
  }}));
  const body = {iss: claims.iss, aud: claims.aud, nbf: 99, iat: 88};
  assert.equal(value(await api.JWT.verify(await compact(handle, body), enrolled)).checkedAt, 100);
  value(await api.JWT.verify(await compact(handle, {...body, iat: 102}), enrolled));
  refused(await api.JWT.verify(await compact(handle, {...body, iat: 87}), enrolled), 'core/freshness.too_old');
  refused(await api.JWT.verify(await compact(handle, {...body, iat: 103}), enrolled), 'jose/input.issued_in_future');
  refused(await api.JWT.verify(await compact(handle, {...body, nbf: 100}), enrolled), 'jose/input.not_yet_valid');
});

test('the caller context deadline reaches the actual signing operation', async t => {
  const {handle, p} = await setup(t);
  let signed = false;
  const delayed = value(api.createKeyHandle({jws: 'EdDSA'}, custodian(() => handle, 'none', [], {
    sign: async (algorithm, data, c, request) => {
      const done = await handle.sign(algorithm, data, c, request);
      signed = done.ok;
      if (!c.signal.aborted) await new Promise<void>(resolve => c.signal.addEventListener('abort', () => resolve(), {once: true}));
      return done;
    },
  }), ['sign']));
  t.after(() => delayed.release());
  const enrolled = value(api.JWT.signingPolicy(signingAttrs(p, delayed)));
  refused(await api.JWT.sign(claims, enrolled, {context: context(1000)}), 'jose/crypto.deadline_exceeded');
  assert.equal(signed, true);
});

test('a second clock sample can withhold a signed token', async t => {
  const {handle, p} = await setup(t);
  let samples = 0;
  const enrolled = value(api.JWT.signingPolicy(signingAttrs({...p, time: {
    ...time, clock: () => ++samples === 1 ? 100 : 140,
  }}, handle)));
  refused(await api.JWT.sign(claims, enrolled), 'core/freshness.expired');
  assert.equal(samples, 2);
});
