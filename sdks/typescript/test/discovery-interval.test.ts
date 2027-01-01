import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createHash, createPrivateKey, sign as nodeSign} from 'node:crypto';
import {Discovery, DiscoverySource, createCache, type DiscoveryFetch, type KeySet, type Result} from '../src/index.ts';
import {snapshotWithMedia} from './support/discovery-snapshot.ts';

// RFC 8037 Appendix A and RFC 8032 Section 7.1 test 2 public keys.
const first = {kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo'};
const second = {kty: 'OKP', crv: 'Ed25519', x: 'PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw'};
const kid = 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k';
function value<T>(result: Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
function refused(result: Result<unknown>, reason: string, name = reason): void {
  assert.ok(!result.ok, `${name}: expected ${reason}`);
  assert.equal(result.error.kind, 'discovery', name);
  assert.equal(result.error.reason, reason, name);
}
const source = (extra: object = {}) => value(DiscoverySource.create({type: 'jwks_uri', location: 'https://agent.example/keys', ...extra}));
const snapshot = async (keys: readonly object[], at: unknown, maxAge = 3600, from = source()): Promise<KeySet> =>
  value(await snapshotWithMedia(from, new TextEncoder().encode(JSON.stringify({keys})), at, [['cache-control', `max-age=${maxAge}`]]));
const invalid: readonly unknown[] = [[101, 100], [100], [100, 100, 100], [99.5, 100], [-1, 100], [100, 253402300800], ['100', 100], '100', null, Promise.resolve(100)];

test('a key must be valid at both seconds of the lookup interval', async () => {
  const set = await snapshot([{...first, nbf: 100, exp: 200}], [140, 150]);
  assert.equal(set.fetchedAt, 150);
  assert.equal(set.expiresAt, 3740);
  assert.equal(set.keys[kid]?.expiresAt, 200);
  for (const at of [100, 199, [100, 100], [100, 199], [199, 199]] as const)
    assert.equal(value(await set.lookup(kid, ['ed25519'], at)).thumbprint, kid, JSON.stringify(at));
  for (const at of [99, 200, [99, 100], [99, 199], [100, 200], [199, 200]] as const)
    refused(await set.lookup(kid, ['ed25519'], at), 'unknown_key', JSON.stringify(at));
  for (const at of invalid) refused(await set.lookup(kid, ['ed25519'], at as number), 'invalid_options', String(at));
});

test('a set ends at the upper second, and its lifetime counts from the lower second of the fetch', async () => {
  const set = await snapshot([first], [100, 110], 30);
  assert.equal(set.fetchedAt, 110);
  assert.equal(set.expiresAt, 130);
  value(await set.lookup(kid, ['ed25519'], [100, 129]));
  refused(await set.lookup(kid, ['ed25519'], [100, 130]), 'unknown_key');
  for (const at of invalid) refused(await snapshotWithMedia(source(), new TextEncoder().encode(JSON.stringify({keys: [first]})), at), 'invalid_options', String(at));
});

test('a key that starts later is hidden at fetch and found once the whole interval reaches it', async () => {
  const set = await snapshot([{...first, nbf: 180}], [140, 150]);
  assert.deepEqual(Object.keys(set.keys), []);
  refused(await set.lookup(kid, ['ed25519'], [179, 190]), 'unknown_key');
  value(await set.lookup(kid, ['ed25519'], [180, 190]));
});

test('an interval that may hold two keys under one identifier selects neither', async () => {
  const directory = source({keyId: 'directory'});
  const set = await snapshot([{...first, kid: 'current', exp: 150}, {...second, kid: 'current', nbf: 140}], 120, 3600, directory);
  assert.equal(value(await set.lookup('current', ['ed25519'], [120, 139])).thumbprint, kid);
  for (const at of [[120, 140], [139, 140], [140, 145]] as const) refused(await set.lookup('current', ['ed25519'], at), 'unknown_key', JSON.stringify(at));
});

test('a signed directory needs its signature valid at both seconds', async () => {
  const jwk = JSON.parse(await readFile('test/fixtures/upstream/custody/rfc8037.json', 'utf8')) as Record<string, string>;
  const key = createPrivateKey({key: jwk, format: 'jwk'});
  const body = Buffer.from(JSON.stringify({keys: [first]}));
  const digest = `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
  const parameters = `("@authority";req "content-digest");created=100;expires=140;keyid="${kid}";tag="http-message-signatures-directory"`;
  const base = `"@authority";req: agent.example\n"content-digest": ${digest}\n"@signature-params": ${parameters}`;
  const signature = nodeSign(null, Buffer.from(base), key).toString('base64');
  const signed = (at: unknown) => snapshotWithMedia({type: 'directory', location: 'https://agent.example'}, body, at,
    [['content-digest', digest], ['signature-input', `directory=${parameters}`], ['signature', `directory=:${signature}:`], ['cache-control', 'max-age=3600']]);
  for (const at of [[99, 100], [99, 139], [100, 140], [139, 140]]) refused(await signed(at), 'directory_signature_invalid', JSON.stringify(at));
  const set = value(await signed([100, 139]));
  assert.equal(set.proof, 'signed');
  assert.equal(set.expiresAt, 140);
  const found = value(await set.lookup(kid, ['ed25519'], [100, 139]));
  assert.equal(found.notBefore, 100);
  assert.equal(found.expiresAt, 140);
  for (const at of [[99, 100], [99, 139], [100, 140]] as const) refused(await set.lookup(kid, ['ed25519'], at), 'unknown_key', JSON.stringify(at));
});

test('a cache entry ends at the upper second, and a failure is retried from it', async () => {
  let now: unknown = [100, 110];
  const clock = () => now as readonly [number, number];
  const held = value(createCache({clock})), from = source({negativeTtl: 5});
  let calls = 0;
  const fetch: DiscoveryFetch = async () => {calls++; throw new Error('unreachable source');};
  const failing = value(createCache({clock, fetch}));
  try {
    value(await held.refresh(from, await snapshot([first], [100, 110], 30, from)));
    now = [100, 129];
    value(await held.resolve(from, kid));
    now = [100, 130];
    // Without a transport, an ended entry has no replacement.
    refused(await held.resolve(from, kid), 'source_unavailable');
    for (const at of invalid) {
      now = at;
      refused(await held.resolve(from, kid), 'invalid_options', String(at));
      refused(createCache({clock}), 'invalid_options', String(at));
    }
    // The failure at [100, 110] holds until 105, counted from its lower second.
    now = [100, 110];
    refused(await failing.resolve(from, kid), 'source_unavailable');
    now = [100, 104];
    refused(await failing.resolve(from, kid), 'source_unavailable');
    assert.equal(calls, 1);
    now = [100, 105];
    refused(await failing.resolve(from, kid), 'source_unavailable');
    assert.equal(calls, 2);
  } finally {held.close(); failing.close();}
});

test('a resolver passes its clock interval to the key set and the cache', async () => {
  let now: unknown;
  const clock = () => now;
  const from = source(), set = await snapshot([{...first, nbf: 100, exp: 200}], 150);
  const cache = value(createCache({clock: () => 150}));
  try {
    value(await cache.refresh(from, set));
    for (const input of [set, {cache, source: from}]) {
      const resolve = value(Discovery.resolver(input, {algorithms: ['ed25519'], clock}));
      now = [100, 199];
      assert.equal(value(await value(await resolve({keyid: kid})).key.thumbprint()), kid);
      for (const at of [[99, 199], [100, 200]]) {now = at; refused(await resolve({keyid: kid}), 'unknown_key', JSON.stringify(at));}
      for (const at of invalid) {now = at; refused(await resolve({keyid: kid}), 'invalid_options', String(at));}
    }
  } finally {cache.close();}
});
