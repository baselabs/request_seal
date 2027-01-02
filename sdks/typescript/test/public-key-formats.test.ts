import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import {Crypto, DenySet, JWE, PublicKey, decodeBase64Url, encodeBase64Url} from '../src/index.ts';
import {agreementKey} from '../src/crypto/curve.ts';
import {OIDS, encodeDer, oid, readDer, readPem, sequence} from '../src/custody/der.ts';
import {matches, resourcesFor, surfaceRegistry, type CorpusCase} from '../tools/conformance/loader.ts';
import {refused, value} from './support/custody.ts';

type Bytes = {b64: string};
const root = new URL('../../../corpus/', import.meta.url);
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const indexBytes = readFileSync(new URL('index.json', root));
const index = JSON.parse(indexBytes.toString()) as {
  cases: {id: string; manifest: string; surface: string; class: string}[];
  files: {path: string; sha256: string}[];
};
const entries = index.cases.filter(entry => entry.surface === 'public_key.sec1_compressed/v1' ||
  entry.surface === 'public_key.cose_key/v1');
const digests = new Map(index.files.map(file => [file.path, file.sha256]));
const registry = surfaceRegistry();
const bytes = (tag: unknown) => value(decodeBase64Url((tag as Bytes).b64));
function read(path: string) {
  const data = readFileSync(new URL(path, root));
  assert.equal(sha256(data), digests.get(path), path);
  return data;
}
function manifest(path: string): CorpusCase {
  return JSON.parse(read(path).toString()) as CorpusCase;
}
const fixture = (name: string) => manifest(`cases/public_key/${name}.json`);
const cose = async (name: string) => value(await PublicKey.import(bytes(fixture(name).inputs.key), 'cose-key'));

test('public key format cases use the pinned root inventory', () => {
  const pin = readFileSync(new URL('../test/support/conformance_pin.ex', root), 'utf8');
  assert.equal(sha256(indexBytes), /def sha256, do: "([a-f0-9]{64})"/.exec(pin)?.[1]);
  const actual = readdirSync(new URL('cases/public_key/', root)).filter(name => name.endsWith('.json'));
  assert.ok(entries.length > 0);
  assert.deepEqual(entries.map(entry => entry.manifest).sort(), actual.map(name => `cases/public_key/${name}`).sort());
});

for (const entry of entries) {
  test(entry.id, async () => {
    const row = manifest(entry.manifest);
    assert.equal(entry.manifest, `cases/${entry.id}.json`);
    assert.deepEqual([row.id, row.surface, row.class], [entry.id, entry.surface, entry.class]);
    const source = row.source.file;
    const resources = resourcesFor(new Map(typeof source === 'string' ? [[source, read(source)]] : []));
    const adapter = registry.get(row.surface);
    assert.ok(adapter);
    const result = await adapter(row, resources);
    assert.ok(!('loaderReason' in result) && matches(row, result), JSON.stringify(result));
  });
}

for (const [curve, name, nativeCurve, width] of [
  ['P-256', 'ES256', 'prime256v1', 32], ['P-384', 'ES384', 'secp384r1', 48],
] as const) {
  test(`${curve} verifies the RFC 6979 signature and uses one deny entry across formats`, async () => {
    const vectors = JSON.parse(read('sources/rfc6979/ecdsa-public-vectors.json').toString()) as
      Record<string, {key: Bytes; data: Bytes; signature: Bytes}>;
    const vector = vectors[curve]!;
    const point = bytes(vector.key), message = bytes(vector.data), signature = bytes(vector.signature);
    const jwk = {kty: 'EC', crv: curve, x: encodeBase64Url(point.subarray(1, 1 + width)),
      y: encodeBase64Url(point.subarray(1 + width))};
    const original = value(await PublicKey.import(jwk));
    const expected = value(await original.thumbprint()), deny = value(DenySet.create([expected]));
    for (const key of [original,
      value(await PublicKey.import(value(original.sec1Compressed()), 'sec1-compressed')),
      value(await PublicKey.import(value(original.coseKey()), 'cose-key')),
    ]) {
      assert.equal(value(await key.thumbprint()), expected);
      assert.equal(value(await Crypto.verify({jws: name}, key, signature, message)), true);
      refused(await Crypto.verify({jws: name}, key, signature, message, {deny}), 'crypto/key_denied');
    }
  });

  test(`${curve} exchanges both compressed parities with Node ECDH.convertKey`, {
    skip: Boolean(process.versions.deno || process.versions.bun),
  }, async () => {
    const {ECDH} = await import('node:crypto');
    for (const parity of ['even', 'odd']) {
      const input = bytes(fixture(`sec1-${curve.toLowerCase()}-${parity}`).inputs.key);
      const expanded = ECDH.convertKey(input, nativeCurve, undefined, undefined, 'uncompressed');
      assert.ok(Buffer.isBuffer(expanded));
      const peer = value(await PublicKey.import({kty: 'EC', crv: curve,
        x: encodeBase64Url(expanded.subarray(1, 1 + width)), y: encodeBase64Url(expanded.subarray(1 + width))}));
      const local = value(await PublicKey.import({curve, point: input}, 'sec1-compressed'));
      assert.equal(value(await local.thumbprint()), value(await peer.thumbprint()));
      const compressed = ECDH.convertKey(expanded, nativeCurve, undefined, undefined, 'compressed');
      assert.ok(Buffer.isBuffer(compressed));
      assert.deepEqual(value(peer.sec1Compressed()).point, new Uint8Array(compressed));
    }
  });
}

test('Wycheproof compressed SPKI requires explicit point extraction', async () => {
  const vectors = JSON.parse(read('sources/wycheproof/ecdh_secp256r1_test.json').toString()) as
    {testGroups: {tests: {tcId: number; public: string}[]}[]};
  const sample = vectors.testGroups.flatMap(row => row.tests).find(row => row.tcId === 2);
  assert.ok(sample);
  const spki = new Uint8Array(Buffer.from(sample.public, 'hex'));
  assert.deepEqual(spki.subarray(-33), bytes(fixture('sec1-wycheproof').inputs.key));
  value(await PublicKey.import({curve: 'P-256', point: spki.subarray(-33)}, 'sec1-compressed'));
  refused(await PublicKey.import(spki, 'spki'), 'crypto/invalid_key');
});

test('the 64-byte COSE key ID is discarded while verify survives export', async () => {
  const key = await cose('cose-kid-64');
  assert.deepEqual(value(key.coseKey()), bytes(fixture('cose-redundant-use').expected.bytes));
});

test('COSE Ed25519 and EdDSA labels enforce the exact JOSE name on a real signature', async () => {
  const signature = new Uint8Array(Buffer.from(
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
    '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b', 'hex'));
  const message = new Uint8Array();
  for (const [selected, other, label] of [['Ed25519', 'EdDSA', 19], ['EdDSA', 'Ed25519', 8]] as const) {
    const key = await cose(`cose-ed25519-alg-${label}`);
    assert.equal(value(key.bind({jws: selected})), true);
    assert.equal(value(await key.verify({jws: selected}, signature, message)), true);
    refused(key.bind({jws: other}), 'crypto/key_mismatch');
    refused(await key.verify({jws: other}, signature, message), 'crypto/key_mismatch');
  }
});

test('COSE RSA encryption requires the admitted algorithm and public operation', async () => {
  const encrypt = await cose('cose-rsa-alg-41'), signing = await cose('cose-rsa-verify');
  const header = [['alg', 'RSA-OAEP-256'], ['enc', 'A128GCM']];
  value(await JWE.encrypt(header, 'recipient payload', encrypt));
  refused(await JWE.encrypt(header, 'recipient payload', signing), 'jose/key.algorithm_mismatch');
  refused(await JWE.encrypt([['alg', 'RSA-OAEP'], ['enc', 'A128GCM']], 'recipient payload', encrypt),
    'jose/key.algorithm_mismatch');
});

test('reduced low-order X25519 imports and fails agreement; unreduced X25519 fails import', async () => {
  const header = [['alg', 'ECDH-ES'], ['enc', 'A128GCM']];
  value(await JWE.encrypt(header, 'payload', await cose('cose-x25519')));
  refused(await JWE.encrypt(header, 'payload', await cose('cose-x25519-low-order')), 'jose/crypto.decryption_failed');
  refused(await PublicKey.import(bytes(fixture('cose-x25519-unreduced').inputs.key), 'cose-key'), 'crypto/invalid_key');
});

test('agreement still synchronously refuses an off-curve point', () => {
  const jwk = fixture('cose-p-256-unrestricted').expected.key as Record<string, unknown>;
  assert.equal(typeof agreementKey(jwk), 'object');
  assert.equal(agreementKey({...jwk, y: encodeBase64Url(new Uint8Array(32))}), 'shape');
});

test('SEC 1 descriptors refuse accessors and both formats own imported and exported bytes', async () => {
  const wire = bytes(fixture('sec1-p-256-odd').inputs.key);
  let access = 0;
  refused(await PublicKey.import({curve: 'P-256', get point() { access++; return wire; }}, 'sec1-compressed'),
    'crypto/invalid_key');
  assert.equal(access, 0);
  const descriptor = {curve: 'P-256', point: wire};
  const expected = new Uint8Array(wire), pending = PublicKey.import(descriptor, 'sec1-compressed');
  descriptor.curve = 'P-384';
  wire.fill(0);
  const key = value(await pending);
  value(key.sec1Compressed()).point.fill(0);
  assert.deepEqual(value(key.sec1Compressed()).point, expected);

  const coseWire = bytes(fixture('cose-webauthn').inputs.key), importing = PublicKey.import(coseWire, 'cose-key');
  coseWire.fill(0);
  const fromCose = value(await importing);
  value(fromCose.coseKey()).fill(0);
  assert.deepEqual(value(fromCose.coseKey()), bytes(fixture('cose-webauthn-export').expected.bytes));
});

test('PSS-only public key export cannot become ordinary RSA', async () => {
  const pem = readFileSync(new URL('../test/fixtures/crypto/rsa_pss_public.pem', root), 'utf8');
  // The fixture names rsaEncryption. RFC 4055 Section 3.1 gives the PSS-only identifier.
  const bits = value(readDer(value(readPem(pem)).der)).children[1]!;
  const spki = sequence(sequence(oid(OIDS.pss)), value(encodeDer(bits)));
  const key = value(await PublicKey.import(spki.slice(), 'spki'));
  assert.deepEqual(value(key.spki()), spki);
  refused(key.coseKey(), 'crypto/unsupported_format');
  value(value(await PublicKey.import(pem, 'pem')).coseKey());
});
