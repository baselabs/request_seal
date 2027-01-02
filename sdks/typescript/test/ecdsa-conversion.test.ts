import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign, verify} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import {Crypto, PublicKey, decodeBase64Url, encodeBase64Url} from '../src/index.ts';
import {value, refused} from './support/custody.ts';
import {matches, resourcesFor, surfaceRegistry, type CorpusCase} from '../tools/conformance/loader.ts';

const root = new URL('../../../corpus/', import.meta.url);
const surface = 'crypto.convert_ecdsa_signature/v1';
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const indexBytes = readFileSync(new URL('index.json', root));
const index = JSON.parse(indexBytes.toString()) as {
  cases: {id: string; manifest: string; surface: string; class: string}[];
  files: {path: string; sha256: string}[];
};
const entries = index.cases.filter(entry => entry.surface === surface);
const digests = new Map(index.files.map(file => [file.path, file.sha256]));
const read = (path: string) => {
  const bytes = readFileSync(new URL(path, root));
  assert.equal(hash(bytes), digests.get(path), path);
  return bytes;
};

test('ECDSA conversion cases use the pinned root inventory', () => {
  const pin = readFileSync(new URL('../test/support/conformance_pin.ex', root), 'utf8');
  assert.equal(hash(indexBytes), /def sha256, do: "([a-f0-9]{64})"/.exec(pin)?.[1]);
  const actual = readdirSync(new URL('cases/crypto/', root))
    .filter(name => name.startsWith('ecdsa-conversion-')).map(name => `cases/crypto/${name}`);
  assert.ok(actual.length > 0);
  assert.deepEqual(entries.map(entry => entry.manifest).sort(), actual.sort());
});

for (const entry of entries) {
  test(entry.id, async () => {
    const manifest = JSON.parse(read(entry.manifest).toString()) as CorpusCase;
    assert.equal(entry.manifest, `cases/${entry.id}.json`);
    assert.deepEqual([manifest.id, manifest.surface, manifest.class], [entry.id, surface, entry.class]);
    const source = manifest.source.file;
    const resources = resourcesFor(new Map(typeof source === 'string' ? [[source, read(source)]] : []));
    const adapter = surfaceRegistry().get(surface);
    assert.ok(adapter);
    const result = await adapter(manifest, resources);
    assert.ok(!('loaderReason' in result) && matches(manifest, result), JSON.stringify(result));
  });
}

const profiles = [
  ['P-256', 'ecdsa-p256-sha256', 'prime256v1', 'sha256', 32],
  ['P-384', 'ecdsa-p384-sha384', 'secp384r1', 'sha384', 48],
] as const;
type Bytes = {b64: string};
const bytes = (tag: Bytes) => value(decodeBase64Url(tag.b64));

for (const [curve, algorithm, namedCurve, digest, width] of profiles) {
  test(`${curve} RFC 6979 high-S signature converts exactly and verifies`, async () => {
    const vectors = JSON.parse(read('sources/rfc6979/ecdsa-public-vectors.json').toString()) as
      Record<string, {key: Bytes; data: Bytes; signature: Bytes}>;
    const manifest = JSON.parse(read(`cases/crypto/ecdsa-conversion-rfc6979-${curve.toLowerCase()}-der.json`).toString()) as
      {inputs: {signature: Bytes}};
    const vector = vectors[curve]!;
    const point = bytes(vector.key);
    const key = value(await PublicKey.import({
      kty: 'EC', crv: curve,
      x: encodeBase64Url(point.subarray(1, 1 + width)), y: encodeBase64Url(point.subarray(1 + width)),
    }));
    const der = bytes(manifest.inputs.signature);
    const fixed = value(Crypto.convertEcdsaSignature(curve, der, 'der', 'p1363'));
    assert.deepEqual(fixed, bytes(vector.signature));
    assert.deepEqual(value(Crypto.convertEcdsaSignature(curve, fixed, 'p1363', 'der')), der);
    assert.equal(value(await Crypto.verify(algorithm, key, fixed, bytes(vector.data))), true);
    refused(await Crypto.verify(algorithm, key, der, bytes(vector.data)), 'crypto/invalid_signature');
  });

  test(`${curve} conversion uses the view and owns the result in both directions`, () => {
    const der = Uint8Array.of(0x30, 6, 2, 1, 1, 2, 1, 2);
    const fixed = new Uint8Array(2 * width);
    fixed[width - 1] = 1;
    fixed[2 * width - 1] = 2;
    for (const [input, expected, from, to] of [
      [der, fixed, 'der', 'p1363'], [fixed, der, 'p1363', 'der'],
    ] as const) {
      const buffer = new Uint8Array(input.length + 2).fill(0xff);
      buffer.set(input, 1);
      const view = buffer.subarray(1, -1);
      const result = value(Crypto.convertEcdsaSignature(curve, view, from, to));
      assert.deepEqual(view, input);
      buffer.fill(0);
      assert.deepEqual(result, expected);
    }
  });

  test(`${curve} exchanges signatures with Node dsaEncoding`, {
    skip: Boolean(process.versions.deno || process.versions.bun),
  }, async () => {
    const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve});
    const key = value(await PublicKey.import(publicKey.export({format: 'jwk'})));
    const data = new TextEncoder().encode('signed bytes');
    const peerDer = sign(digest, data, {key: privateKey, dsaEncoding: 'der'});
    const fixed = value(Crypto.convertEcdsaSignature(curve, peerDer, 'der', 'p1363'));
    assert.equal(value(await Crypto.verify(algorithm, key, fixed, data)), true);
    assert.ok(verify(digest, data, {key: publicKey, dsaEncoding: 'ieee-p1363'}, fixed));
    assert.deepEqual(value(Crypto.convertEcdsaSignature(curve, fixed, 'p1363', 'der')), new Uint8Array(peerDer));

    const peerFixed = sign(digest, data, {key: privateKey, dsaEncoding: 'ieee-p1363'});
    const der = value(Crypto.convertEcdsaSignature(curve, peerFixed, 'p1363', 'der'));
    assert.ok(verify(digest, data, {key: publicKey, dsaEncoding: 'der'}, der));
    assert.deepEqual(value(Crypto.convertEcdsaSignature(curve, der, 'der', 'p1363')), new Uint8Array(peerFixed));
  });
}
