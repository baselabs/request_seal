import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import type {Result} from '../../sdks/typescript/src/index.ts';

// Count actual native operations. The SDK captures the instrumented functions at import.
const subtle = crypto.subtle, decrypt = subtle.decrypt, unwrapKey = subtle.unwrapKey;
let decryptions = 0, unwraps = 0;
Object.defineProperty(subtle, 'decrypt', {configurable: true, value: (...args: Parameters<typeof decrypt>) => {
  decryptions++;
  return Reflect.apply(decrypt, subtle, args);
}});
Object.defineProperty(subtle, 'unwrapKey', {configurable: true, value: (...args: Parameters<typeof unwrapKey>) => {
  unwraps++;
  return Reflect.apply(unwrapKey, subtle, args);
}});
const {Custody, JWE, ok} = await import('../../sdks/typescript/src/index.ts');
Reflect.deleteProperty(subtle, 'decrypt');
Reflect.deleteProperty(subtle, 'unwrapKey');

function value<T>(result: Result<T>): T {
  assert.ok(result.ok);
  return result.value;
}

type Envelope = {aad?: string; recipients?: {encrypted_key: string}[]};
type Row = {serialization: 'flattened' | 'general'; wire: Envelope; damagedIndex?: number};
const [, , input, peer, output] = process.argv;
assert.ok(input && peer && output);
const fixture = JSON.parse(readFileSync(input, 'utf8')) as {
  payload: string; aad: string; recipients: {key: {kty: string}; algorithm: string}[];
};
const payload = new Uint8Array(Buffer.from(fixture.payload, 'base64url'));
const aad = new Uint8Array(Buffer.from(fixture.aad, 'base64url'));
const keys = await Promise.all(fixture.recipients.map(async ({algorithm, key}) => ({
  algorithm, handle: value(await Custody.local({jwe: algorithm}, key)), symmetric: key.kty === 'oct',
})));

try {
  const rows = JSON.parse(readFileSync(peer, 'utf8')) as Row[];
  assert.equal(rows.length, 4);
  for (const row of rows) {
    const {serialization, wire} = row;
    const selected = serialization === 'flattened' ? keys.slice(0, 1) : keys;
    for (const [i, {algorithm, handle}] of selected.entries()) {
      const policy = { algorithms: [algorithm], encryption: ['A128GCM'], timeout: 5000, max_plaintext: 1024,
        resolve_timeout: 1000, unwrap_timeout: 1000, protected: {expected: {}, permitted: []},
        key_resolver: () => ok({algorithm, key: handle}) };
      const opts = {serialization, aad: wire.aad ? {exact: aad} : 'absent',
        ...(serialization === 'general' ? {recipient: i, recipientAlgorithm: algorithm, keyManagement: 'pinnedUnprotected'} : {})};
      const count = decryptions;
      const attempt = await JWE.decryptJson(JSON.stringify(wire), policy, opts);
      assert.equal(decryptions - count, 1);
      if (i === row.damagedIndex) {
        assert.ok(!attempt.ok);
        assert.equal(attempt.error.reason, 'decryption_failed');
      } else {
        const opened = value(attempt);
        assert.equal(opened.algorithm, algorithm);
        assert.deepEqual(opened.plaintext, payload);
        assert.deepEqual(opened.aad, wire.aad ? aad : null);
      }
    }
  }

  const received = rows.find(row => row.serialization === 'flattened' && row.wire.aad !== undefined);
  assert.ok(received);
  const wireWithAad = JSON.stringify(received.wire), algorithm = keys[0]!.algorithm;
  const localPolicy = {algorithms: [algorithm], encryption: ['A128GCM'], timeout: 1000, max_plaintext: 1024,
    resolve_timeout: 100, unwrap_timeout: 100, protected: {expected: {}, permitted: []}};
  for (const wrongKey of [true, false]) {
    let resolutions = 0;
    const beforeDecrypt = decryptions, beforeUnwrap = unwraps;
    const refused = await JWE.decryptJson(wireWithAad, {...localPolicy, key_resolver: async () => {
      resolutions++;
      if (!wrongKey) await new Promise(() => {});
      return ok({algorithm, key: keys.at(-1)!.handle});
    }}, {serialization: 'flattened', aad: 'present'});
    assert.ok(!refused.ok);
    assert.equal(refused.error.reason, 'decryption_failed');
    assert.equal(resolutions, 1);
    assert.equal(decryptions - beforeDecrypt, 1);
    assert.equal(unwraps - beforeUnwrap, wrongKey ? 1 : 0);
  }

  const outputRows: Row[] = [];
  const first = keys[0]!;
  for (const extra of [{}, {aad}]) {
    const wire = value(await JWE.encryptJson([['alg', first.algorithm], ['enc', 'A128GCM']], payload,
      [{key: first.handle}], {serialization: 'flattened', ...extra}));
    outputRows.push({serialization: 'flattened', wire: JSON.parse(wire) as Envelope});
  }
  const descriptors = await Promise.all(keys.map(async ({algorithm, handle, symmetric}) => ({
    key: symmetric ? handle : value(await handle.publicKey()), header: [['alg', algorithm], ['kid', 'recipient']],
  })));
  const wire = JSON.parse(value(await JWE.encryptJson([['enc', 'A128GCM']], payload, descriptors,
    {serialization: 'general', keyManagement: 'pinnedUnprotected', aad}))) as Envelope;
  const damaged = structuredClone(wire), damagedIndex = keys.length - 1;
  const slot = damaged.recipients?.[damagedIndex];
  assert.ok(slot);
  const ciphertext = Buffer.from(slot.encrypted_key, 'base64url');
  ciphertext[0] = ciphertext[0]! ^ 1;
  slot.encrypted_key = ciphertext.toString('base64url');
  outputRows.push({serialization: 'general', wire}, {serialization: 'general', wire: damaged, damagedIndex});
  writeFileSync(output, JSON.stringify(outputRows));
} finally {
  await Promise.all(keys.map(({handle}) => handle.release()));
}
