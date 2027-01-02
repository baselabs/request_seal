import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {Custody, JWS, ok, type Result} from '../../sdks/typescript/src/index.ts';

function value<T>(result: Result<T>): T {
  assert.ok(result.ok);
  return result.value;
}

const [, , input, peer, output] = process.argv;
assert.ok(input && peer && output);
type Row = {serialization: 'flattened' | 'general'; detached: boolean; wire: object};
const fixture = JSON.parse(readFileSync(input, 'utf8')) as {
  payload: string; signers: {key: unknown; algorithm: string}[];
};
const payload = new Uint8Array(Buffer.from(fixture.payload, 'base64url'));
const keys = await Promise.all(fixture.signers.map(async ({algorithm, key}) => ({
  algorithm, handle: value(await Custody.local({jws: algorithm}, key)),
})));
try {
  const slots = await Promise.all(keys.map(async ({algorithm, handle}) => {
    const key = value(await handle.publicKey());
    return {algorithms: [algorithm], protected: {expected: {}, permitted: [], embedded_key: 'refuse'},
      key_resolver: () => ok({algorithm, key})};
  }));
  const rows = JSON.parse(readFileSync(peer, 'utf8')) as Row[];
  assert.equal(rows.length, 8);
  for (const {serialization, detached, wire} of rows) {
    const policy = serialization === 'flattened' ? {...slots[0], timeout: 5000} : {timeout: 5000, signatures: slots};
    const result = value(await JWS.verifyJson(JSON.stringify(wire), policy, {
      serialization, ...(detached ? {detachedPayload: payload} : {}),
    }));
    assert.deepEqual(result.payload, payload);
    const expected = serialization === 'flattened' ? keys.slice(0, 1) : keys;
    assert.deepEqual(result.signatures.map(x => x.algorithm), expected.map(x => x.algorithm));
  }
  const produced: Row[] = [];
  for (const serialization of ['flattened', 'general'] as const) for (const detached of [false, true]) {
    const selected = serialization === 'flattened' ? keys.slice(0, 1) : keys;
    const descriptors = selected.map(({handle, algorithm}, i) => ({
      key: handle, protected: {pairs: [['alg', algorithm]]}, header: [['kid', `request-${i + 1}`]],
    }));
    const wire = value(await JWS.signJson(payload, descriptors, {serialization, detached}));
    produced.push({serialization, detached, wire: JSON.parse(wire) as object});
  }
  writeFileSync(output, JSON.stringify(produced));
} finally {
  await Promise.all(keys.map(({handle}) => handle.release()));
}
