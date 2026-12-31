import assert from 'node:assert/strict';
import test from 'node:test';
import { Fingerprint, type Result } from '../src/index.ts';
import { createNodeFingerprintHasher, createNodeHasher } from '../src/node_hasher.ts';
import { nodeAdapterTest } from './support/node-adapter-test.ts';

const testNode = nodeAdapterTest(import.meta.url);

const bytes = (wire: string) => new TextEncoder().encode(wire);
const hex = (digest: Uint8Array) => Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
function value<T>(result: Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
function invalid(result: Result<unknown>): void {
  assert.ok(!result.ok);
  assert.deepEqual(result.error, {kind: 'fingerprint', reason: 'invalid_input'});
}

test('one-shot fingerprints honor exact framing and refuse inputs outside their bounds', async () => {
  // SHA-256 of ASCII domain followed by the independently framed 32-bit lengths and payloads.
  assert.equal(hex(value(await Fingerprint.digest('example v1', [bytes('ab'), bytes('c')]))), '599da06fd5ee1c9d35d4b2d0acd3bca74025c0b8f6b2b6e7f60559a622e995f9');
  assert.equal(hex(value(await Fingerprint.digest('example v1', [new Uint8Array(0)]))), '91fbb6aa9e123938d4ef5687e3e8034df94e6b7282400e42d2702cf299de30bb');
  for (const domain of ['', 'a'.repeat(65), 'non-ASCII é', '\n', false]) invalid(await Fingerprint.digest(domain, [bytes('x')]));
  for (const fields of [[], [new Uint8Array(1_048_577)], Array(257).fill(new Uint8Array(0)), ['x'], Array(1)]) {
    invalid(await Fingerprint.digest('example v1', fields));
  }
  assert.equal(value(await Fingerprint.digest('x'.repeat(64), [new Uint8Array(1_048_576), ...Array.from({length: 255}, () => new Uint8Array(0))])).length, 32);
});

testNode('incremental fingerprints can branch and finish repeatedly without consuming prior states', () => {
  const hasher = value(createNodeFingerprintHasher());
  const initial = value(Fingerprint.init('example v1', {hasher, maxBytes: 3, maxFields: 2}));
  invalid(Fingerprint.finish(initial));
  const first = value(Fingerprint.update(initial, bytes('ab')));
  const left = value(Fingerprint.update(first, [1, [bytes('c')]]));
  const right = value(Fingerprint.update(first, bytes('d')));
  assert.equal(hex(value(Fingerprint.finish(first))), '52b0e057ed5152c0bd84cd37eb512fd6ecf2017066924f721988cec80842a6dd');
  for (let repetition = 0; repetition < 2; repetition++) {
    assert.equal(hex(value(Fingerprint.finish(left))), '599da06fd5ee1c9d35d4b2d0acd3bca74025c0b8f6b2b6e7f60559a622e995f9');
    assert.equal(hex(value(Fingerprint.finish(right))), '52dde8ddb6dcae31d99162ed68d27615c9416cbb96d3f6941aef1c55572e150d');
  }
  invalid(Fingerprint.update(left, bytes('')));
  invalid(Fingerprint.update(first, [2, [bytes('cd')]]));
  for (const chunk of [[0, [bytes('')]], [1, []], [1, [bytes('ab')]], [1, ['c']], [1, {}]]) invalid(Fingerprint.update(first, chunk));
  assert.equal(hex(value(Fingerprint.finish(value(Fingerprint.update(first, bytes('c')))))), '599da06fd5ee1c9d35d4b2d0acd3bca74025c0b8f6b2b6e7f60559a622e995f9');
  assert.equal(hex(value(Fingerprint.finish(value(Fingerprint.update(initial, [0, []]))))), '91fbb6aa9e123938d4ef5687e3e8034df94e6b7282400e42d2702cf299de30bb');
});

testNode('eight-byte streams use the separate framing domain and enforce bounds before reading chunks', () => {
  const hasher = value(createNodeFingerprintHasher());
  const initial = value(Fingerprint.init('projection v1', {length: 8, hasher}));
  const path = value(Fingerprint.update(initial, bytes('path')));
  const data = value(Fingerprint.update(path, [4, [bytes('da'), bytes('ta')]]));
  // RequestSeal.Fingerprint.init/2 example, independently framed with uint64 lengths.
  assert.equal(hex(value(Fingerprint.finish(data))), 'c61b6d5e4b6df2db99d8b015bec66f40800aa358ee467d953c48dad7509df497');
  let read = false;
  const chunks = {*[Symbol.iterator]() {read = true; yield new Uint8Array(1);}};
  invalid(Fingerprint.update(value(Fingerprint.init('x', {hasher})), [0x1000000, chunks]));
  assert.equal(read, false);
  for (const options of [{length: 2}, {maxBytes: -1}, {maxBytes: 1_099_511_627_777}, {maxFields: 0}, {maxFields: 1_048_577}]) {
    invalid(Fingerprint.init('x', {...options, hasher}));
  }
  assert.ok(Fingerprint.init('x', {hasher, length: 8, maxBytes: 1_099_511_627_776, maxFields: 1_048_576}).ok);
});

testNode('incremental options take a single own snapshot and require a clone-capable hasher', async () => {
  const hasher = value(createNodeFingerprintHasher());
  invalid(Fingerprint.init('x'));
  invalid(Fingerprint.init('x', {hasher: value(createNodeHasher())}));
  invalid(Fingerprint.init('x', Object.create({hasher})));
  invalid(Fingerprint.init('x', {hasher, extra: true}));
  invalid(Fingerprint.init('x', {get hasher() {throw new Error('caller bytes');}}));
  let reads = 0;
  const initial = value(Fingerprint.init('x', {hasher, get length() {return ++reads === 1 ? 8 : 2;}}));
  assert.equal(reads, 1);
  assert.equal(initial.length, 8);
  assert.ok((await Fingerprint.digest('x', [bytes('x')])).ok);
});
