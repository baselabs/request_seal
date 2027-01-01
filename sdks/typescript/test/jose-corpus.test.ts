import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {extraJoseBatch} from '../tools/conformance/jose-v2.ts';

test('a malformed agreement expectation cannot match an acceptable vector', async () => {
  const manifest = JSON.parse(await readFile('conformance/cases/key_management/wycheproof-x25519.json', 'utf8'));
  const upstream = JSON.parse(await readFile('conformance/' + manifest.batch.file, 'utf8'));
  const original = upstream.testGroups.flatMap((group: {tests: unknown[]}) => group.tests).find(
    (item: {result: string; tcId: number}) => item.result === 'acceptable' && !manifest.overrides[String(item.tcId)],
  );
  assert.ok(original);
  const item = {id: String(original.tcId), value: {...original, shared: 'not hex'}, position: 0, notApplicable: false};
  assert.deepEqual(await extraJoseBatch(item, manifest), {ok: false, expected: 'acceptable', actual: 'unexpected_item_shape'});
});
