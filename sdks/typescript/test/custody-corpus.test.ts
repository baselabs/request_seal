import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Custody} from '../src/index.ts';
import {ELIXIR_ONLY_CASES} from '../tools/conformance/runtime-limits.ts';

test('a TypeScript custody handle cannot represent the Elixir-only family edit', async () => {
  const id = 'custody/purpose-family-mismatch';
  const {inputs} = JSON.parse(await readFile(`conformance/cases/${id}.json`, 'utf8'));
  const material = await readFile('conformance/' + inputs.key_file, 'utf8');
  const made = await Custody.local('ed25519', material, {issuedFor: inputs.issued_for});
  assert.ok(made.ok);
  const handle = made.value;
  try {
    assert.ok(Object.hasOwn(ELIXIR_ONLY_CASES, id));
    assert.equal(Reflect.set(handle, 'operationFamily', inputs.operation_family), false);
    assert.equal(handle.operationFamily, 'http');
    assert.notEqual(handle.operationFamily, inputs.operation_family);
  } finally {
    await handle.release();
  }
});
