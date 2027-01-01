import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { ELIXIR_ERROR_PIN } from '../src/errors/parity.ts';
import { extract } from '../scripts/extract-elixir-reasons.ts';
// Tooling test: requires the authorized pinned reference and Elixir/OTP parser.
test('extractor derives known call-site reasons from the real pinned reference without overwriting the fixture', async () => {
  const repo = process.env.REQUEST_SEAL_REPO;
  assert.ok(repo, 'REQUEST_SEAL_REPO is required for the real extraction check');
  const root = await mkdtemp(join(tmpdir(), 'request-seal-extraction-'));
  const fixtureUrl = new URL('./fixtures/elixir-reasons-77ba2b1.json', import.meta.url);
  const before = await readFile(fixtureUrl, 'utf8');
  try {
    const output = join(root, 'reasons.json');
    const audit = extract(repo, ELIXIR_ERROR_PIN, output);
    const actual = JSON.parse(await readFile(output, 'utf8'));
    for (const [kind, rule] of [
      ['jose', 'jose/key.algorithm_mismatch'], ['structured_fields', 'structured_fields/revision_type'],
      ['digest', 'digest/invalid_state'], ['core', 'core/crypto.invalid_signature'],
    ] as const) {
      assert.ok(actual.entries.some((entry: {rule_id: string}) => entry.rule_id === rule), rule);
      assert.ok(audit.sites.get(kind)?.some(site => site.rule_id === rule && site.path.startsWith('lib/request_seal/')), rule);
    }
    const rules = new Set(actual.entries.map((entry: {rule_id: string}) => entry.rule_id));
    assert.ok(rules.has('jose/crypto.deadline_exceeded'));
    assert.ok(rules.has('jose/input.deadline_exceeded'));
    for (const layer of ['key', 'nesting', 'internal']) assert.equal(rules.has(`jose/${layer}.deadline_exceeded`), false);
    const deadline = audit.sites.get('jose')?.find(site =>
      site.rule_id === 'jose/input.deadline_exceeded' && site.path.endsWith('/jwe/coordinator.ex'));
    assert.ok(deadline);
    assert.match(deadline.expression, /:deadline_exceeded, :input/);
    assert.deepEqual(actual, JSON.parse(before));
    assert.equal(await readFile(fixtureUrl, 'utf8'), before);
  } finally {await rm(root, {recursive: true, force: true});}
});
