import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync} from 'node:fs';
import {ELIXIR_ERROR_PIN} from '../src/errors/parity.ts';
import {CORPUS_PIN} from '../src/constants.ts';
import {readToolchain} from './support/toolchain.ts';

test('the corpus and public errors identify the Elixir 2.0.0 reference', () => {
  const fixture = JSON.parse(readFileSync('test/fixtures/elixir-reasons-77ba2b1.json', 'utf8')) as Record<string, unknown>;
  assert.equal(ELIXIR_ERROR_PIN, '77ba2b1f9affd7d58eeb95856279fc0396afc2c3');
  assert.equal(ELIXIR_ERROR_PIN, CORPUS_PIN.commit);
  assert.ok(JSON.stringify(fixture).includes(ELIXIR_ERROR_PIN));
  assert.equal(CORPUS_PIN.tag, 'baselabs_request_seal-v2.0.0');
  assert.match(readFileSync('docs/reference/reciprocity.md', 'utf8'), /request_seal == 2\.0\.1/);
});

test('the reciprocal job requires the published peer before candidate qualification', () => {
  const ci = readFileSync('../../.github/workflows/ci.yml', 'utf8');
  assert.match(ci, /^  ts-reciprocal:\n/m, 'CI exposes the reciprocal check');
  const job = ci.slice(ci.indexOf('  ts-reciprocal:'), ci.indexOf('  qualified:'));
  for (const workspace of ['elixir', 'replay-v2'])
    assert.ok(job.includes(`working-directory: sdks/typescript/interop/${workspace}\n`));
  assert.doesNotMatch(job, /working-directory: sdks\/typescript\/interop\/replay\n/);
  assert.equal((job.match(/mix deps\.get --check-locked/g) ?? []).length, 2);
  assert.match(job, /npm run exchange/);
  assert.match(job, /elixir-version: \$\{\{ needs\.gate\.outputs\.elixir \}\}\n\s+otp-version: \$\{\{ needs\.gate\.outputs\.otp \}\}\n\s+version-type: strict/);
  assert.match(ci, /needs: \[.*ts-reciprocal\]/);
  assert.match(readFileSync('../../.github/workflows/publish.yml', 'utf8'), /npm stage publish/);
});

test('published peers have exact release pins and every CI setup uses the same toolchain', () => {
  const versions = readToolchain();
  for (const path of ['claim.exs', 'mix.exs', 'mix.lock'])
    assert.equal(existsSync('interop/replay/' + path), false, 'the legacy workspace has been retired');
  const locks: string[] = [];
  for (const folder of ['interop/elixir', 'interop/replay-v2']) {
    const project = readFileSync(folder + '/mix.exs', 'utf8');
    assert.match(project, /elixir: "~> 1\.20\.0"/);
    assert.match(project, /\{:request_seal, "== 2\.0\.1"\}/);
    const lock = readFileSync(folder + '/mix.lock', 'utf8');
    locks.push(lock);
    const pin = lock.split('\n').find(line => line.startsWith('  "request_seal":'));
    assert.ok(pin);
    assert.match(pin, /:request_seal, "2\.0\.1", "[a-f0-9]{64}"/);
    assert.match(pin, /"hexpm", "[a-f0-9]{64}"/);
  }
  assert.equal(locks[0], locks[1], 'both peers use the same locked release and transitive dependencies');
  const ci = readFileSync('../../.github/workflows/ci.yml', 'utf8');
  const sdkJobs = ci.slice(ci.indexOf('  ts-node:'), ci.indexOf('  qualified:'));
  const setups = [...sdkJobs.matchAll(/uses: erlef\/setup-beam@[^\n]+\n\s+with:\n\s+elixir-version: \$\{\{ needs\.gate\.outputs\.elixir \}\}\n\s+otp-version: \$\{\{ needs\.gate\.outputs\.otp \}\}\n\s+version-type: strict/g)];
  assert.equal(setups.length, 3);
  assert.match(versions.get('elixir')!, /^1\.20\.\d+-otp-29$/);
  assert.match(versions.get('otp')!, /^29\.\d+\.\d+$/);
  assert.equal((ci.match(/scripts\/toolchain\.sh --installed "elixir=\$EXPECTED_ELIXIR" "erlang=\$EXPECTED_OTP"/g) ?? []).length, 3);
  assert.doesNotMatch(ci, /version-file:|awk[^\n]*\.tool-versions/);
});
