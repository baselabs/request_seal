import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync} from 'node:fs';
import {ELIXIR_ERROR_PIN} from '../src/errors/parity.ts';
import {CORPUS_PIN} from '../src/constants.ts';
import {readToolchain} from './support/toolchain.ts';

test('the reciprocal peer, corpus and public errors pin the same published release', () => {
  assert.ok(existsSync('interop/elixir/mix.exs'), 'published reciprocal peer workspace exists');
  const project = readFileSync('interop/elixir/mix.exs', 'utf8');
  const fixture = JSON.parse(readFileSync('test/fixtures/elixir-reasons-511fed1.json', 'utf8')) as Record<string, unknown>;
  assert.equal(ELIXIR_ERROR_PIN, '511fed142044ccea28bdcbb317c091cb2c8a515d');
  assert.equal(ELIXIR_ERROR_PIN, CORPUS_PIN.commit);
  assert.ok(JSON.stringify(fixture).includes(ELIXIR_ERROR_PIN));
  assert.match(project, /\{:request_seal, "== 1\.0\.0"\}/);
  assert.equal(CORPUS_PIN.tag, 'v1.0.0', 'the corpus and reciprocal peer use the v1.0.0 release');
  assert.match(readFileSync('docs/reference/reciprocity.md', 'utf8'), /request_seal == 1\.0\.0/);
});

test('the reciprocal job requires the published peer before candidate qualification', () => {
  const ci = readFileSync('../../.github/workflows/ci.yml', 'utf8');
  assert.match(ci, /^  ts-reciprocal:\n/m, 'CI exposes the reciprocal check');
  const job = ci.slice(ci.indexOf('  ts-reciprocal:'), ci.indexOf('  qualified:'));
  assert.match(job, /mix deps.get --check-locked/);
  assert.match(job, /npm run exchange/);
  assert.match(job, /elixir-version: \$\{\{ needs\.gate\.outputs\.elixir \}\}\n\s+otp-version: \$\{\{ needs\.gate\.outputs\.otp \}\}\n\s+version-type: strict/);
  assert.match(ci, /needs: \[.*ts-reciprocal\]/);
  assert.match(readFileSync('../../.github/workflows/publish.yml', 'utf8'), /npm stage publish/);
});

test('published peers have exact release pins and every CI setup uses the same toolchain', () => {
  const versions = readToolchain();
  for (const folder of ['interop/elixir', 'interop/replay']) {
    const project = readFileSync(folder + '/mix.exs', 'utf8');
    assert.match(project, /elixir: "~> 1\.20\.0"/);
    assert.match(project, /\{:request_seal, "== 1\.0\.0"\}/);
    const pin = readFileSync(folder + '/mix.lock', 'utf8').split('\n').find(line => line.startsWith('  "request_seal":'));
    assert.ok(pin);
    assert.match(pin, /:request_seal, "1.0.0", "7fc147859ad0d070a4da5b17ff3599476dd8bda80ca1b5120ee7ea1363ec73c9"/);
    assert.match(pin, /"hexpm", "b2c9746349be720d7052d209b697a62829e1c2dd89467562633a2f60d9c56285"/);
  }
  const newerProject = readFileSync('interop/replay-v2/mix.exs', 'utf8');
  assert.match(newerProject, /elixir: "~> 1\.20\.0"/);
  assert.match(newerProject, /\{:request_seal, "== 2\.0\.0"\}/);
  const newerLock = readFileSync('interop/replay-v2/mix.lock', 'utf8');
  assert.match(newerLock, /:request_seal, "2.0.0", "fa2b368deb5e30fcd45d678ca5980c9da9f38dbfa445ffce0abd2d3b10f5942e"/);
  assert.match(newerLock, /"hexpm", "df2cb240e5fbd05810c8e01b650b1d51851b87dd64ffad7a204662ee49de7012"/);
  const ci = readFileSync('../../.github/workflows/ci.yml', 'utf8');
  const sdkJobs = ci.slice(ci.indexOf('  ts-node:'), ci.indexOf('  qualified:'));
  const setups = [...sdkJobs.matchAll(/uses: erlef\/setup-beam@[^\n]+\n\s+with:\n\s+elixir-version: \$\{\{ needs\.gate\.outputs\.elixir \}\}\n\s+otp-version: \$\{\{ needs\.gate\.outputs\.otp \}\}\n\s+version-type: strict/g)];
  assert.equal(setups.length, 3);
  assert.match(versions.get('elixir')!, /^1\.20\.\d+-otp-29$/);
  assert.match(versions.get('otp')!, /^29\.\d+\.\d+$/);
  assert.equal((ci.match(/scripts\/toolchain\.sh --installed "elixir=\$EXPECTED_ELIXIR" "erlang=\$EXPECTED_OTP"/g) ?? []).length, 3);
  assert.doesNotMatch(ci, /version-file:|awk[^\n]*\.tool-versions/);
});
