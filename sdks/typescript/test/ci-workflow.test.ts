import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, mkdtempSync, writeFileSync, mkdirSync, rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
const read = (p: string) => readFileSync(p, 'utf8');
test('parity table regeneration preserves helpers after the entries terminator', () => {
  const root = mkdtempSync(join(tmpdir(), 'request-seal-parity-splice-'));
  try {
    mkdirSync(join(root, 'src/errors'), {recursive: true});
    const source = read('src/errors/parity.ts').replace('] as const;', '] as const;\nconst plantedHelper = 42;');
    writeFileSync(join(root, 'src/errors/parity.ts'), source);
    const prefix = Object.hasOwn(process.versions, 'deno') ? ['run', '--allow-read', '--allow-write'] : Object.hasOwn(process.versions, 'bun') ? ['run'] : ['--experimental-strip-types', '--no-warnings'];
    const child = spawnSync(process.execPath, [...prefix, resolve('scripts/render-parity.ts'), '--update-table', resolve('test/fixtures/elixir-reasons-511fed1.json')], {cwd: root, encoding: 'utf8'});
    assert.equal(child.status, 0, child.stdout + child.stderr);
    assert.ok(read(join(root, 'src/errors/parity.ts')).includes('const plantedHelper = 42;'));
    const first = read(join(root, 'src/errors/parity.ts'));
    const again = spawnSync(process.execPath, [...prefix, resolve('scripts/render-parity.ts'), '--update-table', resolve('test/fixtures/elixir-reasons-511fed1.json')], {cwd: root, encoding: 'utf8'});
    assert.equal(again.status, 0, again.stdout + again.stderr);
    assert.equal(read(join(root, 'src/errors/parity.ts')), first, 'second regeneration must preserve identical bytes');
  } finally {rmSync(root, {recursive: true, force: true});}
});
test('retryability extraction reads its own complete struct, excluding adjacent structs', async () => {
  const {extractCallSites} = await import('../scripts/extract-elixir-reasons.ts');
  const sources = {'lib/request_seal/discovery/transport.ex': `defmodule RequestSeal.Discovery.Transport do
  alias RequestSeal.Discovery.Error
  def check(status) do
    first = %Error{reason: :connect_failed, retryable: false}
    second = %Error{reason: :unexpected_status,
      retryable: status in 500..599}
    {first, second}
  end
end`};
  const sites = extractCallSites(sources).sites.get('discovery')!;
  const first = sites.find(s => s.rule_id === 'discovery/connect_failed')!;
  const second = sites.find(s => s.rule_id === 'discovery/unexpected_status')!;
  assert.doesNotMatch(first.expression, /500\.\.599/);
  assert.match(second.expression, /500\.\.599/);
});

test('retryable prose separates each section with the reference document separator', async () => {
  const {renderParity} = await import('../scripts/render-parity.ts');
  assert.match(renderParity(), /\(status-derived\) · jose:/);
});
test('documented commands and red proofs use bash with pipefail', () => {
  // Documented commands run the same way: dash, the Playwright image's /bin/sh, has no pipefail.
  const tracked = spawnSync('git', ['ls-files', '-z', '--', '*.md'], {encoding: 'utf8'});
  assert.equal(tracked.status, 0, tracked.stderr);
  const documents = tracked.stdout.split('\0').filter(Boolean);
  assert.ok(documents.includes('docs/reference/runtime-matrix.md'));
  for (const document of documents)
    assert.doesNotMatch(read(document), /(^|[\s;&|'"])sh (-[a-z]+ )*(scripts\/|-[a-z]*c\b)/m, document);
  assert.match(read('docs/reference/runtime-matrix.md'), /bash -euo pipefail -c '[^']*\n\s+bash scripts\/red-proof\.sh npm run test:red --prefix interop\/browser\n/);
  const ci = read('../../.github/workflows/ci.yml');
  assert.equal((ci.match(/bash scripts\/red-proof\.sh /g) ?? []).length, 4);
  const script = read('scripts/red-proof.sh');
  assert.match(script, /^#!\/usr\/bin\/env bash\n(?:#[^\n]*\n)*set -euo pipefail\n/);
  // The red-proof test spawns the script with bash; Deno refuses any program its lane does not allow.
  assert.match(ci, /^\s+deno test [^\n]*--allow-run=(?:[^\s,]+,)*bash[,\s]/m);
});
