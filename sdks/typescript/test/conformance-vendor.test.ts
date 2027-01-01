import test from 'node:test';
import {coreError} from '../src/errors/types.ts';
import {err} from '../src/result.ts';
import assert from 'node:assert/strict';
import {cp, mkdtemp, readFile, writeFile, rm, symlink} from 'node:fs/promises';
import {join, resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {spawnWithEnvSync} from './support/child-env.ts';
import {keepCases} from './support/corpus-subset.ts';
import {createHash} from 'node:crypto';
import {runCorpus, canonicalJson, surfaceRegistry, matches, type CorpusCase, type CorpusReport} from '../tools/conformance/loader.ts';
import {ELIXIR_ONLY_CASES, nodeHttpLimits} from '../tools/conformance/runtime-limits.ts';
import {corpusRelease} from '../tools/conformance/release.ts';
const prefix = Object.hasOwn(process.versions, 'deno') ? ['run', '--allow-read'] : Object.hasOwn(process.versions, 'bun') ? ['run'] : ['--experimental-strip-types', '--no-warnings'];
async function copy(action: (root: string) => Promise<void>, kept?: readonly string[]) {
  const root = await mkdtemp(join(tmpdir(), 'request-seal-vendor-test-'));
  try {await cp(resolve('conformance'), root, {recursive: true}); if (kept) await keepCases(root, kept); await action(root);}
  finally {await rm(root, {recursive: true, force: true});}
}
async function rewrite(root: string, path: string, change: (v: any) => void) {
  const v = JSON.parse(await readFile(join(root, path), 'utf8')); change(v);
  const bytes = canonicalJson(v); await writeFile(join(root, path), bytes);
  if (path !== 'index.json') await rewrite(root, 'index.json', i => {i.files.find((f: any) => f.path === path).sha256 = createHash('sha256').update(bytes).digest('hex');});
}
test('vendored release inventory executes every supported item', {timeout: 90_000}, async () => {
  const report = await runCorpus('conformance');
  assert.equal(report.ok, true, canonicalJson(report));
  assert.equal(report.listed, report.executed + report.not_applicable + report.runtime_limited + report.elixir_only);
  assert.equal(report.cases, 531);
  assert.equal(report.listed, 5760);
  assert.equal(report.executed + report.runtime_limited + report.elixir_only, 5643);
  assert.equal(report.not_applicable, 117);
  assert.equal(report.elixir_only, 3);
  const nodeOnly = process.versions.deno || process.versions.bun ? 16 : 0;
  const bunItems = process.versions.bun === '1.3.14' && process.platform === 'darwin' && process.arch === 'arm64' ? 2 : 0;
  assert.equal(report.runtime_limited, nodeOnly + bunItems);
  assert.deepEqual(Object.keys(report).sort(),
    ['cases', 'elixir_only', 'executed', 'failures', 'known_positive_executed', 'listed', 'not_applicable', 'ok', 'runtime_limited']);
});
test('the published case exceptions are exact', async () => {
  assert.deepEqual(Object.keys(ELIXIR_ONLY_CASES).sort(), [
    'custody/purpose-family-mismatch', 'discovery/lookup-legacy-fetch-start', 'plug/uninspected-body',
  ]);
  const index = JSON.parse(await readFile('conformance/index.json', 'utf8'));
  const policy: unknown = JSON.parse(await readFile('tools/conformance/runtime-limits.json', 'utf8'));
  const plug = index.cases.filter((entry: {surface: string; id: string}) =>
    entry.surface === 'plug.signed_path/v1' && !Object.hasOwn(ELIXIR_ONLY_CASES, entry.id));
  assert.equal(plug.length, 16);
  assert.deepEqual(nodeHttpLimits(policy), plug.map((entry: {id: string}) => entry.id).sort());
});

test('a case source needs a URL and a document, a section or a listed file', {timeout: 90_000}, async () => {
  const id = 'jwe/cross-jose-0', url = 'https://example.test/source';
  for (const [source, reason] of [
    [{url}, 'invalid_manifest'],
    [{document: 'A document', section: '1'}, 'invalid_manifest'],
    [{file: '', url}, 'invalid_manifest'],
    [{file: 'sources/unlisted.json', url}, 'invalid_source_reference'],
  ] as const) await copy(async root => {
    await rewrite(root, `cases/${id}.json`, manifest => {manifest.source = source;});
    assert.deepEqual((await runCorpus(root, {unpinned: true})).failures, [{id, reason}]);
  });
});

test('an Elixir-only case missing from the corpus fails explicitly', {timeout: 90_000}, async () => {
  const id = 'discovery/lookup-legacy-fetch-start', file = `cases/${id}.json`;
  await copy(async root => {
    await rm(join(root, file));
    await rewrite(root, 'index.json', index => {
      index.cases = index.cases.filter((entry: {id: string}) => entry.id !== id);
      index.files = index.files.filter((entry: {path: string}) => entry.path !== file);
    });
    const report = await runCorpus(root, {unpinned: true});
    assert.deepEqual(report.failures, [{id, reason: 'missing_elixir_only_case'}]);
    assert.equal(report.executed, 0);
  });
});

// Remove a real execution adapter only in the owned copy; the live registry stays intact.
async function cliWithoutProfile(): Promise<{status: number | null; report: CorpusReport}> {
  const root = await mkdtemp(resolve('test/.tmp-profile-missing-'));
  try {
    await cp(resolve('src'), join(root, 'src'), {recursive: true});
    await cp(resolve('tools'), join(root, 'tools'), {recursive: true});
    await writeFile(join(root, 'package.json'), '{"type":"module"}');
    const path = join(root, 'tools/conformance/loader.ts');
    const source = await readFile(path, 'utf8');
    const entry = '    ["profile.name", profileSurface, ["core","custody"]],\n';
    assert.ok(source.includes(entry));
    await writeFile(path, source.replace(entry, ''));
    const child = spawnSync(process.execPath, [...prefix, join(root, 'tools/conformance/cli.ts'), '--corpus', resolve('conformance')], {encoding:'utf8',timeout:30_000});
    assert.ok(child.stdout, child.stderr);
    return {status:child.status, report:JSON.parse(child.stdout)};
  } finally {await rm(root, {recursive:true,force:true});}
}
test('the CLI rejects a missing execution surface and accepts complete execution', {timeout:90_000}, async () => {
  const {status,report} = await cliWithoutProfile();
  assert.equal(status, 1, canonicalJson(report));
  assert.equal(report.ok, false);
  assert.equal(report.executed, 0);
  assert.ok(report.failures.some(f => f.id.startsWith('profile/') && f.reason === 'unsupported_surface'));
  const complete = spawnSync(process.execPath, [...prefix, 'tools/conformance/cli.ts', '--corpus', 'conformance'], {encoding:'utf8',timeout:30_000});
  assert.equal(complete.status, 0, complete.stdout + complete.stderr);
  assert.equal(JSON.parse(complete.stdout).ok, true);
});
for (const path of ['index.json', 'sources/httpwg-structured-fields/binary.json']) test(`vendored byte tamper: ${path}`, {timeout: 90_000}, async () => {
  await copy(async root => {
    const bytes = await readFile(join(root, path)); bytes[0] = bytes[0]! ^ 1; await writeFile(join(root, path), bytes);
    const report = await runCorpus(root, {});
    assert.equal(report.ok, false);
    assert.equal(report.failures[0]?.reason, path === 'index.json' ? 'index_pin_mismatch' : 'file_digest_mismatch');
  });
});
for (const [name, path, change, reason] of [
  ['upstream count', 'sources/wycheproof/ed25519_test.json', (source: any) => {source.numberOfTests++;}, 'batch_count_mismatch'],
  ['batch count', 'cases/structured_fields/httpwg-binary.json', (m: any) => {m.batch.count.int = '1';}, 'batch_count_mismatch'],
  ['not applicable', 'cases/jwe/aes_gcm_test.json', (m: any) => {m.batch.not_applicable.int = '0';}, 'not_applicable_count'],
  ['unknown override', 'cases/jwe/aes_gcm_test.json', (m: any) => {m.overrides.absent = {outcome: 'not_applicable', reason: 'Absent item'};}, 'invalid_overrides'],
  ['missing can_fail pin', 'cases/structured_fields/httpwg-binary.json', (m: any) => {delete m.pins[Object.keys(m.pins)[0]!];}, 'invalid_pins'],
  ['positive reference', 'cases/structured_fields/nonzero-pad-bits-one-byte.json', (m: any) => {m.positive = m.id;}, 'invalid_positive_reference'],
] as const) test(`vendored inventory rejects ${name}`, {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, path, change);
    if (name === 'batch count' || name === 'not applicable') await rewrite(root, 'index.json', i => {
      const entry = i.cases.find((c: any) => c.manifest === path); entry[name === 'batch count' ? 'count' : 'not_applicable'] = {int: name === 'batch count' ? '1' : '0'};
    });
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false); assert.ok(report.failures.some(f => f.reason === reason), canonicalJson(report));
  });
});
for (const [name, bytes, allowed] of [
  ['Finder metadata', Buffer.from([0,0,0,1,66,117,100,49]), true],
  ['ordinary .DS_Store file', Buffer.from('{}'), false],
] as const) test(`inventory identifies ${name}`, {timeout: 90_000}, async () => {
  await copy(async root => {
    await writeFile(join(root, 'sources/.DS_Store'), bytes);
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, allowed, canonicalJson(report));
    if (!allowed) assert.equal(report.failures[0]?.reason, 'unlisted_or_missing_file');
  }, ['structured_fields/httpwg-binary']);
});
test('Finder-named symlink cannot bypass inventory', {timeout: 90_000}, async () => {
  await copy(async root => {
    await symlink('httpwg-structured-fields/binary.json', join(root, 'sources/.DS_Store'));
    assert.equal((await runCorpus(root, {})).ok, false);
  });
});
test('an unregistered item format rejects before executing a wire adapter', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'cases/structured_fields/httpwg-binary.json', m => {m.batch.item_format = 'future-httpwg/1';});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false, canonicalJson(report));
    assert.equal(report.executed, 0);
    assert.ok(report.failures.some(f => f.id === 'structured_fields/httpwg-binary' && f.reason === 'unsupported_item_format'));
  });
});
test('changed upstream expectation reports the individual item and both values', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'sources/httpwg-structured-fields/examples.json', cases => {cases[0].canonical = ['wrong'];});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false);
    const disagreement = report.failures.find(f => f.reason === 'outcome_mismatch');
    assert.ok(disagreement); assert.ok(disagreement.id.startsWith('structured_fields/httpwg-examples/0:'));
    assert.equal(disagreement.expected, 'wrong'); assert.notEqual(disagreement.actual, 'wrong');
  }, ['structured_fields/httpwg-examples']);
});
test('a declared known positive must match, not merely return a success', {timeout: 90_000}, async () => {
  const root = await mkdtemp(join(tmpdir(), 'request-seal-known-positive-'));
  try {
    await cp(resolve('test/fixtures/corpus-smoke'), root, {recursive: true});
    await rewrite(root, 'cases/smoke/bytes.json', m => {m.expected.bytes.b64 = 'YWJk';});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false); assert.equal(report.known_positive_executed, false);
    assert.ok(report.failures.some(f => f.reason === 'known_positive_not_executed'));
  } finally {await rm(root, {recursive: true, force: true});}
});
test('Finder-named directories and extra root directories are unlisted', {timeout: 90_000}, async () => {
  const {mkdir} = await import('node:fs/promises');
  for (const path of ['sources/.DS_Store', 'extra']) await copy(async root => {
    await mkdir(join(root, path));
    const report = await runCorpus(root, {});
    assert.equal(report.ok, false); assert.equal(report.failures[0]?.reason, 'unlisted_or_missing_file');
  });
});
test('HTTPWG batches reject overrides instead of changing manifest pins', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'cases/structured_fields/httpwg-binary.json', m => {m.overrides = {'extra padding': {outcome: 'reject', rule_id: 'core/input.invalid_options', clause: 'Deliberately mismatched rule for the rejection check'}};});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false);
    assert.ok(report.failures.some(f => f.reason === 'unsupported_overrides'));
  });
});
test('a rejection cannot become the known positive', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'index.json', i => {i.known_positive = 'verify/replay-retention-exceeded';});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false);
    assert.ok(report.failures.some(f => f.reason === 'invalid_known_positive'));
  });
});
test('registered batch formats cannot execute under a different surface', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'cases/signature_base/rfc9421-bases.json', m => {m.surface = 'message.validate';});
    await rewrite(root, 'index.json', i => {i.cases.find((c: any) => c.id === 'signature_base/rfc9421-bases').surface = 'message.validate';});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false); assert.ok(report.failures.some(f => f.reason === 'invalid_batch_surface'));
  });
});

test('a dropped registered surface rejects before execution', {timeout: 90_000}, async () => {
  const registry = new Map(surfaceRegistry()); registry.delete('signature_base.build');
  const report = await runCorpus('conformance', {registry});
  assert.equal(report.ok, false);
  assert.ok(report.failures.some(f => f.reason === 'unsupported_surface'));
});
for (const id of ['signature_base/rfc9421-bases', 'verify/replay-retention-exceeded']) {
  test(`known positive requires a single positive case: ${id}`, {timeout: 90_000}, async () => {
    await copy(async root => {
      await rewrite(root, 'index.json', i => {i.known_positive = id;});
      const report = await runCorpus(root, {unpinned: true});
      assert.equal(report.ok, false);
      assert.ok(report.failures.some(f => f.reason === 'invalid_known_positive'));
    });
  });
}
test('RFC 9421 batches refuse even empty overrides', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'cases/signature_base/rfc9421-bases.json', m => {m.overrides = {};});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false);
    assert.ok(report.failures.some(f => f.reason === 'unsupported_overrides'));
  });
});
for (const [name, bytes, allowed] of [
  ['Finder metadata', Buffer.from([0,0,0,1,66,117,100,49]), true],
  ['empty metadata', Buffer.alloc(0), true],
  ['ordinary bytes', Buffer.from('{}'), false],
] as const) test(`root inventory identifies ${name}`, {timeout: 90_000}, async () => {
  await copy(async root => {
    await writeFile(join(root, '.DS_Store'), bytes);
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, allowed, canonicalJson(report));
    if (!allowed) assert.equal(report.failures[0]?.reason, 'unlisted_or_missing_file');
  }, ['structured_fields/httpwg-binary']);
});
test('listing ordinary Finder-named bytes does not make them corpus data', {timeout: 90_000}, async () => {
  await copy(async root => {
    const bytes = '{}'; await writeFile(join(root, 'sources/.DS_Store'), bytes);
    await rewrite(root, 'index.json', i => {
      i.files.push({path: 'sources/.DS_Store', sha256: createHash('sha256').update(bytes).digest('hex')});
      i.files.sort((a: any, b: any) => a.path < b.path ? -1 : 1);
    });
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false);
    assert.equal(report.failures[0]?.reason, 'unlisted_or_missing_file');
  });
});
test('missing corpus files keep a specific loader reason', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rm(join(root, 'sources/httpwg-structured-fields/binary.json'));
    assert.equal((await runCorpus(root, {})).failures[0]?.reason, 'missing_file');
  });
});
test('symbolic corpus directories keep a specific loader reason', {timeout: 90_000}, async () => {
  await copy(async root => {
    await symlink('httpwg-structured-fields', join(root, 'sources/link'));
    assert.equal((await runCorpus(root, {})).failures[0]?.reason, 'symbolic_link');
  });
});
for (const value of [NaN, Infinity, -Infinity, new Map(), new Set(), new (class Example {})(), () => {}]) {
  test(`canonical serialization rejects ${typeof value === 'number' ? String(value) : value.constructor.name}`, () => {
    assert.throws(() => canonicalJson(value), /invalid_canonical_value/);
  });
}
test('an unfamiliar source layout requires a registered item format', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'sources/httpwg-structured-fields/binary.json', v => {
      const cases = [...v]; v.length = 0; v.push({vectors: cases});
    });
    await rewrite(root, 'cases/structured_fields/httpwg-binary.json', m => {m.batch.item_format = 'future-httpwg/2';});
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false);
    assert.equal(report.executed, 0);
    assert.ok(report.failures.some(f => f.reason === 'unsupported_item_format'));
  });
});
for (const path of ['cases/jwe/aes_gcm_test.json', 'cases/jwe/rsa_oaep_2048_sha256_mgf1sha256_test.json', 'cases/crypto/ed25519_test.json', 'cases/crypto/ecdsa_secp256r1_sha256_p1363_test.json']) {
  test(`a declared Wycheproof pin replaces a valid verdict: ${path}`, {timeout: 90_000}, async () => {
    await copy(async root => {
      const manifest = JSON.parse(await readFile(join(root, path), 'utf8'));
      const source = JSON.parse(await readFile(join(root, manifest.batch.file), 'utf8'));
      const item = source.testGroups.flatMap((g: any) => g.tests).find((t: any) => t.result === 'valid' && manifest.overrides?.[String(t.tcId)]?.outcome !== 'not_applicable');
      assert.ok(item);
      await rewrite(root, path, m => {
        m.overrides ??= {};
        m.overrides[String(item.tcId)] = {outcome: 'not_applicable', reason: 'RFC 7518 Section 4: explicit applicability pin for this loader test'};
        m.batch.not_applicable.int = String(Number(m.batch.not_applicable.int) + 1);
      });
      await rewrite(root, 'index.json', i => {
        const c = i.cases.find((c: any) => c.manifest === path);
        c.not_applicable.int = String(Number(c.not_applicable.int) + 1);
      });
      const report = await runCorpus(root, {unpinned: true});
      assert.equal(report.ok, true, canonicalJson(report));
      const {count, not_applicable} = manifest.batch, excluded = Number(not_applicable.int) + 1;
      assert.equal(report.not_applicable, excluded);
      // The other items of the batch and the known positive still execute.
      assert.equal(report.executed + report.runtime_limited, Number(count.int) - excluded + 1);
    }, [path.slice('cases/'.length, -'.json'.length)]);
  });
}
test('signature transformations use their own parameters over the parent', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'sources/rfc9421/rfc9421.json', cases => {
      const parent = cases.find((v: any) => v.transformations?.length);
      assert.ok(parent);
      parent.transformations[0].parameters = parent.parameters + ';nonce="changed"';
      parent.transformations[0].same_base = false;
    });
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, true, canonicalJson(report));
  }, ['signature_base/rfc9421-bases']);
});
test('message overrides reject undocumented body members before execution', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'cases/message/ipv6-literal.json', m => {
      m.class = 'rejection'; m.evidence_class = 'reviewed_derivation';
      m.derivation = 'Replace constructed unavailable body with an unvalidated raw value.';
      m.expected = {rule_id: 'message/invalid_body'};
      m.inputs.message_override = {body: 'unavailable'};
    });
    await rewrite(root, 'index.json', i => {i.cases.find((c: any) => c.id === 'message/ipv6-literal').class = 'rejection';});
    const report = await runCorpus(root, {unpinned: true});
    assert.ok(report.failures.some(f => f.reason === 'invalid_manifest'));
  }, ['message/ipv6-literal']);
});
test('Structured Fields rejection cannot pass on an options error', {timeout: 90_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'cases/structured_fields/nonzero-pad-bits-one-byte.json', m => {
      m.inputs.schema = 'not-a-schema'; m.expected = {rule_id: 'core/input.invalid_options'};
    });
    const report = await runCorpus(root, {unpinned: true});
    assert.equal(report.ok, false);
    assert.ok(report.failures.some(f => f.id === 'structured_fields/nonzero-pad-bits-one-byte' && f.reason === 'outcome_mismatch'));
  }, ['structured_fields/nonzero-pad-bits-one-byte']);
});
const liveVendorSkip = (() => {
  if (Object.hasOwn(process.env, 'REQUEST_SEAL_OFFLINE')) return 'REQUEST_SEAL_OFFLINE is set';
  return undefined;
})();
if (liveVendorSkip) console.log(`Live vendoring skipped: ${liveVendorSkip}`);
test('release vendoring compares extracted index bytes with the resolved commit', {timeout: 180_000, skip: liveVendorSkip !== undefined}, async () => {
  const root = await mkdtemp(join(tmpdir(), 'request-seal-live-vendor-'));
  try {
    const {mkdir} = await import('node:fs/promises'); await mkdir(join(root, 'src'));
    await cp('src/constants.ts', join(root, 'src/constants.ts'));
    const oldPin = await readFile(join(root, 'src/constants.ts'), 'utf8');
    await writeFile(join(root, 'src/constants.ts'), oldPin.replace(/indexSha256: '[a-f0-9]{64}'/, "indexSha256: '" + '0'.repeat(64) + "'"));
    const vendorPrefix = Object.hasOwn(process.versions, 'deno')
      ? ['run', '--allow-read', '--allow-write', '--allow-env', '--allow-net', '--allow-run=tar,git'] : prefix;
    const {CORPUS_PIN} = await import('../src/constants.ts');
    const child = spawnSync(process.execPath, [...vendorPrefix, resolve('scripts/vendor-corpus.ts'), CORPUS_PIN.tag, '--update-pin'], {cwd: root, encoding: 'utf8', timeout: 120_000});
    assert.equal(child.status, 0, child.stdout + child.stderr);
    assert.match(child.stdout, /index.json: commit bytes match/);
    const committed = await fetch(`https://raw.githubusercontent.com/baselabs/request_seal/${CORPUS_PIN.commit}/corpus/index.json`, {signal: AbortSignal.timeout(30000)});
    assert.equal(committed.status, 200);
    const bytes = await readFile(join(root, 'conformance/index.json'));
    assert.deepEqual(bytes, Buffer.from(await committed.arrayBuffer()));
    const constants = await readFile(join(root, 'src/constants.ts'), 'utf8');
    assert.ok(constants.includes(CORPUS_PIN.commit));
    assert.ok(constants.includes(createHash('sha256').update(bytes).digest('hex')));
  } finally {await rm(root, {recursive: true, force: true});}
});
function assertLatestRelease(changelog: string, version: string): void {
  const entries = changelog.split(/^## /m).slice(1);
  const unreleased = entries[0] ?? '';
  if (/^Unreleased(?: \d+\.\d+\.\d+)?\n/.test(unreleased)) {
    entries.shift();
    const pending = unreleased.slice(unreleased.indexOf('\n') + 1).trim();
    if (pending) assertReleaseBody(pending);
  }
  const latest = entries[0];
  assert.ok(latest, 'the changelog has a release entry');
  const headingEnd = latest.indexOf('\n');
  assert.ok(headingEnd > 0, 'the release entry has a heading and body');
  assert.ok(latest.slice(0, headingEnd).startsWith(`${version} - `), 'the first release entry matches the package version');
  assertReleaseBody(latest.slice(headingEnd + 1).trim());
}
function assertReleaseBody(body: string): void {
  const sections = body.split(/^### .+\n/m);
  const groups = sections.length === 1 ? sections : sections.slice(1);
  if (sections.length > 1) assert.equal(sections[0], '', 'grouped changes start with a heading');
  for (const group of groups) {
    const items = group.trim();
    assert.match(items, /^- /);
    assert.doesNotMatch(items, /\n\n-/);
  }
}
test('format documentation accepts an optional unreleased section and rejects invalid release entries', () => {
  const release = '## 1.2.3 - 2026-01-01\n\n- Released change.\n';
  for (const prefix of ['', '## Unreleased\n\n- Pending change.\n\n', '## Unreleased 1.3.0\n\n- Pending change.\n\n'])
    assert.doesNotThrow(() => assertLatestRelease('# Changelog\n\n' + prefix + release, '1.2.3'));
  const groups = '### Breaking\n\n- A change.\n\n### Added\n\n- An addition.\n\n### Fixed\n\n- A fix.\n';
  assert.doesNotThrow(() => assertLatestRelease('## Unreleased 1.3.0\n\n' + groups + '\n' + release, '1.2.3'));
  assert.doesNotThrow(() => assertLatestRelease(release.replace('- Released change.\n', groups), '1.2.3'));
  for (const changelog of ['# Changelog\n', '## Unreleased\n\n- Pending change.\n',
    release.replace('1.2.3', '1.2.2'), release.replace('- Released change.', 'Unlisted change.'),
    release + '\n- Second change.\n', '## Unknown\n\n- Change.\n\n' + release,
    '## Unreleased\n\n## Unreleased\n\n' + release,
    release.replace('- Released change.\n', groups.replace('- An addition.\n', ''))])
    assert.throws(() => assertLatestRelease(changelog, '1.2.3'));
});
test('release tags identify the version stored in the corpus index', () => {
  assert.equal(corpusRelease('baselabs_request_seal-v2.0.0'), 'v2.0.0');
  assert.equal(corpusRelease('v1.0.0'), 'v1.0.0');
  assert.equal(corpusRelease('request_seal-v2.0.0'), undefined);
});
test('format documentation states the release and override contract', {timeout: 90_000}, async () => {
  const doc = await readFile('docs/reference/corpus-format.md', 'utf8');
  const {CORPUS_PIN} = await import('../src/constants.ts');
  assert.ok(doc.includes(`"elixir_release": "${corpusRelease(CORPUS_PIN.tag)}"`));
  assert.match(doc, /valid, invalid, or acceptable/);
  assert.match(doc, /unsupported_overrides/);
  const changelog = await readFile('CHANGELOG.md', 'utf8');
  const {VERSION} = await import('../src/constants.ts');
  assertLatestRelease(changelog, VERSION);
  assert.match(changelog, /valid, invalid, or acceptable/);
});

test('rejection comparisons require the expected surface error family', {timeout: 90_000}, async () => {
  const manifest = JSON.parse(await readFile('conformance/cases/structured_fields/nonzero-pad-bits-one-byte.json', 'utf8')) as CorpusCase;
  const planted = coreError('invalid_options', 'input');
  const expected = {...manifest, expected: {rule_id: 'core/input.invalid_options'}};
  assert.equal(matches(expected, err(planted)), false);
});

test('vendoring skips only an explicit offline request', {timeout:30_000}, () => {
  const env = {...process.env};
  delete env.REQUEST_SEAL_OFFLINE;
  delete env.NODE_TEST_CONTEXT;
  const runtime = Object.hasOwn(process.versions,'deno')
    ? ['test','--no-check','--allow-read','--allow-env','--allow-run=gh','--filter=format documentation']
    : Object.hasOwn(process.versions,'bun')
      ? ['test','--test-name-pattern=format documentation']
      : ['--experimental-strip-types','--no-warnings','--test','--test-name-pattern=format documentation'];
  const output = (selected: NodeJS.ProcessEnv) => {
    const r = spawnWithEnvSync(process.execPath,[...runtime,'test/conformance-vendor.test.ts'],{env:selected,encoding:'utf8',timeout:10_000});
    assert.equal(r.status,0,r.stdout+r.stderr);
    return r.stdout;
  };
  assert.match(output({...env,REQUEST_SEAL_OFFLINE:''}),/Live vendoring skipped: REQUEST_SEAL_OFFLINE is set/);
  // The real test directory has no gh; no replacement executable is installed.
  const unavailable = {...env,PATH:resolve('test')};
  assert.notEqual(spawnWithEnvSync('gh',['--version'],{env:unavailable,encoding:'utf8'}).status,0);
  assert.doesNotMatch(output(unavailable),/Live vendoring skipped:/);
  assert.doesNotMatch(output(env),/Live vendoring skipped:/);
});

test('rejection manifests reject unknown rule vocabulary before execution', async () => {
  await copy(async root => {
    await rewrite(root, 'cases/structured_fields/nonzero-pad-bits-one-byte.json', m => {m.expected.rule_id = 'structured_fields/absent_reason';});
    const report = await runCorpus(root, {unpinned: true});
    assert.ok(report.failures.some(f => f.reason === 'invalid_manifest'));
    assert.equal(report.executed, 0);
  });
});
test('message overrides reject undocumented keys and decode tagged field bytes', {timeout: 30_000}, async () => {
  await copy(async root => {
    await rewrite(root, 'cases/message/ipv6-literal.json', m => {m.inputs.message_override = {body: 'unavailable'};});
    const report = await runCorpus(root, {unpinned: true});
    assert.ok(report.failures.some(f => f.reason === 'invalid_manifest'));
  }, ['message/ipv6-literal']);
  await copy(async root => {
    await rewrite(root, 'cases/message/ipv6-literal.json', m => {m.inputs.message_override = {fields: [['X-Test', {b64: 'YQ'}]], authority: '[2001:db8::1]', scheme: 'https'};});
    const report = await runCorpus(root, {unpinned: true});
    assert.ok(report.ok, canonicalJson(report));
  }, ['message/ipv6-literal']);
});
test('smoke rejection matching declares its JOSE error family', async () => {
  const {joseError} = await import('../src/errors/types.ts');
  const manifest = {format: 'request-seal-conformance-case/1', id: 'smoke/test', source: {}, evidence_class: 'reviewed_derivation', inputs: {}, surface: 'smoke', class: 'rejection', expected: {rule_id: 'core/input.invalid_options'}} as CorpusCase;
  assert.equal(matches(manifest, err(coreError('invalid_options', 'input'))), false);
  assert.ok(matches({...manifest, expected: {rule_id: 'jose/input.invalid_base64'}}, err(joseError('invalid_base64', 'input'))));
  for (const [name, surface] of surfaceRegistry()) assert.ok(surface.errorKinds?.length, name);
});
test('verifying the pinned corpus leaves directory identity and source bytes unchanged', {timeout: 180_000, skip: liveVendorSkip !== undefined}, async () => {
  const root = await mkdtemp(join(tmpdir(), 'request-seal-vendor-readonly-'));
  try {
    const {mkdir, stat} = await import('node:fs/promises'); await mkdir(join(root, 'src'));
    await cp('src/constants.ts', join(root, 'src/constants.ts')); await cp('conformance', join(root, 'conformance'), {recursive: true});
    const constants = await readFile(join(root, 'src/constants.ts')), before = await stat(join(root, 'conformance'));
    const {CORPUS_PIN} = await import('../src/constants.ts');
    const vendorPrefix = Object.hasOwn(process.versions, 'deno') ? ['run','--allow-read','--allow-write','--allow-env','--allow-net', '--allow-run=tar,git'] : prefix;
    for (const flags of [[], ['--update-pin']]) {
      const child = spawnSync(process.execPath, [...vendorPrefix, resolve('scripts/vendor-corpus.ts'), CORPUS_PIN.tag, ...flags], {cwd: root, encoding: 'utf8', timeout: 120_000});
      assert.equal(child.status, 0, child.stdout + child.stderr);
      const after = await stat(join(root, 'conformance')); assert.equal(after.ino, before.ino); assert.equal(after.mtimeMs, before.mtimeMs);
      assert.deepEqual(await readFile(join(root, 'src/constants.ts')), constants);
    }
  } finally {await rm(root, {recursive: true, force: true});}
});

test('message override containers must be documented objects', {timeout: 30_000}, async () => {
  for (const override of [null, [], '', 1]) await copy(async root => {
    await rewrite(root, 'cases/message/ipv6-literal.json', m => {m.inputs.message_override = override;});
    const report = await runCorpus(root, {unpinned: true});
    assert.ok(report.failures.some(f => f.reason === 'invalid_manifest'), canonicalJson(report));
  }, ['message/ipv6-literal']);
});
