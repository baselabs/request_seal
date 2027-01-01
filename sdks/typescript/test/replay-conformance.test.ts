import test from 'node:test';
import assert from 'node:assert/strict';
test('receipt retention drift rejects every successful corpus claim while preserving sweep and bound rejections', {timeout: 60000}, async () => {
  const {cp, mkdtemp, writeFile, readFile, rm} = await import('node:fs/promises');
  const {tmpdir} = await import('node:os');
  const {join} = await import('node:path');
  const {spawnWithEnvSync: spawnSync} = await import('./support/child-env.ts');
  const {keepCases} = await import('./support/corpus-subset.ts');
  const root = await mkdtemp(join(tmpdir(), 'request-seal-receipt-drift-'));
  try {
    for (const folder of ['src', 'tools', 'test/fixtures/upstream/httpwg-structured-fields']) await cp(folder, join(root, folder), {recursive: true});
    await writeFile(join(root, 'package.json'), '{"type":"module"}');
    const corpus = join(root, 'corpus');
    await cp('conformance', corpus, {recursive: true});
    await keepCases(corpus, ['replay/', 'quorum/']);
    const receipt = join(root, 'src/replay/receipt.ts');
    const original = await readFile(receipt, 'utf8');
    const mutant = original.replace('retainUntil: r.value.retainUntil}', 'retainUntil: r.value.retainUntil + 1}');
    assert.notEqual(mutant, original, 'receipt mutation must change the constructor');
    await writeFile(receipt, mutant);
    await writeFile(join(root, 'probe.ts'), `
      import {runCorpus, surfaceRegistry, matches} from './tools/conformance/loader.ts';
      const registry = new Map(surfaceRegistry()), surface = registry.get('replay.claim');
      const outcomes = [];
      registry.set('replay.claim', Object.assign(async (m, resources) => {
        const result = await surface(m, resources);
        outcomes.push({id: m.id, expected: m.expected, matches: !('loaderReason' in result) && matches(m, result)});
        return result;
      }, {errorKinds: surface.errorKinds ?? []}));
      runCorpus(process.argv[2], {registry, unpinned: true}).then(report => {
        console.log(JSON.stringify({outcomes, failures: report.failures}));
        process.exitCode = report.ok ? 0 : 1;
      });
    `);
    const prefix = Object.hasOwn(process.versions, 'deno') ? ['run', '--allow-read'] : Object.hasOwn(process.versions, 'bun') ? ['run'] : ['--experimental-strip-types', '--no-warnings'];
    const env = {...process.env}; delete env.NODE_TEST_CONTEXT;
    const result = spawnSync(process.execPath, [...prefix, join(root, 'probe.ts'), corpus], {encoding: 'utf8', env, timeout: 50000});
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.ok(result.stdout.trim(), result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.outcomes.length, 11);
    const successful = report.outcomes.filter((o: {expected: object}) => Object.hasOwn(o.expected, 'retain_until'));
    assert.equal(successful.length, 6);
    for (const outcome of report.outcomes) assert.equal(outcome.matches, !Object.hasOwn(outcome.expected, 'retain_until'), outcome.id);
    assert.equal(report.failures.filter((f: {id: string}) => f.id.startsWith('replay/')).length, 6);
    // The quorum runner compares each receipt with its stored claim, so it also detects the drift.
    const quorum = report.failures.filter((f: {id: string}) => f.id.startsWith('quorum/'));
    assert.ok(quorum.length > 0);
    assert.ok(quorum.every((f: {reason: string}) => f.reason === 'invalid_manifest'));
    for (const failure of report.failures.filter((f: {id: string}) => !/^(?:replay|quorum)\//.test(f.id))) assert.ok(['known_positive_not_executed', 'execution_count_mismatch'].includes(failure.reason), failure.reason);
    console.log('MUTATION receipt +1: cases=11 successful claims=6 disagreements=6; sweep=4 and bound rejection=1 unchanged; exit=1');
  } finally {await rm(root, {recursive: true, force: true});}
});
