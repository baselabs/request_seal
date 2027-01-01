import assert from 'node:assert/strict';
import {mkdtemp, mkdir, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import test from 'node:test';
import {canonicalJson, runCorpus} from '../tools/conformance/loader.ts';

const root = resolve('conformance');

test('the corpus refuses invalid extended outcomes and unexecuted cases', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'request-seal-repository-corpus-'));
  const manifestPath = 'cases/fingerprint/framed-sha256.json';
  const selectedPath = 'cases/signature_base/parse-field-tab.json';
  const encode = (value: unknown) => new TextEncoder().encode(canonicalJson(value));
  try {
    const index = JSON.parse(await readFile(join(root, 'index.json'), 'utf8'));
    const known = index.cases.find((entry: {id: string}) => entry.id === index.known_positive);
    const other = index.cases.find((entry: {surface: string}) => entry.surface === 'accept_signature.parse');
    const paths = new Set([manifestPath, selectedPath, known.manifest, other.manifest, 'sources/rfc9421/rfc9421.json', 'sources/rfc9421/keys/ed25519_public.pem']);
    const files = index.files.filter(({path}: {path: string}) => paths.has(path));
    const cases = index.cases.filter(({manifest}: {manifest: string}) => paths.has(manifest));
    const trimmed = {...index, elixir_release: 'development', files, cases};
    for (const {path} of files) {
      await mkdir(dirname(join(scratch, path)), {recursive: true});
      await writeFile(join(scratch, path), await readFile(join(root, path)));
    }
    const writeIndex = async () => {
      const raw = encode(trimmed);
      await writeFile(join(scratch, 'index.json'), raw);
    };
    const run = async () => {await writeIndex(); return runCorpus(scratch, {unpinned: true});};
    const good = await run();
    assert.equal(good.ok, true, JSON.stringify(good));
    assert.equal(good.executed, cases.length);
    const edit = async (path: string, change: (fixture: Record<string, any>) => void) => {
      const value = JSON.parse(await readFile(join(root, path), 'utf8'));
      change(value);
      const raw = encode(value);
      await writeFile(join(scratch, path), raw);
      files.find((entry: {path: string}) => entry.path === path).sha256 = Buffer.from(await crypto.subtle.digest('SHA-256', raw)).toString('hex');
    };
    await edit(manifestPath, manifest => {manifest.expected.extra = true;});
    assert.ok((await run()).failures.some(f => f.reason === 'invalid_expected'));
    await edit(manifestPath, manifest => {manifest.expected.digest.b64 = 'A'.repeat(43);});
    assert.ok((await run()).failures.some(f => f.reason === 'outcome_mismatch'));
    await edit(manifestPath, manifest => {manifest.inputs.unrecognized = true;});
    const unexecuted = await run();
    assert.ok(unexecuted.failures.some(f => f.reason === 'invalid_manifest'));
    assert.ok(unexecuted.failures.some(f => f.reason === 'execution_count_mismatch'));
    await edit(manifestPath, () => {});
    await writeFile(join(scratch, other.manifest), '{}');
    assert.equal((await run()).failures[0]?.reason, 'file_digest_mismatch');
    await edit(other.manifest, () => {});
    cases.push(cases[0]);
    assert.equal((await run()).failures[0]?.reason, 'invalid_or_duplicate_case');
  } finally {await rm(scratch, {recursive: true, force: true});}
});
