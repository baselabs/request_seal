import assert from 'node:assert/strict';
import {mkdtemp, mkdir, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import test from 'node:test';
import {canonicalJson, runCorpus} from '../tools/conformance/loader.ts';

const root = resolve('../../corpus');
// RequestSeal 2.0.0, test/support/conformance_pin.ex.
const indexSha256 = 'd7d7d8d7ec6e4fb45b95dc90d384aa8447180d46746038a544c228dd086f21b3';
const surfaces = ['fingerprint.digest/v1', 'replay.pair/v1', 'signature_base.parse',
  'service.sign', 'service.verify', 'authority.sign', 'authority.verify', 'authority-response.sign', 'authority-response.verify'];

test('the 2.0.0 repository index executes every selected case plus the known positive', {timeout: 30000}, async t => {
  const report = await runCorpus(root, {repository: {indexSha256, surfaces}});
  assert.equal(report.ok, true, JSON.stringify(report));
  assert.equal(report.cases, 531);
  assert.equal(report.listed, 68);
  assert.equal(report.executed, 68);
  assert.equal(report.known_positive_executed, true);
  assert.equal(report.runtime_limited, 0);
  assert.equal(report.not_applicable, 0);
  for (const surface of surfaces) assert.equal(report.unlistedSurfaces?.[surface], undefined);
  assert.equal(report.unlistedSurfaces?.verify, 46);
  assert.equal(Object.values(report.unlistedSurfaces ?? {}).reduce((a, b) => a + b, 0), 463);
  t.diagnostic(JSON.stringify(report.unlistedSurfaces));
  const missing = await runCorpus(root, {repository: {indexSha256, surfaces: [...surfaces, 'missing.surface']}});
  assert.equal(missing.ok, false);
  assert.ok(missing.failures.some(failure => failure.id === 'missing.surface' && failure.reason === 'empty_surface'));
  assert.equal((await runCorpus(root, {repository: {indexSha256: '0'.repeat(64), surfaces}})).failures[0]?.reason, 'index_pin_mismatch');
});

async function hash(raw: Uint8Array<ArrayBuffer>): Promise<string> {
  return Buffer.from(await crypto.subtle.digest('SHA-256', raw)).toString('hex');
}

test('repository mode refuses wrong expected shapes, disagreements and unexecuted selected cases', async () => {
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
    const trimmed = {...index, files, cases};
    for (const {path} of files) {
      await mkdir(dirname(join(scratch, path)), {recursive: true});
      await writeFile(join(scratch, path), await readFile(join(root, path)));
    }
    const writeIndex = async () => {
      const raw = encode(trimmed);
      await writeFile(join(scratch, 'index.json'), raw);
      return await hash(raw);
    };
    const run = async () => runCorpus(scratch, {repository: {indexSha256: await writeIndex(), surfaces: ['fingerprint.digest/v1', 'signature_base.parse']}});
    const good = await run();
    assert.equal(good.ok, true, JSON.stringify(good));
    assert.equal(good.unlistedSurfaces?.['accept_signature.parse'], 1);
    const edit = async (path: string, change: (fixture: Record<string, any>) => void) => {
      const value = JSON.parse(await readFile(join(root, path), 'utf8'));
      change(value);
      const raw = encode(value);
      await writeFile(join(scratch, path), raw);
      files.find((entry: {path: string}) => entry.path === path).sha256 = await hash(raw);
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
