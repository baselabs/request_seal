import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync, appendFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

export type Identity = Readonly<{name: string; version: string}>;
type Document = Record<string, unknown>;
const registry = 'https://registry.npmjs.org';
const slsaProvenance = 'https://slsa.dev/provenance/v1';
const record = (value: unknown): value is Document => value !== null && typeof value === 'object' && !Array.isArray(value);

/** Package absence is a different refusal from a version that has not been staged yet. */
export function existingPackage(name: string, status: number, document: unknown): Document {
  assert.notEqual(status, 404, `${name} has never been published to npm or is unpublished: this workflow publishes new versions of existing packages only. A first publication is a maintainer decision.`);
  assert.equal(status, 200, `npm registry could not be read for ${name} (HTTP ${status})`);
  assert.ok(record(document) && document.name === name && record(document.versions), `Invalid npm package metadata for ${name}`);
  assert.ok(Object.keys(document.versions).length > 0, `${name} has no published versions: a first publication is a maintainer decision.`);
  assert.ok(!record(document.time) || !Object.hasOwn(document.time, 'unpublished'), `${name} is unpublished`);
  return document;
}

export function registryURL(value: unknown): string {
  assert.equal(typeof value, 'string', 'Missing npm registry asset URL');
  const url = new URL(value as string);
  assert.equal(url.origin, registry, 'Asset must be served by the public npm registry');
  assert.ok(!url.username && !url.password && !url.hash && !url.search, 'Invalid npm registry asset URL');
  return url.href;
}

export function publicationPlan(identity: Identity, status: number, document: unknown, archive: Uint8Array): 'stage' | 'read-back' {
  const pkg = existingPackage(identity.name, status, document);
  const versions = pkg.versions as Document;
  if (!Object.hasOwn(versions, identity.version)) {
    assert.ok(!record(pkg.time) || !Object.hasOwn(pkg.time, identity.version), `${identity.name}@${identity.version} was unpublished; it cannot be replaced`);
    return 'stage';
  }
  const published = versions[identity.version];
  const label = `${identity.name}@${identity.version}`;
  assert.ok(record(published) && published.name === identity.name && published.version === identity.version, `Invalid npm version metadata for ${label}`);
  assert.ok(published.deprecated === undefined || published.deprecated === '', `${label} is deprecated`);
  assert.ok(record(published.dist), `Missing npm dist metadata for ${label}`);
  const {integrity, shasum, tarball} = published.dist;
  assert.ok(integrity !== undefined || shasum !== undefined, `Missing npm archive digest for ${label}`);
  if (integrity !== undefined) {
    const expected = 'sha512-' + createHash('sha512').update(archive).digest('base64');
    assert.equal(integrity, expected, `npm dist.integrity differs from the inspected archive for ${label}`);
  }
  if (shasum !== undefined) {
    assert.equal(shasum, createHash('sha1').update(archive).digest('hex'), `npm dist.shasum differs from the inspected archive for ${label}`);
  }
  registryURL(tarball);
  return 'read-back';
}

export function verifyReadBack(inspected: Uint8Array, served: Uint8Array): void {
  assert.equal(Buffer.compare(inspected, served), 0, 'npm served bytes differ from the inspected package.tgz');
}

export function provenanceBundle(document: unknown): Document {
  assert.ok(record(document) && Array.isArray(document.attestations), 'Invalid npm attestations document');
  const entries = document.attestations.filter((entry): entry is Document => record(entry) && entry.predicateType === slsaProvenance);
  assert.equal(entries.length, 1, 'Expected exactly one npm SLSA provenance entry');
  const bundle = entries[0]?.bundle;
  assert.ok(record(bundle), 'Missing npm Sigstore provenance bundle');
  return bundle;
}

export function verifiedSourceCommit(results: unknown, releaseCommit: string): string {
  assert.ok(Array.isArray(results) && results.length === 1, 'Expected exactly one verified npm provenance result');
  const result: unknown = results[0];
  assert.ok(record(result) && record(result.verificationResult), 'Missing verified npm provenance');
  const {signature} = result.verificationResult;
  assert.ok(record(signature) && record(signature.certificate), 'Missing verified npm signing certificate');
  const {sourceRepositoryDigest} = signature.certificate;
  assert.ok(typeof sourceRepositoryDigest === 'string' && /^[0-9a-f]{40}$/.test(sourceRepositoryDigest),
    'npm signing certificate did not identify the source commit');
  assert.equal(sourceRepositoryDigest, releaseCommit, 'npm provenance source commit differs from release_commit');
  return sourceRepositoryDigest;
}

async function packageMetadata(name: string): Promise<{status: number; document: unknown}> {
  const response = await fetch(`${registry}/${encodeURIComponent(name)}`, {signal: AbortSignal.timeout(30_000), cache: 'no-store', redirect: 'error'});
  return {status: response.status, document: response.status === 200 ? await response.json() : null};
}

async function asset(value: unknown): Promise<Uint8Array> {
  const response = await fetch(registryURL(value), {signal: AbortSignal.timeout(30_000), cache: 'no-store', redirect: 'error'});
  assert.equal(response.status, 200, 'npm registry asset read-back failed');
  return new Uint8Array(await response.arrayBuffer());
}

async function main(): Promise<void> {
  const mode = process.argv[2];
  assert.ok(mode === 'existing' || mode === 'plan' || mode === 'read-back', 'Expected existing, plan, or read-back');
  const identity = JSON.parse(readFileSync('package.json', 'utf8')) as Identity;
  const {status, document} = await packageMetadata(identity.name);
  existingPackage(identity.name, status, document);
  if (mode === 'existing') return;
  const archivePath = 'artifacts/package.tgz';
  const archive = readFileSync(archivePath);
  const action = publicationPlan(identity, status, document, archive);
  const output = process.env.GITHUB_OUTPUT;
  assert.ok(output, 'GITHUB_OUTPUT is required');
  if (mode === 'plan') {
    appendFileSync(output, `action=${action}\n`);
    return;
  }
  if (action === 'stage') {
    // npm's OIDC tokens cannot list/view/download pending stages. Do not claim publication.
    console.log(`${identity.name}@${identity.version} is awaiting approval on npmjs.com; rerun this commit after approval for public read-back.`);
    appendFileSync(output, 'published=false\n');
    return;
  }
  const published = ((document as Document).versions as Document)[identity.version] as Document;
  const dist = published.dist as Document;
  assert.equal(typeof dist.integrity, 'string', 'Missing npm dist.integrity for public read-back');
  verifyReadBack(archive, await asset(dist.tarball));
  const {RELEASE_COMMIT: releaseCommit, GITHUB_REPOSITORY: repository, GITHUB_REF: ref} = process.env;
  assert.ok(releaseCommit && /^[0-9a-f]{40}$/.test(releaseCommit), 'RELEASE_COMMIT must identify the checked-out source');
  assert.ok(repository && ref?.startsWith('refs/heads/'), 'Missing GitHub repository or source ref');
  assert.ok(record(dist.attestations), 'Missing npm attestations metadata');
  const provenance = await asset(dist.attestations.url);
  const bundle = provenanceBundle(JSON.parse(new TextDecoder().decode(provenance)));
  const bundlePath = 'artifacts/provenance.sigstore.json';
  writeFileSync(bundlePath, JSON.stringify(bundle) + '\n');
  const verified = execFileSync('gh', [
    'attestation', 'verify', archivePath, '--bundle', bundlePath, '--digest-alg', 'sha512',
    '--repo', repository, '--cert-identity', `https://github.com/${repository}/.github/workflows/publish.yml@${ref}`,
    '--source-digest', releaseCommit, '--predicate-type', slsaProvenance, '--deny-self-hosted-runners', '--format', 'json',
  ], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit']});
  const sourceCommit = verifiedSourceCommit(JSON.parse(verified), releaseCommit);
  writeFileSync('artifacts/provenance.json', provenance);
  writeFileSync('artifacts/registry.json', JSON.stringify({name: identity.name, version: identity.version, sourceCommit, dist}, null, 2) + '\n');
  appendFileSync(output, 'published=true\n');
  console.log(`Read back identical public bytes for ${identity.name}@${identity.version}; nothing was replaced.`);
}
if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch(error => {
  console.error(error instanceof Error ? error.message : 'npm registry check failed');
  process.exitCode = 1;
});
