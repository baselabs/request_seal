import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { readFileSync, mkdtempSync, writeFileSync, rmSync, existsSync, realpathSync } from 'node:fs';
import assert from 'node:assert/strict';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import {pathToFileURL, fileURLToPath} from 'node:url';
import { testBuilt } from './test-built.ts';
import type { Ed25519KeyHandle, KeyHandle, Result } from '../src/index.ts';
const documents = new Set([
  'package.json', 'README.md', 'CHANGELOG.md', 'LICENSE', 'NOTICE', 'IPR.md', 'TRADEMARKS.md',
  'docs/guides/upgrading-to-0.7.0.md',
]);

export function assertPackedSources(files: readonly {path: string}[], root = process.cwd()): void {
  for (const file of files) {
    assert.ok(documents.has(file.path) || /^dist\/[a-z_/-]+(?:\.js|\.d\.ts)$/.test(file.path), `Unexpected packed file: ${file.path}`);
    if (file.path.startsWith('dist/')) {
      const source = file.path.replace(/^dist\//, 'src/').replace(/(?:\.d\.ts|\.js)$/, '.ts');
      assert.ok(existsSync(join(root, source)), `Orphan packed file: ${file.path}`);
    }
  }
}

async function probeNewFamilies(api: typeof import('../src/index.ts'), nodeHttp: typeof import('../src/adapters/node-http/index.ts')) {
  const must = <T>(result: Result<T>): T => {
    if (!result.ok) throw new Error(api.ruleId(result.error));
    return result.value;
  };
  const handles: (KeyHandle | Ed25519KeyHandle)[] = [];
  const own = <T extends KeyHandle | Ed25519KeyHandle>(result: Result<T>): T => {
    const handle = must(result);
    handles.push(handle);
    return handle;
  };
  const text = new TextEncoder();
  const payload = text.encode('{"order":1}');
  const now = Math.floor(Date.now() / 1000);
  const clock = () => now;
  const context = () => must(api.withDeadline({timeoutMs: 5000}));
  const origin = 'https://api.example.test';
  const bodyHeaders = [['content-type', 'application/json']];
  const components = '("@method" "@target-uri" "content-digest" "idempotency-key")';
  const idempotencyKey = '"order-1"';

  try {
    const signer = own(await api.Custody.generate('ed25519'));
    const key = must(await signer.publicKey());
    const unsigned = must(await api.Message.request('POST', origin + '/orders', [
      ...bodyHeaders, ['idempotency-key', idempotencyKey],
    ], payload, {digest: ['sha-256']}));
    const freshness = {clock, maxAge: 60, skew: 0, requireExpires: true};
    const policyOptions = {
      algorithms: ['ed25519'], components, freshness,
      content: {kind: 'content', algorithms: ['sha-256'], section: 'headers'},
      keyResolver: () => api.ok({algorithm: 'ed25519', key, replayScope: {principal: 'customer'}}),
    };
    const policy = must(api.Policy.create({...policyOptions, replay: 'not_required'}));
    const signed = must(await api.sign(unsigned, {
      label: 'sig', algorithm: 'ed25519', components, expiresIn: 60, nonce: 'random',
    }, signer, {clock}));

    const quorum = must(api.Quorum.create({
      slots: [{id: 'order', label: 'sig', policy, required: true}],
      mode: 'all', unit: 'key', unexpected: 'reject', invalid: 'reject', replay: 'not_required',
    }));
    assert.equal(must(await api.verifyQuorum(signed, quorum)).count, 1);
    const verified = must(await api.verify(signed, policy, {label: 'sig', capture: true}));
    const record = must(await api.VerificationRecord.fromVerification(verified));
    assert.ok(api.isVerificationRecord(record));
    must(await api.VerificationRecord.reverify(must(await api.VerificationRecord.encode(record))));

    const memory = () => must(api.createMemoryStore({maxEntries: 4}));
    const store = must(api.Replay.pair(memory(), memory()));
    const replayPolicy = must(api.Policy.create({...policyOptions, replay: {
      scope: 'principal', identifier: 'nonce', spend: 'caller', namespace: text.encode('orders'),
      store, timeoutMs: 1000,
    }}));
    const pending = must(await api.verify(signed, replayPolicy, {label: 'sig'})).replay;
    assert.ok(api.isReplayPending(pending));
    assert.equal(must(await api.Replay.key(signed, verified, {principal: 'customer'}, 'nonce')).length, 32);
    assert.ok(api.isReplayReceipt(must(await api.Replay.spend(pending))));

    const responses = must(api.createIdempotencyMemoryStore({maxEntries: 4}));
    const prepared = must(await api.Idempotency.facts(signed, verified, {
      namespace: 'orders', principal: 'customer', now, retention: 60,
    }));
    assert.equal(must(await api.Idempotency.reserve(responses, prepared, context())).state, 'reserved');
    const journal = must(api.createJournalMemoryStore({maxEntries: 4}));
    const entry = must(await api.Journal.entry(unsigned, {
      namespace: 'orders', operationKey: idempotencyKey, now, retainUntil: now + 60,
    }));
    assert.equal(must(await api.Journal.record(journal, entry, context())), 'recorded');
    assert.equal(must(await api.Gate.commitment(unsigned, components)).length, 32);
    const denied = must(api.DenySet.create([must(await key.thumbprint())]));
    const refused = await api.DenySet.check(denied, key);
    assert.ok(!refused.ok && refused.error.reason === 'key_denied');
    const archive = must(await api.Discovery.pinned([{id: 'order', key, validFrom: now, validBefore: now + 60}]));
    assert.ok(api.isPinnedResolution(must(await archive.keyAt('order', now, {algorithms: ['ed25519']}))));

    const base = must(api.SignatureBase.build(unsigned, components));
    must(api.parseSignatureBase(base));
    assert.equal(must(await api.Fingerprint.digest('order v1', [payload])).length, 32);
    assert.equal(must(api.decodeJoseObject(payload, {max_bytes: 1024})).order, 1);

    const installation = '00000000-0000-4000-8000-000000000001';
    const version = '2026-11-26';
    const read = must(await api.Message.request('GET', origin + '/orders', [], ''));
    const profile = {origin, keyid: 'order', idempotencyKey: null};
    const trusted = {
      freshness: {clock, skew: 0}, testKeys: 'reject',
      keyResolver: () => api.ok({key, principal: 'customer'}),
    };
    const requestPolicy = {...trusted, origin, replay: 'not_required'};
    const service = must(await api.signServiceRequest(read, profile, signer, {clock}));
    must(await api.verifyServiceRequest(service, must(api.ServicePolicy.create(requestPolicy))));
    const authority = must(await api.signAuthorityRequest(read, {
      ...profile, version, installation: installation + '.1', grant: null,
    }, signer, {clock}));
    must(await api.verifyAuthorityRequest(authority, must(api.AuthorityPolicy.create(requestPolicy))));
    const response = must(await api.Message.response(200, [['content-type', 'application/vnd.api+json']], payload, {request: authority}));
    const decision = must(await api.signAuthorityResponse(response, {
      keyid: 'order', version, requestId: 'req_abcdefghijklmnopqrstuvwxyz',
      location: null, retryAfter: null, provenance: {
        operation: 'orders.read', tenant: installation, consumerIdentity: installation,
        consumerCredential: installation, build: 'a'.repeat(40), contract: 'current-v1.0.0',
      },
    }, signer, {clock}));
    must(await api.verifyAuthorityResponse(decision, must(api.AuthorityResponsePolicy.create(trusted))));
    must(nodeHttp.PathScope.create({
      template: '/tenants/:tenant/orders', tenant: 'tenant', principalTenant: () => api.ok(installation),
    }));

    const jwsSigner = own(await api.Custody.generate({jws: 'EdDSA'}));
    const pin = {algorithm: 'EdDSA', key: must(await jwsSigner.publicKey())};
    const compact = must(await api.JWS.sign([['alg', 'EdDSA'], ['kid', 'order']], payload, jwsSigner));
    assert.ok(api.isUnverifiedJws(must(api.JWS.peek(compact))));
    const protectedMembers = {expected: {}, permitted: [], embedded_key: 'refuse'};
    const jws = must(await api.JWS.verifyQuorum([compact], {
      signers: {order: pin}, mode: 'all', timeout: 5000, protected: protectedMembers,
    }));
    assert.deepEqual(jws.payload, payload);
    const [header, , signature] = compact.split('.');
    assert.deepEqual(must(await api.JWS.verifyDetached(`${header}..${signature}`, payload, {
      algorithms: ['EdDSA'], timeout: 5000, key_resolver: () => api.ok(pin),
      protected: {...protectedMembers, permitted: ['kid']},
    })).payload, payload);

    const modern = own(await api.Custody.ed25519.generate());
    assert.ok(api.isEd25519KeyHandle(modern));
    const modernKey = must(await modern.publicKey());
    const jsonJws = must(await api.JWS.signJson(payload, [{key: modern, protected: {pairs: [['alg', 'Ed25519']]}}], {
      serialization: 'flattened',
    }));
    const checked = must(await api.JWS.verifyJson(jsonJws, {
      algorithms: ['Ed25519'], timeout: 5000, protected: protectedMembers,
      key_resolver: () => api.ok({algorithm: 'Ed25519', key: modernKey}),
    }, {serialization: 'flattened'}));
    assert.equal(checked.signatures[0]?.algorithm, 'Ed25519');

    const ikm = crypto.getRandomValues(new Uint8Array(32));
    const importedRoot = await api.Custody.local({derive: 'hkdf-sha256'}, {ikm});
    ikm.fill(0);
    const root = own(importedRoot);
    const recipient = own(await api.Custody.derive(root, {jwe: 'A256KW'}, text.encode('orders v1')));
    const token = must(await api.JWE.encrypt([['alg', 'A256KW'], ['enc', 'A256GCM']], payload, recipient));
    const batch = must(await api.JWE.decryptMany([{token, expected: {}}], {
      algorithms: ['A256KW'], encryption: ['A256GCM'], max_plaintext: 1024,
      max_tokens: 1, max_total_input: 4096, max_total_plaintext: 1024,
      protected: {permitted: []}, resolve_timeout: 1000, unwrap_timeout: 2000, timeout: 5000,
      key_resolver: () => api.ok({algorithm: 'A256KW', key: recipient}),
    }));
    assert.equal(batch.length, 1);
    assert.deepEqual(must(batch[0]!).plaintext, payload);
    const mac = own(await api.Custody.generate('hmac-sha256', {capabilities: ['mac']}));
    assert.equal(must(await mac.mac('order tag', [payload], context())).length, 32);
  } finally {
    await Promise.all(handles.map(handle => handle.release()));
  }
}

async function main(): Promise<void> {
  const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
  assert.equal(pkg.name, '@request-seal/core');
  assert.equal(pkg.publishConfig.access, 'public');
  assert.equal(pkg.dependencies, undefined);
  assert.deepEqual(Object.keys(pkg.devDependencies).sort(), ['@types/markdown-it', '@types/node', 'fast-check', 'github-slugger', 'markdown-it', 'typedoc', 'typescript', 'typescript-docs']);
  const [pack] = JSON.parse(execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {encoding: 'utf8'}));
  assert.equal(pack.name, '@request-seal/core');
  assert.equal(pack.filename, `request-seal-core-${pkg.version}.tgz`);
  assertPackedSources(pack.files);
  const paths = new Set(pack.files.map((f: {path: string}) => f.path));
  for (const path of [...documents, 'dist/index.js', 'dist/index.d.ts']) assert.ok(paths.has(path), `Required packed file: ${path}`);
  for (const path of ['dist/discovery/node.js', 'dist/discovery/node.d.ts', 'dist/node_hasher.js', 'dist/node_hasher.d.ts']) assert.ok(paths.has(path), `Required packed subpath: ${path}`);
  assert.deepEqual(pkg.exports['./discovery-node'], {
    types: './dist/discovery/node.d.ts', node: './dist/discovery/node.js', default: './dist/discovery/node.js',
  });
  for (const [name, path] of [['node-http', 'adapters/node-http/index'], ['fetch', 'adapters/fetch/index'], ['custody-ssh-agent', 'custody/ssh-agent/index']]) {
    for (const extension of ['js', 'd.ts']) assert.ok(paths.has(`dist/${path}.${extension}`), `Required packed adapter: ${path}.${extension}`);
    assert.deepEqual(pkg.exports[`./${name}`], {types: `./dist/${path}.d.ts`, default: `./dist/${path}.js`});
  }
  const toolRequire = createRequire(import.meta.url);
  const scratch = mkdtempSync(join(tmpdir(), 'request-seal-pack-'));
  try {
    writeFileSync(join(scratch, 'package.json'), JSON.stringify({name: 'request-seal-pack-consumer', private: true, type: 'module'}));
    const [artifact] = JSON.parse(execFileSync('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', scratch], {encoding: 'utf8'}));
    assert.equal(artifact.filename, `request-seal-core-${pkg.version}.tgz`);
    execFileSync('npm', ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--package-lock=false', '--cache', join(scratch, 'npm-cache'), './' + artifact.filename], {cwd: scratch});
    const require = createRequire(join(scratch, 'probe.cjs'));
    for (const [subpath, entry] of Object.entries(pkg.exports)) {
      const name = subpath === '.' ? '@request-seal/core' : `@request-seal/core/${subpath.slice(2)}`;
      const path = typeof entry === 'string' ? entry : (entry as {default: string}).default;
      assert.equal(require.resolve(name), realpathSync(join(scratch, 'node_modules', '@request-seal', 'core', path)));
    }
    assert.equal(require('@request-seal/core/package.json').name, '@request-seal/core');
    for (const [name, entry] of [['node-http', 'captureRequest'], ['fetch', 'signRequest'], ['custody-ssh-agent', 'createSshAgent']]) assert.equal(typeof require(`@request-seal/core/${name}`)[entry!], 'function');
    const nodeHttp = require('@request-seal/core/node-http');
    assert.equal(typeof nodeHttp.verifyWebBotAuth, 'function');
    assert.equal(typeof nodeHttp.PathScope.create, 'function');
    assert.equal(typeof nodeHttp.scopeRequest, 'function');
    assert.equal(typeof nodeHttp.requestScope, 'function');
    const discovery = require('@request-seal/core/discovery-node');
    assert.equal(typeof discovery.Discovery.fetch, 'function');
    assert.equal(typeof discovery.Discovery.resolver.fromSnapshot, 'function');
    writeFileSync(join(scratch, 'consumer.mts'), `import { DiscoverySource } from '@request-seal/core/discovery-node';
import { Custody, createKeyHandle, isEd25519KeyHandle, isKeyHandle, ok, type Custodian, type CustodyAlgorithm, type Ed25519Custodian, type Ed25519KeyHandle, type JwsAlgorithm, type KeyHandle, type Result, type SigningAlgorithm } from '@request-seal/core';
import { PathScope, requestScope, scopeRequest, type PathBinding, verifyWebBotAuth, verification, type VerifiedWebBotAuthRequest, type WebBotAuthVerification } from '@request-seal/core/node-http';
async function bindTenant(req: unknown): Promise<PathBinding | null> {
  const policy = PathScope.create({ template: '/tenants/:tenant', tenant: 'tenant', principalTenant: () => ok('acme') });
  if (!policy.ok || !(await scopeRequest(req, policy.value)).ok) return null;
  const binding = requestScope(req);
  return binding.ok ? binding.value : null;
}
void bindTenant;
async function verifyBot(req: unknown, policy: unknown): Promise<WebBotAuthVerification | null> {
  const result = await verifyWebBotAuth(req, policy);
  if (!result.ok) return null;
  const captured: VerifiedWebBotAuthRequest = result.value;
  const stored = verification(req);
  void stored;
  return captured.verification;
}
void verifyBot;
const result = DiscoverySource.create({type: 'jwks_uri', location: 'https://example.com/keys'});
if (result.ok) { const s: DiscoverySource = result.value; void s; }
function jws(name: JwsAlgorithm): string {
  switch (name) {
    case 'RS256': case 'PS256': case 'PS384': case 'PS512': case 'HS256': case 'ES256': case 'ES384': case 'EdDSA': return name;
    default: return exhaustive(name);
  }
}
function signing(selector: SigningAlgorithm): string {
  if (typeof selector !== 'string') return jws(selector.jws);
  switch (selector) {
    case 'rsa-pss-sha512': case 'rsa-v1_5-sha256': case 'hmac-sha256': case 'ecdsa-p256-sha256': case 'ecdsa-p384-sha384': case 'ed25519': return selector;
    default: return exhaustive(selector);
  }
}
function custody(selector: CustodyAlgorithm): string {
  if (typeof selector === 'string' || 'jws' in selector) return signing(selector);
  if ('derive' in selector) {
    const name = selector.derive;
    return name === 'hkdf-sha256' ? name : exhaustive(name);
  }
  const name = selector.jwe;
  switch (name) {
    case 'RSA-OAEP': case 'RSA-OAEP-256': case 'A128KW': case 'A256KW': case 'A128GCMKW': case 'A256GCMKW':
    case 'dir': case 'ECDH-ES': case 'ECDH-ES+A128KW': case 'ECDH-ES+A256KW': return name;
    default: return exhaustive(name);
  }
}
function exhaustive(value: never): never { throw new Error(String(value)); }
function legacy(port: Custodian): Result<KeyHandle> {
  return createKeyHandle({jws: 'EdDSA'}, port);
}
const legacyLocal: (algorithm: unknown, material: unknown, options?: unknown) => Promise<Result<KeyHandle>> = Custody.local;
async function modern(port: Ed25519Custodian): Promise<'Ed25519' | null> {
  const made: Result<Ed25519KeyHandle> = Custody.ed25519.createKeyHandle(port);
  if (!made.ok || !isEd25519KeyHandle(made.value)) return null;
  const binding = await made.value.binding();
  return binding.ok ? binding.value.algorithm.jws : null;
}
function checkLegacy(value: unknown): string | null { return isKeyHandle(value) ? custody(value.algorithm) : null; }
void [legacy, legacyLocal, modern, checkLegacy];
`);
    execFileSync(process.execPath, [join(dirname(toolRequire.resolve('typescript/package.json')), 'bin/tsc'), '--ignoreConfig', '--noEmit', '--strict', '--skipLibCheck', '--module', 'nodenext', '--target', 'es2024', join(scratch, 'consumer.mts')], {cwd: scratch, stdio: 'inherit'});
    const discoveryProbe = `
      import assert from 'node:assert/strict';
      import {createRequire} from 'node:module';
      const require = createRequire(import.meta.url);
      const required = require('@request-seal/core/discovery-node');
      const imported = await import('@request-seal/core/discovery-node');
      assert.equal(imported.Discovery, required.Discovery);
      assert.equal(imported.DiscoverySource, required.DiscoverySource);
      assert.equal(import.meta.resolve('@request-seal/core/discovery-node'), new URL('./node_modules/@request-seal/core/dist/discovery/node.js', import.meta.url).href);
      console.log('PASS packed @request-seal/core/discovery-node: typed consumer and import identity');
    `;
    process.stdout.write(execFileSync(process.execPath, ['--input-type=module', '-e', discoveryProbe], {cwd: scratch, encoding: 'utf8'}));
    const built = require('@request-seal/core');
    assert.equal(built.VERSION, pkg.version);
    assert.deepEqual(built.byteString('abc').value, new Uint8Array([97, 98, 99]));
    assert.equal(built.decodeBase64Url('Zh').ok, false);
    assert.equal(built.decodeJson(new TextEncoder().encode('\ufeff{}')).ok, false);
    const esm = await import(pathToFileURL(require.resolve('@request-seal/core')).href);
    const subpathProbe = `
      import assert from 'node:assert/strict';
      import {DigestState, Fingerprint, digest} from '@request-seal/core';
      import {createStore, cutoffDdl, ddl} from '@request-seal/core/replay-postgres';
      assert.equal(typeof createStore, 'function');
      const schema = ddl('t'); assert.equal(schema.ok, true);
      assert.ok(schema.value.includes("INSERT INTO \\"t\\" VALUES (''::bytea, ''::bytea, -1)"));
      assert.equal(cutoffDdl('t', 30).ok, true);
      console.log('PASS packed @request-seal/core/replay-postgres: createStore import and cutoff DDL');
      const responses = await import('@request-seal/core/idempotency-postgres');
      assert.equal(typeof responses.createStore, 'function');
      assert.equal(responses.ddl('responses').ok, true); assert.equal(responses.ddlIndex('responses').ok, true);
      console.log('PASS packed @request-seal/core/idempotency-postgres: createStore import and DDL');
      const journal = await import('@request-seal/core/journal-postgres');
      assert.equal(typeof journal.createStore, 'function');
      assert.equal(journal.ddl('sends').ok, true); assert.equal(journal.ddlIndex('sends').ok, true);
      console.log('PASS packed @request-seal/core/journal-postgres: createStore import and DDL');
      async function probe() {
        const {createNodeHasher, createNodeFingerprintHasher} = await import('@request-seal/core/node-hasher');
        const hasher = createNodeHasher(); assert.equal(hasher.ok, true);
        const state = await DigestState.create('content', ['sha-256', 'sha-512'], hasher.value); assert.equal(state.ok, true);
        for (const chunk of ['a', '', 'bc']) assert.equal((await state.value.update(new TextEncoder().encode(chunk))).ok, true);
        const actual = await state.value.finish(); const expected = await digest(new TextEncoder().encode('abc'), ['sha-256', 'sha-512']);
        assert.equal(actual.ok, true); assert.equal(expected.ok, true); assert.deepEqual(actual.value, expected.value);
        console.log('PASS packed @request-seal/core/node-hasher: multichunk SHA-256/SHA-512');
        const cloning = createNodeFingerprintHasher(); assert.equal(cloning.ok, true);
        const initial = Fingerprint.init('example v1', {hasher: cloning.value}); assert.equal(initial.ok, true);
        const empty = Fingerprint.update(initial.value, new Uint8Array()); assert.equal(empty.ok, true);
        const framed = Fingerprint.finish(empty.value); assert.equal(framed.ok, true);
        assert.equal(Buffer.from(framed.value).toString('hex'), '91fbb6aa9e123938d4ef5687e3e8034df94e6b7282400e42d2702cf299de30bb');
      }
      probe().catch(() => {process.exitCode = 1;});
    `;
    process.stdout.write(execFileSync(process.execPath, ['--input-type=module', '-e', subpathProbe], {cwd: scratch, encoding: 'utf8'}));
    assert.equal(esm.VERSION, pkg.version);
    for (const entry of [built, esm]) {
      for (const name of ['withDeadline', 'run', 'remainingMs', 'isContext']) assert.equal(typeof entry[name], 'function');
      assert.equal(Object.hasOwn(entry, 'releaseContext'), false);
      const parsed = entry.StructuredFields.parse('item', '42', {schema: 'rfc8941'});
      assert.equal(parsed.ok, true);
      const serialized = entry.StructuredFields.serialize(parsed.value);
      assert.equal(serialized.ok, true);
      assert.equal(new TextDecoder().decode(serialized.value), '42');
      const message = await entry.Message.request('GET', 'https://example.com/', [], null);
      assert.equal(message.ok, true);
      assert.equal(entry.Message.validate(message.value).ok, true);
      const base = entry.SignatureBase.build(message.value, '("@method")');
      assert.equal(base.ok, true);
      assert.equal(new TextDecoder().decode(base.value), '"@method": GET\n"@signature-params": ("@method")');
    }
    await probeNewFamilies(esm, nodeHttp);
    console.log('PASS installed package: 0.7.0 API families');
    await testBuilt();
    console.log(`PASS pack boundary: ${pack.files.length} files; ESM import and require(esm), four wire surfaces; version ${pkg.version}`);
  } finally {rmSync(scratch, {recursive: true, force: true});}
}
if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch(() => { console.error('FAIL package boundary or built entry point'); process.exitCode = 1; });
