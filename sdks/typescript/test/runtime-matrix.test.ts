import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {selectRuntimeLimits} from '../tools/conformance/runtime-limits.ts';
import {FETCH_VERIFICATION_RUNTIMES} from '../src/adapters/fetch/index.ts';
import {readToolchain} from './support/toolchain.ts';
const read = (file: string) => readFileSync(new URL('../' + file, import.meta.url), 'utf8');

test('documented runtime lanes equal the exact CI lanes and the package floor', () => {
  const ci = read('../../.github/workflows/ci.yml');
  const tools = readToolchain();
  const tokens = [tools.get('nodejs')!, ...JSON.parse(tools.get('nodejs_lanes')!) as string[]].sort((a, b) => a.localeCompare(b, undefined, {numeric: true}));
  assert.match(ci, /node: \$\{\{ fromJSON\(needs\.gate\.outputs\.sdk-nodes\) \}\}/);
  assert.ok(tokens);
  for (const token of tokens) assert.match(token, /^\d+\.\d+\.\d+$/, 'every Node lane must pin an exact version');
  assert.deepEqual(tokens, ['22.12.0', '22.23.1', '24.21.0', '26.11.1']);
  assert.match(ci, /name: TS Node \$\{\{ matrix\.node \}\}/);
  assert.match(ci, /scripts\/toolchain\.sh --installed "nodejs=\$EXPECTED_NODE"/);
  const denos = [tools.get('deno')!, ...JSON.parse(tools.get('deno_lanes')!) as string[]];
  assert.deepEqual(denos, ['2.5.6', '2.9.7'], 'the supported Deno comes first, then the denied-roots Deno');
  const buns = [tools.get('bun')!];
  assert.match(ci, /include: \$\{\{ fromJSON\(needs\.gate\.outputs\.sdk-native\) \}\}/);
  assert.match(ci, /EXPECTED_RUNTIME: \$\{\{ matrix\.runtime \}\}/);
  assert.match(ci, /EXPECTED_VERSION: \$\{\{ matrix\.version \}\}/);
  assert.match(ci, /scripts\/toolchain\.sh --installed "\$EXPECTED_RUNTIME=\$EXPECTED_VERSION"/);
  for (const version of [...denos, ...buns]) assert.match(version, /^\d+\.\d+\.\d+$/);
  const browserJob = ci.split('  ts-browsers:\n')[1]!.split('\n  ts-reciprocal:')[0]!;
  const image = /image: mcr\.microsoft\.com\/playwright:v(\d+\.\d+\.\d+)-noble@sha256:[a-f0-9]{64}\b/.exec(browserJob);
  assert.ok(image, 'browser CI uses a versioned, digest-pinned official Playwright image');
  const browserLock = JSON.parse(read('interop/browser/package-lock.json'));
  assert.equal(image[1], browserLock.packages['node_modules/playwright'].version, 'image and lockfile use the same Playwright');
  assert.equal(/expected="([\d.]+)"/.exec(browserJob)?.[1], image[1], 'installed-version guard names the image version');
  assert.match(browserJob, /options: --init --ipc=host/);
  assert.match(browserJob, /HOME: \/root/);
  assert.doesNotMatch(browserJob, /playwright install|install-deps/);
  // The documented local browser run uses the same image, options and HOME, and no native install.
  const localRun = read('docs/reference/runtime-matrix.md').split('## Browser suite\n')[1]!.split('\n## ')[0]!;
  const localImage = /mcr\.microsoft\.com\/playwright:v\d+\.\d+\.\d+-noble@sha256:[a-f0-9]{64}\b/;
  assert.equal(localImage.exec(localRun)?.[0], localImage.exec(browserJob)?.[0], 'local and CI browser runs use one image');
  assert.match(localRun, /docker run --rm --init --ipc=host -e HOME=\/root /);
  assert.doesNotMatch(localRun, /```sh[^`]*playwright install/);
  const browsers = /const engines: Record<string, BrowserType> = \{([a-z, ]+)\}/.exec(read('interop/browser/run.ts'))?.[1]?.split(',').map(s => s.trim()) ?? [];
  assert.deepEqual(browsers, ['chromium', 'firefox', 'webkit']);

  const policy = JSON.parse(read('tools/conformance/runtime-limits.json'));
  type Limit = {id: string; observed: string; items: number[]; platforms?: string[]};
  const limitationBoundary = (entries: Limit[]) => entries.map(entry =>
    `\`${entry.id}\` ${entry.items.length === 1 ? 'item' : 'items'} ${entry.items.join(', ')}${entry.platforms ? ' on ' + entry.platforms.join(', ') : ''}: \`${entry.observed}\`.`).join(' ');
  // Runtime facts without a repository source; Fetch verification derives from the allowlist.
  const noSystemStore = 'No `tls.getCACertificates`, so `cacerts: "os"` returns `discovery/transport_unavailable`.';
  const nativeFacts: Record<string, string> = {
    'node:22.12.0': noSystemStore + ' Empty-query Fetch signing returns `adapter/invalid_request`.',
    'node:22.23.1': 'Empty-query Fetch signing returns `adapter/invalid_request`.',
    'deno:2.5.6': noSystemStore,
  };
  const nativeBoundary = (runtime: string, limits: Limit[] = []) => [
    nativeFacts[runtime],
    limitationBoundary(limits),
    (FETCH_VERIFICATION_RUNTIMES as readonly string[]).includes(runtime)
      ? undefined : 'Fetch verification returns `adapter/invalid_request` outside the measured allowlist.',
  ].filter(Boolean).join(' ');
  const expected: string[][] = tokens.map(version => [`Node ${version}`, version, nativeBoundary(`node:${version}`)]);
  for (const version of denos) expected.push([`Deno ${version}`, version, version === '2.9.7'
    ? 'Denied OS roots check only; without `--allow-sys=ca`, source creation and fetch return `discovery/transport_unavailable`. Full-suite support is not asserted.'
    : nativeBoundary(`deno:${version}`, policy.deno[version])]);
  for (const version of buns) expected.push([`Bun ${version}`, version, nativeBoundary(`bun:${version}`, policy.bun[version])]);
  for (const engine of browsers) {
    const name = engine === 'webkit' ? 'WebKit' : engine[0]!.toUpperCase() + engine.slice(1);
    const versions = Object.keys(policy[engine]);
    assert.equal(versions.length, 1, 'One exact browser release per CI engine');
    const version = versions[0]!;
    const limits = limitationBoundary(policy[engine][version]);
    expected.push([name, version, (limits ? limits + ' ' : '') + 'Browser Fetch verification returns `adapter/invalid_request`.']);
  }
  const table = read('docs/reference/runtime-matrix.md').split('## Tested runtime lanes\n')[1]!.split('## Node floor and engines')[0]!.split('\n').filter(line => line.startsWith('|')).join('\n');
  const rows = table.split('\n').slice(2).map(line => {
    assert.match(line, /^\|.*\|$/);
    const cells = line.slice(1, -1).split('|').map(cell => cell.trim());
    assert.equal(cells.length, 3, 'Every compatibility row has exactly three cells');
    return cells;
  });
  assert.deepEqual(rows, expected, 'Reference runtime, version, and boundary must equal CI and declared limitations');
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.engines.node, '>=' + tokens[0]);
  const browser = JSON.parse(read('interop/browser/package.json'));
  assert.match(browser.devDependencies.playwright, /^\d+\.\d+\.\d+$/);
  assert.equal(browser.devDependencies.playwright, image[1]);
  assert.equal(pkg.devDependencies.playwright, undefined);
  assert.deepEqual(Object.keys(browser.devDependencies), ['playwright']);
  const publish = read('../../.github/workflows/publish.yml');
  assert.match(publish, /workflow_dispatch:/);
  assert.match(publish, /npm stage publish "\$RUNNER_TEMP\/npm-inspected\/package\.tgz" --provenance/);
  assert.doesNotMatch(publish, /uses: \.\/\.github\/workflows\/ci.yml/);
  assert.match(browserJob, /runs-on: ubuntu-24\.04/);
});

test('browser policy validates the whole table and rejects unknown fields', () => {
  const table = JSON.parse(read('tools/conformance/runtime-limits.json'));
  assert.doesNotThrow(() => selectRuntimeLimits(table, process.versions));
  const invalid = structuredClone(table); invalid.webkit['27.2'][0].unknown = true;
  assert.throws(() => selectRuntimeLimits(invalid, process.versions), /invalid_runtime_limits/);
  const browser = read('interop/browser/run.ts');
  assert.match(browser, /Every declared limitation must execute with its exact reason/);
  assert.match(browser, /selectRuntimeLimits\(table, process\.versions\)/);
  assert.match(read('.gitignore'), /interop\/browser\/\.generated\//);
});

test('browser limitation descriptions agree with the registry', () => {
  const table = JSON.parse(read('tools/conformance/runtime-limits.json'));
  const docs = read('docs/reference/corpus-format.md');
  const paragraph = docs.split('The browser suite reads the same file.')[1]!.split('\n\n')[0]!;
  const entries = ['chromium', 'firefox', 'webkit'].flatMap(engine => Object.values(table[engine]).flat()) as {id: string; observed: string; items: number[]; platforms?: string[]}[];
  const documented = [...paragraph.matchAll(/`([a-z_]+\/[A-Za-z0-9_.-]+)`/g)].map(match => match[1]);
  assert.deepEqual(documented.sort(), [...new Set(entries.flatMap(entry => [entry.id, entry.observed]))].sort(), 'corpus guide names every browser limitation and exact outcome');
  for (const entry of entries) {
    assert.deepEqual(entry.items, [1]);
    for (const platform of entry.platforms ?? []) assert.ok(paragraph.includes('`' + platform + '`'));
  }
});

test('Firefox signing is supported and its body allocation bound is documented', () => {
  const table = JSON.parse(read('tools/conformance/runtime-limits.json'));
  assert.deepEqual(table.firefox['157.0'].map((entry: {id: string}) => entry.id), ['custody/ec_pkcs8_without_public_key', 'fetch/manual_redirect']);
  const docs = read('docs/reference/runtime-matrix.md');
  assert.match(docs, /clone\(\)\.arrayBuffer\(\)/);
  assert.match(docs, /maxBytes bounds accepted bytes, not the peak allocation/);
  assert.doesNotMatch(read('README.md'), /fetch\/request_body|fetch\/empty_query/);
});

test('CI exercises denied OS roots on an exact newer Deno without sys permission', () => {
  const ci = read('../../.github/workflows/ci.yml');
  assert.match(ci, /deno: \$\{\{ fromJSON\(needs\.gate\.outputs\.sdk-deno-os-trust\) \}\}/);
  assert.match(ci, /deno-version: \$\{\{ matrix\.deno \}\}/);
  assert.match(ci, /EXPECTED_DENO: \$\{\{ matrix\.deno \}\}/);
  assert.match(ci, /scripts\/toolchain\.sh --installed "deno=\$EXPECTED_DENO"/);
  assert.match(ci, /REQUEST_SEAL_EXPECT_DENIED_ROOTS: .1.\n\s+run: deno test --no-check --allow-read --allow-env=REQUEST_SEAL_EXPECT_DENIED_ROOTS test\/discovery-os-trust\.test\.ts/);
});

test('the WebKit probe includes published RFC 8032 test 1', () => {
  const probe = read('interop/browser/cases.ts');
  assert.match(probe, /d75a980182b10ab7d54bfed3c964073a/);
  assert.match(probe, /e5564300c360ac729086e2cc806e828a/);
  assert.match(probe, /RFC 8032 test 1/);
});

test('browser dependency maintenance covers audit, bounded runtime, and the local cache', () => {
  assert.match(read('../../.github/dependabot.yml'), /"\/sdks\/typescript\/interop\/browser"/);
  const job = read('../../.github/workflows/ci.yml').split('  ts-browsers:\n')[1]!.split('\n  ts-reciprocal:')[0]!;
  assert.match(job, /^\s+timeout-minutes: 5 # Run \d+: \d+s plus \d+s/m);
  assert.match(job, /npm audit --prefix interop\/browser --audit-level=high/);
});
