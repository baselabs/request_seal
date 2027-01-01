import type {BatchCheck} from './batch.ts';

export type RuntimeLimit = Readonly<{id: string; items: readonly number[]; observed: string; reason: string; platforms?: readonly string[]}>;
export type RuntimeLimits = Readonly<Record<string, Readonly<Record<string, readonly RuntimeLimit[]>>>>;
export const ELIXIR_ONLY_CASES: Readonly<Record<string, string>> = Object.freeze({
  'custody/purpose-family-mismatch': 'Elixir can edit a handle operation family. TypeScript derives the family and freezes the handle.',
  'plug/uninspected-body': 'Plug can retain an unparsed body. The Node adapter inspects captured JSON bytes directly.',
  'discovery/lookup-legacy-fetch-start': 'Elixir can load an older snapshot without not_before. TypeScript snapshots always carry notBefore.',
});
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function platformName(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const [os, arch, extra] = value.split('-');
  return extra === undefined && ['aix', 'android', 'darwin', 'freebsd', 'haiku', 'linux', 'openbsd', 'sunos', 'win32'].includes(os!)
    && ['arm', 'arm64', 'ia32', 'loong64', 'mips', 'mipsel', 'ppc', 'ppc64', 'riscv64', 's390', 's390x', 'x64'].includes(arch!);
}
/** Consumer policy only: validate the whole table, then select version and platform. */
export function selectRuntimeLimits(table: unknown, versions: Readonly<Record<string, string | undefined>>, platform = `${process.platform}-${process.arch}`): readonly RuntimeLimit[] {
  if (!record(table)) throw new Error('invalid_runtime_limits');
  nodeHttpLimits(table);
  for (const [runtime, releases] of Object.entries(table)) {
    if (runtime === 'node_http') continue;
    if (!['bun', 'deno', 'node', 'chromium', 'firefox', 'webkit'].includes(runtime) || !record(releases)) throw new Error('invalid_runtime_limits');
    for (const [version, entries] of Object.entries(releases)) {
      if (!( ['chromium', 'firefox', 'webkit'].includes(runtime) ? /^\d+\.\d+(?:\.\d+){0,2}$/ : /^\d+\.\d+\.\d+$/).test(version) || !Array.isArray(entries)) throw new Error('invalid_runtime_limits');
      const seen = new Set<string>();
      for (const entry of entries) {
        if (!record(entry) || !['id,items,observed,reason', 'id,items,observed,platforms,reason'].includes(Object.keys(entry).sort().join(',')) || typeof entry.id !== 'string' || !/^[a-z_]+\/[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(entry.id) || !Array.isArray(entry.items) || !entry.items.length || typeof entry.observed !== 'string' || !entry.observed.trim() || typeof entry.reason !== 'string' || !entry.reason.trim()) throw new Error('invalid_runtime_limits');
        if (Object.hasOwn(entry, 'platforms') && (!Array.isArray(entry.platforms) || !entry.platforms.length || !entry.platforms.every(platformName) || new Set(entry.platforms).size !== entry.platforms.length)) throw new Error('invalid_runtime_limits');
        for (const item of entry.items) {
          const key = `${entry.id}/${item}`;
          if (!Number.isSafeInteger(item) || item < 1 || seen.has(key)) throw new Error('invalid_runtime_limits');
          seen.add(key);
        }
      }
    }
  }
  // Bun and Deno also expose a Node compatibility version; their own identity wins.
  const runtime = versions.bun ? 'bun' : versions.deno ? 'deno' : 'node';
  const version = versions[runtime];
  const releases = table[runtime];
  return version && record(releases) && Object.hasOwn(releases, version)
    ? (releases[version] as readonly RuntimeLimit[]).filter(entry => !entry.platforms || entry.platforms.includes(platform)) : [];
}

export function classifyRuntimeResult(limits: readonly RuntimeLimit[], id: string, item: string, result: BatchCheck): 'executed' | 'runtime_limited' | 'stale_runtime_limitation' | 'outcome_mismatch' {
  const limit = limits.find(entry => entry.id === id && entry.items.some(n => String(n) === item));
  if (!limit) return result.ok ? 'executed' : 'outcome_mismatch';
  if (result.ok) return 'stale_runtime_limitation';
  return result.expected === 'valid' && record(result.actual) && Object.keys(result.actual).join(',') === 'rule_id' && result.actual.rule_id === limit.observed
    ? 'runtime_limited' : 'outcome_mismatch';
}

/** The adapter boundary requires Node for each listed signed-path case. */
export function nodeHttpLimits(table: unknown): readonly string[] {
  if (!record(table)) throw new Error('invalid_runtime_limits');
  if (!Object.hasOwn(table, 'node_http')) return [];
  const entry = table.node_http;
  if (!record(entry) || Object.keys(entry).sort().join() !== 'cases,reason,runtimes' ||
      !Array.isArray(entry.runtimes) || entry.runtimes.join() !== 'deno,bun' ||
      typeof entry.reason !== 'string' || !entry.reason.trim() || !Array.isArray(entry.cases) ||
      entry.cases.length === 0 || new Set(entry.cases).size !== entry.cases.length ||
      !entry.cases.every(id => typeof id === 'string' && /^plug\/[a-z0-9-]+$/.test(id) && !Object.hasOwn(ELIXIR_ONLY_CASES, id)))
    throw new Error('invalid_runtime_limits');
  return entry.cases;
}
