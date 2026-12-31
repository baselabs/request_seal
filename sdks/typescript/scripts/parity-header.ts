/** Shared provenance line for both parity-table regeneration entry points. */
export const PARITY_HEADER = '// Derived from pinned Elixir reasons and the 2.0.0 supplement; regenerate with scripts/generate-parity.ts or scripts/render-parity.ts --update-table.\n/** The immutable reference release used for the baseline error vocabulary. */\n';

type Entry = {kind: string; layer?: string; reason: string; rule_id: string};
type Fixture = {entries: Entry[]; modules: {kind: string; retryable: {rules: Record<string, unknown>}}[]};

// Elixir 2.0.0 (77ba2b1): signature_base/error.ex, conformance/surfaces.ex
// (framed_fingerprint), replay/error.ex and the replay sweep port in replay.ex.
const supplement = [
  {kind: 'signature_base', reason: 'malformed', rule_id: 'signature_base/malformed'},
  {kind: 'fingerprint', reason: 'invalid_input', rule_id: 'fingerprint/invalid_input'},
  ...['late_replay', 'maintenance_undeclared', 'install_mismatch', 'maintenance_unverified', 'maintenance_overdue', 'externally_managed']
    .map(reason => ({kind: 'replay', reason, rule_id: `replay/${reason}`})),
];

/** Include the 2.0.0 reasons used by the TypeScript library. */
export function parityData(fixture: Fixture) {
  const entries = fixture.entries.flatMap(entry =>
    entry.rule_id === 'core/replay.store_timeout' || entry.rule_id === 'replay/store_timeout'
      ? [{...entry, reason: 'store_indeterminate', rule_id: entry.rule_id.replace('timeout', 'indeterminate')}, entry]
      : [entry]);
  entries.push(...supplement);
  const nonretryable = {kind: 'constant', value: false};
  const replay = Object.fromEntries(supplement.filter(e => e.kind === 'replay').map(e => [e.reason, nonretryable]));
  const retryable = Object.fromEntries(fixture.modules.map(({kind, retryable: {rules}}) => [
    kind,
    kind === 'core' || kind === 'replay'
      ? {...rules, store_indeterminate: nonretryable, ...(kind === 'replay' ? replay : {})}
      : rules,
  ]));
  return {entries, retryable};
}
