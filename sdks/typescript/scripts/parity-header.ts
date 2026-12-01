/** Shared provenance line for both parity-table regeneration entry points. */
export const PARITY_HEADER = '// Derived from pinned Elixir reasons and the current replay outcome; regenerate with scripts/generate-parity.ts or scripts/render-parity.ts --update-table.\n/** The immutable reference release used for the baseline error vocabulary. */\n';

type Entry = {kind: string; layer?: string; reason: string; rule_id: string};
type Fixture = {entries: Entry[]; modules: {kind: string; retryable: {rules: Record<string, unknown>}}[]};

/** Include the replay result shared with the current Elixir library. */
export function parityData(fixture: Fixture) {
  const entries = fixture.entries.flatMap(entry =>
    entry.rule_id === 'core/replay.store_timeout' || entry.rule_id === 'replay/store_timeout'
      ? [{...entry, reason: 'store_indeterminate', rule_id: entry.rule_id.replace('timeout', 'indeterminate')}, entry]
      : [entry]);
  const retryable = Object.fromEntries(fixture.modules.map(({kind, retryable: {rules}}) => [
    kind,
    kind === 'core' || kind === 'replay'
      ? {...rules, store_indeterminate: {kind: 'constant', value: false}}
      : rules,
  ]));
  return {entries, retryable};
}
