/** Shared provenance line for both parity-table regeneration entry points. */
export const PARITY_HEADER = '// Derived from pinned Elixir reasons and the 2.0.0 supplement; regenerate with scripts/generate-parity.ts or scripts/render-parity.ts --update-table.\n/** The immutable reference release used for the baseline error vocabulary. */\n';

type Entry = {kind: string; layer?: string; reason: string; rule_id: string};
type Fixture = {entries: Entry[]; modules: {kind: string; retryable: {rules: Record<string, unknown>}}[]};

// Elixir 2.0.0 (77ba2b1): signature_base/error.ex, conformance/surfaces.ex
// (framed_fingerprint), replay/error.ex, the replay sweep port in replay.ex, and
// error.ex for the core reasons of library replay keys, trusted key purposes, salted key identities and quorums.
const supplement: Entry[] = [
  {kind: 'signature_base', reason: 'malformed', rule_id: 'signature_base/malformed'},
  {kind: 'fingerprint', reason: 'invalid_input', rule_id: 'fingerprint/invalid_input'},
  ...['late_replay', 'maintenance_undeclared', 'install_mismatch', 'maintenance_unverified', 'maintenance_overdue', 'externally_managed']
    .map(reason => ({kind: 'replay', reason, rule_id: `replay/${reason}`})),
  ...['key.algorithm_mismatch', 'key.key_issued_for_mismatch', 'key.key_identity_changed', 'replay.ambiguous_replay_scope', 'replay.replay_identity_mismatch', 'replay.limit',
    'replay.late_replay', 'replay.maintenance_undeclared', 'replay.install_mismatch', 'replay.maintenance_unverified', 'replay.maintenance_overdue',
    'input.invalid_quorum', 'quorum.deadline', 'quorum.quorum_not_met', 'quorum.binding_unsatisfied', 'quorum.nonqualifying_signature', 'quorum.unexpected_signature', 'quorum.ambiguous_key_identity', 'negotiation.negotiation_unfulfilled']
    .map(rule => {
      const [layer, reason] = rule.split('.') as [string, string];
      return {kind: 'core', layer, reason, rule_id: `core/${rule}`};
    }),
];

/** Include the 2.0.0 reasons used by the TypeScript library. */
export function parityData(fixture: Fixture) {
  const entries = fixture.entries.flatMap(entry =>
    entry.rule_id === 'core/replay.store_timeout' || entry.rule_id === 'replay/store_timeout'
      ? [{...entry, reason: 'store_indeterminate', rule_id: entry.rule_id.replace('timeout', 'indeterminate')}, entry]
      : [entry]);
  entries.push(...supplement);
  const nonretryable = {kind: 'constant', value: false};
  const added = (kind: string) => Object.fromEntries(supplement.filter(e => e.kind === kind).map(e => [e.reason, nonretryable]));
  const retryable = Object.fromEntries(fixture.modules.map(({kind, retryable: {rules}}) => [
    kind,
    kind === 'core' || kind === 'replay'
      ? {...rules, store_indeterminate: nonretryable, ...added(kind)}
      : rules,
  ]));
  return {entries, retryable};
}
