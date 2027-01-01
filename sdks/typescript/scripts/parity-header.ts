/** Shared provenance line for both parity-table regeneration entry points. */
export const PARITY_HEADER = '// Derived from the pinned Elixir vocabulary and the TypeScript supplement. Regenerate with scripts/generate-parity.ts or scripts/render-parity.ts --update-table.\n/** The immutable reference release used for the baseline error vocabulary. */\n';

type Entry = {kind: string; layer?: string; reason: string; rule_id: string};
type Fixture = {entries: Entry[]; modules: {kind: string; retryable: {rules: Record<string, unknown>}}[]};

/** Elixir-only rules and the operations that produce them. */
export const elixirOnlyRules: Readonly<Record<string, string>> = Object.freeze({
  'crypto/certificate_not_valid_at': 'Elixir checks the evaluation time against a certificate path.',
  'crypto/invalid_certificate_chain': 'Elixir validates the certificate path before importing its public key.',
  'jose/internal.internal_failure': 'Elixir reports a broken Erlang process lifecycle while a JWE opens.',
});

const supplement: {entry: Entry; explanation: string}[] = [
  {
    entry: {kind: 'core', layer: 'input', reason: 'body_unavailable', rule_id: 'core/input.body_unavailable'},
    explanation: 'The TypeScript Bounded Authority profiles check for a retained body at the input layer.',
  },
  {
    entry: {kind: 'core', layer: 'replay', reason: 'limit', rule_id: 'core/replay.limit'},
    explanation: 'Elixir forwards the raw commitment failure through a tagged throw and a catch binding that the call-site extractor cannot follow.',
  },
  {
    entry: {kind: 'replay', reason: 'externally_managed', rule_id: 'replay/externally_managed'},
    explanation: 'The Elixir sweep port returns a bare atom outside the Replay.Error union.',
  },
];

/** Map the extracted Elixir vocabulary onto the errors exposed by TypeScript. */
export function parityData(fixture: Fixture) {
  const rules = new Set(fixture.entries.map(entry => entry.rule_id));
  for (const rule of Object.keys(elixirOnlyRules))
    if (!rules.has(rule)) throw new Error(`Elixir-only rule missing from the extraction: ${rule}`);
  for (const {entry, explanation} of supplement)
    if (rules.has(entry.rule_id)) throw new Error(`Stale supplement: ${entry.rule_id}. ${explanation}`);

  const entries = fixture.entries.filter(entry => !Object.hasOwn(elixirOnlyRules, entry.rule_id));
  entries.push(...supplement.map(({entry}) => entry));
  const reasons = new Map<string, Set<string>>();
  for (const {kind, reason} of entries) {
    const names = reasons.get(kind) ?? new Set<string>();
    names.add(reason);
    reasons.set(kind, names);
  }
  const retryable = Object.fromEntries(fixture.modules.map(({kind, retryable: {rules}}) => [
    kind, Object.fromEntries(Object.entries(rules).filter(([reason]) => reasons.get(kind)?.has(reason))),
  ]));
  for (const {entry: {kind, reason}} of supplement)
    retryable[kind]![reason] ??= {kind: 'constant', value: false};
  return {entries, retryable};
}
