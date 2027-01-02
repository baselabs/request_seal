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
  {
    entry: {kind: 'decision_evidence', reason: 'invalid_evidence', rule_id: 'decision_evidence/invalid_evidence'},
    explanation: 'The decision statement or supplied review input fails authentication or a format or consistency check.',
  },
  {
    entry: {kind: 'decision_evidence', reason: 'not_captured', rule_id: 'decision_evidence/not_captured'},
    explanation: 'The result does not carry eligible captured request evidence or its directory resolution does not match.',
  },
  {
    entry: {kind: 'decision_evidence', reason: 'unsupported_kind', rule_id: 'decision_evidence/unsupported_kind'},
    explanation: 'The statement names a decision kind this reader does not support.',
  },
  {
    entry: {kind: 'decision_evidence', reason: 'untrusted_operator', rule_id: 'decision_evidence/untrusted_operator'},
    explanation: 'The operator key is missing or differs from the independently trusted key.',
  },
  {
    entry: {kind: 'decision_evidence', reason: 'untrusted_partner', rule_id: 'decision_evidence/untrusted_partner'},
    explanation: 'An attachment has no matching independently trusted partner pin.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'audience_mismatch', rule_id: 'jose/input.audience_mismatch'},
    explanation: 'The authenticated audience does not match the selected recipient rule.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'client_mismatch', rule_id: 'jose/input.client_mismatch'},
    explanation: 'The ID-JAG client identifier differs from the enrolled client.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'expiration_too_far', rule_id: 'jose/input.expiration_too_far'},
    explanation: 'The JWT expiration is beyond the configured future bound.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'invalid_claims', rule_id: 'jose/input.invalid_claims'},
    explanation: 'JWT claims fail the JSON, type or consistency rules.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'issued_in_future', rule_id: 'jose/input.issued_in_future'},
    explanation: 'The JWT issuance time exceeds the clock and skew bound.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'issuer_mismatch', rule_id: 'jose/input.issuer_mismatch'},
    explanation: 'The authenticated issuer differs from the enrolled issuer.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'missing_claim', rule_id: 'jose/input.missing_claim'},
    explanation: 'An enrollment requires a JWT claim that is absent.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'not_yet_valid', rule_id: 'jose/input.not_yet_valid'},
    explanation: 'The JWT start time exceeds the lower clock endpoint and skew.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'subject_mismatch', rule_id: 'jose/input.subject_mismatch'},
    explanation: 'The authenticated subject differs from the configured subject.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'tenant_mismatch', rule_id: 'jose/input.tenant_mismatch'},
    explanation: 'The ID-JAG tenant claim violates the tenant enrollment.',
  },
  {
    entry: {kind: 'jose', layer: 'input', reason: 'unsupported_claim', rule_id: 'jose/input.unsupported_claim'},
    explanation: 'The JWT carries a claim this profile refuses.',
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
    (retryable[kind] ??= {})[reason] ??= {kind: 'constant', value: false};
  return {entries, retryable};
}
