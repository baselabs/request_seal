/** Shared provenance line for both parity-table regeneration entry points. */
export const PARITY_HEADER = '// Derived from pinned Elixir reasons and the 2.0.0 supplement; regenerate with scripts/generate-parity.ts or scripts/render-parity.ts --update-table.\n/** The immutable reference release used for the baseline error vocabulary. */\n';

type Entry = {kind: string; layer?: string; reason: string; rule_id: string};
type Fixture = {entries: Entry[]; modules: {kind: string; retryable: {rules: Record<string, unknown>}}[]};

// Elixir 2.0.0 (77ba2b1): signature_base/error.ex, conformance/surfaces.ex
// (framed_fingerprint), replay/error.ex, the replay sweep port in replay.ex, and
// error.ex for the core reasons of library replay keys, trusted key purposes, salted key identities and quorums.
// custody/error.ex and jose/error.ex supply the reasons for assigned keys, and custody/error.ex those of signing approval and of an uncommitted derived key.
// idempotency/error.ex and journal/error.ex supply two kinds that the baseline release does not have.
// deny_set.ex and its callers supply the refusals of a listed or unknown key. verification_record.ex supplies the last kind.
// jose/support.ex, jose/jws.ex and jose/jwe supply the reasons for protected members, separate payloads, several signers and late admission.
const added = {
  idempotency: ['invalid_options', 'invalid_message', 'invalid_verification', 'method_not_covered', 'target_not_covered',
    'content_not_checked', 'body_unavailable', 'ambiguous_idempotency_key', 'invalid_store', 'missing_idempotency_key',
    'invalid_idempotency_key', 'invalid_policy', 'invalid_record', 'invalid_response', 'legacy_response',
    'store_unavailable', 'store_indeterminate', 'store_timeout', 'store_full', 'store_failed'],
  journal: ['invalid_message', 'invalid_options', 'credential_field', 'digest_conflict', 'invalid_entry', 'operation_key_mismatch',
    'limit', 'invalid_store', 'invalid_outcome', 'journal_corrupt', 'already_answered', 'signer_mismatch', 'signing_failed',
    'store_unavailable', 'store_indeterminate', 'store_timeout', 'store_full', 'store_failed'],
};
const records = ['not_accepted', 'invalid_record'];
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
  ...Object.entries(added).flatMap(([kind, reasons]) => reasons.map(reason => ({kind, reason, rule_id: `${kind}/${reason}`}))),
  {kind: 'core', layer: 'input', reason: 'issued_for_mismatch', rule_id: 'core/input.issued_for_mismatch'},
  {kind: 'jose', layer: 'key', reason: 'issued_for_mismatch', rule_id: 'jose/key.issued_for_mismatch'},
  ...['issued_for_mismatch', 'digest_mismatch', 'key_fingerprint_unknown', 'gate_malformed_base', 'gate_coverage', 'gate_window', 'gate_denied',
    'gate_unavailable', 'gate_mismatch', 'gate_spent', 'gate_store_failed', 'gate_unrecorded', 'unavailable']
    .map(reason => ({kind: 'custody', reason, rule_id: `custody/${reason}`})),
  ...['core', 'jose'].flatMap(kind => ['input', 'key'].flatMap(layer => ['key_denied', 'key_fingerprint_unknown']
    .map(reason => ({kind, layer, reason, rule_id: `${kind}/${layer}.${reason}`})))),
  ...['crypto/key_denied', 'crypto/key_fingerprint_unknown', 'custody/key_denied']
    .map(rule_id => {
      const [kind, reason] = rule_id.split('/') as [string, string];
      return {kind, reason, rule_id};
    }),
  ...records.map(reason => ({kind: 'verification_record', reason, rule_id: `verification_record/${reason}`})),
  ...['input.deadline_exceeded', 'input.unexpected_member', 'input.protected_mismatch', 'input.unexpected_payload', 'input.payload_mismatch', 'crypto.quorum_not_met']
    .map(rule => {
      const [layer, reason] = rule.split('.') as [string, string];
      return {kind: 'jose', layer, reason, rule_id: `jose/${rule}`};
    }),
  ...['key_not_valid_at', 'embedded_key_mismatch', 'not_cached']
    .map(reason => ({kind: 'discovery', reason, rule_id: `discovery/${reason}`})),
  ...['single_attempt_required', 'request_not_sent']
    .map(reason => ({kind: 'adapter', reason, rule_id: `adapter/${reason}`})),
  ...['profile.method_not_permitted', 'profile.target_mismatch', 'profile.unexpected_label', 'profile.invalid_signature_params', 'profile.window_exceeded', 'profile.idempotency_key_required', 'profile.unexpected_idempotency_key', 'profile.invalid_idempotency_key', 'profile.body_not_empty', 'profile.body_required', 'profile.unexpected_grant', 'profile.incomplete_grant', 'profile.invalid_header', 'profile.invalid_nonce', 'profile.invalid_keyid', 'profile.invalid_related_request', 'profile.test_key_rejected', 'profile.origin_mismatch', 'input.body_unavailable']
    .map(rule => {
      const [layer, reason] = rule.split('.') as [string, string];
      return {kind: 'core', layer, reason, rule_id: `core/${rule}`};
    }),
  ...['unverified', 'path_not_covered', 'path_rewritten', 'ambiguous_path', 'template_mismatch', 'invalid_scope',
    'scope_in_header', 'scope_in_query', 'invalid_query', 'scope_in_body', 'body_uninspected', 'tenant_mismatch',
    'tenant_lookup_timeout', 'already_scoped']
    .map(reason => ({kind: 'adapter', reason, rule_id: `adapter/${reason}`})),
  {kind: 'core', layer: 'binding', reason: 'scope_unbound', rule_id: 'core/binding.scope_unbound'},
];
const retryableSupplement: ReadonlySet<string> = new Set(['custody/gate_unavailable', 'jose/input.deadline_exceeded']);

/** Include the 2.0.0 reasons used by the TypeScript library. */
export function parityData(fixture: Fixture) {
  const entries = fixture.entries.flatMap(entry =>
    entry.rule_id === 'core/replay.store_timeout' || entry.rule_id === 'replay/store_timeout'
      ? [{...entry, reason: 'store_indeterminate', rule_id: entry.rule_id.replace('timeout', 'indeterminate')}, entry]
      : [entry]);
  entries.push(...supplement);
  const nonretryable = {kind: 'constant', value: false};
  const supplementRules = (kind: string) => Object.fromEntries(supplement.filter(e => e.kind === kind)
    .map(e => [e.reason, {kind: 'constant', value: retryableSupplement.has(e.rule_id)}]));
  const retryable = Object.fromEntries(fixture.modules.map(({kind, retryable: {rules}}) => [
    kind,
    kind === 'core' || kind === 'replay' ? {...rules, store_indeterminate: nonretryable, ...supplementRules(kind)}
      : kind === 'custody' || kind === 'jose' || kind === 'discovery' || kind === 'adapter' ? {...rules, ...supplementRules(kind)}
      : rules,
  ]));
  for (const kind of [...Object.keys(added), 'verification_record']) retryable[kind] = supplementRules(kind);
  return {entries, retryable};
}
