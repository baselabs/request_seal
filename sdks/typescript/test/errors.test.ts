import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ERROR_PARITY, ERROR_RETRYABLE, ELIXIR_ERROR_PIN } from '../src/errors/parity.ts';
const fixture = JSON.parse(readFileSync(new URL('./fixtures/elixir-reasons-511fed1.json', import.meta.url), 'utf8'));
test('every pinned Elixir reason has a unique parity rule, including the known positive', () => {
  assert.equal(ELIXIR_ERROR_PIN, '511fed142044ccea28bdcbb317c091cb2c8a515d');
  assert.equal(fixture.commit, ELIXIR_ERROR_PIN);
  assert.ok(fixture.entries.some((e: {rule_id: string}) => e.rule_id === 'core/crypto.invalid_signature'));
  assert.equal(fixture.entries.length, 217);
  assert.equal(fixture.modules.reduce((n: number, m: {reasons: string[]}) => n + m.reasons.length, 0), 216);
  const replayReasons = ['late_replay', 'maintenance_undeclared', 'install_mismatch', 'maintenance_unverified', 'maintenance_overdue', 'externally_managed'];
  const coreRules = ['key.algorithm_mismatch', 'key.key_issued_for_mismatch', 'key.key_identity_changed', 'replay.ambiguous_replay_scope', 'replay.replay_identity_mismatch', 'replay.limit',
    'replay.late_replay', 'replay.maintenance_undeclared', 'replay.install_mismatch', 'replay.maintenance_unverified', 'replay.maintenance_overdue',
    'input.invalid_quorum', 'quorum.deadline', 'quorum.quorum_not_met', 'quorum.binding_unsatisfied', 'quorum.nonqualifying_signature', 'quorum.unexpected_signature', 'quorum.ambiguous_key_identity', 'negotiation.negotiation_unfulfilled'];
  const source = (file: string) => readFileSync(new URL(file, new URL('../../../', import.meta.url)), 'utf8');
  const kinds: Record<string, string[]> = {};
  // Each error module declares its closed vocabulary as one union type.
  for (const kind of ['idempotency', 'journal']) {
    const union = /@type reason ::([\s\S]*?)\n\n/.exec(source(`lib/request_seal/${kind}/error.ex`))![1]!;
    kinds[kind] = [...union.matchAll(/:([a-z_]+)/g)].map(match => match[1]!);
  }
  assert.equal(kinds.idempotency!.length, 20);
  assert.equal(kinds.journal!.length, 18);
  const custodyReasons = ['issued_for_mismatch', 'digest_mismatch', 'key_fingerprint_unknown', 'gate_malformed_base', 'gate_coverage', 'gate_window', 'gate_denied',
    'gate_unavailable', 'gate_mismatch', 'gate_spent', 'gate_store_failed', 'gate_unrecorded', 'unavailable'];
  const denials = ['key_denied', 'key_fingerprint_unknown'], recordReasons = ['not_accepted', 'invalid_record'];
  const joseRules = ['input.deadline_exceeded', 'input.unexpected_member', 'input.protected_mismatch', 'input.unexpected_payload', 'input.payload_mismatch', 'crypto.quorum_not_met'];
  const discoveryReasons = ['key_not_valid_at', 'embedded_key_mismatch', 'not_cached'] as const;
  const adapterReasons = ['single_attempt_required', 'request_not_sent'] as const;
  const scopeReasons = ['unverified', 'path_not_covered', 'path_rewritten', 'ambiguous_path', 'template_mismatch',
    'invalid_scope', 'scope_in_header', 'scope_in_query', 'invalid_query', 'scope_in_body',
    'body_uninspected', 'tenant_mismatch', 'tenant_lookup_timeout', 'already_scoped'] as const;
  const profileRules = ['method_not_permitted', 'target_mismatch', 'unexpected_label', 'invalid_signature_params', 'window_exceeded', 'idempotency_key_required', 'unexpected_idempotency_key', 'invalid_idempotency_key', 'body_not_empty', 'body_required', 'unexpected_grant', 'incomplete_grant', 'invalid_header', 'invalid_nonce', 'invalid_keyid', 'invalid_related_request', 'test_key_rejected', 'origin_mismatch'];
  const supplement = [
    {kind: 'core', layer: 'replay', reason: 'store_indeterminate', rule_id: 'core/replay.store_indeterminate'},
    {kind: 'replay', reason: 'store_indeterminate', rule_id: 'replay/store_indeterminate'},
    {kind: 'signature_base', reason: 'malformed', rule_id: 'signature_base/malformed'},
    {kind: 'fingerprint', reason: 'invalid_input', rule_id: 'fingerprint/invalid_input'},
    ...replayReasons.map(reason => ({kind: 'replay', reason, rule_id: `replay/${reason}`})),
    ...coreRules.map(rule => ({kind: 'core', layer: rule.split('.')[0], reason: rule.split('.')[1], rule_id: `core/${rule}`})),
    ...Object.entries(kinds).flatMap(([kind, reasons]) => reasons.map(reason => ({kind, reason, rule_id: `${kind}/${reason}`}))),
    {kind: 'core', layer: 'input', reason: 'issued_for_mismatch', rule_id: 'core/input.issued_for_mismatch'},
    {kind: 'jose', layer: 'key', reason: 'issued_for_mismatch', rule_id: 'jose/key.issued_for_mismatch'},
    ...custodyReasons.map(reason => ({kind: 'custody', reason, rule_id: `custody/${reason}`})),
    ...['core', 'jose'].flatMap(kind => ['input', 'key'].flatMap(layer => denials.map(reason => ({kind, layer, reason, rule_id: `${kind}/${layer}.${reason}`})))),
    ...denials.map(reason => ({kind: 'crypto', reason, rule_id: `crypto/${reason}`})),
    {kind: 'custody', reason: 'key_denied', rule_id: 'custody/key_denied'},
    ...recordReasons.map(reason => ({kind: 'verification_record', reason, rule_id: `verification_record/${reason}`})),
    ...joseRules.map(rule => ({kind: 'jose', layer: rule.split('.')[0], reason: rule.split('.')[1], rule_id: `jose/${rule}`})),
    ...discoveryReasons.map(reason => ({kind: 'discovery', reason, rule_id: `discovery/${reason}`})),
    ...adapterReasons.map(reason => ({kind: 'adapter', reason, rule_id: `adapter/${reason}`})),
    ...profileRules.map(reason => ({kind: 'core', layer: 'profile', reason, rule_id: `core/profile.${reason}`})),
    {kind: 'core', layer: 'input', reason: 'body_unavailable', rule_id: 'core/input.body_unavailable'},
    ...scopeReasons.map(reason => ({kind: 'adapter', reason, rule_id: `adapter/${reason}`})),
    {kind: 'core', layer: 'binding', reason: 'scope_unbound', rule_id: 'core/binding.scope_unbound'},
  ];
  // Elixir RequestSeal 2.0.0 is built from this commit. Read only the declarations
  // and adapter outcomes that supply the new vocabulary, independently of the generator.
  assert.match(source('lib/request_seal/signature_base/error.ex'), /\| :malformed\b/);
  assert.match(source('test/support/conformance/surfaces.ex'), /\{:error, :invalid_input\} -> \{:error, "fingerprint\/invalid_input"\}/);
  for (const reason of replayReasons.slice(0, -1)) assert.match(source('lib/request_seal/replay/error.ex'), new RegExp(`\\| :${reason}\\b`));
  assert.match(source('lib/request_seal/replay/pair.ex'), /sweep, \{:error, :externally_managed\}/);
  // error.ex documents each core reason inside the paragraph of its layer.
  const layers = source('lib/request_seal/error.ex').split(/^  \* (?:Web Bot Auth |AshOnetime )?`:/m);
  for (const rule of coreRules) {
    const [layer, reason] = rule.split('.') as [string, string];
    if (reason === 'key_identity_changed') {
      // error.ex has this reason only in its type; authentication.ex raises it at the key layer.
      assert.match(source('lib/request_seal/error.ex'), /\| :key_identity_changed\b/);
      assert.match(source('lib/request_seal/authentication.ex'), /:key_identity_changed, :key\)/);
      continue;
    }
    assert.ok(layers.some(text => text.startsWith(`${layer}\``) && text.includes(`\`:${reason}\``)), rule);
  }
  for (const reason of profileRules)
    assert.match(source('lib/request_seal/error.ex'), new RegExp(`:${reason}\\b`));
  assert.ok(layers.some(text => text.startsWith('binding`') && text.includes('`:scope_unbound`')));
  assert.match(source('lib/request_seal/authority/wire.ex'), /def unwrap\(\{:error, %\{reason: reason\}\}\), do: fail\(reason, :input\)/);
  for (const reason of custodyReasons) assert.match(source('lib/request_seal/custody/error.ex'), new RegExp(`:${reason}\\b`), reason);
  assert.match(source('lib/request_seal/jose/error.ex'), /:issued_for_mismatch\b/);
  assert.match(source('lib/request_seal/jose/jws.ex'), /:issued_for_mismatch, :key\)/);
  assert.match(source('lib/request_seal/error.ex'), /:issued_for_mismatch\b/);
  for (const reason of denials) {
    for (const file of ['error.ex', 'jose/error.ex', 'crypto/error.ex', 'custody/error.ex'])
      assert.match(source(`lib/request_seal/${file}`), new RegExp(`\\b${reason}\\b`), file);
  }
  for (const reason of recordReasons) assert.match(source('lib/request_seal/verification_record.ex'), new RegExp(`\\{:error, :${reason}\\}`), reason);
  for (const reason of ['unexpected_member', 'protected_mismatch']) assert.match(source('lib/request_seal/jose/support.ex'), new RegExp(`:${reason}\\s*\\)`), reason);
  for (const call of ['payload_wire == "", :unexpected_payload)', 'payload == common, :payload_mismatch)', ':quorum_not_met, :crypto)']) assert.ok(source('lib/request_seal/jose/jws.ex').includes(call), call);
  assert.match(source('lib/request_seal/jose/jwe/coordinator.ex'), /:deadline_exceeded, :input/);
  const rules = new Set(supplement.map(entry => entry.rule_id));
  assert.equal(new Set(ERROR_PARITY.map(e => e.rule_id)).size, fixture.entries.length + supplement.length);
  assert.deepEqual(ERROR_PARITY.filter(e => !rules.has(e.rule_id)), fixture.entries);
  assert.deepEqual(ERROR_PARITY.filter(e => rules.has(e.rule_id)), supplement);
  const retryable = Object.fromEntries(fixture.modules.map((m: {kind: string; retryable: {rules: Record<string, unknown>}}) => [m.kind, {...m.retryable.rules}]));
  for (const kind of ['core', 'replay']) retryable[kind].store_indeterminate = {kind: 'constant', value: false};
  for (const reason of [...coreRules.map(rule => rule.split('.')[1]!), ...profileRules, 'body_unavailable', 'scope_unbound']) retryable.core[reason] = {kind: 'constant', value: false};
  for (const reason of replayReasons) retryable.replay[reason] = {kind: 'constant', value: false};
  retryable.core.issued_for_mismatch = retryable.jose.issued_for_mismatch = {kind: 'constant', value: false};
  for (const reason of custodyReasons) retryable.custody[reason] = {kind: 'constant', value: reason === 'gate_unavailable'};
  for (const reason of denials) retryable.core[reason] = retryable.jose[reason] = retryable.custody[reason] = {kind: 'constant', value: false};
  for (const rule of joseRules) retryable.jose[rule.split('.')[1]!] = {kind: 'constant', value: rule === 'input.deadline_exceeded'};
  for (const reason of discoveryReasons) {
    assert.match(source('lib/request_seal/discovery/error.ex'), new RegExp(`\\b${reason}\\b`));
    retryable.discovery[reason] = {kind: 'constant', value: false};
    const error = discoveryError(reason);
    assert.equal(isRequestSealError(error), true);
    assert.equal(error.retryable, false);
  }
  for (const reason of [...adapterReasons, ...scopeReasons]) {
    assert.ok(source('lib/request_seal/adapter/error.ex').includes(`| :${reason}`));
    retryable.adapter[reason] = {kind: 'constant', value: false};
    const stage = reason === 'request_not_sent' ? 'transport' : reason === 'single_attempt_required' ? 'attach' : 'scope';
    const error = adapterError(reason, 'node-http', stage, stage === 'transport' ? 1 : 0);
    assert.ok(isRequestSealError(error));
    assert.equal(error.stage, stage);
    assert.equal(error.source, null);
    assert.equal(error.retryable, false);
  }
  for (const [kind, reasons] of Object.entries({...kinds, verification_record: recordReasons}))
    retryable[kind] = Object.fromEntries(reasons.map(reason => [reason, {kind: 'constant', value: false}]));
  assert.deepEqual(ERROR_RETRYABLE, retryable);
});
import { coreError, custodyError, discoveryError, joseError, adapterError, messageError, structuredFieldsError, signatureBaseError, digestError, cryptoError, replayError, idempotencyError, journalError, verificationRecordError, isRequestSealError } from '../src/errors/types.ts';
import { renderParity } from '../scripts/render-parity.ts';
test('parity documentation is generated from the same table', () => {
  assert.equal(readFileSync(new URL('../docs/reference/error-parity.md', import.meta.url), 'utf8'), renderParity());
});
test('error shapes, closed fields, branding and retryability match the pinned structs', () => {
  for (const m of fixture.modules) {
    for (const entry of fixture.entries.filter((e: {kind: string}) => e.kind === m.kind)) {
      const reason = entry.reason;
      const factories = {message: messageError, structured_fields: structuredFieldsError, signature_base: signatureBaseError, digest: digestError, crypto: cryptoError, custody: custodyError, discovery: discoveryError, replay: replayError};
      const factory = factories[m.kind as keyof typeof factories] as ((r: never) => object) | undefined;
      const e = m.kind === 'core' ? coreError(reason, entry.layer) : m.kind === 'jose' ? joseError(reason, entry.layer) : m.kind === 'adapter' ? adapterError(reason, 'req', 'sign', 1) : factory!(reason as never);
      assert.ok(isRequestSealError(e)); assert.ok(Object.isFrozen(e)); assert.equal(e instanceof Error, false);
      assert.deepEqual(Object.keys(e).sort(), ['kind', ...m.fields].sort());
      if ('retryable' in e) assert.equal(e.retryable, m.retryable.constructor.includes(reason));
      if ('correlation' in e && m.kind !== 'jose') assert.match(e.correlation as string, /^[a-f0-9]{16}$/);
    }
  }
  assert.equal(isRequestSealError({kind: 'core', reason: 'invalid_signature'}), false);
  assert.equal(coreError('invalid_signature', 'crypto', 'caller secret' as never).detail, null);
  assert.throws(() => adapterError('invalid_request', 'req', 'capture', 0, {bytes: new Uint8Array([1])} as never), TypeError);
});
test('stored-response, journal and record errors are branded, frozen and carry only a nonretryable reason', () => {
  for (const error of [idempotencyError('legacy_response'), journalError('journal_corrupt'), verificationRecordError('invalid_record')]) {
    assert.ok(isRequestSealError(error));
    assert.ok(Object.isFrozen(error));
    assert.deepEqual(Object.keys(error), ['kind', 'reason', 'retryable']);
    assert.equal(error.retryable, false);
  }
  assert.throws(() => idempotencyError('journal_corrupt' as never), TypeError);
  assert.throws(() => journalError('legacy_response' as never), TypeError);
  assert.throws(() => verificationRecordError('journal_corrupt' as never), TypeError);
});
test('an unavailable approval port is the only retryable signing approval refusal', () => {
  assert.equal(custodyError('gate_unavailable').retryable, true);
  for (const reason of ['gate_denied', 'gate_spent', 'gate_store_failed', 'issued_for_mismatch', 'digest_mismatch'] as const)
    assert.equal(custodyError(reason).retryable, false);
});
test('parity data cannot be rewritten through the public API', () => {
  assert.ok(Object.isFrozen(ERROR_PARITY));
  for (const entry of ERROR_PARITY) assert.ok(Object.isFrozen(entry));
});

test('retryable documentation renders each constant and status-derived rule from parity data', () => {
  const doc = renderParity();
  for (const [kind, rules] of Object.entries(ERROR_RETRYABLE)) {
    for (const [reason, rule] of Object.entries(rules)) if (rule.kind === 'constant' && rule.value) assert.ok(doc.includes(`${kind}/${reason}`));
  }
  const status = ERROR_RETRYABLE.discovery.unexpected_status;
  assert.ok(doc.includes(`discovery/unexpected_status: ${status.minimum} to ${status.maximum}`));
});
