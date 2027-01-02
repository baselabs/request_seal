import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ERROR_PARITY, ERROR_RETRYABLE, ELIXIR_ERROR_PIN } from '../src/errors/parity.ts';
import { coreError, custodyError, discoveryError, joseError, adapterError, messageError, structuredFieldsError, signatureBaseError, digestError, fingerprintError, cryptoError, replayError, idempotencyError, journalError, verificationRecordError, decisionEvidenceError, isRequestSealError } from '../src/errors/types.ts';
import { renderParity } from '../scripts/render-parity.ts';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/elixir-reasons-77ba2b1.json', import.meta.url), 'utf8'));
const elixirOnly = ['crypto/certificate_not_valid_at', 'crypto/invalid_certificate_chain', 'jose/internal.internal_failure'];
const supplement = ['core/input.body_unavailable', 'core/replay.limit', 'decision_evidence/invalid_evidence', 'decision_evidence/not_captured', 'decision_evidence/unsupported_kind', 'decision_evidence/untrusted_operator', 'decision_evidence/untrusted_partner', 'jose/input.audience_mismatch', 'jose/input.client_mismatch', 'jose/input.expiration_too_far', 'jose/input.invalid_claims', 'jose/input.issued_in_future', 'jose/input.issuer_mismatch', 'jose/input.missing_claim', 'jose/input.not_yet_valid', 'jose/input.subject_mismatch', 'jose/input.tenant_mismatch', 'jose/input.unsupported_claim', 'replay/externally_managed'];

test('the pinned Elixir vocabulary and TypeScript supplement account for every rule', () => {
  assert.equal(ELIXIR_ERROR_PIN, '77ba2b1f9affd7d58eeb95856279fc0396afc2c3');
  assert.equal(fixture.commit, ELIXIR_ERROR_PIN);
  const reference: string[] = fixture.entries.map((entry: {rule_id: string}) => entry.rule_id);
  const typescript: string[] = ERROR_PARITY.map(entry => entry.rule_id);
  assert.equal(reference.length, 357);
  assert.equal(fixture.modules.reduce((n: number, m: {reasons: string[]}) => n + m.reasons.length, 0), 347);
  assert.equal(new Set(reference).size, reference.length);
  assert.equal(new Set(typescript).size, typescript.length);
  assert.ok(reference.includes('core/crypto.invalid_signature'));
  assert.deepEqual(reference.filter(rule => !typescript.includes(rule)).sort(), elixirOnly);
  assert.deepEqual(typescript.filter(rule => !reference.includes(rule)).sort(), supplement);
  const doc = renderParity();
  for (const rule of elixirOnly) assert.ok(doc.includes(`- \`${rule}\`.`), rule);
});
test('parity documentation is generated from the same table', () => {
  assert.equal(readFileSync(new URL('../docs/reference/error-parity.md', import.meta.url), 'utf8'), renderParity());
});
test('error shapes, closed fields, branding and retryability match the pinned structs', () => {
  for (const m of fixture.modules) {
    for (const entry of fixture.entries.filter((e: {kind: string; rule_id: string}) => e.kind === m.kind && !elixirOnly.includes(e.rule_id))) {
      const reason = entry.reason;
      const factories = {message: messageError, structured_fields: structuredFieldsError, signature_base: signatureBaseError, digest: digestError, fingerprint: fingerprintError, crypto: cryptoError, custody: custodyError, discovery: discoveryError, replay: replayError, idempotency: idempotencyError, journal: journalError, verification_record: verificationRecordError};
      const factory = factories[m.kind as keyof typeof factories] as ((r: never) => object) | undefined;
      const e = m.kind === 'core' ? coreError(reason, entry.layer) : m.kind === 'jose' ? joseError(reason, entry.layer) : m.kind === 'adapter' ? adapterError(reason, 'req', 'sign', 1) : factory!(reason as never);
      assert.ok(isRequestSealError(e)); assert.ok(Object.isFrozen(e)); assert.equal(e instanceof Error, false);
      const fields = m.kind === 'fingerprint' ? ['reason'] : m.kind === 'verification_record' ? ['reason', 'retryable'] : m.fields;
      assert.deepEqual(Object.keys(e).sort(), ['kind', ...fields].sort());
      if ('retryable' in e) assert.equal(e.retryable, m.retryable.constructor.includes(reason));
      if ('correlation' in e && m.kind !== 'jose') assert.match(e.correlation as string, /^[a-f0-9]{16}$/);
    }
  }
  assert.equal(isRequestSealError({kind: 'core', reason: 'invalid_signature'}), false);
  assert.equal(coreError('invalid_signature', 'crypto', 'caller secret' as never).detail, null);
  assert.throws(() => adapterError('invalid_request', 'req', 'capture', 0, {bytes: new Uint8Array([1])} as never), TypeError);
});
test('stored-response, journal and record errors are branded, frozen and carry only a nonretryable reason', () => {
  for (const error of [idempotencyError('legacy_response'), journalError('journal_corrupt'), verificationRecordError('invalid_record'), decisionEvidenceError('invalid_evidence')]) {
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
