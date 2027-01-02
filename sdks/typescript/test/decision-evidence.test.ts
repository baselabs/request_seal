import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import * as api from '../src/index.ts';
import {generated, refused, value, type Cleanup} from './support/custody.ts';
import {verifyCase} from './support/corpus-verify.ts';
import {matches, resourcesFor, surfaceRegistry, type CorpusCase} from '../tools/conformance/loader.ts';

const {DecisionEvidence} = api;
const type = 'request-seal-decision-evidence+jws';
const root = new URL('../../../corpus/', import.meta.url);
const source = (file: string) => readFileSync(new URL(file.replace(/^corpus\//, ''), root), 'utf8');
const encoding = new TextEncoder();
const bytes = (token: string) => new Uint8Array(Buffer.from(token, 'base64url'));
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');

test('every indexed root decision evidence case has matching bytes and passes in TypeScript', async () => {
  const raw = readFileSync(new URL('index.json', root));
  const pin = readFileSync(new URL('../test/support/conformance_pin.ex', root), 'utf8');
  assert.equal(sha256(raw), /def sha256, do: "([a-f0-9]{64})"/.exec(pin)?.[1]);
  const index = JSON.parse(raw.toString()) as {
    cases: {id: string; manifest: string; surface: string; class: string}[];
    files: {path: string; sha256: string}[];
  };
  const directory = 'cases/decision_evidence/';
  const entries = index.cases.filter(entry => entry.id.startsWith('decision_evidence/'));
  const files = new Map(index.files.map(file => [file.path, file.sha256]));
  const indexed = entries.map(entry => entry.manifest).sort();
  const present = readdirSync(new URL(directory, root)).sort().map(name => directory + name);
  assert.ok(entries.length > 0);
  assert.deepEqual(indexed, present);
  assert.deepEqual(indexed, [...files.keys()].filter(path => path.startsWith(directory)).sort());

  const read = (path: string) => {
    const contents = readFileSync(new URL(path, root));
    assert.equal(sha256(contents), files.get(path), path);
    return contents;
  };
  const capture = JSON.parse(read(directory + 'capture-ed25519.json').toString()) as {
    inputs: {message: {ref: {file: string}}};
  };
  const sourcePaths = [capture.inputs.message.ref.file, 'sources/rfc9421/keys/ed25519_public.pem'];
  const resources = resourcesFor(new Map(sourcePaths.map(path => [path, read(path)])));
  const surfaces = surfaceRegistry();

  for (const {id, manifest, surface, class: classification} of entries) {
    assert.equal(manifest, `cases/${id}.json`);
    const vector = JSON.parse(read(manifest).toString()) as CorpusCase;
    assert.deepEqual([vector.id, vector.surface, vector.class], [id, surface, classification]);
    const run = surfaces.get(surface);
    assert.ok(run, surface);
    const result = await run(vector, resources);
    assert.ok(!('loaderReason' in result) && matches(vector, result), id);
  }
});

async function signer(t: Cleanup) {
  const operator = await generated(t, {jws: 'EdDSA'}, {issuedFor: 'decision_evidence'});
  const operatorKey = value(await operator.publicKey());
  const kid = value(await operatorKey.thumbprint());
  const header = [['alg', 'EdDSA'], ['kid', kid], ['typ', type]];
  const sign = async (payload: Uint8Array) =>
    value(await api.JWS.sign(header, payload, operator, {issuedFor: 'decision_evidence'}));
  return {operatorKey, sign};
}

test('SDK bytes and compact JWS agree with the independent Ed25519 vector', async t => {
  const name = 'corpus/cases/decision_evidence/capture-ed25519.json';
  const c = await verifyCase(t, source, name);
  const positive = JSON.parse(source('corpus/cases/decision_evidence/review-ed25519.json'));
  const operator = value(await api.Custody.local(
    {jws: 'EdDSA'}, JSON.parse(source('corpus/sources/rfc8037/rfc8037.json')), {issuedFor: 'decision_evidence'},
  ));
  t.after(async () => { await operator.release(); });
  const operatorKey = value(await operator.publicKey());
  const kid = value(await operatorKey.thumbprint());
  const verification = value(await api.verify(c.message, c.policy(), {label: c.label, capture: true}));
  const draft = value(await DecisionEvidence.fromVerification(verification));
  const payload = value(DecisionEvidence.encode(draft));
  assert.deepEqual(payload, bytes(c.expected.bytes!.b64));
  const [record] = value(DecisionEvidence.records(draft, 'full'));
  assert.deepEqual(record, bytes(positive.inputs.record.b64));

  const compact = value(await api.JWS.sign(
    [['alg', 'EdDSA'], ['kid', kid], ['typ', type]], payload, operator, {issuedFor: 'decision_evidence'},
  ));
  assert.equal(compact, positive.inputs.compact.join('.'));
  const trust = {operatorKey, partnerThumbprints: [positive.inputs.partner_pin]};
  assert.equal(value(await DecisionEvidence.review(compact, trust)).sender, 'withheld');
  const report = value(await DecisionEvidence.review(compact, trust, {records: [record]}));
  assert.ok(report.sender !== 'withheld' && report.sender.signature === 'verified');
  assert.equal(report.freshnessArithmetic, 'not_evaluated');
  refused(await api.VerificationRecord.decode(payload), 'verification_record/invalid_record');
  refused(await api.VerificationRecord.decode(encoding.encode(compact)), 'verification_record/invalid_record');
  refused(DecisionEvidence.encode({...draft}), 'decision_evidence/invalid_evidence');
  assert.equal(JSON.stringify(draft), '{"kind":"DecisionEvidenceDraft"}');
});

test('real memory-store spend returns one claimed draft and leaves the first JWS pending', async t => {
  const {operatorKey, sign} = await signer(t);
  const partner = await generated(t, 'ed25519');
  const key = value(await partner.publicKey());
  const pin = value(await key.thumbprint());
  const trust = {operatorKey, partnerThumbprints: [pin]};
  const message = value(await api.Message.request('POST', 'https://example.test/orders', [], ''));
  const store = value(api.createMemoryStore({maxEntries: 8}));
  let time = 100;
  const policy = value(api.Policy.create({
    algorithms: ['ed25519'], components: '("@method")',
    keyResolver: () => api.ok({algorithm: 'ed25519', key}),
    freshness: {clock: () => [time - 1, time], maxAge: 60, skew: 2, requireExpires: false},
    content: 'not_required',
    replay: {scope: 'key', identifier: 'nonce', namespace: new Uint8Array([1]), store, timeoutMs: 1000, spend: 'caller'},
  }));
  const signed = value(await api.sign(message, {
    label: 'sig', algorithm: 'ed25519', signatureInput: '("@method");created=100;nonce="one"',
  }, partner));
  const verification = value(await api.verify(signed, policy, {label: 'sig', capture: true}));
  const draft = value(await DecisionEvidence.fromVerification(verification));
  const records = value(DecisionEvidence.records(draft, 'full'));
  const initial = await sign(value(DecisionEvidence.encode(draft)));
  const statementDigest = Buffer.from(await crypto.subtle.digest('SHA-256', encoding.encode(initial))).toString('base64url');
  const pending = value(await DecisionEvidence.review(initial, {...trust, statementDigest}, {records}));
  assert.equal(pending.observation, 'identified');
  assert.equal(pending.verdict, 'replay_claim_pending');
  assert.equal(pending.operatorReport.signatures[0].freshness?.evaluated_at, 100);
  time = 163;
  refused(await DecisionEvidence.spend(draft), 'core/freshness.too_old');
  time = 100;
  const spends = await Promise.all([DecisionEvidence.spend(draft), DecisionEvidence.spend(draft)]);
  const accepted = spends.filter(result => result.ok);
  assert.equal(accepted.length, 1);
  const rejected = spends.find(result => !result.ok);
  assert.ok(rejected);
  refused(rejected, 'core/replay.replayed');

  const {draft: updated, receipt} = accepted[0]!.value;
  const claimed = await sign(value(DecisionEvidence.encode(updated)));
  const report = value(await DecisionEvidence.review(claimed, trust, {records}));
  assert.deepEqual({...report.operatorReport.replay}, {status: 'claimed', retain_until: receipt.retainUntil});
  refused(await DecisionEvidence.review(claimed, {...trust, statementDigest}, {records}), 'decision_evidence/invalid_evidence');
  assert.equal(value(await DecisionEvidence.review(initial, trust, {records})).verdict, 'replay_claim_pending');
});

test('response results, unsigned input and an independently signed unknown kind refuse', async t => {
  const {operatorKey, sign} = await signer(t);
  const partner = await generated(t, 'ed25519');
  const key = value(await partner.publicKey());
  const policy = value(api.Policy.create({
    algorithms: ['ed25519'], components: '("@status")',
    keyResolver: () => api.ok({algorithm: 'ed25519', key}),
    freshness: 'not_evaluated', replay: 'not_required', content: 'not_required',
  }));
  const response = value(await api.Message.response(200, [], ''));
  const signed = value(await api.sign(response, {
    label: 'sig', algorithm: 'ed25519', signatureInput: '("@status")',
  }, partner));
  const verified = value(await api.verify(signed, policy, {label: 'sig', capture: true}));
  refused(await DecisionEvidence.fromVerification(verified), 'decision_evidence/not_captured');
  refused(await DecisionEvidence.fromVerification(await api.verify(response, policy, {label: 'sig', capture: true})), 'decision_evidence/not_captured');
  refused(await DecisionEvidence.review('{}', {operatorKey}), 'decision_evidence/invalid_evidence');
  refused(await DecisionEvidence.review(await sign(encoding.encode('{"kind":"future"}')), {operatorKey}), 'decision_evidence/unsupported_kind');
});
