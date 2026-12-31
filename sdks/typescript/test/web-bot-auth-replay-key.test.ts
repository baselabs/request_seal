import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import * as Seal from '../src/index.ts';
import {custody, now, policy, rejection, request, value} from './support/web-bot-auth.ts';
import {credential, digestKey, framedKey, join, lp, nonce, operationDigest, operationFramed, principal, spkiDer, spkiScope, text, thumbprintScope} from './support/replay-frames.ts';

const REVISION = 'draft-ietf-webbotauth-httpsig-protocol-00';
const PROFILE = 'web_bot_auth/' + REVISION, PROFILE_FRAME = join(text('web_bot_auth'), lp(REVISION));
const KEYID = 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U';
const NONCE = 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKg==';
const AGENT = 'https://signature-agent.test/.well-known/http-message-signatures-directory';
const NAMESPACE = new Uint8Array([9]);
const der = () => spkiDer(readFileSync('conformance/sources/rfc9421/keys/ed25519_public.pem', 'utf8'));

function recording() {
  const memory = value(Seal.createMemoryStore({maxEntries: 100})), claims: Seal.ReplayClaim[] = [];
  const store = {identity: 'recording', claim: (claim: Seal.ReplayClaim, c: Seal.Context) => {claims.push(claim); return memory.claim(claim, c);}, sweep: memory.sweep};
  const replay = (over: object = {}) => ({scope: 'key', identifier: 'nonce', namespace: NAMESPACE, store, timeoutMs: 5000, ...over});
  return {claims, replay};
}
async function heldKey() {
  const key = value(await Seal.PublicKey.import(readFileSync('conformance/sources/rfc9421/keys/ed25519_public.pem', 'utf8'), 'pem'));
  return (extra: object = {}) => ({unresolved: {heldKeys: () => Seal.ok({algorithm: 'ed25519' as const, key, ...extra})}});
}

test('a published request claims the documented Web Bot Auth keys', async () => {
  const message = await request(), lines = [['"@authority"', 'example.com']] as const;
  for (const [scope, digestScope, framedScope] of [
    ['principal', principal(AGENT), principal(AGENT)], ['key', thumbprintScope(KEYID), spkiScope(der())],
  ] as const) for (const operation of [false, true]) for (const encoding of ['digest', 'framed']) {
    const {claims, replay} = recording();
    const identifier = operation ? {operation: ['"@authority"']} : 'nonce';
    const p = policy({components: '("@authority")', replay: replay({scope, identifier, encoding})});
    const verified = value(await Seal.WebBotAuth.verify(message, p));
    const expected = encoding === 'digest'
      ? await digestKey(PROFILE, digestScope, operation ? operationDigest(lines) : nonce(NONCE))
      : framedKey(NAMESPACE, PROFILE_FRAME, framedScope, operation ? operationFramed(lines) : nonce(NONCE));
    assert.deepEqual(claims.map(claim => claim.key), [expected]);
    assert.equal(verified.signatures.agent!.replay, verified.replay);
    rejection(await Seal.WebBotAuth.verify(message, p), 'replayed');
    if (scope !== 'principal') continue;
    const options = encoding === 'framed' ? {encoding, namespace: NAMESPACE} : {};
    assert.deepEqual(value(await Seal.Replay.key(message, verified.signatures.agent, {principal: AGENT}, identifier, options)), expected);
  }
});

test('library retention applies the age and lifetime bounds of the policy', async () => {
  const message = await request();
  for (const [extra, over, end] of [
    [{}, {}, now + 86400], [{maxLifetime: 7200}, {}, now + 7200], [{freshness: {clock: () => now, maxAge: 4000, skew: 5}}, {}, now + 4006],
    [{}, {retainUntil: now + 3600}, now + 3600],
  ] as const) {
    const {claims, replay} = recording();
    const {replay: receipt} = value(await Seal.WebBotAuth.verify(message, policy({...extra, replay: replay(over)})));
    assert.ok(Seal.isReplayReceipt(receipt));
    assert.equal(receipt.retainUntil, end);
    assert.equal(claims[0]!.retainUntil, end);
  }
  const {claims, replay} = recording();
  rejection(await Seal.WebBotAuth.verify(message, policy({replay: replay({retainUntil: now + 3599})})), 'retention_exceeded');
  assert.equal(claims.length, 0);
});

test('nested signatures of one key and nonce spend one claim, and a stripped copy meets it', async () => {
  const {claims, replay} = recording(), nested = await request('nested'), p = policy({replay: replay()});
  const verified = value(await Seal.WebBotAuth.verify(nested, p));
  assert.deepEqual(claims.map(claim => claim.key), [await digestKey(PROFILE, thumbprintScope(KEYID), nonce(NONCE))]);
  assert.deepEqual(Object.keys(verified.signatures).sort(), ['agent', 'browser']);
  for (const signature of Object.values(verified.signatures)) assert.equal(signature.replay, verified.replay);
  rejection(await Seal.WebBotAuth.verify(await request('inner'), p), 'replayed');
  rejection(await Seal.WebBotAuth.verify(nested, p), 'replayed');
  claims.length = 0;
  // Two agent locations are two principals, even with one key.
  rejection(await Seal.WebBotAuth.verify(nested, policy({replay: replay({scope: 'principal'})})), 'ambiguous_replay_scope');
  const commitment = (facts: Seal.WebBotAuthReplayFacts) => Seal.ok(text(facts.identifier));
  const {scope: _scope, identifier: _identifier, ...callback} = {...replay(), commitment};
  rejection(await Seal.WebBotAuth.verify(nested, policy({replay: callback})), 'unexpected_signature');
  assert.equal(claims.length, 0);
});

test('several signatures share the greatest retention and must agree on the use', async () => {
  const handle = await custody();
  try {
    const key = value(await handle.publicKey());
    const signed = async (signatures: readonly (readonly [string, number, string | null])[]) => {
      let message = value(await Seal.Message.request('GET', 'https://example.com/a', [], ''));
      for (const [label, created, use] of signatures) message = value(await Seal.WebBotAuth.sign(message, {
        label, key, algorithm: 'ed25519', agent: {location: 'https://signature-agent.test', type: 'directory'}, created, expires: now + 60, nonce: use,
      }, handle));
      return message;
    };
    const {claims, replay} = recording();
    const verify = async (message: Seal.Message, over: object = {}) =>
      Seal.WebBotAuth.verify(message, policy({components: '("@authority")', replay: replay(over)}));
    const both = await signed([['first', now - 10, 'shared'], ['second', now, 'shared']]);
    const pending = value(await verify(both, {scope: 'principal', spend: 'caller'})).replay;
    assert.ok(Seal.isReplayPending(pending));
    assert.equal(pending.retainUntil, now + 86400);
    assert.deepEqual(pending.claim.key, await digestKey(PROFILE, principal(AGENT), nonce('shared')));
    const outcomes = await Promise.all([Seal.Replay.spend(pending), Seal.Replay.spend(pending)]);
    assert.deepEqual(outcomes.map(outcome => outcome.ok ? 'spent' : outcome.error.reason).sort(), ['replayed', 'spent']);
    rejection(await verify(await signed([['alone', now, 'shared']]), {scope: 'principal'}), 'replayed');
    claims.length = 0;

    const mixed = await signed([['first', now, 'one'], ['second', now, 'two']]);
    rejection(await verify(mixed), 'replay_identity_mismatch');
    // One operation is one use although the attempts have two nonces.
    value(await verify(mixed, {identifier: {operation: ['"@authority"']}}));
    assert.equal(claims.length, 1);
    const unnamed = await signed([['only', now, null]]);
    for (const scope of ['key', 'principal']) rejection(await verify(unnamed, {scope}), 'replay_identity_mismatch');
    assert.equal(claims.length, 1);
  } finally {await handle.release();}
});

test('held keys state a credential and a purpose that discovery cannot state', async () => {
  const held = await heldKey(), message = await request('held-key');
  const {claims, replay} = recording();
  const verify = async (answer: object, over: object = {}, extra: object = {}) =>
    Seal.WebBotAuth.verify(message, policy({...held(answer), replay: replay({scope: 'credential', ...over}), ...extra}));
  const purpose = {requireIssuedFor: 'crawl'};
  for (const [answer, over, extra, scope] of [
    [{credentialId: 'c'}, {}, {}, credential('c')],
    [{credentialId: 'c', issuedFor: 'crawl'}, {}, purpose, credential('c', 'crawl')],
    // Without a required purpose, a stated one is accepted and still separates claims.
    [{credentialId: 'c', issuedFor: 'index'}, {}, {}, credential('c', 'index')],
    [{}, {scope: 'principal'}, {}, principal(KEYID)],
  ] as const) {
    claims.length = 0;
    value(await verify(answer, over, extra));
    assert.deepEqual(claims[0]!.key, await digestKey(PROFILE, scope, nonce(NONCE)));
    rejection(await verify(answer, over, extra), 'replayed');
  }
  claims.length = 0;
  rejection(await verify({}), 'ambiguous_replay_scope');
  rejection(await verify({issuedFor: 'crawl'}), 'ambiguous_replay_scope');
  for (const answer of [{credentialId: 'c'}, {credentialId: 'c', issuedFor: 'index'}, {}]) rejection(await verify(answer, {}, purpose), 'key_issued_for_mismatch');
  const identity = value(Seal.KeyIdentity.symmetric('shared'));
  for (const answer of [{credentialId: ''}, {credentialId: 'c', issuedFor: null}, {credentialId: 'c', issuedFor: 'nil'}, {credentialId: 'c', identity},
    {credentialId: 'c', replayScope: {credential: 'c'}}, {credentialId: 'c', extra: true}]) rejection(await verify(answer), 'agent_unresolved', 'unknown_key');

  const directory = await request();
  rejection(await Seal.WebBotAuth.verify(directory, policy({replay: replay({scope: 'credential'})})), 'ambiguous_replay_scope');
  rejection(await Seal.WebBotAuth.verify(directory, policy(purpose)), 'key_issued_for_mismatch');
  assert.equal(claims.length, 0);

  const handle = await custody();
  try {
    const unnamed = value(await Seal.sign(value(await Seal.Message.request('GET', 'https://example.com/a', [], '')), {
      label: 'agent', algorithm: 'ed25519', signatureInput: `("@authority");created=${now};expires=${now + 60};keyid="${KEYID}";tag="web-bot-auth"`,
    }, handle));
    rejection(await Seal.WebBotAuth.verify(unnamed, policy({...held({credentialId: 'c'}), replay: replay({scope: 'credential'})})), 'missing_replay_identifier');
  } finally {await handle.release();}
});

test('one nonce under generic and Web Bot Auth verification is two claims in one namespace', async () => {
  const {claims, replay} = recording(), held = await heldKey(), message = await request('held-key');
  const {heldKeys} = held().unresolved;
  value(await Seal.WebBotAuth.verify(message, policy({...held(), replay: replay()})));
  const generic = value(Seal.Policy.create({
    algorithms: ['ed25519'], components: '("@authority")', keyResolver: heldKeys,
    freshness: {clock: () => now, maxAge: null, skew: 0, requireExpires: true}, content: 'not_required', replay: replay(),
  }));
  value(await Seal.verify(message, generic, {label: 'agent'}));
  assert.deepEqual(claims[1]!.key, await digestKey('rfc9421', thumbprintScope(KEYID), nonce(NONCE)));
  assert.notDeepEqual(claims[0]!.key, claims[1]!.key);
});
