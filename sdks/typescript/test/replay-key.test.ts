import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import * as api from '../src/index.ts';
import {credential, digestKey, framedKey, join, lp, nonce, operationDigest, operationFramed, principal, spkiDer, spkiScope, symmetric, text, thumbprint, thumbprintScope} from './support/replay-frames.ts';

const crypt = (name: string) => readFile('test/fixtures/upstream/crypto/' + name, 'utf8');
function value<T>(result: api.Result<T>): T {assert.ok(result.ok, JSON.stringify(result)); return result.value;}
function refused(result: api.Result<unknown>, reason: string, layer: string, detail: string | null = null): void {
  assert.ok(!result.ok, `expected ${reason}`);
  assert.equal(result.error.reason, reason);
  assert.ok(result.error.kind === 'core');
  assert.equal(result.error.layer, layer);
  assert.equal(result.error.retryable, false);
  assert.equal(result.error.detail, detail);
}
const context = () => value(api.withDeadline({timeoutMs: 10000}));
const NAMESPACE = new Uint8Array([0, 255, 128]);
const COMPONENTS = '("@method" "@path" "x-note")';
const OPERATION = ['"@method"', '"@path"', '"x-note"'];
const LINES = [['"@method"', 'POST'], ['"@path"', '/orders'], ['"x-note"', 'first']] as const;
const listSchema = {revision: 'rfc9651', type: 'list', itemTypes: ['token']};

async function setup() {
  const handle = value(await api.Custody.local('ed25519', await crypt('ed25519_private.pem')));
  const other = value(await api.Custody.local('ecdsa-p256-sha256', await crypt('p256_private.pem')));
  const pem = await crypt('ed25519_public.pem'), otherPem = await crypt('p256_public.pem');
  const key = value(await api.PublicKey.import(pem, 'pem')), otherKey = value(await api.PublicKey.import(otherPem, 'pem'));
  const claims: api.ReplayClaim[] = [];
  const memory = value(api.createMemoryStore({maxEntries: 1000}));
  const store = {identity: 'recording', claim: (claim: api.ReplayClaim, c: api.Context) => {claims.push(claim); return memory.claim(claim, c);}, sweep: memory.sweep};
  const message = async (note = 'first', path = '/orders') =>
    value(await api.Message.request('POST', 'https://example.com' + path, [['X-Note', note], ['X-List', 'a,   b']], ''));
  const signed = async (options: {note?: string; path?: string; input?: string; signer?: api.KeyHandle; algorithm?: string; fieldSchemas?: object} = {}) =>
    value(await api.sign(await message(options.note, options.path),
      {label: 's', algorithm: options.algorithm ?? 'ed25519', signatureInput: options.input ?? COMPONENTS + ';created=100;expires=110;nonce="one"'},
      options.signer ?? handle, options.fieldSchemas ? {fieldSchemas: options.fieldSchemas} : {}));
  const replay = {scope: 'principal', identifier: 'nonce', namespace: NAMESPACE, store, timeoutMs: 5000};
  const attributes = (answer: object = {replayScope: {principal: 'p'}}, over: object = {}, extra: object = {}) => ({
    algorithms: ['ed25519', 'ecdsa-p256-sha256', 'hmac-sha256'], components: COMPONENTS,
    keyResolver: () => api.ok({algorithm: 'ed25519', key, ...answer}),
    freshness: {clock: () => 100, maxAge: 60, skew: 0, requireExpires: false}, content: 'not_required',
    replay: {...replay, ...over}, ...extra,
  });
  const policy = (answer?: object, over?: object, extra?: object) => value(api.Policy.create(attributes(answer, over, extra)));
  const run = (request: api.Message, answer?: object, over?: object, extra?: object) => api.verify(request, policy(answer, over, extra), {label: 's'});
  return {handle, other, key, otherKey, der: spkiDer(pem), otherDer: spkiDer(otherPem), claims, memory, store, message, signed, replay, attributes, policy, run,
    release: async () => {await handle.release(); await other.release();}};
}

test('library policies admit exactly the documented choices', async () => {
  const s = await setup();
  try {
    const create = (over: object, extra: object = {}) => api.Policy.create(s.attributes({}, over, extra));
    for (const scope of ['key', 'principal', 'credential']) value(create({scope}));
    for (const over of [{encoding: 'digest'}, {encoding: 'framed'}, {spend: 'verification'}, {spend: 'caller'}, {retainUntil: 1}, {retainUntil: 253402300799},
      {timeoutMs: 1}, {timeoutMs: 300000}, {namespace: new Uint8Array(256)}, {identifier: {operation: OPERATION}}, {identifier: {operation: ['"@path"']}}]) value(create(over));
    const many = (count: number) => Array.from({length: count}, (_, i) => `"x-${i}"`);
    value(create({identifier: {operation: many(64)}}, {components: `(${many(65).join(' ')})`}));
    refused(create({identifier: {operation: many(65)}}, {components: `(${many(65).join(' ')})`}), 'invalid_policy', 'input');
    const covered = '("@method" "signature";key="a" "signature-input";key="a" "signature" "x-list";sf)';
    value(create({identifier: {operation: ['"x-list";sf']}}, {components: covered}));
    for (const id of ['"signature"', '"signature";key="a"', '"signature-input";key="a"'])
      refused(create({identifier: {operation: [id]}}, {components: covered}), 'invalid_policy', 'input');
    const accessor = {...s.replay, get scope() {return 'key';}};
    const {scope: _scope, ...withoutScope} = s.replay;
    const inherited = Object.assign(Object.create({scope: 'key'}), withoutScope);
    const commitment = (facts: api.ReplayFacts) => api.ok(text(facts.identifier));
    for (const replay of [accessor, inherited, withoutScope, null, 'required', {...s.replay, commitment}, {...s.replay, extra: 1}, {...s.replay, [Symbol('extra')]: 1}])
      refused(api.Policy.create(s.attributes({}, {}, {replay})), 'invalid_policy', 'input');
    for (const over of [{scope: 'namespace'}, {scope: 'principals'}, {identifier: 'operation'}, {identifier: {operation: []}}, {identifier: {operation: '"@method"'}},
      {identifier: {operation: OPERATION, nonce: true}}, {identifier: {get operation() {return OPERATION;}}},
      {identifier: {operation: ['"@method"', '"@method"']}}, {identifier: {operation: ['"@authority"']}}, {identifier: {operation: ['@method']}},
      {identifier: {operation: ['"X-Note"']}}, {identifier: {operation: ['"@method" "@path"']}}, {identifier: {operation: [undefined]}},
      {encoding: 'raw'}, {encoding: undefined}, {spend: 'other'}, {retainUntil: 0}, {retainUntil: 1.5}, {retainUntil: 253402300800},
      {timeoutMs: 0}, {timeoutMs: 300001}, {namespace: new Uint8Array()}, {namespace: new Uint8Array(257)}, {namespace: 'text'}, {store: {}}])
      refused(create(over), 'invalid_policy', 'input');
    for (const freshness of ['not_evaluated', {clock: () => 100, maxAge: null, skew: 0, requireExpires: false}])
      refused(create({}, {freshness}), 'invalid_policy', 'input');
    const owned = s.policy({}, {identifier: {operation: OPERATION}}).replay;
    assert.ok(owned !== 'not_required' && 'scope' in owned && typeof owned.identifier === 'object');
    assert.ok(Object.isFrozen(owned) && Object.isFrozen(owned.identifier) && Object.isFrozen(owned.identifier.operation));
    owned.namespace.fill(7);
    assert.deepEqual(owned.namespace, NAMESPACE);
  } finally {await s.release();}
});

test('each scope, identifier and encoding claims the documented bytes once', async () => {
  const s = await setup();
  try {
    const scopes = [
      ['key', {}, thumbprintScope(await thumbprint(s.der, 'Ed25519')), spkiScope(s.der), undefined],
      ['principal', {replayScope: {principal: 'customer é'}}, principal('customer é'), principal('customer é'), {principal: text('customer é')}],
      ['credential', {credentialId: new Uint8Array([0, 255])}, credential(new Uint8Array([0, 255])), credential(new Uint8Array([0, 255])), {credential: new Uint8Array([0, 255])}],
      ['credential', {credentialId: 'c', issuedFor: 'orders'}, credential('c', 'orders'), credential('c', 'orders'), {credential: 'c', purpose: 'orders'}],
    ] as const;
    const request = await s.signed();
    for (const [scope, answer, digestScope, framedScope, stated] of scopes)
      for (const operation of [false, true]) for (const encoding of ['digest', 'framed'] as const) {
        const identifier = operation ? {operation: OPERATION} : 'nonce';
        const extra = {requireIssuedFor: 'issuedFor' in answer ? answer.issuedFor : null};
        const expected = encoding === 'digest'
          ? await digestKey('rfc9421', digestScope, operation ? operationDigest(LINES) : nonce('one'))
          : framedKey(NAMESPACE, 'rfc9421', framedScope, operation ? operationFramed(LINES) : nonce('one'));
        s.claims.length = 0;
        const verified = value(await s.run(request, answer, {scope, identifier, encoding}, extra));
        assert.equal(s.claims.length, 1);
        assert.deepEqual(s.claims[0]!.key, expected, `${scope} ${operation} ${encoding}`);
        assert.deepEqual(s.claims[0]!.namespace, NAMESPACE);
        assert.deepEqual(verified.replay, {store: 'recording', retainUntil: 161});
        refused(await s.run(request, answer, {scope, identifier, encoding}, extra), 'replayed', 'replay');
        if (!stated) continue;
        const options = encoding === 'framed' ? {encoding, namespace: NAMESPACE} : {};
        assert.deepEqual(value(await api.Replay.key(request, verified, stated, identifier, options)), expected);
      }
  } finally {await s.release();}
});

test('a key scope follows the verified key through every kind of custody', async () => {
  const s = await setup();
  const shared = value(await api.Custody.local('hmac-sha256', {hmac: new Uint8Array(32).fill(7), identity: 'shared-1'}));
  const unnamed = value(await api.Custody.local('hmac-sha256', {hmac: new Uint8Array(32).fill(7)}));
  try {
    const claimed = async (request: api.Message, answer: object, over: object = {}) => {
      s.claims.length = 0;
      value(await s.run(request, answer, {scope: 'key', namespace: crypto.getRandomValues(new Uint8Array(8)), ...over}));
      return s.claims[0]!.key;
    };
    const request = await s.signed(), expected = await digestKey('rfc9421', thumbprintScope(await thumbprint(s.der, 'Ed25519')), nonce('one'));
    assert.deepEqual(await claimed(request, {}), expected);
    assert.deepEqual(await claimed(request, {key: s.handle}), expected);
    const ec = await s.signed({signer: s.other, algorithm: 'ecdsa-p256-sha256'});
    const ecKey = await digestKey('rfc9421', thumbprintScope(await thumbprint(s.otherDer, 'P-256')), nonce('one'));
    assert.deepEqual(await claimed(ec, {algorithm: 'ecdsa-p256-sha256', key: s.otherKey}), ecKey);
    assert.deepEqual(await claimed(ec, {algorithm: 'ecdsa-p256-sha256', key: s.otherKey}, {encoding: 'framed', namespace: NAMESPACE}),
      framedKey(NAMESPACE, 'rfc9421', spkiScope(s.otherDer), nonce('one')));
    assert.notDeepEqual(ecKey, expected);
    const mac = await s.signed({signer: shared, algorithm: 'hmac-sha256'}), macKey = await digestKey('rfc9421', symmetric('shared-1'), nonce('one'));
    assert.deepEqual(await claimed(mac, {algorithm: 'hmac-sha256', key: shared}), macKey);
    const identity = value(api.KeyIdentity.symmetric('shared-1'));
    assert.deepEqual(await claimed(mac, {algorithm: 'hmac-sha256', key: unnamed, identity}), macKey);

    s.claims.length = 0;
    refused(await s.run(mac, {algorithm: 'hmac-sha256', key: unnamed}, {scope: 'key'}), 'ambiguous_replay_scope', 'replay');
    const verifier = (algorithm: api.SigningAlgorithm, base: Uint8Array, signature: Uint8Array) => api.Crypto.verify(algorithm, s.key, signature, base);
    refused(await s.run(request, {key: verifier}, {scope: 'key'}), 'key_resolver_failed', 'key');
    // The real handle verifies; only its exported facts disagree with the key that signed.
    const port = (change: Partial<api.Custodian>) => value(api.createKeyHandle('ed25519', {
      sign: s.handle.sign.bind(s.handle), verify: s.handle.verify.bind(s.handle), publicKey: s.handle.publicKey.bind(s.handle),
      identity: s.handle.identity.bind(s.handle), unwrap: s.handle.unwrap.bind(s.handle), release: async () => api.ok(true as const), ...change}));
    const stranger = value(await api.PublicKey.import('-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n', 'pem'));
    refused(await s.run(request, {key: port({publicKey: async () => api.ok(stranger)})}, {scope: 'key'}), 'invalid_signature', 'crypto');
    refused(await s.run(request, {key: port({identity: async () => api.KeyIdentity.fromPublic(stranger)})}, {scope: 'key'}), 'ambiguous_replay_scope', 'replay');
    assert.equal(s.claims.length, 0);
  } finally {await shared.release(); await unnamed.release(); await s.release();}
});

test('one nonce is a separate claim under every other signer, namespace and encoding', async () => {
  const s = await setup();
  try {
    const request = await s.signed();
    const ec = await s.signed({signer: s.other, algorithm: 'ecdsa-p256-sha256'});
    const cases: readonly (readonly [api.Message, object, object, object?])[] = [
      [request, {replayScope: {principal: 'a'}}, {}],
      [request, {replayScope: {principal: 'b'}}, {}],
      [request, {replayScope: {principal: 'a'}}, {namespace: new Uint8Array([1])}],
      [request, {replayScope: {principal: 'a'}}, {encoding: 'framed'}],
      [request, {credentialId: 'a'}, {scope: 'credential'}],
      [request, {credentialId: 'b'}, {scope: 'credential'}],
      [request, {credentialId: 'a', issuedFor: 'orders'}, {scope: 'credential'}, {requireIssuedFor: 'orders'}],
      [request, {credentialId: 'a', issuedFor: 'refunds'}, {scope: 'credential'}, {requireIssuedFor: 'refunds'}],
      [request, {}, {scope: 'key'}],
      [ec, {algorithm: 'ecdsa-p256-sha256', key: s.otherKey}, {scope: 'key'}],
    ];
    for (const [message, answer, over, extra] of cases) value(await s.run(message, answer, over, extra));
    const rows = new Set(s.claims.map(claim => value(api.Replay.row(claim)).slice(0, 2).join(':')));
    assert.equal(rows.size, cases.length);
    for (const [message, answer, over, extra] of cases) refused(await s.run(message, answer, over, extra), 'replayed', 'replay');
    // A digest names no namespace, so only the store's row separates it.
    assert.deepEqual(s.claims[0]!.key, s.claims[2]!.key);
  } finally {await s.release();}
});

test('extension profiles frame names, string and integer members as documented', async () => {
  const s = await setup();
  try {
    const request = await s.signed();
    const [inputs, signatures] = value(api.Profile.dictionaries(request, 16));
    const verified = (stamp: object, over: object = {}) =>
      api.Profile.verifyLabel(request, s.policy(undefined, over), 's', inputs[0]![1], signatures.s, {name: ['test_pkg', 'orders'], ...stamp} as unknown);
    const member = (tag: number, bytes = '') => join(Uint8Array.of(tag), text(bytes));
    const frame = (kind: Uint8Array, revision: Uint8Array) =>
      framedKey(NAMESPACE, join(text('extension'), lp('test_pkg'), lp('orders'), lp(kind), lp(revision)), principal('p'), nonce('one'));
    const cases = [
      [{}, 'test_pkg/orders', member(0), member(0)],
      [{revision: 'v1'}, 'test_pkg/orders/v1', member(0), member(2, 'v1')],
      [{revision: 'v2', kind: 'eu'}, 'test_pkg/orders/v2', member(2, 'eu'), member(2, 'v2')],
      [{revision: 7, kind: true}, 'test_pkg/orders', member(1, 'true'), member(3, '7')],
      [{revision: -12, kind: null}, 'test_pkg/orders', member(0), member(3, '-12')],
    ] as const;
    for (const [stamp, digestProfile, kind, revision] of cases) {
      const namespace = crypto.getRandomValues(new Uint8Array(8));
      s.claims.length = 0;
      const accepted = value(await verified(stamp, {namespace}));
      assert.deepEqual(s.claims[0]!.key, await digestKey(digestProfile, principal('p'), nonce('one')));
      refused(await verified(stamp, {namespace}), 'replayed', 'replay');
      s.claims.length = 0;
      value(await verified(stamp, {encoding: 'framed'}));
      assert.deepEqual(s.claims[0]!.key, frame(kind, revision));
      assert.deepEqual(value(await api.Replay.key(request, accepted, {principal: 'p'}, 'nonce', {encoding: 'framed', namespace: NAMESPACE})), frame(kind, revision));
    }
    // Another string revision is another claim in the same namespace.
    const namespace = new Uint8Array([42]);
    value(await verified({revision: 'v1'}, {namespace}));
    value(await verified({revision: 'v2'}, {namespace}));
    value(await s.run(request, undefined, {namespace}));
  } finally {await s.release();}
});

test('an operation is one use until a covered value changes', async () => {
  const s = await setup();
  try {
    const over = {identifier: {operation: OPERATION}};
    const input = (number: number) => COMPONENTS + `;created=100;expires=${110 + number};nonce="attempt-${number}"`;
    value(await s.run(await s.signed({input: input(1)}), undefined, over));
    refused(await s.run(await s.signed({input: input(2)}), undefined, over), 'replayed', 'replay');
    // Signing without a nonce does not create another operation.
    refused(await s.run(await s.signed({input: COMPONENTS + ';created=100'}), undefined, over), 'replayed', 'replay');
    value(await s.run(await s.signed({note: 'second'}), undefined, over));
    value(await s.run(await s.signed({path: '/refunds'}), undefined, over));
    const reversed = [...LINES].reverse();
    s.claims.length = 0;
    value(await s.run(await s.signed(), undefined, {identifier: {operation: reversed.map(([id]) => id)}}));
    assert.deepEqual(s.claims[0]!.key, await digestKey('rfc9421', principal('p'), operationDigest(reversed)));
    assert.notDeepEqual(s.claims[0]!.key, await digestKey('rfc9421', principal('p'), operationDigest(LINES)));

    const request = await s.signed(), accepted = value(await s.run(request, undefined, {}, {replay: 'not_required'}));
    refused(await api.Replay.key(request, accepted, {principal: 'p'}, {operation: ['"@method"', '"@authority"']}), 'missing_replay_identifier', 'replay');
    refused(await api.Replay.key(request, accepted, {principal: 'p'}, {operation: ['"@method"', '"@method"']}), 'invalid_options', 'input');
    refused(await s.run(await s.signed({input: '("@method" "@path");created=100;nonce="one"'}), undefined, over), 'missing_required_component', 'policy');
  } finally {await s.release();}
});

test('a structured component uses its canonical value and needs its schema', async () => {
  const s = await setup();
  try {
    const fieldSchemas = {'x-list': listSchema}, components = '("@method" "x-list";sf)', operation = ['"@method"', '"x-list";sf'];
    const request = await s.signed({input: components + ';created=100;nonce="one"', fieldSchemas});
    const lines = [['"@method"', 'POST'], ['"x-list";sf', 'a, b']] as const;
    const extra = {components, fieldSchemas};
    const accepted = value(await s.run(request, undefined, {identifier: {operation}, encoding: 'framed'}, extra));
    const expected = framedKey(NAMESPACE, 'rfc9421', principal('p'), operationFramed(lines));
    assert.deepEqual(s.claims[0]!.key, expected);
    const options = {encoding: 'framed', namespace: NAMESPACE};
    assert.deepEqual(value(await api.Replay.key(request, accepted, {principal: 'p'}, {operation}, {...options, fieldSchemas})), expected);
    refused(await api.Replay.key(request, accepted, {principal: 'p'}, {operation}, options), 'missing_replay_identifier', 'replay');
    refused(await s.run(request, undefined, {identifier: {operation}}, {components}), 'signature_base_failed', 'crypto', 'unknown_field_schema');
    assert.equal(s.claims.length, 1);

    const raw = await s.signed({input: '("x-list");created=100;nonce="one"'});
    value(await s.run(raw, undefined, {identifier: {operation: ['"x-list"']}}, {components: '("x-list")'}));
    assert.deepEqual(s.claims[1]!.key, await digestKey('rfc9421', principal('p'), operationDigest([['"x-list"', 'a,   b']])));
  } finally {await s.release();}
});

test('absent identifiers and signer scopes refuse before storage', async () => {
  const s = await setup();
  try {
    for (const parameters of ['', ';nonce=""'])
      for (const [scope, answer] of [['key', {}], ['principal', {replayScope: {principal: 'p'}}], ['credential', {credentialId: 'c'}]] as const)
        refused(await s.run(await s.signed({input: COMPONENTS + ';created=100' + parameters}), answer, {scope}), 'missing_replay_identifier', 'replay');
    const request = await s.signed();
    for (const [scope, answer] of [
      ['principal', {}], ['credential', {}], ['principal', {replayScope: null}], ['principal', {credentialId: 'c'}], ['credential', {replayScope: {principal: 'p'}}],
      ['principal', {replayScope: {principal: ''}}], ['principal', {replayScope: {principal: 'p'.repeat(257)}}], ['principal', {replayScope: {principal: 'é'.repeat(129)}}],
      ['principal', {replayScope: {principal: '\ud800'}}], ['principal', {replayScope: {principal: 7}}],
      ['principal', {replayScope: 'p'}], ['credential', {replayScope: {credential: 'c', purpose: 'nil'}}],
    ] as const) refused(await s.run(request, answer, {scope}), 'ambiguous_replay_scope', 'replay');
    assert.equal(s.claims.length, 0);
  } finally {await s.release();}
});

test('framed keys end at 1,536 bytes and the digest form has no such limit', async () => {
  const s = await setup();
  try {
    const long = 'n'.repeat(1024), id = 'p'.repeat(256), request = await s.signed({input: COMPONENTS + `;created=100;nonce="${long}"`});
    for (const [size, total] of [[182, 1536], [183, 1537]] as const) {
      const namespace = new Uint8Array(size).fill(3), expected = framedKey(namespace, 'rfc9421', principal(id), nonce(long));
      assert.equal(expected.length, total);
      const result = await s.run(request, {replayScope: {principal: id}}, {encoding: 'framed', namespace});
      if (total === 1536) {value(result); assert.deepEqual(s.claims[0]!.key, expected);}
      else refused(result, 'limit', 'replay');
    }
    assert.equal(s.claims.length, 1);
    const wide = await s.signed({note: 'w'.repeat(2000)}), over = {identifier: {operation: OPERATION}};
    refused(await s.run(wide, undefined, {...over, encoding: 'framed'}), 'limit', 'replay');
    value(await s.run(wide, undefined, over));
    assert.equal(s.claims[1]!.key.length, 32);
  } finally {await s.release();}
});

test('claims longer than 256 bytes are complete frames of their own namespace', async () => {
  const s = await setup();
  try {
    const create = (key: Uint8Array, namespace: Uint8Array = NAMESPACE) => api.Claim.create({namespace, key, retainUntil: 200});
    const invalid = (key: Uint8Array, name: string, namespace?: Uint8Array) => {
      assert.ok(key.length > 256, name);
      const result = create(key, namespace);
      assert.ok(!result.ok, name);
      assert.deepEqual(result.error, {kind: 'replay', reason: 'invalid_claim', retryable: false});
    };
    const id = 'i'.repeat(256), extension = (...members: Uint8Array[]) => join(text('extension'), ...members.map(lp));
    const frame = (profile: Uint8Array | string, scope: Uint8Array | string, identity: Uint8Array | string) => framedKey(NAMESPACE, profile, scope, identity);
    value(create(new Uint8Array(256).fill(1)));
    invalid(new Uint8Array(257).fill(1), 'caller bytes');
    const good = frame('rfc9421', principal(id), nonce('one'));
    for (const [name, key] of [
      ['principal', good], ['credential', frame('rfc9421', credential(id, 'orders'), nonce('one'))], ['symmetric', frame('rfc9421', symmetric(id), nonce('one'))],
      ['Ed25519 key', frame('rfc9421', spkiScope(s.der), nonce(id))], ['P-256 key', frame('rfc9421', spkiScope(s.otherDer), nonce(id))],
      ['web bot auth', frame(join(text('web_bot_auth'), lp('draft')), principal(id), nonce('one'))],
      ['extension', frame(extension(text('test_pkg'), text('orders'), Uint8Array.of(0), join(Uint8Array.of(3), text('-7'))), principal(id), nonce('one'))],
      ['operation', frame('rfc9421', principal(id), operationFramed(LINES))], ['namespace scope', frame('rfc9421', 'namespace', nonce(id))],
      ['sorted principals', frame('rfc9421', join(text('principals'), lp('a'), lp('b')), nonce(id))],
    ] as const) assert.deepEqual(value(create(key)).key, key, name);

    invalid(good, 'another namespace', new Uint8Array([0, 255, 129]));
    invalid(good.slice(0, -1), 'truncated');
    invalid(join(good, Uint8Array.of(0)), 'trailing byte');
    invalid(join(good, new Uint8Array(1537 - good.length)), 'over the frame limit');
    const point = s.otherDer.slice(); point[point.length - 1]! ^= 1;
    for (const [name, key] of [
      ['another domain', join(text('request-seal replay framed v2'), good.subarray(29))],
      ['unknown profile', frame('rfc9999', principal(id), nonce('one'))], ['empty revision', frame(join(text('web_bot_auth'), lp('')), principal(id), nonce('one'))],
      ['reserved package', frame(extension(text('request_seal'), text('orders'), Uint8Array.of(0), Uint8Array.of(0)), principal(id), nonce('one'))],
      ['padded integer', frame(extension(text('test_pkg'), text('orders'), Uint8Array.of(0), join(Uint8Array.of(3), text('07'))), principal(id), nonce('one'))],
      ['unknown member tag', frame(extension(text('test_pkg'), text('orders'), Uint8Array.of(4), Uint8Array.of(0)), principal(id), nonce('one'))],
      ['nil as a name', frame(extension(text('test_pkg'), text('orders'), join(Uint8Array.of(1), text('nil')), Uint8Array.of(0)), principal(id), nonce('one'))],
      ['unknown scope', frame('rfc9421', join(text('tenant'), lp(id)), nonce('one'))], ['long principal', frame('rfc9421', principal(id + 'i'), nonce('one'))],
      ['unordered principals', frame('rfc9421', join(text('principals'), lp('b'), lp('a')), nonce(id))],
      ['purpose nil', frame('rfc9421', credential(id, 'nil'), nonce('one'))], ['point off the curve', frame('rfc9421', spkiScope(point), nonce(id))],
      ['wrapped key bytes', frame('rfc9421', spkiScope(join(s.der, Uint8Array.of(0))), nonce(id))], ['empty nonce', frame('rfc9421', principal(id), nonce(''))],
      ['long nonce', frame('rfc9421', principal('p'), nonce('n'.repeat(1025)))], ['empty operation', frame('rfc9421', principal(id), 'operation')],
      ['repeated component', frame('rfc9421', principal(id), operationFramed([LINES[0], LINES[0]]))],
      ['signature component', frame('rfc9421', principal(id), operationFramed([['"signature"', 'x']]))],
      ['noncanonical component', frame('rfc9421', principal(id), operationFramed([['"X-Note"', 'x']]))],
    ] as const) invalid(key, name);

    // The bundled stores keep the complete key: only its last byte differs here.
    const near = frame('rfc9421', principal(id), nonce('onf'));
    const first = value(api.createMemoryStore({maxEntries: 8})), second = value(api.createMemoryStore({maxEntries: 8}));
    for (const store of [s.memory, value(api.Replay.pair(first, second))]) {
      for (const key of [good, near]) assert.equal(value(await api.Replay.claim(store, value(create(key)), context())), 'claimed');
      for (const key of [good, near]) assert.equal(value(await api.Replay.claim(store, value(create(key)), context())), 'already_claimed');
    }
    assert.equal(value(api.Replay.row(value(create(good))))[1], [...good].map(byte => byte.toString(16).padStart(2, '0')).join(''));
  } finally {await s.release();}
});

test('library keys keep the policy bound while callback keys keep the signature bound', async () => {
  const s = await setup();
  try {
    const request = await s.signed();
    const commitment = (facts: api.ReplayFacts) => api.ok(text(facts.identifier));
    const {scope: _scope, ...callback} = {...s.replay, commitment};
    const end = async (over: object, extra: object = {}) => {
      s.claims.length = 0;
      const verified = value(await s.run(request, undefined, {namespace: crypto.getRandomValues(new Uint8Array(8)), ...over}, extra));
      assert.ok(api.isReplayReceipt(verified.replay));
      assert.equal(s.claims[0]!.retainUntil, verified.replay.retainUntil);
      return verified.replay.retainUntil;
    };
    assert.equal(await end({}), 161);
    assert.equal(await end({}, {replay: callback}), 110);
    assert.deepEqual(s.claims[0]!.key, text('one'));
    assert.equal(await end({retainUntil: 110}), 110);
    assert.equal(await end({retainUntil: 5000}), 5000);
    const expiring = {freshness: {clock: () => 100, maxAge: null, skew: 5, requireExpires: true}};
    assert.equal(await end({}, expiring), 253402300799);
    assert.equal(await end({retainUntil: 115}, expiring), 115);
    s.claims.length = 0;
    refused(await s.run(request, undefined, {retainUntil: 109}), 'retention_exceeded', 'replay');
    refused(await s.run(request, undefined, {retainUntil: 114}, expiring), 'retention_exceeded', 'replay');
    const late = {freshness: {clock: () => 253402300798, maxAge: 60, skew: 0, requireExpires: false}};
    refused(await s.run(await s.signed({input: COMPONENTS + ';created=253402300798;nonce="one"'}), undefined, {}, late), 'retention_exceeded', 'replay');
    assert.equal(s.claims.length, 0);
  } finally {await s.release();}
});

test('resolver answers state trusted facts only as consistent plain data', async () => {
  const s = await setup();
  try {
    const request = await s.signed(), identity = value(api.KeyIdentity.fromPublic(s.key)), stranger = value(api.KeyIdentity.fromPublic(s.otherKey));
    for (const answer of [{identity}, {credentialId: 'c', replayScope: {credential: text('c')}}, {credentialId: 'c', replayScope: null}, {issuedFor: null}])
      value(await s.run(request, answer, {}, {replay: 'not_required'}));
    class Answer {algorithm = 'ed25519'; key = s.key; credentialId = 'c';}
    const base = {algorithm: 'ed25519', key: s.key};
    const inherited = Object.assign(Object.create({credentialId: 'c'}), base, {issuedFor: null});
    for (const answer of [
      {...base, credentialId: 'c', extra: true}, {...base, get credentialId() {return 'c';}}, {credentialId: 'c', key: s.key, get algorithm() {return 'ed25519';}},
      new Answer(), inherited, {...base, identity: stranger}, {...base, identity: value(api.KeyIdentity.unknown())}, {...base, identity: {kind: 'public'}}, {...base, identity: undefined},
      {...base, credentialId: ''}, {...base, credentialId: new Uint8Array(257)}, {...base, credentialId: null},
      {...base, credentialId: 'c', replayScope: {credential: 'd'}}, {...base, credentialId: 'c', replayScope: {credential: 'c', purpose: 'orders'}},
      {...base, credentialId: 'c', replayScope: {principal: 'c'}}, {...base, credentialId: 'c', replayScope: 'c'}, {...base, issuedFor: 7}, {...base, issuedFor: 'true'},
      {...base, key: s.handle, identity},
    ]) refused(await s.run(request, {}, {}, {replay: 'not_required', keyResolver: () => api.ok(answer)}), 'key_resolver_failed', 'key');
    assert.equal(s.claims.length, 0);
  } finally {await s.release();}
});

test('a required purpose is met only by the purpose of a public key', async () => {
  const s = await setup();
  try {
    const request = await s.signed(), optional = {replay: 'not_required'}, required = {...optional, requireIssuedFor: 'orders'};
    assert.equal(s.policy().requireIssuedFor, null);
    value(await s.run(request, {issuedFor: 'orders'}, {}, required));
    for (const [answer, extra] of [[{}, required], [{issuedFor: null}, required], [{issuedFor: 'refunds'}, required], [{issuedFor: 'orders'}, optional],
      [{key: s.handle}, required], [{key: s.handle, issuedFor: 'orders'}, required]] as const)
      refused(await s.run(request, answer, {}, extra), 'key_issued_for_mismatch', 'key');
    refused(await s.run(request, {algorithm: {jws: 'EdDSA'}, issuedFor: 'orders'}, {}, required), 'algorithm_mismatch', 'key');
    refused(await s.run(request, {key: s.other, credentialId: 'c'}, {}, optional), 'algorithm_mismatch', 'key');
    refused(await s.run(request, {key: s.other}, {}, optional), 'verifier_failed', 'crypto');
    for (const requireIssuedFor of ['nil', 'true', 'false', 7, undefined, 'x'.repeat(256), '\ud800'])
      refused(api.Policy.create(s.attributes({}, {}, {requireIssuedFor})), 'invalid_policy', 'input');
  } finally {await s.release();}
});

test('caller spend keeps the exact library claim, rechecks freshness and admits one spend', async () => {
  const s = await setup();
  try {
    let now = 100;
    const extra = {freshness: {clock: () => now, maxAge: 60, skew: 0, requireExpires: false}};
    const pending = value(await s.run(await s.signed({input: COMPONENTS + ';created=100;nonce="one"'}), undefined, {spend: 'caller', encoding: 'framed'}, extra)).replay;
    assert.ok(api.isReplayPending(pending));
    const expected = framedKey(NAMESPACE, 'rfc9421', principal('p'), nonce('one'));
    assert.deepEqual([pending.claim.key, pending.claim.namespace, pending.retainUntil], [expected, NAMESPACE, 161]);
    now = 161;
    refused(await api.Replay.spend(pending), 'too_old', 'freshness');
    assert.equal(s.claims.length, 0);
    now = 160;
    const outcomes = await Promise.all([api.Replay.spend(pending), api.Replay.spend(pending)]);
    assert.deepEqual(outcomes.map(outcome => outcome.ok ? 'spent' : outcome.error.reason).sort(), ['replayed', 'spent']);
    assert.ok(s.claims.every(claim => claim === pending.claim));
  } finally {await s.release();}
});

test('verification reports late and maintenance refusals with their own reasons', async () => {
  const s = await setup();
  try {
    const request = await s.signed();
    for (const error of ['late_replay', 'maintenance_undeclared', 'install_mismatch', 'maintenance_unverified', 'maintenance_overdue'] as const) {
      const store = {claim: async () => ({ok: false as const, error}), sweep: s.memory.sweep};
      refused(await s.run(request, undefined, {store}), error, 'replay');
      const pending = value(await s.run(request, undefined, {store, spend: 'caller'})).replay;
      refused(await api.Replay.spend(pending), error, 'replay');
    }
  } finally {await s.release();}
});

test('Replay.key builds a key without a claim and refuses malformed arguments', async () => {
  const s = await setup();
  try {
    const request = await s.signed(), accepted = value(await s.run(request, {}, {}, {replay: 'not_required'}));
    const framed = {encoding: 'framed', namespace: NAMESPACE};
    assert.deepEqual(value(await api.Replay.key(request, accepted, 'namespace', 'nonce', framed)), framedKey(NAMESPACE, 'rfc9421', 'namespace', nonce('one')));
    assert.deepEqual(value(await api.Replay.key(request, accepted, {principal: 'p'}, 'nonce', {encoding: 'framed'})), framedKey('', 'rfc9421', principal('p'), nonce('one')));
    assert.equal(value(await api.Replay.key(request, accepted, {principal: 'p'}, 'nonce')).length, 32);
    const scope = {principal: 'p'};
    const malformed: readonly (readonly unknown[])[] = [
      [{...request}, accepted, scope, 'nonce'], [request, {...accepted}, scope, 'nonce'], [request, accepted, 'namespace', 'nonce'],
      [request, accepted, 'namespace', 'nonce', {encoding: 'framed'}], [request, accepted, 'key', 'nonce'], [request, accepted, null, 'nonce'],
      [request, accepted, {principal: 'p', purpose: 'orders'}, 'nonce'], [request, accepted, {get principal() {return 'p';}}, 'nonce'], [request, accepted, {}, 'nonce'],
      [request, accepted, scope, 'operation'], [request, accepted, scope, {operation: []}], [request, accepted, scope, {operation: ['"signature"']}],
      [request, accepted, scope, 'nonce', {namespace: NAMESPACE}], [request, accepted, scope, 'nonce', {encoding: 'framed', namespace: new Uint8Array()}],
      [request, accepted, scope, 'nonce', {encoding: 'raw'}], [request, accepted, scope, 'nonce', {extra: true}], [request, accepted, scope, 'nonce', {fieldSchemas: {'x-list': 1}}],
      [request, accepted, scope, 'nonce', null],
    ];
    for (const args of malformed) refused(await api.Replay.key(args[0], args[1], args[2], args[3], args[4]), 'invalid_options', 'input');
    refused(await api.Replay.key(request, accepted, {principal: ''}, 'nonce'), 'ambiguous_replay_scope', 'replay');
    refused(await api.Replay.key(request, accepted, {credential: 'c', purpose: 'nil'}, 'nonce'), 'ambiguous_replay_scope', 'replay');
    const unnamed = await s.signed({input: COMPONENTS + ';created=100'}), bare = value(await s.run(unnamed, {}, {}, {replay: 'not_required'}));
    refused(await api.Replay.key(unnamed, bare, scope, 'nonce'), 'missing_replay_identifier', 'replay');
    // Another message has other operation values: the caller must pass the verified one.
    refused(await api.Replay.key(await s.message(), accepted, scope, {operation: OPERATION}), 'missing_replay_identifier', 'replay');
    assert.equal(s.claims.length, 0);
  } finally {await s.release();}
});
