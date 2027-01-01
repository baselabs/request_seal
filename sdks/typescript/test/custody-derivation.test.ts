import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac, createPrivateKey, createPublicKey, hkdfSync} from 'node:crypto';
import {inspect} from 'node:util';
import * as api from '../src/index.ts';
import {custodyError} from '../src/errors/types.ts';
import {deriveHeld} from '../src/key_handle.ts';
import {context, custodian, generated, refused, text, value, type Cleanup} from './support/custody.ts';
import {jweMembers, jwsMembers} from './support/jose-policy.ts';

// Keys derived from a root key in custody. The corpus tests hold the independent vectors.
const {Custody, JWE, JWS} = api, ROOT = {derive: 'hkdf-sha256'} as const, domain = text('tenant-1'), message = text('derived probe');
const IKM = Uint8Array.from({length: 32}, (_, index) => index + 65);
const KEY_WRAP = [{jwe: 'A128KW'}, {jwe: 'A256KW'}] as const, AGREEMENTS = ['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'] as const;
const CURVES = ['P-256', 'P-384', 'X25519'] as const;
const pause = (ms: number) => new Promise<void>(resolve => {setTimeout(resolve, ms);});
/** Wait for an event that the library causes without an answer. */
async function until(done: () => boolean): Promise<void> {
  for (let left = 500; !done(); left--) {
    assert.ok(left > 0, 'the expected call came');
    await pause(10);
  }
}
async function root(t: Cleanup, ikm: Uint8Array = IKM): Promise<api.KeyHandle> {
  const handle = value(await Custody.local(ROOT, {ikm}));
  t.after(() => handle.release());
  return handle;
}
async function derived(t: Cleanup, parent: unknown, algorithm: unknown, name: unknown = domain, options: object = {}): Promise<api.KeyHandle> {
  const handle = value(await Custody.derive(parent, algorithm, name, options) as api.Result<api.KeyHandle>);
  t.after(() => handle.release());
  return handle;
}
const thumbprint = async (handle: api.KeyHandle) => value(await value(await handle.publicKey()).thumbprint());

test('a root key derives and does nothing else', async t => {
  for (const ikm of [IKM, new Uint8Array(64).fill(7)]) {
    const handle = await root(t, ikm);
    assert.deepEqual([handle.algorithm, handle.capabilities, handle.operationFamily, handle.issuedFor], [ROOT, ['derive'], 'derive', null]);
    assert.equal(value(await handle.identity()).kind, 'unknown');
    assert.deepEqual({...value(await handle.binding())}, {algorithm: ROOT, operationFamily: 'derive', issuedFor: null, thumbprint: null});
    refused(await handle.publicKey(), 'custody/no_public_key');
    const unsupported = 'custody/unsupported_operation';
    refused(await handle.sign(ROOT, message, context()), unsupported);
    refused(await handle.verify(ROOT, new Uint8Array(64), message, context()), unsupported);
    refused(await handle.wrap(ROOT, new Uint8Array(16), context()), unsupported);
    refused(await handle.unwrap(ROOT, new Uint8Array(24), context()), unsupported);
    refused(await handle.mac('example label', [message], context()), unsupported);
    refused(await handle.saltedIdentity(new Uint8Array(32)), unsupported);
    refused(await handle.sign('hmac-sha256', message, context()), 'custody/key_mismatch');
    await derived(t, handle, 'ed25519');
  }
  assert.deepEqual(value(await Custody.local(ROOT, {ikm: IKM}, {capabilities: ['derive'], issuedFor: null})).capabilities, ['derive']);
});

test('a root key takes only 32 to 64 bytes under their own name', async () => {
  for (const width of [0, 16, 31, 65, 128]) refused(await Custody.local(ROOT, {ikm: new Uint8Array(width)}), 'custody/invalid_key', String(width));
  for (const wrong of ['text', [...IKM], null]) refused(await Custody.local(ROOT, {ikm: wrong}), 'custody/invalid_key');
  refused(await Custody.local(ROOT, {ikm: IKM, extra: true}), 'custody/invalid_key');
  for (const wrong of [{hmac: IKM}, {aes: IKM}, {cek: IKM}, {kty: 'oct', k: api.encodeBase64Url(IKM)}, IKM])
    refused(await Custody.local(ROOT, wrong), 'custody/key_mismatch');
  for (const algorithm of ['hmac-sha256', 'ed25519', {jwe: 'A256KW'}, {jwe: 'dir'}]) refused(await Custody.local(algorithm, {ikm: IKM}), 'custody/key_mismatch');
  for (const options of [{capabilities: ['sign']}, {capabilities: []}, {capabilities: ['derive', 'derive']}, {issuedFor: 'billing'},
    {equivalence: new Uint8Array(32)}, {generate: true}]) refused(await Custody.local(ROOT, {ikm: IKM}, options), 'custody/invalid_options', JSON.stringify(options));
  refused(await Custody.local(ROOT, {ikm: IKM}, {admission: {}}), 'custody/unsupported_algorithm');
  const deny = value(api.DenySet.create(['A'.repeat(43)]));
  for (const options of [{deny}, {expectedThumbprint: 'A'.repeat(43)}]) refused(await Custody.local(ROOT, {ikm: IKM}, options), 'custody/key_fingerprint_unknown');
  refused(await Custody.generate(ROOT), 'custody/unsupported_algorithm');
});

test('the derivation selector is unknown outside custody', async t => {
  const parent = await root(t), key = value(await (await generated(t, 'ed25519')).publicKey()), rule = 'crypto/unsupported_algorithm';
  for (const wrong of [{derive: 'hkdf-sha512'}, {derive: 'hkdf-sha256', jwe: 'A128KW'}, {derive: undefined}, {}]) refused(await Custody.local(wrong, {ikm: IKM}), 'custody/unsupported_algorithm');
  refused(key.bind(ROOT), rule);
  refused(await key.verify(ROOT, new Uint8Array(64), message), rule);
  refused(await api.Crypto.sign(ROOT, parent, message), rule);
  refused(await api.Crypto.verify(ROOT, parent, new Uint8Array(64), message), rule);
  refused(await JWS.sign([['alg', 'HS256']], message, parent), 'jose/key.algorithm_mismatch');
  refused(await JWE.encrypt([['alg', 'A256KW'], ['enc', 'A256GCM']], message, parent), 'jose/key.algorithm_mismatch');
  refused(await JWS.sign([['alg', 'hkdf-sha256']], message, parent), 'jose/input.algorithm_not_permitted');
  const signer = await generated(t, {jws: 'HS256'}), signed = value(await JWS.sign([['alg', 'HS256']], message, signer));
  const answer = ({algorithm}: {algorithm: string}) => api.ok({algorithm, key: parent});
  refused(await JWS.verify(signed, {algorithms: ['HS256'], timeout: 5000, ...jwsMembers(), key_resolver: answer}), 'jose/key.algorithm_mismatch');
  const wrapping = await generated(t, {jwe: 'A256KW'}), sealed = value(await JWE.encrypt([['alg', 'A256KW'], ['enc', 'A256GCM']], message, wrapping));
  const policy = {algorithms: ['A256KW'], encryption: ['A256GCM'], max_plaintext: 1024, timeout: 5000, ...jweMembers(), key_resolver: answer};
  refused(await JWE.decrypt(sealed, policy), 'jose/crypto.decryption_failed');
  refused(await JWE.decrypt(sealed, {...policy, algorithms: ['hkdf-sha256']}), 'jose/input.invalid_policy');
});

test('each derived signing key is the same for the same root and works as an ordinary key', async t => {
  const first = await root(t), second = await root(t), other = await root(t, new Uint8Array(32).fill(9));
  for (const algorithm of ['ed25519', 'hmac-sha256']) {
    const key = await derived(t, first, algorithm), same = await derived(t, second, algorithm);
    assert.deepEqual([key.algorithm, key.capabilities, key.issuedFor, key.operationFamily], [algorithm, ['sign', 'verify'], null, 'http']);
    const signature = value(await key.sign(algorithm, message, context()));
    assert.equal(value(await same.verify(algorithm, signature, message, context())), true);
    assert.deepEqual(value(await same.sign(algorithm, message, context())), signature);
    for (const foreign of [await derived(t, other, algorithm), await derived(t, first, algorithm, text('tenant-2'))])
      refused(await foreign.verify(algorithm, signature, message, context()), 'custody/invalid_signature');
    refused(await key.sign({jws: algorithm === 'ed25519' ? 'EdDSA' : 'HS256'}, message, context()), 'custody/key_mismatch', 'another algorithm');
    const narrow = await derived(t, first, algorithm, domain, {capabilities: ['verify']});
    assert.deepEqual(narrow.capabilities, ['verify']);
    assert.equal(value(await narrow.verify(algorithm, signature, message, context())), true);
    refused(await narrow.sign(algorithm, message, context()), 'custody/unsupported_operation');
  }
  const pair = await derived(t, first, 'ed25519'), secret = await derived(t, first, 'hmac-sha256'), key = value(await pair.publicKey());
  assert.equal(value(await pair.confirm(key, context())), true);
  assert.equal(value(await api.Crypto.verify('ed25519', key, value(await pair.sign('ed25519', message, context())), message)), true);
  assert.equal(value(await pair.identity()).kind, 'public');
  assert.equal(value(await secret.identity()).kind, 'unknown');
  refused(await secret.publicKey(), 'custody/no_public_key');
});

test('each derived JWE key opens what was encrypted to the same derived key', async t => {
  const first = await root(t), second = await root(t);
  const open = async (token: string, alg: string, key: api.KeyHandle) => JWE.decrypt(token, {
    algorithms: [alg], encryption: ['A256GCM'], max_plaintext: 1024, timeout: 5000, ...jweMembers(), key_resolver: () => api.ok({algorithm: alg, key}),
  });
  const targets = [...KEY_WRAP.map(({jwe}) => ({jwe, options: {}})), ...AGREEMENTS.flatMap(jwe => CURVES.map(curve => ({jwe, options: {curve}})))];
  for (const {jwe, options} of targets) {
    const sender = await derived(t, first, {jwe}, domain, options), receiver = await derived(t, second, {jwe}, domain, options);
    const wraps = !('curve' in options), recipient = wraps ? sender : value(await sender.publicKey());
    assert.deepEqual([sender.capabilities, sender.operationFamily], [wraps ? ['wrap', 'unwrap'] : ['unwrap'], 'jwe']);
    const token = value(await JWE.encrypt([['alg', jwe], ['enc', 'A256GCM']], message, recipient));
    assert.deepEqual(value(await open(token, jwe, receiver)).plaintext, message, `${jwe} ${JSON.stringify(options)}`);
    refused(await open(token, jwe, await derived(t, second, {jwe}, text('tenant-2'), options)), 'jose/crypto.decryption_failed');
    if (wraps) {
      const narrow = await derived(t, second, {jwe}, domain, {capabilities: ['unwrap']});
      refused(await narrow.wrap({jwe}, new Uint8Array(32), context()), 'custody/unsupported_operation');
      assert.deepEqual(value(await open(token, jwe, narrow)).plaintext, message);
    } else assert.equal(value(await value(await sender.publicKey()).jwk()).crv, (options as {curve: string}).curve);
  }
  // One curve gives one key pair for every ECDH-ES algorithm, because the family names only the curve.
  for (const curve of CURVES) {
    const prints = await Promise.all(AGREEMENTS.map(async jwe => thumbprint(await derived(t, first, {jwe}, domain, {curve}))));
    assert.equal(new Set(prints).size, 1, curve);
  }
});

test('the family and the domain are framed, so no pair of them gives the key of another pair', async t => {
  const parent = await root(t), prefix = 'request-seal/derive/v1';
  const framed = (input: string) => Buffer.concat([Buffer.from([input.length >> 8, input.length & 255]), Buffer.from(input, 'latin1')]);
  const expected = (family: string, name: string) => Buffer.from(hkdfSync('sha256', IKM, prefix, Buffer.concat([Buffer.from(prefix), framed(family), framed(name)]), 32));
  const colliding = 'example\0hmac-sha256-key', seed = expected('ed25519-seed', colliding);
  const pair = createPrivateKey({key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8'});
  const pem = createPublicKey(pair).export({type: 'spki', format: 'pem'}).toString();
  assert.equal(await thumbprint(await derived(t, parent, 'ed25519', text(colliding))), value(await value(await api.PublicKey.import(pem)).thumbprint()));
  const tag = value(await (await derived(t, parent, 'hmac-sha256', text('example'))).sign('hmac-sha256', message, context()));
  assert.deepEqual(Buffer.from(tag), createHmac('sha256', expected('hmac-sha256-key', 'example')).update(message).digest());
  assert.notDeepEqual(Buffer.from(tag), createHmac('sha256', seed).update(message).digest());
});

test('a domain is 1 to 255 bytes and nothing normalizes it', async t => {
  const parent = await root(t), prints = new Set<string>();
  for (const name of [text('a'), text('b'), text('A'), text('a '), new Uint8Array(1), new Uint8Array(2), new Uint8Array(255)])
    prints.add(await thumbprint(await derived(t, parent, 'ed25519', name)));
  assert.equal(prints.size, 7);
  for (const wrong of [new Uint8Array(), new Uint8Array(256), 'tenant-1', [1], null, undefined, new Uint16Array(4), new ArrayBuffer(8)])
    refused(await Custody.derive(parent, 'ed25519', wrong) as api.Result<unknown>, 'custody/invalid_data');
  // The library copies the domain when it is called.
  const changing = text('tenant-1'), pending = Custody.derive(parent, 'ed25519', changing);
  changing.fill(0);
  const handle = value(await pending as api.Result<api.KeyHandle>);
  t.after(() => handle.release());
  assert.equal(await thumbprint(handle), await thumbprint(await derived(t, parent, 'ed25519')));
});

test('the reasons follow one order', async t => {
  const parent = await root(t), signer = await generated(t, 'ed25519'), wrong = new Uint8Array();
  const reasons = async (rule: string, cases: readonly (readonly [unknown, unknown, unknown, unknown?])[]) => {
    for (const [key, algorithm, name, options] of cases) refused(await Custody.derive(key, algorithm, name, options) as api.Result<unknown>, `custody/${rule}`, inspect([algorithm, options]));
  };
  await reasons('invalid_options', [
    [null, 'bad', wrong, null], [null, 'bad', wrong, {extra: true}], [null, 'bad', wrong, {timeoutMs: 0}], [null, 'bad', wrong, {timeoutMs: 300_001}],
    [null, 'bad', wrong, {timeoutMs: undefined}], [null, 'bad', wrong, {curve: 'P-256'}], [null, 'ed25519', wrong, {curve: undefined}],
    [null, {jwe: 'ECDH-ES'}, wrong], [null, {jwe: 'ECDH-ES'}, wrong, {curve: 'P-521'}], [null, {jwe: 'ECDH-ES'}, wrong, {curve: null}],
    [null, 'ed25519', wrong, {capabilities: []}], [null, 'ed25519', wrong, {capabilities: ['sign', 'sign']}], [null, 'ed25519', wrong, {capabilities: ['derive']}],
    [null, 'hmac-sha256', wrong, {capabilities: ['mac']}], [null, {jwe: 'ECDH-ES'}, wrong, {curve: 'P-256', capabilities: ['wrap']}],
  ]);
  const unsupported = [{jws: 'EdDSA'}, {jws: 'HS256'}, 'rsa-pss-sha512', 'rsa-v1_5-sha256', 'ecdsa-p256-sha256', 'ecdsa-p384-sha384', {jwe: 'RSA-OAEP'}, {jwe: 'RSA-OAEP-256'},
    {jwe: 'A128GCMKW'}, {jwe: 'A256GCMKW'}, {jwe: 'dir'}, ROOT, 'bad', null];
  await reasons('unsupported_algorithm', unsupported.map(algorithm => [null, algorithm, wrong, {capabilities: []}] as const));
  await reasons('invalid_data', [[null, 'ed25519', wrong]]);
  await reasons('invalid_handle', [[null, 'ed25519', domain], [{}, 'ed25519', domain], [{...parent}, 'ed25519', domain]]);
  await reasons('unsupported_operation', [[signer, 'ed25519', domain], [await derived(t, parent, 'ed25519'), 'ed25519', domain]]);
  value(await parent.release());
  await reasons('key_not_found', [[parent, 'ed25519', domain]]);
});

test('a derived key outlives its root, and its own release ends only it', async t => {
  const parent = await root(t), first = await derived(t, parent, 'ed25519'), second = await derived(t, parent, 'ed25519');
  value(await first.release());
  refused(await first.sign('ed25519', message, context()), 'custody/key_not_found');
  value(await parent.release());
  value(await second.sign('ed25519', message, context()));
});

type Release = 'confirms' | 'refuses' | 'throws' | 'hangs';
type Own = {requests: api.DeriveRequest[]; contexts: api.Context[]; commits: number; releases: number; release: Release};
const settled = (kind: Release): Promise<api.Result<true>> => {
  if (kind === 'throws') throw new Error('The custodian stopped');
  return kind === 'hangs' ? new Promise(() => {}) : Promise.resolve(kind === 'confirms' ? api.ok(true as const) : api.err(custodyError('custodian_unavailable')));
};
/** A caller's derivation custodian over real keys. A test controls when and how it answers. */
async function own(t: Cleanup, commit: (c: api.Context) => Promise<unknown>, release: Release = 'confirms', before: (c: api.Context) => unknown = () => undefined) {
  const key = await derived(t, await root(t), 'ed25519'), seen: Own = {requests: [], contexts: [], commits: 0, releases: 0, release};
  const port: api.DerivationCustodian = {
    derive: async (request, c) => {
      seen.requests.push(request);
      seen.contexts.push(c);
      await before(c);
      return api.ok({
        custodian: custodian(() => key, 'none', [], {release: () => {seen.releases++; return settled(seen.release);}}),
        commit: inner => {seen.commits++; seen.contexts.push(inner); return commit(inner) as Promise<api.Result<true>>;},
      });
    },
    publicKey: async () => api.err(custodyError('no_public_key')), identity: async () => api.KeyIdentity.unknown(), release: async () => api.ok(true),
  };
  const handle = value(api.createKeyHandle(ROOT, port));
  return {seen, handle, port};
}
const confirmed = async () => api.ok(true);

test('a custodian gets exactly the request and one deadline for both steps', async t => {
  const {seen, handle} = await own(t, confirmed), child = await derived(t, handle, 'ed25519', domain, {capabilities: ['sign'], timeoutMs: 4000});
  const [request] = seen.requests;
  assert.deepEqual(Object.keys(request!).sort(), ['algorithm', 'capabilities', 'curve', 'domain']);
  assert.deepEqual({...request}, {algorithm: 'ed25519', curve: null, domain, capabilities: ['sign']});
  assert.ok(Object.isFrozen(request) && Object.isFrozen(request!.capabilities));
  assert.equal(seen.contexts.length, 2);
  assert.equal(seen.contexts[0], seen.contexts[1]);
  assert.deepEqual(child.capabilities, ['sign']);
  value(await child.sign('ed25519', message, context()));
  value(await child.release());
  assert.deepEqual([seen.commits, seen.releases], [1, 1]);
  await Custody.derive(handle, {jwe: 'ECDH-ES'}, domain, {curve: 'X25519'});
  assert.deepEqual([seen.requests[1]!.algorithm, seen.requests[1]!.curve, seen.requests[1]!.capabilities], [{jwe: 'ECDH-ES'}, 'X25519', ['unwrap']]);
});

test('a handle that grants derive needs the method, and a root custodian needs no other', async t => {
  const {port, handle} = await own(t, confirmed), {derive: _derive, ...without} = port;
  const make = (custody: unknown, capabilities?: api.KeyCapability[]) => api.createKeyHandle(ROOT, custody as api.DerivationCustodian, capabilities);
  refused(make(without), 'custody/invalid_handle');
  refused(make({...port, derive: true}), 'custody/invalid_handle');
  for (const wrong of [['sign'], ['unwrap'], [], ['derive', 'derive']]) refused(make(port, wrong as api.KeyCapability[]), 'custody/invalid_handle');
  for (const name of ['publicKey', 'identity', 'release']) refused(make({...port, [name]: undefined}), 'custody/invalid_handle', name);
  refused(api.createKeyHandle(ROOT, port, ['derive'], {issuedFor: 'billing'}), 'custody/invalid_handle');
  refused(api.createKeyHandle('ed25519', handle, ['derive']), 'custody/invalid_handle', 'a signing key does not derive');
  // A handle in front of another root passes the derivation on, for a local root and for a caller's own.
  for (const inner of [await root(t), handle]) {
    const outer = value(api.createKeyHandle(ROOT, value(api.createKeyHandle(ROOT, inner))));
    assert.equal(await thumbprint(await derived(t, outer, 'ed25519')), await thumbprint(await derived(t, inner, 'ed25519')));
    value(await outer.release());
    refused(await Custody.derive(inner, 'ed25519', domain) as api.Result<unknown>, 'custody/key_not_found');
  }
});

test('an explicit refusal is an ordinary error without a release', async t => {
  for (const reason of ['unavailable', 'custodian_rejected'] as const) {
    const {seen, handle} = await own(t, async () => api.err(custodyError(reason)));
    const result = await Custody.derive(handle, 'ed25519', domain);
    refused(result as api.Result<unknown>, `custody/${reason}`);
    assert.deepEqual([Object.keys(result).sort(), seen.commits, seen.releases], [['error', 'ok'], 1, 0]);
  }
  const {seen, handle} = await own(t, confirmed, 'confirms', () => {throw new Error('The custodian stopped');});
  refused(await Custody.derive(handle, 'ed25519', domain) as api.Result<unknown>, 'custody/custodian_failure');
  assert.deepEqual([seen.commits, seen.releases], [0, 0]);
});

const lost: Readonly<Record<string, Readonly<{commit: () => Promise<unknown>; rule: string; timeoutMs: number}>>> = {
  throws: {commit: async () => {throw new Error('The connection closed');}, rule: 'custody/custodian_failure', timeoutMs: 5000},
  late: {commit: async () => {await pause(1500); return api.ok(true);}, rule: 'custody/deadline_exceeded', timeoutMs: 500},
  false: {commit: async () => api.ok(false), rule: 'custody/custodian_failure', timeoutMs: 5000},
  malformed: {commit: async () => undefined, rule: 'custody/custodian_failure', timeoutMs: 5000},
};
for (const [name, {commit, rule, timeoutMs}] of Object.entries(lost)) for (const release of ['confirms', 'refuses', 'throws', 'hangs'] as const)
  test(`a commit that is lost (${name}) asks for one release, which ${release}`, {timeout: 30_000}, async t => {
    const {seen, handle} = await own(t, commit, release), result = await Custody.derive(handle, 'ed25519', domain, {timeoutMs});
    assert.ok(!result.ok);
    assert.equal(api.ruleId(result.error), rule);
    assert.deepEqual([seen.commits, seen.releases], [1, 1]);
    assert.ok(Object.isFrozen(result));
    const {cleanup} = result;
    if (release === 'confirms') {
      assert.deepEqual(Object.keys(result).sort(), ['error', 'ok']);
      return;
    }
    assert.ok(api.isDerivationCleanup(cleanup) && Custody.isDerivationCleanup(cleanup) && Object.isFrozen(cleanup));
    assert.ok(!api.isKeyHandle(cleanup) && !api.isDerivationCleanup({release: cleanup.release}));
    refused(await Custody.derive(cleanup, 'ed25519', domain) as api.Result<unknown>, 'custody/invalid_handle');
    assert.equal(JSON.stringify(cleanup), '{"kind":"DerivationCleanup"}');
    assert.match(inspect(cleanup), /^\{\s+kind: ['"]DerivationCleanup['"],?\s+\}$/);
    refused(await cleanup.release({} as api.Context), 'custody/invalid_options');
    assert.equal(seen.releases, 1);
    assert.equal((await cleanup.release(context(200))).ok, false, 'an unconfirmed release keeps the duty');
    assert.equal(seen.releases, 2);
    seen.release = 'confirms';
    assert.equal(value(await cleanup.release(context())), true);
    assert.equal(value(await cleanup.release()), true);
    assert.equal(seen.releases, 3, 'a confirmed release is not repeated');
  });

test('a release that is confirmed after its deadline settles the cleanup', {timeout: 30_000}, async t => {
  let confirm = (): void => undefined;
  const {seen, handle} = await own(t, async () => undefined), key = await derived(t, await root(t), 'ed25519');
  const late = custodian(() => key, 'none', [], {release: () => {seen.releases++; return new Promise(resolve => {confirm = () => resolve(api.ok(true as const));});}});
  const outer = value(api.createKeyHandle(ROOT, {
    derive: async () => api.ok({custodian: late, commit: async () => {throw new Error('The connection closed');}}),
    publicKey: c => handle.publicKey(c), identity: c => handle.identity(c), release: async () => api.ok(true),
  }));
  const result = await Custody.derive(outer, 'ed25519', domain);
  assert.ok(!result.ok && result.cleanup);
  assert.equal(seen.releases, 1);
  confirm();
  await pause(20);
  assert.equal(value(await result.cleanup.release()), true);
  assert.equal(seen.releases, 1);
});

test('a candidate that arrives too late is released once and never committed', {timeout: 30_000}, async t => {
  const busy = (c: api.Context) => {while (api.remainingMs(c) > 0);};
  for (const before of [() => pause(900), busy]) for (const release of ['confirms', 'throws', 'hangs'] as const) {
    const {seen, handle} = await own(t, confirmed, release, before), result = await Custody.derive(handle, 'ed25519', domain, {timeoutMs: 300});
    refused(result as api.Result<unknown>, 'custody/deadline_exceeded');
    assert.deepEqual(Object.keys(result).sort(), ['error', 'ok']);
    await until(() => seen.releases > 0);
    await pause(20);
    assert.deepEqual([seen.commits, seen.releases], [0, 1]);
  }
});

test('a root that is released before the candidate arrives gives no key, and later it does not matter', async t => {
  const early = await own(t, confirmed, 'confirms', () => {void early.handle.release();});
  refused(await Custody.derive(early.handle, 'ed25519', domain) as api.Result<unknown>, 'custody/key_not_found');
  assert.deepEqual([early.seen.commits, early.seen.releases], [0, 1]);
  const during = await own(t, async () => {value(await during.handle.release()); return api.ok(true);});
  value(await (await derived(t, during.handle, 'ed25519')).sign('ed25519', message, context()));
  assert.equal(during.seen.releases, 0);
  const local = await root(t), pending = Custody.derive(local, 'ed25519', domain);
  value(await local.release());
  refused(await pending as api.Result<unknown>, 'custody/key_not_found');
});

test('a malformed candidate, or one whose custodian lacks a method, is never committed', async t => {
  const key = await derived(t, await root(t), 'ed25519'), calls = {commits: 0, releases: 0};
  const good = custodian(() => key, 'none', [], {release: async () => {calls.releases++; return api.ok(true);}});
  const commit = async () => {calls.commits++; return api.ok(true);};
  const attempt = async (candidate: unknown, algorithm: unknown = 'ed25519', options: object = {}) => {
    const handle = value(api.createKeyHandle(ROOT, {
      derive: async () => api.ok(candidate as api.DerivedCandidate), publicKey: async () => api.err(custodyError('no_public_key')),
      identity: async () => api.KeyIdentity.unknown(), release: async () => api.ok(true),
    }));
    return await Custody.derive(handle, algorithm, domain, options) as api.Result<api.KeyHandle>;
  };
  const malformed = [undefined, null, {}, [], {custodian: good}, {commit}, {custodian: good, commit: true}, {custodian: null, commit}, {custodian: good, commit, extra: 1},
    {custodian: key, commit}, {get custodian() {return good;}, commit}];
  for (const candidate of malformed) refused(await attempt(candidate), 'custody/custodian_failure', inspect(candidate, {depth: 0}));
  assert.deepEqual(calls, {commits: 0, releases: 0});
  for (const name of ['sign', 'verify', 'unwrap', 'publicKey', 'identity'] as const) {
    calls.releases = 0;
    refused(await attempt({custodian: {...good, [name]: undefined}, commit}), 'custody/custodian_failure', name);
    assert.deepEqual(calls, {commits: 0, releases: 1}, name);
  }
  refused(await attempt({custodian: {...good, release: undefined}, commit}), 'custody/custodian_failure');
  const {wrap: _wrap, sign: _sign, verify: _verify, ...unwrapOnly} = good;
  refused(await attempt({custodian: unwrapOnly, commit}, {jwe: 'A256KW'}), 'custody/custodian_failure');
  assert.deepEqual(value(await attempt({custodian: unwrapOnly, commit}, {jwe: 'A256KW'}, {capabilities: ['unwrap']})).capabilities, ['unwrap']);
  assert.equal(calls.commits, 1);
});

/** Ask local custody itself for a candidate, as a handle does. */
async function candidateOf(t: Cleanup, c: api.Context): Promise<Readonly<{held: api.Custodian; commit: () => Promise<api.Result<true>>}>> {
  const request: api.DeriveRequest = {algorithm: 'ed25519', curve: null, domain, capabilities: ['sign', 'verify']};
  const {custodian: port, commit} = value(await deriveHeld(await root(t), request, c)), held = port as api.Custodian;
  t.after(() => held.release());
  return {held, commit: () => commit(c)};
}
const use: api.CustodyRequest = {maxBytes: 1024, issuedFor: null, operation: 'raw'};

test('a local candidate refuses every operation before its commit, and commits once', async t => {
  const c = context(), {held, commit} = await candidateOf(t, c), unavailable = 'custody/unavailable';
  refused(await held.sign('ed25519', message, c, use), unavailable);
  refused(await held.verify('ed25519', new Uint8Array(64), message, c, use), unavailable);
  refused(await held.publicKey(c), unavailable);
  refused(await held.identity(c), unavailable);
  refused(await held.binding!(c), unavailable);
  refused(await held.saltedIdentity!(new Uint8Array(32), c), unavailable);
  refused(await held.wrap!({jwe: 'A128KW'}, new Uint8Array(16), c), unavailable);
  refused(await held.unwrap({jwe: 'A128KW'}, new Uint8Array(24), c, {length: 128}), unavailable);
  refused(await held.unwrapMany!({jwe: 'A128KW'}, [], c, () => assert.fail('no key is delivered')), unavailable);
  refused(await held.derive!({algorithm: 'ed25519', curve: null, domain, capabilities: ['sign']}, c), unavailable);
  value(await commit());
  value(await held.sign('ed25519', message, c, use));
  refused(await commit(), unavailable, 'a second commit');
  value(await held.sign('ed25519', message, c, use));
});

test('a local candidate ends by itself, and no later commit revives it', {timeout: 30_000}, async t => {
  const gone = 'custody/key_not_found', long = context();
  const released = await candidateOf(t, context());
  value(await released.held.release());
  refused(await released.commit(), 'custody/unavailable');
  refused(await released.held.sign('ed25519', message, long, use), gone);
  const abandoned = await candidateOf(t, context(2000)), late = await candidateOf(t, context(2000)), kept = await candidateOf(t, context(2000));
  value(await kept.commit());
  await pause(2300);
  refused(await abandoned.held.sign('ed25519', message, long, use), gone, 'nobody asked for its release');
  refused(await late.commit(), 'custody/deadline_exceeded');
  refused(await late.held.sign('ed25519', message, long, use), gone);
  refused(await kept.commit(), 'custody/deadline_exceeded');
  value(await kept.held.sign('ed25519', message, long, use));
});

test('errors, JSON, inspection and telemetry show no key, domain or intermediate value', async t => {
  const events: api.TelemetryEvent[] = [], attached = value(api.Telemetry.attach((event: api.TelemetryEvent) => events.push(event)));
  t.after(() => attached.detach());
  const ikm = crypto.getRandomValues(new Uint8Array(32)), name = text('domain-that-must-not-appear'), parent = await root(t, ikm);
  const child = await derived(t, parent, 'hmac-sha256', name), {handle} = await own(t, async () => {throw new Error('domain-that-must-not-appear');}, 'refuses');
  const failed = await Custody.derive(handle, 'ed25519', name);
  assert.deepEqual(events, []);
  const prefix = 'request-seal/derive/v1', family = 'hmac-sha256-key', lengths = (size: number) => Buffer.from([0, size]);
  const secret = Buffer.from(hkdfSync('sha256', ikm, prefix, Buffer.concat([Buffer.from(prefix), lengths(family.length), Buffer.from(family), lengths(name.length), name]), 32));
  const shown = [parent, child, failed, [parent, child]].flatMap(object => [JSON.stringify(object), inspect(object, {depth: 9, showHidden: true})]).join('\n');
  for (const hidden of ['domain-that-must-not-appear', ...[Buffer.from(ikm), secret].flatMap(bytes => [bytes.toString('hex'), bytes.toString('base64url'), bytes.toString('base64'), bytes.subarray(0, 8).join(', ')])])
    assert.ok(!shown.includes(hidden));
  const tag = value(await child.sign('hmac-sha256', message, context()));
  assert.deepEqual(Buffer.from(tag), createHmac('sha256', secret).update(message).digest(), 'the hidden value is the derived key');
});
