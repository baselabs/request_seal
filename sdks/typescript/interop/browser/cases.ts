import test from './harness.ts';
import assert from './assert.ts';
import {limitation, assertOutcome} from './limits.ts';
import * as Seal from '../../dist/index.js';

function value<T>(r: Seal.Result<T>): T { if (!r.ok) assert.fail(`${r.error.kind}/${r.error.reason}`); return r.value; }
// Tokens below carry no protected member beyond those that the algorithm reads, except an outer `cty`.
const algOnly = {expected: {}, permitted: [], embedded_key: 'refuse'};
const openingBudgets = {resolve_timeout: 2000, unwrap_timeout: 2000};
const payload = () => crypto.getRandomValues(new Uint8Array(257));
const hex = (text: string) => new Uint8Array(text.match(/../g)!.map(byte => parseInt(byte, 16)));
// RFC 8410 Ed25519 PKCS8 framing before the 32-byte seed.
const ed25519Pkcs8 = (seed: string) => hex('302e020100300506032b657004220420' + seed);
// RFC 8032 test 1 avoids Linux WebKit 27.2 generateKey failures: CryptoKeyOKPGCrypt.cpp uses mpiData on generated q/d.
const rfc8032Test1 = {seed: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', publicKey: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'};
const keyPair = async (name: string, hash = 'SHA-256'): Promise<CryptoKeyPair> => name === 'Ed25519'
  ? {privateKey: await crypto.subtle.importKey('pkcs8', ed25519Pkcs8(rfc8032Test1.seed), 'Ed25519', true, ['sign']),
    publicKey: await crypto.subtle.importKey('raw', hex(rfc8032Test1.publicKey), 'Ed25519', true, ['verify'])}
  : name === 'ECDSA'
    ? crypto.subtle.generateKey({name, namedCurve: hash === 'SHA-384' ? 'P-384' : 'P-256'}, true, ['sign', 'verify'])
    : crypto.subtle.generateKey({name, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash}, true, name === 'RSA-OAEP' ? ['encrypt', 'decrypt'] : ['sign', 'verify']);

async function assertRsaOaepLimit(result: Seal.Result<unknown>, wire: string, privateKey: CryptoKey, length: 16 | 32): Promise<void> {
  const limit = limitation('custody/rsa_oaep_leading_zero_cek');
  assert.ok(limit, 'RSA-OAEP failure needs a declared runtime limitation');
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.error.kind + '/' + result.error.reason, limit.observed);
  const recovered = new Uint8Array(await crypto.subtle.decrypt({name: 'RSA-OAEP'}, privateKey, value(Seal.decodeBase64Url(wire.split('.')[1]))));
  try {assert.ok(recovered.length < length, 'this ciphertext must prove the engine truncated its CEK');}
  finally {recovered.fill(0);}
}

test('owned byte and JSON codecs preserve octets and reject noncanonical input', () => {
  for (const length of [0, 1, 2, 3, 255, 256, 257]) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    for (const [encode, decode] of [[Seal.encodeBase64, Seal.decodeBase64], [Seal.encodeBase64Url, Seal.decodeBase64Url]] as const)
      assert.deepEqual(value(decode(encode(bytes))), bytes);
  }
  for (const invalid of ['Zh', 'Zm9', 'Zg=', '+w', '/w']) assert.equal(Seal.decodeBase64Url(invalid).ok, false);
  const bytes = new TextEncoder().encode('{"x":9007199254740993,"x":1e2}');
  const decoded = value(Seal.decodeJson(bytes));
  assert.deepEqual(value(Seal.decodeJson(value(Seal.encodeJson(decoded.node)))), decoded);
  for (const invalid of ['\ufeff{}', '{"x":01}', '"\\ud800"']) assert.equal(Seal.decodeJson(new TextEncoder().encode(invalid)).ok, false);
});

for (const algorithm of ['HS256', 'RS256', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'EdDSA'] as const)
  test(`JWS ${algorithm} authenticates round trips and refuses changed signatures or its exact declared custody limitation`, async () => {
    const pair = algorithm === 'HS256' ? undefined : await keyPair(
      algorithm === 'EdDSA' ? 'Ed25519' : algorithm.startsWith('ES') ? 'ECDSA' : algorithm.startsWith('PS') ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5',
      algorithm.endsWith('384') ? 'SHA-384' : algorithm.endsWith('512') ? 'SHA-512' : 'SHA-256');
    const material = pair ? new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)) : {hmac: crypto.getRandomValues(new Uint8Array(32))};
    if (algorithm === 'EdDSA' && pair) {
      // RFC 8032 test 1: the published empty-message signature is independent
      // of this engine's signing implementation.
      const publishedKey = await crypto.subtle.importKey('raw', hex(rfc8032Test1.publicKey), 'Ed25519', false, ['verify']);
      const publishedSignature = hex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
      const verified = await crypto.subtle.verify('Ed25519', publishedKey, publishedSignature, new Uint8Array());
      assert.equal(verified, !limitation('custody/ed25519_empty_message'), 'RFC 8032 test 1');
      console.log('REQUEST_SEAL_PROBE ' + JSON.stringify({id: 'RFC 8032 test 1', verified}));
      // Real WebCrypto operations distinguish an empty-message defect from import failure.
      for (const format of ['pkcs8', 'jwk'] as const) {
        const imported = format === 'pkcs8'
          ? await crypto.subtle.importKey(format, material as Uint8Array<ArrayBuffer>, 'Ed25519', false, ['sign'])
          : await crypto.subtle.importKey(format, await crypto.subtle.exportKey('jwk', pair.privateKey), 'Ed25519', false, ['sign']);
        for (const key of [pair.privateKey, imported]) {
          for (const length of [0, 1, 257]) {
            const data = new Uint8Array(length), signature = await crypto.subtle.sign('Ed25519', key, data);
            assert.equal(await crypto.subtle.verify('Ed25519', pair.publicKey, signature, data), length > 0 || !limitation('custody/ed25519_empty_message'));
          }
        }
      }
    }
    const result = await Seal.Custody.local({jws: algorithm}, material, pair ? {format: 'pkcs8'} : {});
    if (algorithm === 'EdDSA') assertOutcome('custody/ed25519_empty_message', result);
    const jwkResult = algorithm === 'EdDSA' && pair
      ? await Seal.Custody.local({jws: algorithm}, {kty: 'OKP', crv: 'Ed25519', x: (await crypto.subtle.exportKey('jwk', pair.privateKey)).x, d: (await crypto.subtle.exportKey('jwk', pair.privateKey)).d}) : undefined;
    if (jwkResult) {
      assert.equal(jwkResult.ok, result.ok);
      if (!jwkResult.ok) assert.equal(jwkResult.error.kind + '/' + jwkResult.error.reason, limitation('custody/ed25519_empty_message')?.observed);
      else await jwkResult.value.release();
    }
    if (!result.ok) {assert.ok(algorithm === 'EdDSA' && limitation('custody/ed25519_empty_message')); return;}
    const owner = result.value;
    try {
      const policy = {algorithms: [algorithm], timeout: 5000, protected: algOnly, key_resolver: () => Seal.ok({algorithm, key: owner})};
      for (const bytes of [new Uint8Array([0]), payload()]) {
        const wire = value(await Seal.JWS.sign([['alg', algorithm]], bytes, owner));
        assert.deepEqual(value(await Seal.JWS.verify(wire, policy)).payload, bytes);
        const parts = wire.split('.');
        const signature = value(Seal.decodeBase64Url(parts[2])); signature[0]! ^= 1;
        parts[2] = Seal.encodeBase64Url(signature);
        const rejected = await Seal.JWS.verify(parts.join('.'), policy);
        assert.equal(!rejected.ok && rejected.error.reason, 'invalid_signature');
      }
    } finally {await owner.release();}
  });

test('Ed25519 PKCS8 custody accepts a seed with a leading zero byte or its exact declared limitation', async () => {
  // The seed is 0x00 through 0x1f; x is its public key, checked below wherever PKCS8 import succeeds.
  const seed = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', x = 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg';
  const pkcs8Limit = limitation('custody/ed25519_pkcs8_leading_zero_seed'), emptyMessage = limitation('custody/ed25519_empty_message');
  const imported = await crypto.subtle.importKey('pkcs8', ed25519Pkcs8(seed), 'Ed25519', true, ['sign']).catch(() => undefined);
  assert.equal(imported !== undefined, !pkcs8Limit, 'engine PKCS8 import of a leading-zero seed');
  if (imported) assert.equal((await crypto.subtle.exportKey('jwk', imported)).x, x);
  const fromJwk = await Seal.Custody.local({jws: 'EdDSA'}, {kty: 'OKP', crv: 'Ed25519', x, d: Seal.encodeBase64Url(hex(seed))});
  const fromPkcs8 = await Seal.Custody.local({jws: 'EdDSA'}, ed25519Pkcs8(seed), {format: 'pkcs8'});
  if (emptyMessage) {
    // Custody's empty-message key health check refuses every Ed25519 key in this engine first.
    for (const result of [fromJwk, fromPkcs8]) assert.equal(!result.ok && result.error.kind + '/' + result.error.reason, emptyMessage.observed);
    return;
  }
  const owner = value(fromJwk);
  try {
    const policy = {algorithms: ['EdDSA'], timeout: 5000, protected: algOnly, key_resolver: () => Seal.ok({algorithm: 'EdDSA', key: owner})};
    const wire = value(await Seal.JWS.sign([['alg', 'EdDSA']], new Uint8Array([0]), owner));
    assert.deepEqual(value(await Seal.JWS.verify(wire, policy)).payload, new Uint8Array([0]));
  } finally {await owner.release();}
  assertOutcome('custody/ed25519_pkcs8_leading_zero_seed', fromPkcs8);
  if (fromPkcs8.ok) await fromPkcs8.value.release();
});

test('RSA-OAEP preserves leading-zero CEKs or returns its exact declared limitation', async () => {
  const limit = limitation('custody/rsa_oaep_leading_zero_cek'), bytes = payload();
  for (const algorithm of ['RSA-OAEP', 'RSA-OAEP-256'] as const) {
    const pair = await keyPair('RSA-OAEP', algorithm === 'RSA-OAEP' ? 'SHA-1' : 'SHA-256');
    const material = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
    const owner = value(await Seal.Custody.local({jwe: algorithm}, material, {format: 'pkcs8'}));
    try {
      for (const encryption of ['A128GCM', 'A256GCM'] as const) {
        const length = encryption === 'A128GCM' ? 16 : 32;
        const protectedPart = Seal.encodeBase64Url(new TextEncoder().encode(JSON.stringify({alg: algorithm, enc: encryption})));
        const policy = {algorithms: [algorithm], encryption: [encryption], timeout: 5000, max_plaintext: 1048576, ...openingBudgets, protected: {expected: {}, permitted: []}, key_resolver: () => Seal.ok({algorithm, key: owner})};
        for (const first of [0, 1]) {
          const cek = Uint8Array.from({length}, (_, i) => i + 1); cek[0] = first;
          const iv = crypto.getRandomValues(new Uint8Array(12));
          const encryptedKey = new Uint8Array(await crypto.subtle.encrypt({name: 'RSA-OAEP'}, pair.publicKey, cek));
          const aes = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
          const sealed = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(protectedPart), tagLength: 128}, aes, bytes));
          const parts = [protectedPart, Seal.encodeBase64Url(encryptedKey), Seal.encodeBase64Url(iv), Seal.encodeBase64Url(sealed.subarray(0, -16)), Seal.encodeBase64Url(sealed.subarray(-16))];
          const wire = parts.join('.'), recovered = new Uint8Array(await crypto.subtle.decrypt({name: 'RSA-OAEP'}, pair.privateKey, encryptedKey));
          // Probe the engine independently of the library's native unwrap.
          assert.deepEqual(recovered, first === 0 && limit ? cek.subarray(1) : cek, 'engine RSA-OAEP recovery of a fixed CEK');
          recovered.fill(0); cek.fill(0);
          const result = await Seal.JWE.decrypt(wire, policy);
          if (first === 0 && algorithm === 'RSA-OAEP' && encryption === 'A128GCM') assertOutcome('custody/rsa_oaep_leading_zero_cek', result);
          if (first === 0 && limit) assert.equal(!result.ok && result.error.kind + '/' + result.error.reason, limit.observed);
          else assert.deepEqual(value(result).plaintext, bytes);
          if (first !== 0) {
            const tag = value(Seal.decodeBase64Url(parts[4])); tag[0]! ^= 1;
            const changed = [...parts]; changed[4] = Seal.encodeBase64Url(tag);
            const rejected = await Seal.JWE.decrypt(changed.join('.'), policy);
            assert.equal(!rejected.ok && rejected.error.kind + '/' + rejected.error.reason, 'jose/decryption_failed');
          }
        }
      }
    } finally {material.fill(0); await owner.release();}
  }
});

type Recipient = Readonly<{algorithm: 'RSA-OAEP' | 'RSA-OAEP-256' | 'A128KW' | 'A256KW' | 'ECDH-ES' | 'ECDH-ES+A128KW' | 'ECDH-ES+A256KW'; curve?: string}>;
const recipients: readonly Recipient[] = [
  ...(['RSA-OAEP', 'RSA-OAEP-256', 'A128KW', 'A256KW'] as const).map(algorithm => ({algorithm})),
  ...(['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'] as const).flatMap(algorithm => ['P-256', 'P-384', 'X25519'].map(curve => ({algorithm, curve}))),
];
for (const {algorithm, curve} of recipients)
  for (const encryption of ['A128GCM', 'A256GCM'] as const)
    test(`JWE ${algorithm}${curve ? ' on ' + curve : ''} ${encryption} authenticates round trips and refuses a changed tag`, async () => {
      const pair = algorithm.startsWith('RSA') ? await keyPair('RSA-OAEP', algorithm === 'RSA-OAEP' ? 'SHA-1' : 'SHA-256') : undefined;
      const owner = value(pair
        ? await Seal.Custody.local({jwe: algorithm}, new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), {format: 'pkcs8'})
        : await Seal.Custody.generate({jwe: algorithm}, curve ? {curve} : {}));
      try {
        const recipient = pair || curve ? value(await owner.publicKey()) : owner;
        const policy = {algorithms: [algorithm], encryption: [encryption], timeout: 5000, max_plaintext: 1048576, ...openingBudgets, protected: {expected: {}, permitted: []},
          key_resolver: () => Seal.ok({algorithm, key: owner})};
        for (const bytes of [new Uint8Array(), payload()]) {
          const wire = value(await Seal.JWE.encrypt([['alg', algorithm], ['enc', encryption]], bytes, recipient));
          const result = await Seal.JWE.decrypt(wire, policy);
          if (!result.ok && pair) await assertRsaOaepLimit(result, wire, pair.privateKey, encryption === 'A128GCM' ? 16 : 32);
          else assert.deepEqual(value(result).plaintext, bytes);
          const parts = wire.split('.'), tag = value(Seal.decodeBase64Url(parts[4])); tag[0]! ^= 1;
          parts[4] = Seal.encodeBase64Url(tag);
          const rejected = await Seal.JWE.decrypt(parts.join('.'), policy);
          assert.equal(!rejected.ok && rejected.error.kind + '/' + rejected.error.reason, 'jose/decryption_failed');
        }
      } finally {await owner.release();}
    });

test('repeated Ed25519 and X25519 generation gives working keys', async () => {
  // Linux WebKit 27.2 refuses a new key with a leading zero byte, about 1 in 256 for each encoded half.
  for (const [algorithm, options] of [['ed25519', {}], [{jwe: 'ECDH-ES'}, {curve: 'X25519'}]] as const) {
    if (algorithm === 'ed25519' && limitation('custody/ed25519_empty_message')) continue;
    for (let count = 0; count < 512; count++) value(await value(await Seal.Custody.generate(algorithm, options)).release());
  }
});

test('a zero X25519 agreement is refused when it encrypts and when it decrypts', async () => {
  // RFC 7748 Section 6.1: a point of small order gives an all-zero secret, which engines report differently.
  const epk = {kty: 'OKP', crv: 'X25519', x: Seal.encodeBase64Url(new Uint8Array(32))}, header = [['alg', 'ECDH-ES'], ['enc', 'A128GCM']] as const;
  const encrypted = await Seal.JWE.encrypt(header, payload(), value(await Seal.PublicKey.import(epk)));
  assert.equal(!encrypted.ok && encrypted.error.kind + '/' + encrypted.error.reason, 'jose/decryption_failed');
  const owner = value(await Seal.Custody.generate({jwe: 'ECDH-ES'}, {curve: 'X25519'}));
  try {
    const wire = value(await Seal.JWE.encrypt(header, payload(), value(await owner.publicKey())));
    const changed = [Seal.encodeBase64Url(new TextEncoder().encode(JSON.stringify({alg: 'ECDH-ES', enc: 'A128GCM', epk}))), ...wire.split('.').slice(1)].join('.');
    const result = await Seal.JWE.decrypt(changed, {algorithms: ['ECDH-ES'], encryption: ['A128GCM'], timeout: 5000, max_plaintext: 1048576, ...openingBudgets,
      protected: {expected: {}, permitted: []}, key_resolver: () => Seal.ok({algorithm: 'ECDH-ES', key: owner})});
    assert.equal(!result.ok && result.error.kind + '/' + result.error.reason, 'jose/decryption_failed');
  } finally {await owner.release();}
});

// The published key-derivation cases use one root, one domain and these answers.
const derivedFamilies: readonly Readonly<{name: string; algorithm: string | Readonly<{jwe: string}>; curve?: string; answer: string}>[] = [
  {name: 'Ed25519', algorithm: 'ed25519', answer: 'jUP1Db_N_Z9roGBrzLZCF3BajXx7_ZYJBpxqZL4obLA'},
  {name: 'HMAC-SHA256', algorithm: 'hmac-sha256', answer: 'TjlgHEpkfCALGcoz9o4hm-mBqtMQ9WshHnZm27lxkeU'},
  {name: 'A128KW', algorithm: {jwe: 'A128KW'}, answer: 'XLFbDZgbaLzLraoqj_hajQDhLjl9SIDW'},
  {name: 'A256KW', algorithm: {jwe: 'A256KW'}, answer: '7I8KJY_cI6iOYNZgzr19ba0ZKBHef-E0'},
  {name: 'P-256', algorithm: {jwe: 'ECDH-ES+A256KW'}, curve: 'P-256', answer: '5uLx0SuNW9ZbrGxIyJQ2ZdIBFQ9I4aG1lqj-srRbXjM'},
  {name: 'P-384', algorithm: {jwe: 'ECDH-ES+A256KW'}, curve: 'P-384', answer: 'U20s5ZAYOMFnzvKE9NSVJ5b9rU49dgUSCK2N_T3o17bvPR07p14YjGihnCTjF2cu'},
  {name: 'X25519', algorithm: {jwe: 'ECDH-ES+A256KW'}, curve: 'X25519', answer: 'RHBAH7rSA5yCdleG9IZy7ysXbZZKAX-r9q2IGDuGMko'},
];
for (const {name, algorithm, curve, answer} of derivedFamilies)
  test(`a derived ${name} key has its published value`, async () => {
    const root = value(await Seal.Custody.local({derive: 'hkdf-sha256'}, {ikm: Uint8Array.from({length: 32}, (_, index) => index)}));
    try {
      const derived = await Seal.Custody.derive(root, algorithm, new TextEncoder().encode('example-domain'), curve ? {curve} : {});
      const emptyMessage = name === 'Ed25519' ? limitation('custody/ed25519_empty_message') : undefined;
      if (emptyMessage) {
        // Custody checks a derived Ed25519 key as it checks an imported one, so this engine refuses both.
        assert.equal(!derived.ok && derived.error.kind + '/' + derived.error.reason, emptyMessage.observed);
        return;
      }
      if (name === 'P-256') assertOutcome('custody/ec_pkcs8_without_public_key', derived);
      const noPublicKey = name.startsWith('P-') ? limitation('custody/ec_pkcs8_without_public_key') : undefined;
      if (noPublicKey) {
        // The engine must compute the public half of a derived scalar, and this one imports no EC key without it.
        assert.equal(!derived.ok && derived.error.kind + '/' + derived.error.reason, noPublicKey.observed);
        return;
      }
      if (!derived.ok) assert.fail(derived.error.kind + '/' + derived.error.reason);
      const key = derived.value, context = value(Seal.withDeadline());
      try {
        const actual = algorithm === 'hmac-sha256' ? Seal.encodeBase64Url(value(await key.sign(algorithm, new TextEncoder().encode('derive probe'), context)))
          : name.endsWith('KW') ? Seal.encodeBase64Url(value(await key.wrap(algorithm, Uint8Array.from({length: 16}, (_, index) => index), context)).encrypted_key)
          : value(value(await key.publicKey()).jwk()).x;
        assert.equal(actual, answer);
      } finally {await key.release();}
    } finally {await root.release();}
  });

test('a batch of JWEs gives each token its own result', async () => {
  const first = value(await Seal.Custody.generate({jwe: 'A256KW'})), second = value(await Seal.Custody.generate({jwe: 'ECDH-ES'}, {curve: 'P-256'}));
  try {
    const bytes = payload(), seal = async (algorithm: string, recipient: unknown, encryption: string) => value(await Seal.JWE.encrypt([['alg', algorithm], ['enc', encryption]], bytes, recipient));
    const wire = await seal('A256KW', first, 'A256GCM'), parts = wire.split('.'), tag = value(Seal.decodeBase64Url(parts[4])); tag[0]! ^= 1;
    parts[4] = Seal.encodeBase64Url(tag);
    const tokens = [wire, parts.join('.'), await seal('ECDH-ES', value(await second.publicKey()), 'A128GCM'), 'no token', await seal('A256KW', first, 'A128GCM')];
    const results = value(await Seal.JWE.decryptMany(tokens.map(token => ({token, expected: {}})), {
      algorithms: ['A256KW', 'ECDH-ES'], encryption: ['A128GCM', 'A256GCM'], timeout: 5000, max_plaintext: 1048576, ...openingBudgets, max_tokens: 5, max_total_input: 65536, max_total_plaintext: 65536,
      protected: {permitted: []}, key_resolver: ({algorithm}: {algorithm: string}) => Seal.ok({algorithm, key: algorithm === 'A256KW' ? first : second}),
    }));
    assert.deepEqual(results.map(result => result.ok ? Seal.encodeBase64Url(result.value.plaintext) : result.error.reason),
      [Seal.encodeBase64Url(bytes), 'decryption_failed', Seal.encodeBase64Url(bytes), 'invalid_serialization', Seal.encodeBase64Url(bytes)]);
  } finally {await first.release(); await second.release();}
});

test('nested JOSE releases the authenticated inner payload and rejects deeper nesting', async () => {
  const pair = await keyPair('RSA-OAEP');
  const recipient = value(await Seal.Custody.local({jwe: 'RSA-OAEP-256'}, new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), {format: 'pkcs8'}));
  const signer = value(await Seal.Custody.local({jws: 'HS256'}, {hmac: crypto.getRandomValues(new Uint8Array(32))}));
  try {
    const bytes = payload();
    const inner = value(await Seal.JWS.sign([['alg', 'HS256']], bytes, signer));
    const headers = [['alg', 'RSA-OAEP-256'], ['enc', 'A256GCM'], ['cty', 'JWT']] as const;
    const publicKey = value(await recipient.publicKey());
    const outer = value(await Seal.JWE.encrypt(headers, inner, publicKey));
    const policy = {
      jwe: {algorithms: ['RSA-OAEP-256'], encryption: ['A256GCM'], timeout: 5000, max_plaintext: 1048576, ...openingBudgets, protected: {expected: {}, permitted: ['cty']}, key_resolver: () => Seal.ok({algorithm: 'RSA-OAEP-256', key: recipient})},
      jws: {algorithms: ['HS256'], timeout: 5000, protected: algOnly, key_resolver: () => Seal.ok({algorithm: 'HS256', key: signer})},
    };
    const opened = await Seal.Nested.decrypt(outer, policy, {content_types: ['JWT']});
    if (!opened.ok) await assertRsaOaepLimit(opened, outer, pair.privateKey, 32);
    else assert.deepEqual(opened.value.jws.payload, bytes);
    const deeper = value(await Seal.JWE.encrypt(headers, outer, publicKey));
    const rejected = await Seal.Nested.decrypt(deeper, policy, {content_types: ['JWT']});
    if (!rejected.ok && rejected.error.reason === 'decryption_failed') await assertRsaOaepLimit(rejected, deeper, pair.privateKey, 32);
    else assert.equal(!rejected.ok && rejected.error.reason, 'nesting_depth');
  } finally {await signer.release(); await recipient.release();}
});
