import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import * as API from '../src/index.ts';
import {JWS, JWE, Nested, Custody, createKeyHandle, isUnwrappedKey, ok, err, withDeadline, encodeBase64Url, decodeBase64Url, type KeyManagementCustodian, type Result} from '../src/index.ts';
import {JoseHeader} from '../src/jose/header.ts';
import {joseError} from '../src/errors/types.ts';
import {custodian, generated} from './support/custody.ts';
import {value} from './support/jose-oaep.ts';
import {jweMembers, jwsMembers} from './support/jose-policy.ts';
const b = (s: string) => new TextEncoder().encode(s);
function reason(r: Result<unknown>, expected: string) {
  assert.equal(r.ok, false);
  if (!r.ok) assert.equal(r.error.reason, expected);
}
const rsa = async () => JSON.parse(await readFile('conformance/sources/rfc7516/rfc7516.json', 'utf8')).key;
const unknownPolicy = {algorithms: ['HS256'], timeout: 5000, ...jwsMembers(), key_resolver: () => err(joseError('unknown_key', 'key'))};

test('a handle refuses a token that names another algorithm of its family', async t => {
  const source = await rsa();
  for (const [alg, label] of [['RSA-OAEP', 'RSA-OAEP-256'], ['RSA-OAEP-256', 'RSA-OAEP'], ['A128KW', 'A256KW'], ['A256KW', 'A128KW']] as const) {
    const owner = alg.startsWith('RSA') ? value(await Custody.local({jwe: alg}, source)) : await generated(t, {jwe: alg});
    try {
      const recipient = alg.startsWith('RSA') ? value(await owner.publicKey()) : owner;
      const parts = value(await JWE.encrypt([['alg', alg], ['enc', 'A128GCM']], b('secret'), recipient)).split('.');
      parts[0] = encodeBase64Url(b(JSON.stringify({alg: label, enc: 'A128GCM'})));
      const policy = {algorithms: [label], encryption: ['A128GCM'], max_plaintext: 1024, timeout: 5000, ...jweMembers(), key_resolver: () => ok({algorithm: label, key: owner})};
      reason(await JWE.decrypt(parts.join('.'), policy), 'decryption_failed');
      reason(await owner.unwrap({jwe: label}, value(decodeBase64Url(parts[1])), value(withDeadline()), {length: 128}), 'key_mismatch');
    } finally {await owner.release();}
  }
});
test('custody confines content keys and matches boundary failure sequences', (t) => {
  const deno = 'deno' in process.versions, bun = 'bun' in process.versions;
  const prefix = deno ? ['run', '--allow-read'] : bun ? ['run'] : ['--experimental-strip-types', '--no-warnings'];
  const r = spawnSync(process.execPath, [...prefix, 'test/support/jose-subtle-trace.ts'], {encoding: 'utf8', timeout: 30000});
  assert.equal(r.error, undefined, String(r.error));
  t.diagnostic(r.stdout.trim());
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
test('duplicate attachment precedes later malformed syntax and member limits', () => {
  for (const raw of ['{"alg":"HS256","a":1,"a":2,,}', '{"alg":"HS256","a":1,"a":2,' + Array.from({length: 70}, (_, i) => '"k' + i + '":0').join(',') + '}']) reason(JoseHeader.json(b(raw)), 'duplicate_member');
});
test('header depth pre-scan precedes malformed syntax and ignores quoted brackets', () => {
  reason(JoseHeader.json(b('{"alg":"HS256",,"x":[[[[1]]]]}')), 'limit');
  assert.equal(JoseHeader.json(b('{"alg":"HS256","x":"[[[[[\\\""}')).ok, true);
});
test('small header maps validate in reference map order', () => {
  reason(JoseHeader.json(b('{"b":1.5,"a":1000000000000000}')), 'limit');
  reason(JoseHeader.json(b('{"alg":"HS256","x":{"b":1.5,"a":1000000000000000}}')), 'limit');
});
test('compact JSON prefix uses reference leading whitespace', () => {
  for (const ws of ['\v', '\f', '\u00a0', '\u0085', '\u2003']) reason(JoseHeader.compact(b(ws + '{}.x.y'), 3), 'unsupported_serialization');
  reason(JoseHeader.parse(value(JoseHeader.compact(b('\ufeff{}.x.y'), 3))[0]), 'invalid_base64');
});
test('compact non-Latin-1 segments report invalid base64', async () => {
  reason(await JWS.verify('eyJhbGciOiJIUzI1NiJ9.eA.\u0100', unknownPolicy), 'invalid_base64');
  reason(await JWS.verify('\u2003{}.x.y', unknownPolicy), 'invalid_base64');
});
test('signing validates payload and input size before header and binding', async () => {
  reason(await JWS.sign(null, b(''), null), 'detached_payload');
  reason(await JWS.sign(null, null, null), 'invalid_serialization');
  reason(await JWS.signProtected(b('bad'), b(''), null), 'detached_payload');
  const h = value(await Custody.local({jws: 'RS256'}, await rsa()));
  try {reason(await JWS.sign([['alg', 'PS256']], new Uint8Array(786432), h), 'limit');}
  finally {await h.release();}
});
test('caller pair limits and unsafe integers match header reasons', () => {
  reason(JoseHeader.serialize({alg: 'HS256'}), 'limit');
  reason(JoseHeader.serialize([['alg', 'HS256'], ['x', Number.MAX_SAFE_INTEGER + 1]]), 'limit');
});
test('unknown keys resolve before oversized signatures fail verification', async () => {
  reason(await JWS.verify('eyJhbGciOiJIUzI1NiJ9.eA.' + encodeBase64Url(new Uint8Array(1025)), unknownPolicy), 'unknown_key');
});
test('nested JSON-looking inner text reaches JWS serialization rejection', async t => {
  const key = await generated(t, {jwe: 'A128KW'});
  const token = value(await JWE.encrypt([['alg', 'A128KW'], ['enc', 'A128GCM'], ['cty', 'JWT']], b('{"a":1}.x.y'), key));
  const jwe = {algorithms: ['A128KW'], encryption: ['A128GCM'], max_plaintext: 1024, timeout: 5000, ...jweMembers('cty'), key_resolver: () => ok({algorithm: 'A128KW', key})};
  reason(await Nested.decrypt(token, {jwe, jws: unknownPolicy}, {content_types: ['JWT']}), 'unsupported_serialization');
});
test('nested validates options before policies', async () => {
  reason(await Nested.decrypt(null, null, null), 'invalid_options');
  reason(await Nested.decrypt(null, null, {content_types: []}), 'invalid_options');
});
test('a custodian that fails to wrap gives signer_failed without its own reason', async t => {
  const owner = await generated(t, {jwe: 'A128KW'}), pairs = [['alg', 'A128KW'], ['enc', 'A128GCM']];
  const through = (wrap: NonNullable<KeyManagementCustodian['wrap']>) => JWE.encrypt(pairs, b('payload'), value(createKeyHandle({jwe: 'A128KW'}, custodian(() => owner, 'none', [], {wrap}))));
  assert.equal((await through((algorithm, cek, c) => owner.wrap(algorithm, cek, c))).ok, true);
  reason(await through(() => {throw Error('private-canary');}), 'signer_failed');
  reason(await through(async () => err(joseError('entropy_failure', 'crypto'))), 'signer_failed');
  reason(await through((_algorithm, cek, c) => owner.wrap({jwe: 'A256KW'}, cek, c)), 'signer_failed');
  const answers: readonly unknown[] = [
    null, {}, {encrypted_key: new Uint8Array(24)}, {encrypted_key: new Uint8Array(24), params: {iv: 1}}, {encrypted_key: new Uint8Array(24), params: {}, header: []},
    {encrypted_key: new Uint8Array(23), params: {}}, {encrypted_key: 'text', params: {}},
  ];
  for (const answer of answers) reason(await through(async () => ok(answer as Readonly<{encrypted_key: Uint8Array; params: Readonly<Record<string, never>>}>)), 'signer_failed');
  // Custody accepts both wrapped sizes. The token then has an impossible encrypted key.
  reason(await through(async () => ok({encrypted_key: new Uint8Array(40), params: {}})), 'decryption_failed');
});
test('a content key that a custodian produces is released with the token that used it', async () => {
  const v = JSON.parse(await readFile('conformance/sources/rfc7520/5_6.direct_encryption_using_aes-gcm.json', 'utf8'));
  const owner = value(await Custody.local({jwe: 'dir'}, {cek: value(decodeBase64Url(v.input.key.k))})), produced: unknown[] = [];
  const key = value(createKeyHandle({jwe: 'dir'}, custodian(() => owner, 'none', [], {unwrap: async (algorithm, ek, c, options) => {
    const result = await owner.unwrap(algorithm, ek, c, options);
    if (result.ok) produced.push(result.value);
    return result;
  }})));
  const p = {algorithms: ['dir'], encryption: ['A128GCM'], max_plaintext: 1048576, timeout: 5000, ...jweMembers('kid'), key_resolver: () => ok({algorithm: 'dir', key})};
  try {
    for (let i = 0; i < 2; i++) assert.equal((await JWE.decrypt(v.output.compact, p)).ok, true);
    assert.equal(produced.length, 2);
    for (const content of produced) {
      assert.ok(isUnwrappedKey(content));
      reason(await content.decrypt(new Uint8Array(16), {iv: new Uint8Array(12)}, value(withDeadline())), 'key_not_found');
    }
  } finally {await owner.release();}
});
test('JOSE headers accept Unicode noncharacters as the reference does', () => {
  for (const cp of [0xfdd0, 0xfffe, 0xffff, 0x10ffff]) assert.equal(JoseHeader.json(b('{"alg":"HS256","x":"' + String.fromCodePoint(cp) + '"}')).ok, true);
});
test('nested header objects emit reference small-map order', () => {
  const r = value(JoseHeader.serialize([['alg', 'HS256'], ['x', {b: 1, a: 2}]]));
  assert.equal(new TextDecoder().decode(value(decodeBase64Url(r.protected))), '{"alg":"HS256","x":{"a":2,"b":1}}');
});
test('header implementation is internal to the package', () => {
  assert.equal(Object.hasOwn(API, 'JoseHeader'), false);
  assert.equal(Object.hasOwn(API, 'JWS'), true);
});
test('temporary test key directories are ignored', async () => {
  assert.ok((await readFile('.gitignore', 'utf8')).split('\n').includes('test/.tmp-*/'));
});
test('arity-two function signers sign exact bytes with bounded failures', async () => {
  const v = JSON.parse(await readFile('conformance/sources/rfc7515/rfc7515.json', 'utf8'))['A.1'];
  const owner = value(await Custody.local({jws: 'HS256'}, v.key));
  const parts = v.compact.split('.');
  let calls = 0;
  try {
    const signer = async (selector: unknown, input: Uint8Array) => {calls++; assert.deepEqual(selector, {jws: 'HS256'}); assert.deepEqual(input, b(parts[0] + '.' + parts[1])); return owner.sign(selector, input, value(withDeadline()));};
    assert.equal(value(await JWS.signProtected(value(decodeBase64Url(parts[0])), value(decodeBase64Url(parts[1])), signer)), v.compact);
    const token = value(await JWS.sign([['alg', 'HS256']], b('payload'), async (s: unknown, input: Uint8Array) => owner.sign(s, input, value(withDeadline()))));
    assert.equal((await JWS.verify(token, {algorithms: ['HS256'], timeout: 5000, ...jwsMembers(), key_resolver: () => ok({algorithm: 'HS256', key: owner})})).ok, true);
    assert.equal(calls, 1);
    reason(await JWS.sign([['alg', 'HS256']], b('payload'), (_s: unknown, _b: Uint8Array) => {throw Error('private-canary');}), 'signer_failed');
    reason(await JWS.sign([['alg', 'HS256']], b('payload'), (_s: unknown, _b: Uint8Array) => ({ok: true, value: 'not bytes'})), 'signer_failed');
    reason(await JWS.sign([['alg', 'HS256']], b('payload'), async (_s: unknown, _b: Uint8Array) => {await new Promise(r => setTimeout(r, 25)); return ok(new Uint8Array(32));}, {timeout: 2}), 'deadline_exceeded');
  } finally {await owner.release();}
});

test('container duplicate attaches after its value has decoded', () => {
  reason(JoseHeader.json(b('{"alg":"HS256","a":{},"a":{,}}')), 'invalid_header');
  reason(JoseHeader.json(b('{"alg":"HS256","a":{},"a":{}}')), 'duplicate_member');
});

for (const length of [0, 20000]) test('function signer rejects signature length ' + length, async () => {
  const r = await JWS.sign([['alg', 'HS256']], b('payload'), (_s: unknown, _input: Uint8Array) => ok(new Uint8Array(length)));
  reason(r, 'signer_failed');
  if (!r.ok) {assert.equal(r.error.kind, 'jose'); if (r.error.kind === 'jose') assert.equal(r.error.layer, 'crypto');}
});
test('compact octet strings use the same byte limits as byte arrays', () => {
  for (const input of ['\xff'.repeat(600000), new Uint8Array(600000).fill(255)]) reason(JoseHeader.compact(input, 3), 'invalid_serialization');
});
test('protected segment size is measured in bytes', () => {
  reason(JoseHeader.parse('\u0100'.repeat(11000)), 'limit');
  reason(JoseHeader.parse('\xff'.repeat(11000)), 'invalid_base64');
});
test('oversized compact strings reject before encoding or scanning', () => {
  const Original = Uint8Array, originalTest = RegExp.prototype.test, originalIndexOf = String.prototype.indexOf;
  let allocations = 0, scans = 0;
  class Counting extends Original {
    constructor(input: number | ArrayLike<number> | ArrayBuffer = 0) {allocations++; super(input as ArrayBuffer);}
  }
  globalThis.Uint8Array = Counting as Uint8ArrayConstructor;
  RegExp.prototype.test = function(input) {scans++; return originalTest.call(this, input);};
  String.prototype.indexOf = function(...args) {scans++; return originalIndexOf.apply(this, args);};
  try {
    for (const input of ['x'.repeat(1048577), '\u0100'.repeat(1048577)]) {
      allocations = 0; scans = 0;
      const result = JoseHeader.compact(input, 3);
      assert.equal(allocations, 0, 'limit rejects before byte allocation');
      assert.equal(scans, 0, 'limit rejects before scanning any string');
      reason(result, 'limit');
    }
  } finally {globalThis.Uint8Array = Original; RegExp.prototype.test = originalTest; String.prototype.indexOf = originalIndexOf;}
});

for (const [name, input, expected] of [
  ['map-ordered ranges', [['b', 1.5], ['a', 1000000000000000]], 'limit'],
  ['duplicates before types', [['a', 1.5], ['a', 1]], 'duplicate_member'],
  ['depth before types', [['a', 1.5], ['b', [[[[1]]]]]], 'limit'],
  ['nested map-ordered ranges', [['alg', 'HS256'], ['x', {b: 1.5, a: 1000000000000000}]], 'limit'],
] as const) test('caller pairs validate ' + name, () => reason(JoseHeader.serialize(input), expected));
test('timing documentation discloses distinguishable OAEP failures without a constant-time claim', async () => {
  const doc = await readFile('docs/design/threat-model.md', 'utf8');
  assert.match(doc, /OAEP failure classes/); assert.match(doc, /No constant-time claim is made/);
});
test('the reference documents function signer deadlines', async () => {
  const doc = await readFile('docs/reference/jose.md', 'utf8');
  assert.match(doc, /function signer.*branded error/s);
});

test('GCMKW member failures match the pinned decode and width reasons before the resolver', async () => {
  const header = (members: object) => encodeBase64Url(b(JSON.stringify({alg: 'A128GCMKW', enc: 'A128GCM', ...members})));
  const valid = {iv: encodeBase64Url(new Uint8Array(12)), tag: encodeBase64Url(new Uint8Array(16))};
  const rest = [new Uint8Array(16), new Uint8Array(12), new Uint8Array(7), new Uint8Array(16)].map(encodeBase64Url).join('.');
  let resolved = 0;
  const policy = {algorithms: ['A128GCMKW'], encryption: ['A128GCM'], max_plaintext: 1048576, timeout: 5000, ...jweMembers(), key_resolver: () => {resolved++; return err(joseError('unknown_key', 'key'));}};
  for (const member of ['iv', 'tag'] as const) for (const content of [undefined, '!', encodeBase64Url(new Uint8Array(1))]) {
    const expected = content === undefined || content === '!' ? 'invalid_base64' : member === 'iv' ? 'invalid_iv' : 'invalid_tag';
    reason(await JWE.decrypt(header({...valid, [member]: content}) + '.' + rest, policy), expected);
  }
  assert.equal(resolved, 0);
  reason(await JWE.decrypt(header(valid) + '.' + rest, policy), 'unknown_key');
  assert.equal(resolved, 1);
});
