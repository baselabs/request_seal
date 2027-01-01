// Trace library entry into the real boundary before capture. Every call forwards.
// Some runtimes implement unwrapKey via other public methods; exclude those
// internal calls from the library sequence. This says nothing about runtime timing.
import assert from 'node:assert/strict';
import {AsyncLocalStorage} from 'node:async_hooks';
import {readFile} from 'node:fs/promises';
const calls: string[] = [];
const recovered: CryptoKey[] = [];
/** Whether the harness makes its own keys or tokens, which have other usages. */
let generating = true;
const native = crypto.subtle;
// Two library calls can overlap, so a nested call is known by its async scope, not by a count.
const nested = new AsyncLocalStorage<true>();
for (const name of ['generateKey', 'importKey', 'deriveBits', 'unwrapKey', 'decrypt'] as const) {
  const original = native[name].bind(native) as (...args: unknown[]) => Promise<unknown>;
  Object.defineProperty(native, name, {configurable: true, value: async (...args: unknown[]) => {
    const internal = nested.getStore() === true;
    if (!internal) calls.push(name);
    if (name === 'generateKey' && !internal && !generating) {
      assert.equal(args[1], false);
      assert.deepEqual(args[2], ['decrypt']);
    }
    if (name === 'unwrapKey') {
      assert.equal(args[5], false);
      assert.deepEqual(args[6], ['decrypt']);
      assert.ok((args[2] as CryptoKey).usages.includes('unwrapKey'));
    }
    const result = await nested.run(true, () => original(...args));
    if (name === 'unwrapKey' || name === 'importKey' && !internal && (result as CryptoKey).usages.includes('decrypt')) recovered.push(result as CryptoKey);
    return result;
  }});
}
async function main() {
  const {JWE, Custody, ok, encodeBase64Url, decodeBase64Url} = await import('../../src/index.ts');
  const {value} = await import('./jose-oaep.ts');
  const {jweMembers} = await import('./jose-policy.ts');
  const rsa = JSON.parse(await readFile('conformance/sources/rfc7516/rfc7516.json', 'utf8')).key;
  const agreement = ['importKey', 'deriveBits', 'importKey'];
  for (const [alg, options, custody] of [
    ['RSA-OAEP', undefined, ['unwrapKey']], ['RSA-OAEP-256', undefined, ['unwrapKey']],
    ['A128KW', {}, ['unwrapKey']], ['A256KW', {}, ['unwrapKey']],
    ['ECDH-ES', {curve: 'P-256'}, agreement], ['ECDH-ES+A256KW', {curve: 'P-384'}, [...agreement, 'unwrapKey']],
  ] as const) {
    generating = true;
    const make = async () => value(options ? await Custody.generate({jwe: alg}, options) : await Custody.local({jwe: alg}, rsa));
    const owner = await make(), other = await make();
    try {
      const recipient = alg.endsWith('KW') && !alg.startsWith('ECDH') ? owner : value(await owner.publicKey());
      const token = value(await JWE.encrypt([['alg', alg], ['enc', 'A128GCM']], new TextEncoder().encode('payload'), recipient));
      generating = false;
      const policy = (key: unknown) => ({algorithms: [alg], encryption: ['A128GCM'], timeout: 5000, max_plaintext: 1024, ...jweMembers(), key_resolver: () => ok({algorithm: alg, key})});
      calls.length = 0; recovered.length = 0;
      assert.equal((await JWE.decrypt(token, policy(owner))).ok, true);
      assert.equal(recovered.length, 1, 'custody must recover one native key');
      assert.equal(recovered[0]!.extractable, false);
      const traces: string[][] = [];
      for (const failure of ['tag', 'unwrap']) {
        const parts = token.split('.'), index = failure === 'tag' ? 4 : 1, data = value(decodeBase64Url(parts[index]));
        // Direct agreement has an empty encrypted key, so another private key takes its place.
        const direct = data.length === 0;
        if (!direct) {data[0]! ^= 1; parts[index] = encodeBase64Url(data);}
        calls.length = 0;
        const result = await JWE.decrypt(parts.join('.'), policy(direct ? other : owner));
        assert.equal(result.ok, false);
        if (!result.ok) assert.equal(result.error.reason, 'decryption_failed');
        traces.push([...calls]);
      }
      // Custody and the fallback key are prepared together, so either may start first.
      for (const trace of traces) {
        assert.deepEqual(trace.filter(name => name !== 'generateKey'), [...custody, 'decrypt']);
        assert.equal(trace.length, custody.length + 2);
      }
      console.log(alg + ' ' + JSON.stringify(traces));
    } finally {await owner.release(); await other.release();}
  }
}
main().catch(e => {console.error(e); process.exitCode = 1;});
