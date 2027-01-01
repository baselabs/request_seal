// Observe the keys that the real engine creates and exports for generated custody.
// The library captures Web Crypto when it loads, so this runs in its own process.
// Every call is forwarded to the engine. Deno 2.5 implements wrapKey through the public exportKey;
// those internal calls are not the library's.
import assert from 'node:assert/strict';
import type {webcrypto} from 'node:crypto';
const created: CryptoKey[] = [], exported: string[] = [];
const native = crypto.subtle;
const generateKey = native.generateKey.bind(native) as (...args: unknown[]) => Promise<CryptoKey | webcrypto.CryptoKeyPair>;
const wrapKey = native.wrapKey.bind(native) as (...args: unknown[]) => Promise<unknown>;
let wrapping = 0;
const exportKey = native.exportKey.bind(native) as (...args: unknown[]) => Promise<unknown>;
Object.defineProperty(native, 'generateKey', {configurable: true, value: async (...args: unknown[]) => {
  const result = await generateKey(...args);
  created.push('privateKey' in result ? result.privateKey : result);
  return result;
}});
Object.defineProperty(native, 'exportKey', {configurable: true, value: (...args: unknown[]) => {
  if (wrapping === 0) exported.push((args[1] as CryptoKey).type);
  return exportKey(...args);
}});
Object.defineProperty(native, 'wrapKey', {configurable: true, value: async (...args: unknown[]) => {
  wrapping++;
  try {return await wrapKey(...args);} finally {wrapping--;}
}});
async function main() {
  const {Custody} = await import('../../src/index.ts');
  for (const [algorithm, options, type] of [
    ['ed25519', {}, 'private'], [{jws: 'ES384'}, {}, 'private'], ['rsa-pss-sha512', {bits: 2048, timeoutMs: 20_000}, 'private'],
    [{jwe: 'RSA-OAEP-256'}, {bits: 2048, timeoutMs: 20_000}, 'private'],
    ['hmac-sha256', {}, 'secret'], [{jws: 'HS256'}, {capabilities: ['verify']}, 'secret'], ['hmac-sha256', {capabilities: ['mac']}, 'secret'],
  ] as const) {
    created.length = 0;
    exported.length = 0;
    const result = await Custody.generate(algorithm, options);
    assert.ok(result.ok);
    assert.equal(created.length, 1);
    const key: CryptoKey = created[0]!;
    assert.equal(key.type, type);
    assert.equal(key.extractable, false);
    if (type === 'secret') {
      // Web Crypto's default for HMAC with SHA-256 is 512 bits.
      assert.equal((key.algorithm as unknown as {length: number}).length, 256);
      assert.ok(key.usages.includes('sign'), 'the engine usage is separate from the capabilities');
    }
    assert.deepEqual([...exported], type === 'secret' ? [] : ['public']);
    await result.value.release();
  }
}
main().catch(e => {console.error(e); process.exitCode = 1;});
