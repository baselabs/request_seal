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
  for (const [algorithm, options, type, usage] of [
    ['ed25519', {}, 'private'], [{jws: 'ES384'}, {}, 'private'], ['rsa-pss-sha512', {bits: 2048, timeoutMs: 20_000}, 'private'],
    [{jwe: 'RSA-OAEP-256'}, {bits: 2048, timeoutMs: 20_000}, 'private'],
    [{jwe: 'ECDH-ES'}, {curve: 'P-256'}, 'private', 'deriveBits'], [{jwe: 'ECDH-ES+A256KW'}, {curve: 'X25519'}, 'private', 'deriveBits'],
    ['hmac-sha256', {}, 'secret', 'sign'], [{jws: 'HS256'}, {capabilities: ['verify']}, 'secret', 'sign'], ['hmac-sha256', {capabilities: ['mac']}, 'secret', 'sign'],
    [{jwe: 'A256KW'}, {capabilities: ['unwrap']}, 'secret', 'wrapKey'],
  ] as const) {
    created.length = 0;
    exported.length = 0;
    const result = await Custody.generate(algorithm, options);
    assert.ok(result.ok);
    // The proof of a new agreement key uses one ephemeral key, which also leaves only its public half.
    const keys = usage === 'deriveBits' ? 2 : 1;
    assert.equal(created.length, keys);
    for (const other of created) assert.equal(other.extractable, false);
    const key: CryptoKey = created[0]!;
    assert.equal(key.type, type);
    if (type === 'secret') {
      // Web Crypto's default for HMAC with SHA-256 is 512 bits.
      assert.equal((key.algorithm as unknown as {length: number}).length, 256);
    }
    if (usage) assert.ok(key.usages.includes(usage), 'the engine usage is separate from the capabilities');
    assert.deepEqual([...exported], type === 'secret' ? [] : Array<string>(keys).fill('public'));
    await result.value.release();
  }
}
main().catch(e => {console.error(e); process.exitCode = 1;});
