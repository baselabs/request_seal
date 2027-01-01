// The content cipher of a JWE shares the captured runtime boundary with HTTP signing.
import * as subtle from "./subtle.ts";
/** Import a content key that only encrypts. */
export function encryptionKey(cek: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
}
/** Encrypt with AES-GCM. The result ends with the 16-byte tag. */
export async function aesEncrypt(
  key: CryptoKey,
  data: Uint8Array<ArrayBuffer>,
  iv: Uint8Array<ArrayBuffer>,
  additionalData: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData, tagLength: 128 }, key, data));
}
export { random, generateKey } from "./subtle.ts";
