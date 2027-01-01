// Capture the runtime boundary before caller code can replace global methods.
const subtle = globalThis.crypto.subtle;
export const sign = subtle.sign.bind(subtle);
export const verify = subtle.verify.bind(subtle);
export const importKey = subtle.importKey.bind(subtle);
export const exportKey = subtle.exportKey.bind(subtle);
const generate = subtle.generateKey.bind(subtle);
// WebKit 27.2 on Linux throws OperationError for a new Ed25519 or X25519 key with a leading zero byte
// (CryptoKeyOKPGCrypt.cpp, platformGeneratePair). No key exists then, so a new attempt is independent.
const GENERATE_ATTEMPTS = 4;
/** Generate a key, again after an engine's operation failure. */
export const generateKey = (async (...args: Parameters<typeof generate>) => {
  for (let attempt = 1; ; attempt++) {
    try {
      return await generate(...args);
    } catch (error) {
      if (attempt === GENERATE_ATTEMPTS || !(error instanceof DOMException) || error.name !== 'OperationError') throw error;
    }
  }
}) as typeof generate;
export const digest = subtle.digest.bind(subtle);
export const encrypt = subtle.encrypt.bind(subtle);
export const decrypt = subtle.decrypt.bind(subtle);
export const wrapKey = subtle.wrapKey.bind(subtle);
export const unwrapKey = subtle.unwrapKey.bind(subtle);
export const deriveBits = subtle.deriveBits.bind(subtle);
export const random = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
