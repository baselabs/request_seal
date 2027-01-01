import {generate, local} from './local.ts';
/** Caller-owned local cryptographic custody constructors. */
export const Custody = Object.freeze({
  /**
   * Import caller-owned local key material into a confined capability. A key pair is PEM, PKCS8, or a
   * private JWK, and X25519 only a JWK. A secret is an `oct` JWK or its bytes: `{hmac}`, `{aes}` for AES
   * and AES-GCM key wrap, and `{cek}` for `dir`.
   *
   * Options are `format`, `equivalence`, `issuedFor`, `admission` (a {@link GateConfig} for an HTTP
   * signing key), `deny` (a {@link DenySet} that must not list the public key), `expectedThumbprint`,
   * and `capabilities`, which narrows a JWE key or is `['mac']` for HMAC. Custody compares the public
   * key before it uses the private one.
   */
  local,
  /**
   * Generate a non-extractable key. RSA requires `bits`, and ECDH-ES requires `curve`. Other options
   * are `capabilities`, `issuedFor`, `admission`, and `timeoutMs`.
   */
  generate});
