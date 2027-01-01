import {generate, local} from './local.ts';
/** Caller-owned local cryptographic custody constructors. */
export const Custody = Object.freeze({
  /**
   * Import caller-owned local key material into a confined capability. Options are `format`,
   * `equivalence`, `issuedFor`, `admission` (a {@link GateConfig} for an HTTP signing key),
   * `deny` (a {@link DenySet} that must not list the public key), `expectedThumbprint`, and for HMAC
   * `capabilities: ['mac']`. Custody compares the public key before it uses the private one.
   */
  local,
  /**
   * Generate a non-extractable key. RSA requires `bits`. Other options are `capabilities`,
   * `issuedFor`, `admission`, and `timeoutMs`.
   */
  generate});
