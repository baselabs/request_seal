import {generate, local} from './local.ts';
/** Caller-owned local cryptographic custody constructors. */
export const Custody = Object.freeze({
  /**
   * Import caller-owned local key material into a confined capability. Options are `format`,
   * `equivalence`, `issuedFor`, `admission` (a {@link GateConfig} for an HTTP signing key),
   * `expectedThumbprint`, and for HMAC `capabilities: ['mac']`.
   */
  local,
  /**
   * Generate a non-extractable key. RSA requires `bits`. Other options are `capabilities`,
   * `issuedFor`, `admission`, and `timeoutMs`.
   */
  generate});
