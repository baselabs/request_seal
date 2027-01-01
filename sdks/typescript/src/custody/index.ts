import {derive, isDerivationCleanup} from './derive.ts';
import {generate, local} from './local.ts';
/** Caller-owned local cryptographic custody constructors. */
export const Custody = Object.freeze({
  /**
   * Import caller-owned local key material into a confined capability. A key pair is PEM, PKCS8, or a
   * private JWK, and X25519 only a JWK. A secret is an `oct` JWK or its bytes: `{hmac}`, `{aes}` for AES
   * and AES-GCM key wrap, and `{cek}` for `dir`. A root key for `derive` is only `{ikm}`, 32 to 64 bytes.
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
  generate,
  /**
   * Derive a key from a root key inside custody. The same root, algorithm and domain give the same key on
   * every machine.
   *
   * The target is `ed25519`, `hmac-sha256`, or the JWE selector for A128KW, A256KW or an ECDH-ES algorithm.
   * The domain is 1 to 255 bytes that name the tenant or the purpose, and nothing normalizes them. Options
   * are `curve`, which ECDH-ES requires, `capabilities`, which narrows the defaults, and `timeoutMs`, 1 through
   * 300,000 (default 5,000). The new handle does not depend on the root key's handle.
   *
   * A failure with `cleanup` means that a committed key can remain in your custodian. Call its `release`
   * until it answers `ok(true)`. Local custody never gives one.
   */
  derive,
  /** Check the private brand of a derivation cleanup. */
  isDerivationCleanup});
