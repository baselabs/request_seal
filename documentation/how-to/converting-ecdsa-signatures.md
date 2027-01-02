<!--
SPDX-FileCopyrightText: 2027 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Convert and verify a DER ECDSA signature

Use `RequestSeal.Crypto.convert_ecdsa_signature/4` when a peer supplies a P-256 or P-384 ECDSA
signature as DER. WebAuthn authenticators are one source of this encoding. JWS and HTTP message
signatures use fixed-width `r || s`. See [WebAuthn Level 3 §6.5.5](https://www.w3.org/TR/webauthn-3/#sctn-signature-attestation-types),
[RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4), and
[RFC 9421 §3.3.5](https://www.rfc-editor.org/rfc/rfc9421.html#section-3.3.5).

Supply the peer's documented encoding. The converter uses the explicit `:der` and `:p1363`
selectors and preserves both scalars. Verify the result in a separate call using the exact signed
bytes and a trusted key. For WebAuthn, apply the relying party's full verification procedure.

In `iex -S mix`, generate a real DER signature with OTP and verify it through RequestSeal:

```elixir
alias RequestSeal.{Crypto, PublicKey}

message = "exact signed bytes"
{point, private} = :crypto.generate_key(:ecdh, :secp256r1)
received_der = :crypto.sign(:ecdsa, :sha256, message, [private, :secp256r1])
{:ok, trusted_key} = PublicKey.import({:ec, "P-256", point}, :raw)

{:ok, signature} = Crypto.convert_ecdsa_signature("P-256", received_der, :der, :p1363)
:ok = Crypto.verify("ecdsa-p256-sha256", message, signature, trusted_key)
{:ok, ^received_der} = Crypto.convert_ecdsa_signature("P-256", signature, :p1363, :der)
```

For P-384, use `"P-384"` and `"ecdsa-p384-sha384"`. The fixed-width signature is 64 bytes for
P-256 and 96 bytes for P-384.
