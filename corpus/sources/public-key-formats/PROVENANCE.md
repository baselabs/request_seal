<!--
SPDX-FileCopyrightText: 2027 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Public key format vectors

The SEC 1 fixtures use the generator coordinates from [SEC 2 Sections 2.4.2 and 2.5.1](https://www.secg.org/sec2-v2.pdf).
The opposite parity uses the same x and the additive inverse of the published y modulo the field prime. The
Wycheproof P-256 case takes the compressed point from the SPKI BIT STRING in tcId 2 and the full coordinates from
tcId 1 in the pinned [ECDH secp256r1 vectors](../wycheproof/PROVENANCE.md).

The WebAuthn positive case copies the complete P-256 COSE_Key byte sequence from
[WebAuthn Level 3 Section 6.5.1.1](https://www.w3.org/TR/webauthn-3/#sctn-encoded-credPubKey-examples).
The export case uses the fully specified P-256 algorithm label in [RFC 9864 Section 2.1](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.1).

The other published key material is encoded as reviewed derivations. The first public key in
[RFC 9052 Appendix C.7.1](https://www.rfc-editor.org/rfc/rfc9052.html#appendix-C.7.1) is reordered and its
displayed key ID becomes a byte string. The OKP cases use the public key material in
[RFC 8037 Appendices A.2 and A.6](https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A).
The RSA case uses the modulus and exponent in [RFC 7638 Section 3.1](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.1),
encoded as specified in [RFC 8230 Section 4](https://www.rfc-editor.org/rfc/rfc8230.html#section-4).
