# 0046: Inspect and verify compact JWS inputs

Status: Accepted

## Context

[RFC 7515 Appendix F](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-F)
allows detached payloads. Compact serialization carries one signature per
token. [RFC 7515 Section 5.2](https://www.rfc-editor.org/rfc/rfc7515.html#section-5.2)
leaves multiple-signature acceptance to the application.

## Decision

`JWS.peek/1` returns decoded data with an unverified tag. It uses the compact
and protected-header bounds and checks canonical Base64url. Key import and
verification belong to the verification entry points.

`JWS.verify_detached/3` reconstructs the middle segment from the caller's exact
bytes and uses the same policy and deadline as attached verification.
The original and reconstructed forms fit the compact size bound. Applications
set a protected expectation for the type field defined in
[RFC 7515 Section 4.1.9](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.9).

`JWS.verify_quorum/2` uses caller-pinned public keys indexed by `kid`. Every
token must authenticate the same payload under one deadline. A signer counts
once by [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) thumbprint.

## Consequences

Unverified input cannot be used as a verification result. Aliases and repeated
tokens cannot satisfy an additional signer requirement. Applications supply
the trust policy and the quorum size.
