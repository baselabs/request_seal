# Bounded Authority service profile known answers

These known answers cover two POST mutations and a GET with a query under
the `ba-management` profile. The cases record the exact appended fields
and authenticated facts. Refusal cases vary the clock, origin, query,
idempotency field, signature parameter order, tag, member count or test-key
policy.

For each entry in `core.json`, decode the body byte tag, hash it with
SHA-256 and serialize the digest using [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html).
Assemble the component lines and the `@signature-params` line in the
[profile's order](../../../documentation/topics/foundations/bounded-authority-profiles.md)
with one LF between lines and no final LF. Sign the resulting bytes with
`openssl pkeyutl -sign -rawin -inkey KEY -in BASE`, using the
[published Ed25519 test key](../rfc9421/PROVENANCE.md) from
[RFC 9421 Appendix B.1.4](https://www.rfc-editor.org/rfc/rfc9421.html#appendix-B.1.4).
Encode the 64-byte signature as a canonical structured byte sequence under
the `ba-management` member. The records keep the base and raw signature as
corpus byte tags for independent reproduction.
