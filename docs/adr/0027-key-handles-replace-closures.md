# 0027: Use key handles for private-key operations

Status: Accepted

## Context

Private-key operations need an explicit algorithm binding, capability set and
deadline. An external custodian remains responsible for cancellation and for
containing its key material.

## Decision

Private-key operations use `RequestSeal.KeyHandle`. Resolvers still select
keys. JWS resolvers return a verified-policy-compatible public key,
verification handle or embedded-key selection as described in
[ADR 0015](0015-jose-protected-members-and-embedded-keys.md). JWE decryption
resolvers return an unwrap handle. JWE encryption can also use a public
recipient key.

Accept-Signature fulfillment takes a list of handles with distinct algorithms.
If none satisfies the requested algorithm, it returns `:negotiation_unfulfillable`.

## Consequences

Applications with external keys implement the custody behavior. A handle
does not prove the key was never in caller memory and does not itself cancel
external work. See [key custody](../../documentation/topics/security/key-custody.md)
for the lifecycle and cancellation contract.
