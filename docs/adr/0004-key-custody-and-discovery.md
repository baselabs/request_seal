# 0004: Keep key custody external and discovery controlled

Status: Accepted

## Context

RequestSeal needs to use caller-managed keys, including remote custody, without
requiring a network or key store. A sender's key identifier or URL is untrusted
until the caller's policy establishes an association. RFC 7517, RFC 7638 and
RFC 8037 define JWK sets, thumbprints and OKP keys.

## Decision

Private-key operations take opaque, algorithm-bound handles. The custodian
owns key material and is responsible for enforcing deadlines, cancellation and
redaction. The local holder is sensitive, rejects introspection, and exits when
its creator dies or the caller releases its handle. Later signing with the
released handle returns `:key_not_found`. Loading the library starts no holder.

Generic HTTP resolution returns `{:ok, %{algorithm: algorithm, key: key}}`
or `:error`. The key is a public key or a matching verification handle.
HMAC requires a handle and proves shared-secret possession. It cannot uniquely
attribute the signer. `Custody.identity/1` exposes a separate, opaque identity
supplied by the custodian.

Discovery requires an explicit policy, HTTPS, trusted sources, vetted
addresses, bounded redirects and resource limits. Discovery resolution
records provenance separately. Web Bot Auth applies caller trust before
attributing a principal.

## Consequences

The [key-custody guide](../../documentation/topics/security/key-custody.md)
describes local holders, managed seed sources and remote custody. For recipient
keys and authenticated decryption, see [indexed unwrap](0017-indexed-unwrap-through-a-sink.md)
and [bounded JWE coordination](0016-bounded-jwe-open-coordinator.md).
The [key-discovery guide](../../documentation/topics/security/key-discovery.md)
describes how callers choose and constrain trusted sources.
