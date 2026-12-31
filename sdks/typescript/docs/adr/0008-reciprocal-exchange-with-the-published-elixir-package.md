# 0008: Prove interoperability by a reciprocal exchange with the published Elixir package

Status: Accepted

## Context

The shared corpus ([0005](0005-shared-corpus-and-separate-pins.md)) proves each implementation
against fixed bytes. Generated output is different: fresh keys, random initialization vectors,
fresh nonces and live directories. Two implementations can each pass every published vector and
still disagree on what the other produces.

## Decision

The exchange uses the published Hex `request_seal == 1.0.0` peer with its locked checksum,
Node 24.21.0, Erlang/OTP 29.0.3, and Elixir 1.20.3.
Each direction runs 32 rounds for every HTTP and shared JWS algorithm, every supported
JWE algorithm/content-cipher pair, and nested JWE with an EdDSA JWS.
Web Bot Auth serves real signed directories over loopback TLS with explicit CA trust
and hostname checks. Replay claims share a PostgreSQL table; barrier-controlled and
delayed rounds require one winner per nonce and a win for each peer, without claiming fairness.
Tampered signatures, tags, and inner signatures reject with exact rule IDs. Wrong CA and
wrong-origin directories reject with `discovery/tls_failed` and `discovery/directory_signature_invalid`.
CI retains sanitized exchange records for verification replay; see [reciprocity](../reference/reciprocity.md).

## Consequences

The exchange establishes agreement on its generated inputs with the pinned
published peer. Published vectors remain a separate byte-preserved check.
