# 0008: Prove interoperability by a reciprocal exchange with the published Elixir package

Status: Accepted

## Context

The shared corpus ([0005](0005-shared-corpus-and-separate-pins.md)) proves each implementation
against fixed bytes. Generated output is different: fresh keys, random initialization vectors,
fresh nonces and live directories. Two implementations can each pass every published vector and
still disagree on what the other produces.

## Decision

Both Elixir workspaces use the published Hex `request_seal == 2.0.1` peer with
locked checksums. The corpus and error vocabulary have separate 2.0.0 pins.
Each direction runs 32 rounds for every HTTP and shared JWS algorithm. The
same Hex version serves the shared replay and JOSE exchange, including every
supported JWE algorithm/content-cipher pair and nested JWE with an EdDSA JWS.
Web Bot Auth serves real signed directories over loopback TLS with explicit CA trust
and hostname checks. Replay claims share a PostgreSQL table; barrier-controlled and
delayed rounds require one winner per nonce and a win for each peer, without claiming fairness.
Tampered signatures, tags, and inner signatures reject with exact rule IDs. Wrong CA and
wrong-origin directories reject with `discovery/tls_failed` and `discovery/directory_signature_invalid`.
CI retains sanitized exchange records for verification replay; see [reciprocity](../reference/reciprocity.md).

## Consequences

The exchange establishes agreement on its generated inputs with the pinned
published peer. Published vectors remain a separate byte-preserved check.
