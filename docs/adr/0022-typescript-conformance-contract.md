# 0022: Pin the TypeScript corpus, error vocabulary and reciprocal peer

Status: Accepted

## Context

Matching a set of fixtures does not show that one implementation accepts the
other's live output or that their error vocabularies agree.

## Decision

The TypeScript package pins the corpus by release tag, source commit and index
SHA-256. It pins the Elixir error vocabulary separately by source commit.
The reciprocity suite exchanges fresh output with the published Hex package
in both directions.

## Consequences

The [reciprocity reference](../../sdks/typescript/docs/reference/reciprocity.md)
states which published peer and operations the suite covers. The
[error parity reference](../../sdks/typescript/docs/reference/error-parity.md)
records differences from the pinned vocabulary.
