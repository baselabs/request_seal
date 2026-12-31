# 0009: Make an independent corpus the Elixir and TypeScript semantic contract

Status: Accepted

## Context

Elixir and TypeScript must implement the same wire/profile semantics natively. Sharing runtime code would violate that goal; separate hand-authored fixtures can agree only accidentally and drift in canonicalization, number ranges, JSON duplicates, base encodings, ECDSA representation, and rejection behavior.

## Decision

Own one language-neutral, immutable corpus with provenance. Each case contains source identity, exact input occurrences/bytes, selected profile/revision, policy, expected signature base or digest, expected output bytes or stable rejection rule ID, and evidence class. Binary values use an explicit self-identifying encoding; JSON numbers/strings and duplicate member occurrences are represented without passing through a lossy host map.

Expected values come from primary published vectors, definitive provider bytes, or independently reviewed derivations. Neither implementation may regenerate expected values during a conformance run. Both native packages consume the same files, verify a manifest digest, and run reciprocal signing/verification in separate processes. Language-specific APIs remain idiomatic around the shared semantics.

## Consequences

Corpus changes are compatibility-sensitive reviews. A source correction may change both implementations, but the change is visible as data with provenance rather than hidden in one codebase. TypeScript can choose native types and error classes while mapping to stable semantic rule IDs.

### Corpus layout and publication

`corpus/` contains licensed immutable source bytes and provenance under `sources/<origin>/`,
canonical manifests under `cases/<surface>/`, and an `index.json` digest inventory.
The index records case IDs, surface/class, batch counts, and an executed known-positive case.
Manifests carry source, evidence, inputs, explicit policy/clock, and independent expected results.
Named batch formats cover HTTP WG Structured Fields, Wycheproof, and RFC 9421 bases.
Numbers are tagged decimal strings; bytes use unpadded base64url objects.
Verification facts use fixed members, canonical objects, and ordered component/parameter arrays.
The [format reference](../../documentation/topics/conformance/corpus-format.md) defines schemas and refusal rules.
The corpus ships as a separate checksummed release asset.
See [release verification](../../documentation/how-to/verifying-releases.md).
Neither runtime package ships the corpus; the TypeScript package vendors its selected corpus release.
The Elixir runner's pin changes atomically with the local index and protects inventory integrity.
The independent TypeScript pin protects cross-language identity by tag, commit, and index digest.
A self-consistent local repin does not establish counterpart adoption.
A case ID `<surface prefix>/<name>` requires `cases/<surface prefix>/<name>.json`.
`@request-seal/core` pins corpus and error vocabulary to its selected public release ([ADR 0022](0022-typescript-conformance-contract.md)).
