# 0009: Make an independent corpus the Elixir and TypeScript semantic contract

Status: Accepted

## Context

Elixir and TypeScript implement the same wire and profile semantics natively, without
shared runtime code. Separate hand-written fixtures would agree only by accident. They
drift in canonicalization, number ranges, JSON duplicates, base encodings, ECDSA
representation, and rejection behavior.

## Decision

One language-neutral corpus with provenance defines the shared semantics. Each case
contains its source identity, exact input bytes, selected profile and revision, policy,
evidence class, and either the expected output or a stable rejection rule ID. Binary
values use a self-identifying encoding. JSON numbers, strings and duplicate members are
represented without passing through a lossy host map.

Expected values come from published vectors, definitive provider bytes, or independently
reviewed derivations. Neither implementation regenerates expected values during a
conformance run. Both packages consume the same files, verify a manifest digest, and
verify each other's signatures in separate processes. Each language keeps an idiomatic
API around the shared semantics.

## Consequences

A corpus change can change both implementations, and it is visible as data with
provenance rather than hidden in one codebase. TypeScript chooses native types and error
classes and maps them to the stable rule IDs.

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
