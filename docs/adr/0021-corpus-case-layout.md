# 0021: Store corpus cases in their surface folders

Status: Accepted

## Context

Corpus consumers must agree on case identity and manifest location before
interpreting any inputs or expected outcomes.

## Decision

A case ID is `<surface prefix>/<name>`. The surface prefix ends before the
first dot in the surface name. The name contains no slash. The manifest is
exactly `cases/<id>.json`. The Elixir consumer rejects any discrepancy
between the ID, surface prefix and exact manifest path.

## Consequences

The [corpus format](../../documentation/topics/conformance/corpus-format.md)
defines the layout. For the TypeScript package's selected corpus, see
[ADR 0022](0022-typescript-conformance-contract.md).
