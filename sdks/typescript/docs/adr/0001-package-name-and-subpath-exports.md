# 0001: Publish one package named @request-seal/core with subpath exports

Status: Accepted

## Context

Users need one install command and a portable root import. Node-specific
capabilities need separate entry points so portable consumers do not load them.

## Decision

Publish one package, `@request-seal/core`. The package root holds the portable core. Capabilities with a different runtime requirement are subpath exports of the same package:

| Subpath | Capability |
| --- | --- |
| `@request-seal/core/node-hasher` | Streaming SHA-2 over `node:crypto` |
| `@request-seal/core/discovery-node` | HTTPS key discovery on Node |
| `@request-seal/core/node-http` | Node HTTP capture, verification, and clients |
| `@request-seal/core/fetch` | Fetch signing, delivery, and measured-runtime verification |
| `@request-seal/core/custody-ssh-agent` | OpenSSH agent custody |
| `@request-seal/core/replay-postgres` | Replay store over a caller-owned query function |
| `@request-seal/core/idempotency-postgres` | Stored responses over a caller-owned query function |
| `@request-seal/core/journal-postgres` | Send journal over a caller-owned query function |

The root import graph excludes the Node-only subpaths. The package declares
`sideEffects: false` for bundlers.

## Consequences

Each subpath is a public API with declarations and documented runtime requirements. The portable root works independently of Node-only capabilities.
