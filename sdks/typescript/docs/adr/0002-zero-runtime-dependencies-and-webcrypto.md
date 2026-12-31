# 0002: Zero runtime dependencies and platform cryptography

Status: Accepted

## Context

The core needs to run in browsers and server runtimes with a common
cryptographic interface and a portable import graph.

## Decision

1. The package has no runtime dependencies.
2. The core captures WebCrypto methods and `getRandomValues` at load. The
   Node hasher subpath uses `node:crypto` for streaming SHA-2. The core also
   accepts a caller-owned incremental hasher.
3. The core imports no Node module. Code that needs Node lives in four places, each behind its own subpath: `src/node_hasher.ts`, `src/discovery/node.ts`, `src/adapters/node-http/`, and `src/custody/ssh-agent/`.
4. Parsers for Structured Fields, JSON, DER, OpenSSH agent frames, HTTP body encodings, and compact JOSE are owned code with explicit bounds, tested against published vectors.
5. The code is ESM, strict TypeScript, and erasable syntax only: no enums, namespaces, or top-level `await` in the package, so Node can run the source with type stripping.

## Consequences

WebCrypto behavior can vary by runtime. See the
[runtime matrix](../reference/runtime-matrix.md) for the supported lanes
and their limitations. The package adds no cryptographic fallback.
