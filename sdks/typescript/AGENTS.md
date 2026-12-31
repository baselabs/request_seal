# RequestSeal TypeScript agent instructions

These instructions are for coding agents that change this package. The
[repository instructions](../../AGENTS.md) also apply.

## Scope

This is a framework-independent TypeScript library for HTTP message signatures and JOSE.
Preserve wire bytes, explicit policies, caller-owned custody and safe results. Use public
standards and published vectors to establish behavior. The shared corpus is the semantic
oracle; neither implementation may regenerate its expected values.

Use WebCrypto for cryptographic primitives. The core imports no Node modules. Keep zero
runtime dependencies, ESM, strict TypeScript and erasable syntax. Use no namespaces, enums or
top-level await. New bounded reasons must land in both language implementations.

Do not add a server, database, mandatory fetch, global key store, implicit authorization or
fail-open fallback.

Keep core results and errors free of stack traces, callback diagnostics, key material and
caller bytes. Read own option keys once into null-prototype snapshots; reject unknown keys.
Branding uses private WeakSets.

## Build and test

Builds and tests run only in GitHub-hosted qualification on a `kci/` ref. Qualification runs
`npm run check`, `npm run docs` and the planted-failure proof on each Node lane, plus the Deno,
Bun and browser lanes. `npm run test:red` must exit nonzero on every runtime.

Write positive and rejection tests with actual cryptography and real peers. Do not introduce
mocks, stubs, fake services or generated examples presented as external conformance. Update the
CHANGELOG when behavior, a dependency or a contract changes.

Read runtimes only through `scripts/toolchain.sh` at the repository root, and npm only from the
SDK `packageManager` through `scripts/package-manager.py`; every manifest declares the same npm.
Do not add another parser of `.tool-versions` or a runtime pin in a workflow. Installs are
frozen, actions are pinned by commit SHA, and qualification never installs this package from npm.

## Releases

Maintainers approve and dispatch every publication. The package allowlist governs its contents;
corpus data and repository tools stay outside the tarball. See
[the release procedure](docs/releasing.md) and
[release verification](docs/guides/verifying-releases.md).
