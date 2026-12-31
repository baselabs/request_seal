<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Contributing

Use this guide to prepare a TypeScript contribution in the RequestSeal
repository. Open [issues](https://github.com/baselabs/request_seal/issues)
or [pull requests](https://github.com/baselabs/request_seal/pulls). Sign each
commit with `git commit -s`. See [IPR.md](IPR.md).

## Prerequisites

Use the Node version from the repository's `scripts/toolchain.sh` and the
npm version from this package's `packageManager`. Interoperability checks
also need Elixir, OTP, OpenSSL 3 with development headers, a C compiler,
pkg-config, and PostgreSQL. For the versions and setup, see
[reciprocity](docs/reference/reciprocity.md).

## Qualification

Builds and runtime tests run in hosted qualification on a `kci/` ref.
The hosted gate uses frozen installs and runs `npm run check`,
`npm run docs`, and the migration claims test. Node lanes also compare
built public signatures against `test/fixtures/public-api-inventory.json`.
Keep intentional public signature changes and their inventory update together.

Use real cryptography and real peers. Keep the root independent of Node
modules and runtime dependencies. Register independent `node:test` tests
at module scope for Bun, and bound subprocess work. Keep runtime limitations
in `tools/conformance/runtime-limits.json`. Apply each limitation only to
its listed runtime version and platform. See the
[conformance reference](docs/reference/corpus-format.md#consumer-runtime-limitations).

## Corpus and error vocabulary

`npm run conformance` checks the pinned release corpus and independent smoke
cases. Every item needs a matching result, a declared inapplicability, or an
exact runtime limitation. The known positive must pass. Neither consumer
regenerates expected values. Keep the corpus out of the npm package.

See [ADR 0005](docs/adr/0005-shared-corpus-and-separate-pins.md) for the
corpus and error-vocabulary pins. On a hosted runner, use
`node --experimental-strip-types --no-warnings scripts/vendor-corpus.ts v1.0.0`
to verify the currently vendored corpus. For a pin change, select the new tag
and pass `--update-pin`. Check the release checksum, expected index digest
and the changed pin together. Without network access,
`REQUEST_SEAL_OFFLINE` disables the live vendoring check.

To regenerate the checked-in error reference, run
`node --experimental-strip-types --no-warnings scripts/render-parity.ts`.
`scripts/extract-elixir-reasons.ts` reads the separately pinned source
commit through Git and uses Elixir with OTP 29 to parse it. Compare the
extraction with the fixture before changing either the pin or the reference.

## Release

Write a changelog bullet for each user-visible change and mark breaking
changes. See the [release procedure](docs/releasing.md) for the qualified
version commit and [release verification](docs/guides/verifying-releases.md)
for the checks consumers can reproduce.
