# 0044: Qualify the exact Hex release archives

Status: Accepted

## Context

Rebuilding package and docs archives later can produce different bytes. A
default-branch head can also differ from the commit the release identifies.
Consumers need to verify the exact artifacts checked in qualification.

## Decision

Qualification builds and attests the package, HTML docs, corpus and SBOM
for the release commit. A separate job checks the finalized artifacts. The
archive inventory and dependency requirements live in
`.github/hex-packages.json`.

Upload reuses the qualified package and docs archives. The upload job has
the package-scoped registry identity and runs without release checkout code.
Separate read-back compares both registry archives against the qualified
bytes and checks the attestation and the docs' source commit.

## Consequences

Existing registry bytes must match before a release can resume. Reusing the
original qualification preserves both archives even when a new build might
embed a different timestamp. See [release verification](../../documentation/how-to/verifying-releases.md)
for the checks available to package consumers.
