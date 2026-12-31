# 0008: Separate development pins from supported consumer ranges

Status: Accepted

## Context

Exact tool versions make contributor runs reproducible. A consumer needs a
tested range and should be able to resolve dependencies without adopting the
development lockfile.

## Decision

Declare consumer floors separately from exact development versions. Test
fresh installations of the published package shape at those floors, including
the optional dependencies on a compatible runtime. Keep the notebook and
independent JOSE peer lockfiles separate from the library lockfile.

## Consequences

The [compatibility page](../../documentation/topics/foundations/compatibility.md)
lists consumer requirements. [Contributing](../../CONTRIBUTING.md) describes
the toolchain and dependency checks.
