# RequestSeal agent instructions

These instructions are for coding agents that change this repository. Agents that use the
library read [usage-rules.md](usage-rules.md).

## Scope

This repository contains framework-independent Elixir and TypeScript libraries. Do not add an
application server, a mandatory database, a mandatory network fetch, a global key store or a
payment workflow. Preserve covered wire bytes, caller-owned custody, explicit profiles and safe
results. Add no fail-open fallback, implicit authorization or sensitive telemetry.

Every profile, corpus case, notebook and integration example cites a public standard or public
provider document. Do not claim conformance for a counterpart encoding without definitive
evidence. A decision record describes a contract; it does not prove that the code implements it.

New behavior needs positive and rejection tests with actual cryptography, independent published
vectors and real peers. Do not use mocks, fake services or generated examples presented as
external conformance. Update the CHANGELOG when behavior, a dependency or a contract changes.

## Build and test

Builds and tests run only in GitHub-hosted qualification on a `kci/` ref, never on a workstation
or another build machine. The covering command `python3 scripts/check.py` runs the gate commands
declared in `.github/covering.toml` before the changed-path proofs. The hosted `gate` job runs the
same steps in order. Pull requests execute no project code. A change reaches the default branch
only after the exact `qualified` check passes.

Python source checks that compile nothing may run locally with `python3 -I -B`. Python unit tests
that do not invoke Mix may run locally with `mix` absent from `PATH`.

`.tool-versions` declares every runtime. Read it only through `scripts/toolchain.sh`, called by
path. Fetch dependencies from the lockfiles, run both advisory feeds, pin actions by commit SHA
and give each job a measured timeout. Qualification only restores caches; the default-branch cache
warmer is their sole writer. Commands support macOS and Linux; Windows development uses WSL2.

## Documents

Public documentation explains usage, technical contracts, security and maintenance. The document
list in `mix.exs` controls ExDoc and package inclusion. Update it when adding a guide or notebook,
then run the disclosure checks.

Keep credentials, machine paths, private code and names of private systems out of source, package
contents, tests and documentation. Write decision records about the technical decision only.

## Releases

Maintainers approve and dispatch every publication. Agents do not publish, tag, dispatch workflows
or handle registry keys unless a maintainer directs that release. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the release steps and
[the TypeScript release procedure](sdks/typescript/docs/releasing.md) for npm.
