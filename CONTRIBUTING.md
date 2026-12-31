<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Contributing

Use this guide to prepare, test, and submit changes to RequestSeal for Elixir.
See the [TypeScript contributor guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/CONTRIBUTING.md)
for the npm package.

Open issues and pull requests at [baselabs/request_seal](https://github.com/baselabs/request_seal).
Sign each commit with `git commit -s`, as described in [IPR.md](IPR.md).
Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Prerequisites

Use Git, Hex, the Elixir, OTP, Node, and Python versions declared by
`scripts/toolchain.sh`, OpenSSL, and OpenSSH (`ssh-agent`, `ssh-add`,
and `ssh-keygen`). macOS and Linux use the same tools. On Windows, use WSL2
with the checkout on its Linux filesystem. See
[compatibility](documentation/topics/foundations/compatibility.md) for
consumer requirements.

## Local source checks

Run these Python checks without compiling the library:

```sh
python3 -I -B scripts/check_docs.py --source-only
python3 -I -B scripts/check_error_reasons.py
python3 -I -B scripts/verify_corpus.py
```

Update the public guide or module reference when an option, result, or
reason changes. Keep each Elixir guide fence identical to its evaluated
block in `test/guides/`. For a new guide or notebook, add it to `mix.exs`
and the file declaration in `.github/hex-packages.json`.

## Qualification

Candidate builds and runtime tests run on GitHub-hosted `kci/` refs.
Pull requests execute no project code. The `qualified` check must pass for
the exact commit before the default branch advances.

The hosted gate uses locked dependencies and runs the steps declared in
`.github/covering.toml`, the same ordered steps as `python3 scripts/check.py`.
They include formatting, real tests, ExDoc, and disclosure checks.
The hosted jobs also check fresh installs from the qualified archive.
Livebooks run against that archive without a seed lock.

## Tests

Use real cryptography, services and clients. Cover ordinary use and refusal,
including concurrent use and recovery when a change affects state. Keep the
core free of mandatory frameworks, network fetches and services. Preserve
raw transport bytes, caller-owned custody, explicit profiles, and bounded
results.

The integration suites use loopback peers, including Finch and Bandit for
final wire bytes and TLS directories for discovery. The `:live_source`
tests require a reachable public directory. Set `REQUESTSEAL_DISCOVERY_CACERTS`
to select an explicit PEM trust bundle when required.

### Replay stores

Database tests use a disposable PostgreSQL database set through
`REQUESTSEAL_REPLAY_PG_URL`. They create and drop tables, race independent
pools and an OTP peer, and exercise real locks and backend failure. A database
connection or contention failure fails the test. Without the variable, the
database tests are excluded.

The optional `:postgres_restart` tests also require
`REQUESTSEAL_REPLAY_PG_RESTART_CMD`. Use a fast shutdown that preserves the
data directory and returns after initiating restart. The tests wait up to
120 seconds for recovery and verify that the existing claim remains spent
before admitting a new claim. Connection replacement alone does not establish
server restart persistence.

### What each kind of evidence establishes

- Published vectors show agreement with externally supplied bytes.
- Locally generated round trips show runtime behavior and self-consistency.
- Independent implementations show agreement on the cases that exchanged bytes.
- Framework and service integration tests show the exercised byte and lifecycle
  behavior. A live counterpart exchange shows acceptance by that peer under
  the tested preconditions.

Headless notebook assertions check the exported cells within time and output
limits. They do not establish interactive accessibility or deployed-peer
acceptance. A notebook that needs credentials reads named secrets, redacts
output, and performs no external mutation on opening.

### Web Bot Auth evidence

Protocol-00 examples E.1.1 and E.2.1 reproduce generic RFC 9421 signature
bases but violate the profile's label or lifetime requirements. E.1.2 and
E.2.2 use legacy fields. E.2.3 checks directory body and possession proof.
The exercise of real TLS directories and trusted offline key sets covers
different trust paths. Neither shows acceptance by a deployed verifier.

## Conformance corpus

Public profiles, cases, notebooks and integration examples cite a public
standard or a public provider document. Preserve upstream bytes. Add cases
using the [corpus format](documentation/topics/conformance/corpus-format.md),
including source, evidence class, expected bytes or refusal, and digests.
Derive expectations independently of implementations that consume them.

The hosted corpus checks validate the index, inventory and every file digest,
execute each case and batch item once, and compare bytes, canonical facts
and refusal rule IDs. The existing mutation check confirms that named changes
to the corpus fail.

## Dependency updates

Keep the root, notebook and independent JOSE peer lockfiles separate.
Qualification fetches locked graphs and checks both advisory feeds.
Update consumer floors only with a compatible fresh install from the Hex
archive and coverage of the affected entry point. Record the reason for any
advisory exception.

## Release conditions

The maintainers dispatch publication after the exact version commit qualifies.
Prepare that commit with the version in `mix.exs`, the corresponding corpus
identity and digest, matching install examples, and a dated changelog entry.
The [npm release procedure](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/releasing.md)
covers the other package.

On the default branch, dispatch `publish.yml` with `package: request_seal`
and the exact `release_commit`. The workflow requires the successful
`qualified` check and a dated, untagged version. The JWE performance and
teardown checks must pass before Hex upload. They retain their measurements
as artifacts, including on failure.

If Hex holds package or docs publication, finish approval and dispatch again
with the same commit and original `qualification_run`. The workflow refuses
served files that differ from the qualified bytes. If that run's artifacts
have expired, a replacement qualification must reproduce any archive already
served by Hex.

After read-back, tag the published commit `baselabs_request_seal-v<version>`
and attach the files in `release-assets` to its GitHub release. See
[release verification](documentation/how-to/verifying-releases.md) for what
consumers check.

## Changelog format

Write one bullet per user-visible change under the appropriate Keep a
Changelog heading. Mark breaking changes and name any security advisory.
Use `## Unreleased <version>` before release and
a dated heading such as `## 2.0.0 - 2026-01-01` for the release. Leave a blank line before
each release heading.

Use single-line absolute links. In a dated section, link to the matching
HexDocs version or source tag. Code fences start in column one. The packaged
section supplies the release notes verbatim. See `release_notes` and
`release_destinations` in `scripts/release.py` for the accepted formats.
