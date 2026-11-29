# Contributing

Open issues and pull requests at [baselabs/request_seal](https://github.com/baselabs/request_seal).
Pull requests execute no project code. A maintainer reviews outside contributions,
then submits the candidate commit through the landing process on a `kci/` ref.
Its hosted qualification must pass before the default branch advances.
Qualification reads `.tool-versions` only through the shared `scripts/toolchain.sh`
reader and refuses differing installed versions. It restores locked Mix dependencies,
compiled dependencies and the latest lane's Dialyzer PLT. Only the default-branch
cache warmer saves these caches. Notebooks execute against the
inspected packed source, so a version can qualify before it exists on Hex.
Contributions are licensed under Apache-2.0, as section 5 of the license describes, and
every commit carries a Developer Certificate of Origin sign-off (`git commit -s`). See
IPR.md.
Report vulnerabilities as [SECURITY.md](SECURITY.md) describes, never in a public issue.

Setup commands are in [Develop RequestSeal](docs/guides/getting-started.md).
For the npm package, see the [TypeScript SDK contributor guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/CONTRIBUTING.md).
Hosted qualification covers the SDK's Node, Deno, Bun, browser, and reciprocal
interop lanes. Only the default-branch cache warmer saves SDK npm downloads.

Elixir applications install from Hex with `{:request_seal, "~> 2.0"}` in their
`mix.exs` dependency list.

Public profiles, corpus cases, notebooks, and integration examples must derive from a
cited public standard or public provider document. Proposals for nonstandard profiles
start as an issue.

Read the normative source and add meaningful positive and rejection tests.
Independent vectors, local round trips, and deployed counterpart acceptance are
distinct evidence classes. Use actual integrations.

Keep the core independent of framework processes and ambient configuration. Preserve
ordered/raw transport information, caller-owned custody, explicit profiles, and safe
results. Document each option and error at its public boundary. Add the corresponding
guide, executable example, notebook, and corpus case as capabilities are implemented.

Run permitted source-only checks before opening a pull request. The candidate's
build, tests, ExDoc and notebooks run in GitHub-hosted qualification.
[Testing and evidence](docs/guides/testing.md) describes that gate.
Conformance claims require independent evidence beyond a local self-round-trip.

Maintainers publish the qualified commit through a separate approved dispatch.
The near-cap JWE teardown measurement and paired performance verdict gate upload
for that commit. A retry uses the original qualified archives and uploads only
missing files. Read-back compares the served package and docs bytes and validates
the commit in `release.json`. The GitHub release for `baselabs_request_seal-v<version>`
carries the consumer assets covered by the
[verification guide](docs/guides/verifying-releases.md).

The same publication workflow selects @request-seal/core for a TypeScript release.
See the [npm release procedure](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/releasing.md).

The public document list in mix.exs is shared by ExDoc and the Hex package. New public
guides and notebooks require deliberate inclusion. A notebook that needs credentials
must use named secrets, redact its output, and never perform a side effect simply
because a reader opened it. Keep execution plans, private
integration details, local tooling state, credentials, and review transcripts out of
public files. Follow [SECURITY.md](SECURITY.md) for sensitive reports.
