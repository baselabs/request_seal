<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Contributing

This guide covers the build, tests, qualification, and release steps for RequestSeal
contributors and maintainers.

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

For the npm package, see the [TypeScript SDK contributor guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/CONTRIBUTING.md).
Hosted qualification covers the SDK's Node, Deno, Bun, browser, and reciprocal
interop lanes. Only the default-branch cache warmer saves SDK npm downloads.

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

The public document list in mix.exs is shared by ExDoc and the Hex package. New public
guides and notebooks require deliberate inclusion. A notebook that needs credentials
must use named secrets, redact its output, and never perform a side effect simply
because a reader opened it. Keep execution plans, private
integration details, local tooling state, credentials, and review transcripts out of
public files. Follow [SECURITY.md](SECURITY.md) for sensitive reports.

## Develop RequestSeal

## Prerequisites

To develop this repository, use the default Elixir/OTP pair, Node, and Python pins
from `.tool-versions`, Git, Hex, the OpenSSL
command-line tool, and OpenSSH tools (`ssh-agent`,
`ssh-add`, and `ssh-keygen`). Node is required for the
reciprocal JOSE tests against the independent Node WebCrypto peer; OpenSSL runs
reciprocal signature checks. `.tool-versions` lists the exact Elixir/OTP pair of every CI
lane, the development default first, and the Node and Python versions. CI reads
runtimes only through the shared reader at `scripts/toolchain.sh`, installs them
with setup actions, and refuses differing installed versions. Use a version manager such as asdf
or mise, then confirm `elixir --version` from this checkout. macOS and Linux use the
same commands; Windows developers use a clone inside WSL2's filesystem.
For consumer requirements, see [compatibility](documentation/topics/foundations/compatibility.md).

## Run the actual checks

Clone the repository to edit source. Pure Python source checks can run without
compilation:

```sh
python3 -I -B scripts/check_docs.py --source-only
python3 -I -B scripts/check_error_reasons.py
```

Maintainers submit the full candidate commit through the declared landing
process. Hosted qualification runs the covering portions of
`python3 scripts/check.py`, including formatting, compilation, tests, ExDoc,
packed-source notebooks, and disclosure checks, before the default branch
advances. Do not run repository builds or runtime checks on a developer machine.
Pull requests execute no project code.

The [Livebooks](livebooks/overview.md) are interactive consumer examples.
Their headless hosted gate checks code assertions against the inspected packed
archive; browser accessibility needs a separate check.

## Qualify the current source

Candidate builds and runtime tests run in GitHub-hosted qualification on
a `kci/` ref. The commands below describe hosted checks, not developer-machine
steps. The full gate runs on Linux; Python process-ownership tests also run on
hosted macOS, including kqueue timeout and closed-descriptor cleanup checks.
```sh
mix deps.get --check-locked
python3 scripts/check.py
```
Tests use real local cryptography and temporary integration processes; no service starts automatically.
Set `REQUESTSEAL_REPLAY_PG_URL` for database tests. Use `mix test --include live_source`
for live directories; `REQUESTSEAL_DISCOVERY_CACERTS` can select a PEM trust bundle.

## Input properties and measurements

The declared gate includes `test/property/`. Each property executes 300 successful
generated cases with an explicit fixed seed and no elapsed-time cutoff:

```sh
mix test test/property --warnings-as-errors
MIX_ENV=test mix run bench/ceilings.exs
```

Hosted qualification reads CI runtimes through `scripts/toolchain.sh`. Its
compatibility matrix runs these properties on the floor and mid pairs as part
of `mix test`; the default pair runs the declared gate. Setup refuses any
installed runtime that differs from the reader's output.
Qualification restores dependencies and build outputs for the lane's exact
runtime and Mix environment. Only the latest lane runs Dialyzer and restores a
PLT. The default-branch cache warmer saves compiled dependencies. Each check
builds the candidate from its checkout and runs its usual locked dependency fetch.

The benchmark reports local resource use and OAEP timing; it establishes no conformance claim.
Generated-key measurements and independent published vectors are distinct evidence.
Replay properties race 64 tasks over shared and distinct nonces, checking every stored
claim, exclusive expiry, and reclaimed ETS memory or PostgreSQL storage.
The PostgreSQL property runs when `REQUESTSEAL_REPLAY_PG_URL` is set;
connection, SQL, and contention failures fail without a skip fallback.

## Replay stores

Without `REQUESTSEAL_REPLAY_PG_URL`, the gate excludes database tests; it never starts a database. ETS tests exercise
64 concurrent claims, exact capacity, cancellation, outages, retention, and the
published RFC 9421 B.2.1 signature. Required replay never invokes commitment on
invalid cryptography, unknown keys, expired input, or mismatched body content.

For a caller-provisioned PostgreSQL 18 database, set its URL and run:

```sh
REQUESTSEAL_REPLAY_PG_URL="$REPLAY_DATABASE_URL" mix test test/replay_postgres_test.exs test/replay_test.exs
```

The `:postgres` tag is excluded unless `REQUESTSEAL_REPLAY_PG_URL` is set. These
checks create and drop their own tables, race 64 tasks across two independent
pools and one additional claim on an OTP peer node, block a primary key in a real
transaction, terminate a backend over SQL, and drop a table. The caller must
allow these operations on a disposable database. No container is started by tests.
CI pulls the public PostgreSQL 18 platform engine by the immutable reference in
`.github/postgres.ref`. Each Linux runtime lane
starts it on loopback with disposable scratch and password authentication, passes its
URL through `REQUESTSEAL_REPLAY_PG_URL`, and removes the container after testing.
These tests run in the floor and mid `mix test` steps and inside the latest lane's
declared gate.

To run the optional server restart persistence test, also supply a command that
restarts the PostgreSQL server process while preserving its data directory. The command must
use a fast shutdown (for example `kill -INT 1` against a containerized server
whose restart policy restarts it): PostgreSQL's default smart shutdown (`SIGTERM`)
waits for every open session, so the test's own pools would keep the server
half-stopped and no fresh connection would ever succeed:

```sh
REQUESTSEAL_REPLAY_PG_URL="$REPLAY_DATABASE_URL" \
REQUESTSEAL_REPLAY_PG_RESTART_CMD="$REPLAY_DATABASE_RESTART_CMD" \
mix test test/replay_postgres_test.exs
```

The `:postgres_restart` tag is excluded unless both variables are set. The test
executes the supplied command with `System.cmd("sh", ["-c", cmd])` and requires
exit status zero. It then polls every second for up to 120 seconds, checking
both the original pools and a fresh connection. Original pools must return a
duplicate or a bounded, nonretryable store error, never a new claim for the
existing commitment. After recovery, it checks the duplicate store result and
the commit path's `:replayed` rejection, then claims a new commitment.
Use a disposable database whose server may be restarted; the command must keep
the existing data directory and return only after initiating the restart.
This optional test must be executed before claiming server restart persistence.

`Replay.ETS` loses claims when its owner stops; it is local and not durable.
`Replay.Postgres` relies on the caller's database persistence. Connection replacement
preserves rows. Server/storage restart survival is a separate deployment check.
Explicit sweeps use a trusted Unix-second clock consistent with verifier clocks;
when verifying published historical vectors, use matching historical sweep times.
Multi-node operators sweep at `now - max_internode_skew` to preserve claims while
any verifier still accepts the authenticated input.
One namespace should use one freshness bound because duplicates never extend retention.
Retention ends at the first rejected second, keeping the last accepted second intact.
Neither claims nor background timers evict rows.

## What each kind of evidence establishes

Published vectors establish agreement with externally supplied bytes; local generated-key
round trips establish runtime behavior and self-consistency. Independent implementations
establish agreement on selected cases; real integrations establish their byte and lifecycle behavior.
Deployed counterpart exchanges establish acceptance by that peer under its preconditions.
The [RFC Ed25519 notebook](livebooks/rfc-ed25519.livemd) checks published RFC 9421
bytes directly with OTP and RequestSeal, including altered-byte rejection.
Other [notebooks](livebooks/overview.md) use locally generated keys.
The runner validates Hex install cells before substituting the checkout; registry installation is separate.
Headless assertions establish neither interactive UI behavior nor deployed-peer acceptance.

## Finch final bytes

`test/finch_final_bytes_test.exs` sends real Finch requests to a loopback Bandit
listener. It compares the returned body, target, ordered fields and signature
base with received values, rejects changed uploads, and classifies timeout and
connection loss after complete receipt as unknown. Signing refusals are not sent.
These are local transport regressions, not external conformance vectors.
Hosted qualification runs `python3 scripts/mutations.py` to prove every suite.
The `--suite finch` option selects only the Finch suite for a focused invocation.
Every selected test must pass before its reversing patch must fail at the named
assertion. The runner restores the source after each mutation.

## JWE lifecycle gates

`python3 -B scripts/mutations.py --suite jwe_open` verifies the JWE reversing patches. It
first requires the selected test to pass on a clean tree, once per distinct
command and baseline commit. Each applied patch must then fail with its named
assertion; reversal must leave a clean tree. Equivalent changed lines are
rejected even when patch headers, context, whitespace, or the location of a
duplicated line within the same function differ. Function names and arities
distinguish edits in different functions.

The publication workflow measures teardown on the dispatched commit before
building and uploading the release. It keeps the JSON report as the `jwe-teardown`
artifact. Runtime tests and reversing mutations still run during qualification.
`python3 -B scripts/jwe_teardown_gate.py --output teardown.json` records absolute
trigger-to-last-end-marker monotonic microseconds against Bounds B(10,000), and
derived K_pf against Bounds K_pf. The constants are 170 ms and 5 ms respectively;
the gate reads them from the library. JSON and Markdown retain each scenario's
maximum as a fraction of B and derived K_pf as a fraction of its bound.

Linux samples use the same tick-resolution rule as the release gates. Foreign
CPU is the aggregate busy CPU time from `/proc/stat`
minus the CPU time of the BEAM process tree running that workload, including
isolated peers. It credits the CPU deltas of processes visible at both
boundaries and the BEAM's waited child CPU delta, after discounting the
pre-window CPU of descendants visible only at the start. For `C` logical CPUs and `K`
elapsed aggregate CPU ticks, the resolution is `e = 100 × 4 × C / K` percentage
points. At each boundary, the host and process counters each advance in whole
USER_HZ ticks and can lag by less than one tick per running CPU. Admit steal up to `5 + e` and foreign CPU from
`−e` to `10 + e`, inclusive. The artifact records `e` and the raw counters,
diagnostic load averages, percentages, online schedulers, logical CPUs, CPU
model and OTP release. Counter windows span at least 20 ms to avoid zero-tick windows
for short units; the observation delay stays outside every timed unit. A zero
elapsed window is rejected. Final report sends target an observer whose recorded
message queue flag must be `off_heap`.
The Python runner reads `/proc/stat` and `/proc/loadavg` before and after the
Elixir run, retaining those independent brackets. Aggregate CPU counters must
be monotonic and lie within those brackets. Python replays the admission
decision from each attempt's raw host and process counters.
Foreign CPU and steal share 30 host-condition attempts. Placements have
20 attempts; a handoff completed before D is retried. Exhausting either budget
fails, with the observed attempts. No host rejection becomes a skip or a relaxed
runtime bound.

## Web Bot Auth evidence

`test/web_bot_auth_test.exs` checks protocol-00 E.1.1/E.2.1 generic bases and cryptography,
then rejects profile label/lifetime violations; E.1.2/E.2.2 reject legacy fields.
E.2.3 checks directory body and possession proof. Pinned `web-bot-auth@0.2.0` fixtures
exercise independent request signing; OpenSSL checks request and hand-derived directory signatures.
Controlled TLS publishers exercise discovery, possession proof, removal, and cross-directory rejection.
Real ETS claims follow successful single-signature validation; extra selected signatures reject before storage.
Offline KeySets exercise explicit caller trust and do not substitute for network discovery.
Possession proof and caller-approved attribution remain separate.
These tests do not establish request acceptance by a deployed verifier.

## Conformance corpus

`corpus/` holds unchanged public source bytes and canonical manifests. See the
[format reference](documentation/topics/conformance/corpus-format.md) for schemas, evidence classes,
number/byte tags and vendoring rules. `mix test test/corpus_test.exs` verifies the
index pin and every file digest, executes singles and batch items exactly once,
and compares bytes, canonical verification facts and rejection rule IDs.
`MIX_ENV=test mix run scripts/check_corpus_mutations.exs` requires each named
inventory, count and expectation mutation to fail. Both checks run in the declared
gate. The corpus uses injected source bodies and a real caller-owned ETS store;
PostgreSQL integration checks still require the explicit database URL.

## Release conditions

Release acceptance exercises advertised public entry points, package bytes,
documentation and required counterparts. Named provider profiles use extension
packages. The [TypeScript SDK](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/README.md)
uses the same [conformance corpus](documentation/topics/conformance/corpus-format.md).

Prepare and qualify a version commit before advancing the protected default
branch. Release maintainers obtain owner approval and handle publication,
registry credentials and the later tag. Workflow changes require review before landing.

1. Set `@version` in `mix.exs`. Development snapshots (first pre-release identifier starts
   with `dev`) use `main` source links. Published versions use
   `baselabs_request_seal-v<version>` links. Stable installs use `~> X.Y.Z` before 1.0 and
   `~> MAJOR.MINOR` thereafter. Pre-releases use `~> MAJOR.MINOR.PATCH-<pre-release>`.
   Keep `corpus/index.json`'s `elixir_release` at `v<version>` and update
   `test/support/conformance_pin.ex` when the index digest changes.
2. Stamp `## Unreleased <version>` as `## <version> - YYYY-MM-DD`. The release
   maintainers take the notes from that section of the packaged changelog. Finalize
   versioned HexDocs, source and asset links using the forms below. Confirm the public
   inventory and disclosure checks, including the history and commit messages.
3. Qualify the version commit in one GitHub-hosted run on `kci/<full-sha>`. The
   default-branch ruleset requires the exact `qualified` check without bypass.
   The pinned shared Hex action builds and inspects the package and HTML docs on the
   exact runtime and locked dependencies. It checks the committed archive inventory
   and requirements in `.github/hex-packages.json` and compiles a consumer of the
   unpacked package. Update the declaration with changes to the shipped files or
   requirements. The qualification run keeps the exact archives and manifest for seven
   days. It also verifies documentation, audits both feeds, and attests the archives,
   deterministic corpus and production dependency SBOM. A separate attestation binds
   the CycloneDX SBOM to the package.
4. Give release maintainers the repository, full commit, version, publication contents
   and green run ID. They obtain owner approval and dispatch `publish.yml` from the
   default branch with `package: request_seal` and the full `release_commit`. They can select the exact
   `qualification_run`. Each job checks the dispatch ref and both approved actors.
   The first job requires a successful `qualified` check on the selected commit and
   a dated, untagged release version. The performance verdict and near-cap teardown
   then run on that commit and must pass before upload. Publication uses no runner cache.
5. Upload in environment `publish` reads the original qualified archives, checks the
   exact successful qualification, existing tags, stamped changelog, public registry
   state and counterpart version. Public and organization Hex releases of the same
   OTP application use different versions. A public release takes the next minor
   available on both lines. Public Hex reads are anonymous. Only the shared upload
   action receives the organization API-read key for the counterpart check. It
   exchanges and revokes a package-scoped upload token if an archive needs uploading.
   A missing public package name is an owner decision. Project code runs outside
   this job.
6. The read-back job has no environment and reads public Hex anonymously. It reuses
   upload's qualification run and manifest digest, requires byte equality for both
   served archives and checks the docs' root `release.json` against `release_commit`.
   It verifies the signed provenance of both archives, the corpus and the SBOM, and
   checks the release destinations. It produces `release-assets` with package, served
   docs, `SHA256SUMS`, corpus, corpus checksum and SBOM. Release maintainers compare
   the package against the registry and create `baselabs_request_seal-v<version>` on
   the published commit and its GitHub release. Existing `v<version>` tags remain valid.
   No workflow creates a tag or release and tag pushes start no workflow.

See the [consumer verification guide](documentation/how-to/verifying-releases.md) for GitHub
release download and verification. After release, advance `@version`, documented
installs, the corpus release identity and its digest pin.

For @request-seal/core, follow the [npm release procedure](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/releasing.md).
The npm dispatch uses the same qualification check and a package-specific archive,
staging approval, and registry read-back.

### Performance gates

The performance jobs run only within a release dispatch that passes the first job.
The publication workflow runs 24 paired rounds on fresh GitHub-hosted
`ubuntu-24.04` VMs. Download the round artifacts and the verdict from the
dispatch run to inspect the per-round medians, ratios and host conditions.
ADR 0031 (`docs/adr/0031-performance-release-gates.md`) defines the
workloads, admission rule and four thresholds. Failed and unmeasured gates
block publication. Each dispatch collects its fixed set of rounds once. A
separate job measures near-cap JWE teardown against the library bounds and
retains the JSON in the `jwe-teardown` artifact, including on failure.

When both relative gates pass and an absolute gate is the only failure, give
the owner the verdict and round artifacts. The owner decides whether to
change the absolute threshold or approve a dedicated benchmark host. That
decision requires updating the accepted contract and requalifying the
change before publication. Keep the recorded thresholds and do not rerun a
failed measurement to obtain a passing result.

### Finish a held publication

Hex can hold the package and docs for approval. Approve the held release, then dispatch
the default branch with the same `release_commit` and original `qualification_run`
before the version is tagged. Reusing the original run preserves both archives byte
for byte even when independent docs builds embed timestamps. The shared action
preserves matching served archives, refuses retired or differing versions and posts
only missing archives. Read-back succeeds after Hex serves both qualified archives
and the docs name the selected release commit. If the original artifact expires, a
new qualification can resume only when both of its archives match any existing
registry bytes.

The checksum definition follows Hex's
[release API rendering](https://github.com/hexpm/hexpm/blob/main/lib/hexpm_web/views/api/release_view.ex)
and [tarball implementation](https://github.com/hexpm/hex_core/blob/main/src/hex_tarball.erl).
The [repository endpoints](https://github.com/hexpm/specifications/blob/main/endpoints.md)
serve the package and documentation archives used for readback.

Before the tag exists, `scripts/release.py --check-destinations --for-version
<version> --destination-event workflow_dispatch` checks HexDocs and the Hex package
page by real HTTP GET, while future tagged source and raw paths are regular files
in the published commit's HEAD tree. No future tag URL is requested. After maintainers
create the tag, their separately authorized readback can use `--destination-event
push` to request all first-party destinations. That option describes destination
resolution; it does not enable a tag-triggered workflow.

Each real HTTP GET must return 200; redirects fail without being followed. HTTP
404, 5xx, 429 and transport failures retry within a 180-second scheduling budget,
with bounded backoff and `Retry-After`. Other 4xx failures are final. Connection
and body reads refresh their socket timeout to the smaller of 15 seconds and the
remaining budget. Slow bodies stop at the observed deadline. Standard proxy
settings are honored and proxy credentials remain in headers. DNS resolution
is not bounded by Python's socket timeout, and each resolved address can consume
its own connection timeout, so the budget is not a guaranteed wall-clock bound.
Diagnostics retain each destination's last result. The workflow selects pre-tag
resolution explicitly after upload and Hex byte comparison.

## CHANGELOG authoring format

Release sections start in column one with `## <version> - YYYY-MM-DD` or
`## Unreleased <version>`, preceded by a blank line. Versions are semantic versions
and dates must exist. Exactly one dated, nonempty section must match the package
version. Subheadings alone are empty. The authoring check normalizes CRLF to LF
and ignores surrounding blank lines. The release notes come from the packaged
changelog.

Fences start in column one with at least three backticks or tildes. A closing fence
uses the same character, at least as many times, with no info string, also in
column one. Every fence-like line must be an unambiguous opener or closer;
indented fences (including one to three spaces) and list (including task-item) or other container
fences fail even inside an open fence, naming the line. Heading-like
lines inside fences do not create sections. Unclosed fences, backticks in fence
info, indented or container-prefixed fences/release headings, missing blank lines
before release headings, and malformed release headings are errors. HTML comments
in released sections are unsupported. This is a CHANGELOG format, not a general
Markdown parser. Raw HTML tags outside code spans and code blocks in the CHANGELOG
are rejected because they can make release boundaries ambiguous.

Use canonical single-line inline links and images, such as
`[guide](https://request-seal.hexdocs.pm/1.0.0/web-bot-auth.html)` or
`![asset](https://example.com/asset.png)`.
Self-contained reference definitions put the label and literal absolute URL on
the same line. Destinations may be angle-enclosed; optional quoted titles remain
on that line. HTTP(S) and `mailto` URLs are supported. Percent-encode destination
spaces and parentheses; Markdown escapes and HTML entities in destinations are
unsupported. Raw HTML tags, declarations, and processing instructions are
unsupported, even when their attributes contain absolute URLs.

The conservative lexical gate and documentation checker share one destination
extractor and one first-party classifier. The extractor covers inline/image
links, reference definitions, autolinks `<scheme:…>`, bare `http://`, `https://`
and `www.` occurrences, and HTML `href`/`src` attributes. Code spans and code blocks
are ignored: GitHub does not link their contents. Container prose still receives
checks. Relative, empty, fragment-only, query-only,
protocol-relative, unclassifiable, and ambiguous release destinations fail.
Emphasis around links, a following em dash, and link text equal to its own URL
are accepted without changing the authored bytes. Bare destinations end according
to [GFM extended autolinks](https://github.github.com/gfm/#autolinks-extension-):
trailing `? ! . , : * _ ~`, excess closing parentheses and a trailing entity
reference are excluded, and `<` ends the URL. Third-party `www.` prose is accepted.
A bare URL consumes adjacent backticks before they can open a code span. Separate
the URL from code with whitespace, or use an angle-enclosed autolink.

First-party documentation and repository-file URLs in a dated section must use
that section's own version. Unversioned URLs, `main`, stale versions, dot segments,
and every query string fail there. Canonical forms are:

- `https://request-seal.hexdocs.pm/<version>/<page>` (including the index
  `https://request-seal.hexdocs.pm/<version>/`; omitting its final slash redirects
  and is rejected);
- `https://github.com/baselabs/request_seal/blob/baselabs_request_seal-v<version>/<path>`;
- `https://raw.githubusercontent.com/baselabs/request_seal/baselabs_request_seal-v<version>/<path>`;
- `https://github.com/baselabs/request_seal/issues/<number>` and
  `https://github.com/baselabs/request_seal/pull/<number>`, checked live in both modes;
- `https://github.com/baselabs/request_seal/compare/<base-tag>...baselabs_request_seal-v<version>`:
  dispatch verifies that the base tag exists and is an ancestor of HEAD, and
  push checks the URL live;
- `https://hex.pm/packages/request_seal/<version>`: prepublication checks validate
  this package and the version in `mix.exs` without requesting the future page;
  dispatch and push check it live, after Hex publication. Historical versions are
  always checked live.

Historical source links may use their existing `v<version>` tags. Public advisory
permalinks are also checked live. External standards retain their
authored URLs. A HexDocs fragment must name an actual HTML `id` in real ExDoc output
or the published documentation tarball (the destination check reads the real HTTP
page). GitHub source fragments allow only `#L<n>` and `#L<n>-L<m>`, within the checked
file's line count and with a forward range. Blobs rendered as markup, including
Markdown and Livebooks, reject line fragments because GitHub does not select
rendered lines that way. The extension inventory follows
[GitHub Markup's supported formats](https://github.com/github/markup#markups).
Raw assets and other first-party forms
allow no fragment. The same canonical classifier serves the documentation check;
outside dated release notes it also allows current `main` source links, package
and repository landing pages, the Security tab, and canonical unversioned HexDocs
pages, checked against the latest published documentation.

### First-party host class

The class is this repository's or package's content on GitHub and Hex, including
alternate delivery routes. Classification ignores case and recognizes `www.`,
percent-decoded and normalized paths; validation rejects noncanonical host/path
casing, encoding, dot segments, credentials, ports and queries.
Both `request-seal` and `request_seal` in identifying paths are first-party;
paths require the canonical underscore spelling. The hyphenated HexDocs subdomain
remains canonical. Quotes, backticks, non-ASCII characters, and uppercase scheme
or host spellings are rejected with the canonical form.

| Hosts and identifying routes | Outcome |
| --- | --- |
| `request-seal.hexdocs.pm`; legacy `hexdocs.pm/request_seal`; underscore alias `request_seal.hexdocs.pm` | Only the canonical package subdomain and forms above are accepted. |
| `github.com/baselabs/request_seal`; `raw.githubusercontent.com/baselabs/request_seal` | Only the canonical source, raw, issue, pull, compare, advisory and navigation forms above are accepted. |
| `raw.github.com`, `codeload.github.com`, `media.githubusercontent.com`, `api.github.com`, `uploads.github.com`, and other `*.github.com` / `*.githubusercontent.com` paths identifying `baselabs/request_seal` | Rejected with a canonical source or raw alternative; this includes API `/repos/baselabs/request_seal` and archive/LFS routes. |
| `baselabs.github.io/request_seal` | Rejected with the canonical documentation/source alternative. |
| `objects.githubusercontent.com`, `objects-origin.githubusercontent.com`, `github-releases.githubusercontent.com`, `release-assets.githubusercontent.com`, `github-cloud.githubusercontent.com`, `github-cloud.s3.amazonaws.com` | Opaque or temporary asset URLs are rejected conservatively because they cannot establish a stable repository ref. Use the canonical versioned source/raw form. |
| `hex.pm` package and API routes; `diff.hex.pm`; `preview.hex.pm`; `repo.hex.pm` package registry, tarball and docs routes for `request_seal` (including query identifiers) | Only `hex.pm/packages/request_seal/<version>` is accepted in dated notes. Other routes name that canonical alternative. |

This inventory follows GitHub's [repository content API](https://docs.github.com/en/rest/repos/contents),
[runner endpoint inventory](https://docs.github.com/en/actions/reference/runners/github-hosted-runners),
[legacy raw hostname notice](https://github.blog/news-insights/disabling-old-ip-addresses/),
and [project Pages URL rules](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages),
and Hex's [API and repository endpoints](https://github.com/hexpm/specifications/blob/main/endpoints.md),
[package subdomain migration](https://hex.pm/blog/hexdocs-per-package-subdomains),
and [Hex 2.6 file browser and diff migration](https://hex.pm/blog/hex-v26-released).
The host inventory is an authoring policy; a new delivery host does not silently
become an allowed release form.

### References and diagnostics

Full and collapsed references must have a definition inside the released section.
A definition counts only outside code, at the start of a block: after a blank
line, at the start of the section, immediately after an ATX or setext heading,
or immediately after another link reference definition.
A definition-shaped line in paragraph continuation is rejected with its line.
Definitions inside fences or indented code cannot resolve visible uses.
Multiline titles and backticks in link reference definitions are rejected.
A shortcut reference counts when its label has a definition anywhere in the
CHANGELOG, and also requires that definition inside this section. Full references
have no whitespace between text and label: `[a][b]` needs a definition for `b`.
Whitespace, including a newline, makes `[a] [b]` two shortcut references. Each
resolves independently when defined and otherwise remains literal text, so
undefined `[RFC 9421] [section 2]` is accepted. Labels compare
case-insensitively with whitespace collapsed. Unresolved references name their line.
`[a][b](docs/operations/url)` is accepted only when `b` has no definition anywhere in the
CHANGELOG; otherwise its reference/inline-link precedence is rejected. This
prevents a definition outside the released section from changing its rendering.
GitHub footnotes use `[^label]` and need a unique `[^label]: …` definition in the
same released section; unresolved uses and duplicate definitions fail. A one-line
footnote definition may interrupt a paragraph or follow a table directly. Its
body opens a paragraph: a following reference-shaped line is continuation text,
not a link definition. Multiline footnote bodies, continuations, and nested
blocks in footnote definitions are rejected. Unused link and footnote definitions
are rejected because they do not produce rendered destinations. Labels spanning
lines are rejected as multiline reference labels. Code spans pair equal-length
backtick runs within a paragraph, list-item paragraph, or
heading. A backslash escapes only the first backtick in a run; remaining backticks
can open a span. Unmatched runs remain literal text. Code spans, scheme and email
autolinks, and inline HTML take precedence by starting position. Backtick fences
with backticks in their info string are rejected in every Markdown scan.
Only active, unescaped opening brackets can form links. A successful link
deactivates earlier link openers, and brackets never cross table cells. Literal
closers return their remaining text to the bare-URL scan. Unclosed brackets
suppress extended autolinks until the inline context ends. A `www.` autolink
requires a preceding space, `*`, `_`, `~`, `(`, or the start of its inline context.
An escaped `<` is literal text. An unmatched `<` before a `www.` candidate is
rejected as a literal-angle ambiguity; it does not establish a rendered link.
Uppercase `WWW.` candidates are also rejected. Unmatched angles leave bare
HTTP(S) URLs visible. Simple ASCII email addresses in unmatched angle text
produce `mailto:` destinations; complex email tokens are rejected by name.
Autolink destinations requiring href encoding are rejected by construct name
rather than shortened or rewritten.
Top-level tables parse each cell and row separately, with equally many header
and delimiter cells and at most three spaces before the delimiter. Four spaces
or a tab do not form a table delimiter. Excess body cells, indented code directly
after a table, tables or setext headings in containers, lazy block-quote
continuations, container reference definitions or fences, and indented block-quote
code are rejected with the construct's name. Ordinary list paragraphs, block quotes, top-level
headings, thematic breaks, and top-level fenced and indented code are supported.
Errors name the source line and destination, for example
`CHANGELOG.md:7: destination 'docs/guide.md': requires an absolute HTTP(S) or mailto URL`
or `first-party destination must use version 2.0.0`. Raw HTML and section-format
errors also name the line where available. These are authoring rules, with
intentional over-rejection and no CommonMark conformance claim. Release tooling
never selects destinations or changes Markdown syntax.

The synthetic Markdown reference cases record GitHub's rendered destinations.
To record missing public reference results, run
`python3 -B scripts/record_markdown.py --combinatorial` with an authenticated GitHub
CLI. Ordered construct pairs cover adjacency and overlap, rotating through
paragraphs, lists, block quotes, table cells and footnote definitions. Escape
pairs include every delimiter. Only synthetic samples are submitted. Recording
saves each response, pauses between requests, and checks the shared core rate
limit before starting and between batches. It stops before fewer than 1,500
requests would remain. Rerun the command to resume; recorded samples are skipped.

The documentation gate builds current-version docs once per check with the
project's actual ExDoc into scratch output. `scripts/check.py` owns that build
and passes `--docs-output DIR` to `scripts/check_docs.py`; standalone use builds
its own output. A page exists exactly when it is a
file there, including module pages, `api-reference.html` and extras. Published
versions use the version's documentation tarball fetched and unpacked by the
real Hex client into scratch. A failed fetch is cached per version for the run;
the real Hex API distinguishes "version not published on Hex" from "Hex unreachable."
Historical source document inventory comes from
the shipped Hex package, without evaluating historical project code. Scratch is
removed on success, failure and handled termination. GitHub tagged source paths
use the referenced local tag tree; fetch tags before running the gate. A `main`
URL uses the working tree being checked and current `mix.exs` inventory, even
without a local or remote `main` ref. A current-version source URL uses the
working tree until its tag exists. Current-version documentation links also
retain generated-page and fragment checks during builds. First-party scanning
covers the package `files` and documentation `extras` evaluated from `mix.exs`,
all tracked `livebooks/` and `corpus/` files, tracked Markdown outside `test/` and
`scripts/`, and `.github/` workflows and templates. Newly authored, unignored files
in those categories are checked before staging too. Test/script fixtures and
other nonpublication files are excluded unless explicitly shipped or documented;
binary files are excluded. This uses the same extractor and classifier as release
notes. Markdown bare URLs end at ASCII whitespace or `<`, then lose GFM trailing
punctuation, unbalanced closing parentheses and trailing entity references.

## Dependency updates

Root, `tools/notebooks` and `scripts/jose_libraries` have separate lockfiles and
advisory surfaces. Hosted qualification fetches each with `--check-locked` and
runs both `mix hex.audit` and `mix deps.audit`. Fresh consumers install from the
unpacked Hex build and resolve dependencies without a seed lock. Shared Hex
qualification checks the archive file set against the package declaration.
Only a separate default-branch
scheduled or dispatched drift report may otherwise resolve fresh; it has no
secret, environment, cache or qualification verdict. An advisory without a fixed
release needs a reasoned `hex: [ignore_advisories: [...]]` project entry.
Security overrides require a reason and real Livebook importer/exporter checks.
Exact cache keys turn over when the toolchain, Mix configuration or lockfile changes.
The default-branch warmer builds and saves new entries for the affected lanes.

## Incident and rollback

First stop use of the affected profile or artifact in caller policy while preserving evidence.
Record affected revisions, algorithms, identity/key scope and actual exposure. Coordinate a
patched release and necessary key revocation/replay-store response. A package retirement does
not erase cached artifacts: publish an advisory and upgrade guidance through verified channels.
Use the registry's documented retirement command only with explicit authority; do not guess
automatic rollback semantics. Changing an installed application's dependency is its owner's act.

## Conformance release assets

Download the GitHub release for `baselabs_request_seal-v<version>` and follow the
[consumer verification guide](documentation/how-to/verifying-releases.md). Maintainers create that
release from the publication's `release-assets` artifact after tagging; no
workflow attaches assets. The TypeScript repository pins tag, commit
and index SHA-256 together; its corpus is tooling, excluded from the npm package.
