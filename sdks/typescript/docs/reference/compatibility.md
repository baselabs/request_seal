<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Compatibility and deprecation

This is the compatibility contract for `@request-seal/core`, following
[Semantic Versioning](https://semver.org/) and the public
[RequestSeal for Elixir compatibility policy](https://github.com/baselabs/request_seal/blob/main/documentation/topics/foundations/compatibility.md).
Use it to choose a supported SDK and runtime. Report vulnerabilities as described in
[SECURITY.md](../../SECURITY.md).

## Before 1.0

The current package is on a 0.x line. Each 0.x minor line is a compatibility boundary: a new minor
may introduce documented breaking changes, with migration instructions in the
[changelog](../../CHANGELOG.md) or the linked upgrade guide. Patch releases preserve that minor
line's contract, except for the security fixes below. The promises within a major below apply to
each 0.x minor line until 1.0; they do not imply compatibility across all 0.x minors. Starting at
1.0, breaking changes require a new major release.

## Stable within a major

- Every documented export at the root and each package subpath, its declared
  signature, option names, accepted values, defaults, and selection rules.
- Documented Result and error shapes and fields, layers and the meaning of each
  error reason. Verification retains `authorization: "not_evaluated"`:
  cryptographic validity never grants authorization.
- Published work, size and time ceilings, and the ability to lower configurable
  ceilings. Raising a ceiling must preserve existing behavior and security;
  lowering an accepted bound requires a compatibility boundary or security fix.
- Library replay key bytes for the same profile, scope, identifier, encoding, and namespace.
- Wire bytes for a given input, algorithm tokens, canonicalization, and the inputs
  verification accepts or rejects, subject to security fixes below.
- The `Custodian`, `ReplayStore`, context, cancellation and timeout interfaces,
  and the `Profile` extension interface. Core ships standards-derived profiles;
  independently named extensions own their additional predicates.
- Supported explicit standard and draft revisions and their result stamps. A new
  revision is a separate selection; defaults never silently switch revisions.
- Telemetry event names, outcome meanings, fields, units and bounded metadata.

The checked-in public API inventory protects declared exports and signatures.
Treat public result and event fields as extensible: read the fields you need,
handle unknown error reasons with a catch-all, and do not assert whole-object equality.

## Major, minor and patch releases

A **major** release may remove or incompatibly change these contracts. A **minor**
release within a stable major may add exports, optional options with compatible
defaults, explicitly selected algorithms and revisions, result fields, error reasons
and details, and telemetry events or fields. Existing behavior and defaults remain.
Before 1.0 a minor may also make the documented breaking changes described above.

A **patch** release fixes defects while preserving the current compatibility line. A minor or patch
may return a new bounded error reason or detail; callers must keep a catch-all. It never turns a
refusal into implicit authorization. Raising a supported runtime minimum happens only at a minor
release, with a changelog entry; exact qualified runtimes are in the
[runtime matrix](runtime-matrix.md).

## Security fixes

A minor or patch may reject inputs accepted earlier in the same compatibility
line when required by a security fix. Its changelog entry describes the rejected
inputs, why they are unsafe, and the public standard or advisory supporting it.

## Exclusions and deprecation

Private fields, internal modules outside package exports, implementation state,
inspection formatting, exception text, development dependencies and lockfiles
are not public contracts. Use branded values through their documented operations.

Deprecation begins in a minor release and names the replacement in documentation,
with a warning where the runtime or type system supports one. The deprecated API
continues working through that compatibility line and is removed only at the next
major (or, before 1.0, a documented new minor boundary).


## Supported dependencies and runtimes

| Dependency | Range | Floor | Reason |
| --- | --- | --- | --- |
| Node.js | `>=22.12.0` | 22.12.0 | Provides the WebCrypto and ESM features used by the SDK. |
| Deno | Tested release only | 2.5.6 | Core and Fetch verification coverage. |
| Bun | Tested release only | 1.3.14 | Core and Fetch signing coverage. |

See the [runtime matrix](runtime-matrix.md) for the exact releases, browser versions, permissions,
and adapter limitations. Fetch verification runs only on the measured Deno release. HTTPS discovery
requires Node. Other runtimes accept caller-owned discovery snapshots, cache-only resolution,
literal address checks, and pinned key histories. Core `verify` checks a
caller-built message under an explicit policy independently of the Fetch adapter.

## Integration coverage

| Integration | Entry point | Proved by |
| --- | --- | --- |
| Node `http`, `https`, and `http2` | `@request-seal/core/node-http` | Real servers and clients on loopback, including signed-path scope and HTTP and HTTPS delivery to IPv6 literals. |
| Express 5.2.1 | `captureRequest`, `verifyRequest`, `scopeRequest` | The [Node HTTP guide](../guides/node-http.md) program and framework tests, including scope in a mounted router. |
| Fastify 5.12.5 | `capture`, `captureRequest` | The Node HTTP guide program, and the framework tests. |
| Fetch signing on Node, Deno, Bun, and browsers, with verification on Deno 2.5.6 | `@request-seal/core/fetch` | The [Fetch guide](../guides/fetch.md) programs and the [runtime matrix](runtime-matrix.md#ipv6-loopback-delivery). |
| Hono on Deno | `WebBotAuth.verify` | The [Hono program](../guides/web-bot-auth-http.md#hono-on-deno). |
| PostgreSQL replay store, with `pg` 8.23.1 | `@request-seal/core/replay-postgres` | A real PostgreSQL 18 server in CI. |
| PostgreSQL stored-response and journal stores, with `pg` 8.23.1 | `@request-seal/core/idempotency-postgres`, `@request-seal/core/journal-postgres` | A real PostgreSQL 18 server in CI. |
| OpenSSH agent custody | `@request-seal/core/custody-ssh-agent` | A real `ssh-agent`, with signatures checked by OpenSSL. |
| RequestSeal for Elixir 2.0.1 | HTTP and JWS algorithms, Web Bot Auth directories, replay claims | A [two-way exchange](../reference/reciprocity.md) in CI. |
| RequestSeal for Elixir 2.0.1 | Shared PostgreSQL replay table and library replay keys | [Table creation, claims, sweeps, signed requests, and quorums](reciprocity.md#shared-replay-table) in both directions. |
| RequestSeal for Elixir 2.0.1 | One-time approvals, signing commitments, and framed MAC tags | [Decisions spent through one table](reciprocity.md#approvals-and-mac-tags) in both directions. |
| RequestSeal for Elixir 2.0.1 | Shared PostgreSQL tables for stored responses and journal entries | [Reservations, responses, entries, and attempts](reciprocity.md#stored-responses-and-journal-entries) in both directions. |
| RequestSeal for Elixir 2.0.1 | Version 1 verification records | [Records made by one library and checked by the other](reciprocity.md#verification-records) in both directions. |
| RequestSeal for Elixir 2.0.1 | Embedded keys, detached payloads, and JWS quorums | [Tokens signed by one library and verified by both](reciprocity.md#token-keys-detached-payloads-and-quorums) in both directions. |
| RequestSeal for Elixir 2.0.1 | Every JWE encryption algorithm, and nested tokens | [Messages encrypted by one library and opened by the other](reciprocity.md#encrypted-tokens) in both directions. |
| RequestSeal for Elixir 2.0.1 | Derived keys, and batch decryption | [Keys derived from one root by both, and lists decrypted in one call](reciprocity.md#derived-keys-and-batches) in both directions. |
| `http-message-signatures` 1.0.6 | RFC 9421 wire format | The [migration guide](../guides/migrating-from-http-message-signatures.md) tests. |

Importing a public key from a certificate path is available in RequestSeal for Elixir only.

The corpus and error vocabulary use the Elixir 2.0.0 pins. The reciprocal peers
use Elixir 2.0.1. See the [exchange and pins](reciprocity.md#pins-and-ci).

For migration steps, see [Upgrade from 0.6.0 to 0.7.0](../guides/upgrading-to-0.7.0.md).

## Supported versions

| Version | Security fixes |
| --- | --- |
| 0.6.x | Yes; use the latest patch |
| 0.5.x and earlier | No; upgrade to 0.6.x. Releases affected by a published advisory are deprecated on npm |

Security fixes ship in the current 0.6.x line. See the
[release verification guide](../guides/verifying-releases.md) to check the published npm archive.

## Published advisories

| Advisory | Affected | Fixed | Summary |
| --- | --- | --- | --- |
| [GHSA-wqp2-3rvg-936p](https://github.com/baselabs/request-seal-typescript/security/advisories/GHSA-wqp2-3rvg-936p) | 0.4.0 and earlier | 0.5.0 | Web Bot Auth required replay could accept a captured request again after relabeling, removing or recombining its signatures. Generic `verify` is not affected. Earlier releases are deprecated on npm. |

The [Bounded Authority profiles](profiles.md#bounded-authority) use the same
request and response wire format as RequestSeal for Elixir 2.0.1. The Node adapter
preserves a bare query delimiter when the incoming target provides it.
