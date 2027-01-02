<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Compatibility and deprecation

RequestSeal follows [Semantic Versioning](https://semver.org/) for every stable major release line.
This page says what each line keeps stable, what may change in a minor release, and how a public API
is deprecated. Use it to choose a supported runtime and dependency set or plan an upgrade.

## Move an application to 2.0

The [2.0 upgrade guide](../../how-to/upgrading-to-2.0.md) maps the 1.x call and result changes:
handle-only private operations, explicit protected maps, phase budgets, indexed unwrap, replay store
migrations, and adapter changes. For corpus and peer identity, see the
[corpus reference](../conformance/corpus-format.md).

The compact attached JWS entry point retains the nonempty payload requirement.
See the [JOSE tutorial](../../tutorials/jose.md#inspect-verify-detached-bytes-or-require-a-quorum)
for the separate detached and quorum entry points. Discovery keeps resolver order
and allows fetching by default. See [key discovery](../security/key-discovery.md)
for historical pins, cache-only reads, and single-address selection.

RequestSeal 2.0.0 adds the [Bounded Authority profiles](bounded-authority-profiles.md),
Plug admission for both request profiles, and explicit named-profile admission in Ash.

## Stored values and wire formats by major line

| Contract | 1.0.0 | 2.0 |
| --- | --- | --- |
| [Replay keys](../security/replay-protection.md) | Stores the caller's namespace and callback commitment bytes. The AshOnetime adapter encodes both as unpadded Base64url. | Callback commitments use the same keys, including the same AshOnetime encoding and partition. Keep the old callback and namespace when migrating existing claims. Library digest and framed commitments use their own byte formats. Migrate cutoff state before admitting claims. |
| [Idempotency](../security/idempotency.md) and [journal](../../how-to/journaled-requests.md) rows | No library-owned rows. | Adds PostgreSQL row formats, framed intent identity and signed operation-key bytes, including quotes. The formats stay stable through 2.x. ETS values live only with the owner process. |
| [Retained verification records](../../tutorials/signing-and-verifying.md#retain-a-public-key-verification-record) | No record format. | Adds version 1 canonical JSON, a digest over the `record` object, and re-verification of the retained signature and public key. The format stays stable through 2.x. |
| [Custody commitments](../security/key-custody.md#bind-a-key-purpose-and-approve-exact-covered-values) | No gate commitments or spent decisions. | Adds versioned commitment and spent-decision domains and framing. The format stays stable through 2.x. Keep the same policy and namespace for as long as you rely on spent decisions. |
| [Sealed webhook keys](../../how-to/webhook-key-custody.md) | No sealed key envelope. | Adds the version 1 envelope and its associated-data binding. The format stays stable through 2.x. A wrapping key rotation rewraps the key while preserving public webhook signature bytes. |
| [Bounded Authority profiles](bounded-authority-profiles.md) | No built-in authority request, response, or service profile. | Adds explicit profiles, each with its own covered components, identifiers, and wire serialization. These stay stable, and the profile revisions stay selectable, through 2.x. |
| [Signed JWT](../../how-to/verifying-jwts.md) | Compact JWS envelope support. | JWT adds explicit verification and issuance policies for attached compact JWS. Its claims JSON and JOSE segments retain the public wire rules. |
| [Corpus](../conformance/corpus-format.md) | Uses version 1 index, case, and batch envelopes. | Keeps canonical version 1 envelopes and adds surfaces, cases and result reasons. Use the 2.0 release's matching package, corpus pin and reciprocal peer. |

Both lines use RFC 9421 signature bases, RFC 9651 Structured Fields with the selected schema,
and the explicit Web Bot Auth protocol-00 stamp. Accepted JOSE algorithms keep their standard
envelope bytes. 2.0 expands key selection, narrows some accepted inputs, and removes GCMKW and
`dir` from encryption. See the upgrade guide for the acceptance and API changes.

## What a major release line keeps stable

Within a major release line, a release never removes or incompatibly changes:

- **Functions:** every documented public function, its arities, and its required and
  optional option names, defaults and accepted values.
- **Results and errors:** documented structs and fields, including
  `RequestSeal.Verification`, `RequestSeal.Quorum.Verification`, `RequestSeal.JWT.Verification`, the JOSE results,
  and `RequestSeal.WebBotAuth.Verification`. The meaning of each documented error
  reason and layer stays stable. `authorization: :not_evaluated` stays in every verification result:
  a valid signature is never an authorization decision.
- **Wire behavior:** the bytes RequestSeal signs and emits for a given input, algorithm
  tokens, and which inputs verification accepts or rejects, except for security fixes
  (below).
- **Stored custody values:** the [framing for approved commitments and spent decisions](../security/key-custody.md#bind-a-key-purpose-and-approve-exact-covered-values).
- **Retained evidence:** version 1 [public-key verification records](../../tutorials/signing-and-verifying.md#retain-a-public-key-verification-record).
- **Behaviors:** the `RequestSeal.Custody` and `RequestSeal.Replay` callbacks,
  including their timeout and cancellation context.
- **Telemetry:** the events in `RequestSeal.Telemetry`, their measurement keys and
  units, their metadata keys, and the meaning of each value.
- **Standard revisions:** Web Bot Auth protocol-00 and ID-JAG draft -06 stay
  selectable and keep their result stamps. The OAuth assertion profiles use RFC 7523
  with RFC 10070 audience rules. A newer revision arrives as a separate, explicit
  selection.

`RequestSeal.Profile`, the extension surface for profiles owned by other packages, is covered by
the same promise. It also covers the documented Bounded Authority wire rules and results.

## What a minor release may add

- New functions, modules, and optional options whose defaults keep existing behavior.
- New algorithms, standard revisions, and component support, each selected explicitly.
- New error reasons and `detail` values. Match the reasons you handle and keep a
  catch-all clause: a minor or patch release may return a reason your code has not
  seen, always as an error, never as success.
- New telemetry events, measurement keys, and metadata keys.
- New fields in result structs. Pattern-match the fields you use, not whole structs.

## Req and Finch wire authority

- Both adapters accept one caller Host equal to the signed authority byte
  for byte. Version 1.0.0 refused all caller Host headers. When the value
  matches, the wire authority is the same as when the transport supplies Host.
- Req accepts IPv6 configuration and sends the signed authority, including a non-default port,
  to an IPv6 literal. See [the Req and Finch tutorial](../../tutorials/req-and-finch.md).

## Security fixes

A security fix may reject input that an earlier release in the same major line
accepted, in a minor or patch release. Its changelog entry says what is rejected
and why, and names the standard or advisory behind it.

## What is not part of the contract

- Functions and modules marked `@doc false`, and anything named internal.
- Implementation state inside documented structs: the `ref` field of
  `RequestSeal.KeyHandle`, the hash contexts inside `RequestSeal.Digest`, and the
  fields of `RequestSeal.KeyIdentity`. Use the documented functions that operate on
  them.
- `Inspect` output and exception message text.
- Dependency versions inside the published ranges, and the development lock.

## Deprecation

A public API is deprecated in a minor release: its documentation says what replaces
it, and a compile-time or runtime warning names the replacement where Elixir supports
one. It keeps working for the rest of that major release line and is removed only
in a subsequent major release.

## Supported dependencies

| Dependency | Range | Floor | Reason |
| --- | --- | --- | --- |
| Elixir | `~> 1.18` | 1.18 | Consumer runtime. The optional ash_onetime and ash_hooks integrations need Elixir 1.20. |
| Erlang/OTP | 27 or newer | 27 | Supplies the built-in `:json` module. |
| `:telemetry` | `>= 1.4.2 and < 2.0.0` | 1.4.2 | Supplies the required telemetry API. |
| `:plug` | `>= 1.21.0 and < 2.0.0` | 1.21.0 | Plug capture and verification. See [CVE-2026-130409](https://cna.erlef.org/cves/CVE-2026-130409.html), [CVE-2026-135639](https://cna.erlef.org/cves/CVE-2026-135639.html) and [CVE-2026-155471](https://cna.erlef.org/cves/CVE-2026-155471.html). |
| `:bandit` | `>= 1.15.0 and < 2.0.0` | 1.15.0 | Runs the tutorial receiver. See the [Bandit advisory in the 1.15.0 release notes](https://hex.pm/packages/bandit/1.15.0/files/CHANGELOG.md). |
| `:phoenix` | `>= 1.8.18 and < 2.0.0` | 1.8.18 | Runs the Phoenix controller example. See [CVE-2026-121807](https://cna.erlef.org/cves/CVE-2026-121807.html). |
| `:req` | `~> 0.7.5` | 0.7.5 | Req signing and response verification. Add Finch for transport. |
| `:finch` | `>= 0.25.0 and < 0.26.0` | 0.25.0 | Finch transport and caller-started pools. |
| `:ash` | `>= 3.43.0 and < 4.0.0` | 3.43.0 | Ash scope and authorization. See [CVE-2026-133554](https://cna.erlef.org/cves/CVE-2026-133554.html), [CVE-2026-140865](https://cna.erlef.org/cves/CVE-2026-140865.html), [CVE-2026-147603](https://cna.erlef.org/cves/CVE-2026-147603.html), [CVE-2026-147785](https://cna.erlef.org/cves/CVE-2026-147785.html), [CVE-2026-154312](https://cna.erlef.org/cves/CVE-2026-154312.html) and [CVE-2026-155842](https://cna.erlef.org/cves/CVE-2026-155842.html). |
| `:ash_onetime` | `>= 2.0.0 and < 3.0.0` | 2.0.0 | Install-bound durable atomic replay. Requires Elixir 1.20. |
| `:ash_hooks` | `>= 3.12.0 and < 5.0.0` | 3.12.0 | Webhook signing, verification, and [sealed key custody](../../how-to/webhook-key-custody.md). Requires Elixir 1.20. |
| `:postgrex` | `>= 0.23.1 and < 0.24.0` | 0.23.1 | PostgreSQL replay storage using a caller-owned connection. See [CVE-2026-139965](https://cna.erlef.org/cves/CVE-2026-139965.html). |
| `:db_connection` (development lock) | Locked | 2.10.3 | Repository test dependency. See [CVE-2026-133555](https://cna.erlef.org/cves/CVE-2026-133555.html). |

The webhook examples declare their JSON decoder in the host application. Jason is an example
dependency and does not enter RequestSeal's package resolution.

Raising the Elixir or OTP floor requires a minor release and a changelog entry. Commit your
application's `mix.lock` for reproducible builds.

## Supported releases

Elixir releases are published on [Hex](https://hex.pm/packages/request_seal); the
[changelog](../../../CHANGELOG.md) records each release.

| Version | Security fixes |
| --- | --- |
| Latest minor of the latest stable major | Yes |
| Latest minor of the previous stable major | Yes, for 6 months after the new major's first stable release |
| Earlier minors and older majors | No: upgrade to the supported line; see the compatibility policy above |
| 0.x | No. 0.x releases affected by a published advisory are retired on Hex with reason `security` |

A fix ships in a new patch or minor release of each supported major line, with its advisory
published on the repository's Security tab and a changelog entry under `Security`. No response-time
commitment is declared. Moving to a new major requires changing your dependency requirement and
following that release's changelog migration guidance.

## Published advisories

| Advisory | Affected | Fixed | Summary |
| --- | --- | --- | --- |
| [GHSA-vj55-78vg-59wf](https://github.com/baselabs/request_seal/security/advisories/GHSA-vj55-78vg-59wf) | 0.1.0 to 0.5.2 | 1.0.0 | Web Bot Auth required replay could accept a captured request again after relabeling, removing or recombining its signatures. Generic `RequestSeal.verify/3` is not affected. 0.1.0 to 0.5.2 are retired on Hex with reason `security`. |
| GHSA-gxc9-4fq4-59pc | 2.0.0 | 2.0.1 | A deny set could miss an X25519 public key supplied in another encoding, so JWE encryption to a denied key could succeed. Signatures are not affected. |

The changelog's [1.0.0 entry](../../../CHANGELOG.md) says who is affected and what to change when
upgrading.
