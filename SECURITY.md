# Security and disclosure

RequestSeal signs and verifies HTTP messages and JOSE envelopes. Its security contract,
trust boundaries, and threat responses are in [the threat model](docs/design/threat-model.md).

The same reporting channel covers [the TypeScript SDK](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/SECURITY.md).
That policy lists supported npm releases, advisories, and archive verification.

## Reporting a vulnerability

Never put private keys, tokens, customer payloads, credentials, or exploitable undisclosed
details into public issues, logs, notebooks, or chat transcripts.

Report vulnerabilities privately through GitHub: open the repository's
[Security tab](https://github.com/baselabs/request_seal/security) and choose
"Report a vulnerability."
Only the reporter and the maintainers can see the report. Do not open a public issue
for a vulnerability.

## Supported releases

Elixir releases are published on [Hex](https://hex.pm/packages/request_seal); the
[changelog](CHANGELOG.md) records each release.

| Version | Security fixes |
| --- | --- |
| Latest minor of the latest stable major | Yes |
| Latest minor of the previous stable major | Yes, for 6 months after the new major's first stable release |
| Earlier minors and older majors | No: upgrade to the supported line; changes within a major follow the [compatibility policy](docs/reference/compatibility.md) |
| 0.x | No. 0.x releases affected by a published advisory are retired on Hex with reason `security` |

A fix ships in a new patch or minor release of each supported major line, with its advisory
published on the repository's Security tab and a changelog entry under `Security`. No
response-time commitment is declared. Moving to a new major requires changing
your dependency requirement and following that release's changelog migration guidance.

## Published advisories

| Advisory | Affected | Fixed | Summary |
| --- | --- | --- | --- |
| [GHSA-vj55-78vg-59wf](https://github.com/baselabs/request_seal/security/advisories/GHSA-vj55-78vg-59wf) | 0.1.0 to 0.5.2 | 1.0.0 | Web Bot Auth required replay could accept a captured request again after relabeling, removing or recombining its signatures. Generic `RequestSeal.verify/3` is not affected. 0.1.0 to 0.5.2 are retired on Hex with reason `security`. |

The changelog's [1.0.0 entry](CHANGELOG.md) says who is affected and what to change when upgrading.
