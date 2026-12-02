<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Security and disclosure

RequestSeal signs and verifies HTTP messages and JOSE envelopes. Its security contract,
trust boundaries, and threat responses are in [the threat model](documentation/topics/security/threat-model.md).

The same reporting channel covers [the TypeScript SDK](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/SECURITY.md).
That page explains how to report issues with the npm package.

## Reporting a vulnerability

Never put private keys, tokens, customer payloads, credentials, or exploitable undisclosed
details into public issues, logs, notebooks, or chat transcripts.

Report vulnerabilities privately through GitHub: open the repository's
[Security tab](https://github.com/baselabs/request_seal/security) and choose
"Report a vulnerability."
Only the reporter and the maintainers can see the report. Do not open a public issue
for a vulnerability.

See [compatibility](documentation/topics/foundations/compatibility.md#supported-releases) for supported release lines and advisories.
