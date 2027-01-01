<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# RequestSeal™ for TypeScript

![CI](https://img.shields.io/github/actions/workflow/status/baselabs/request_seal/ci.yml)
[![npm](https://img.shields.io/npm/v/%40request-seal%2Fcore)](https://www.npmjs.com/package/@request-seal/core)
[![Docs](https://img.shields.io/badge/docs-TypeDoc-blue)](https://baselabs.github.io/request_seal/)
![REUSE](https://api.reuse.software/badge/github.com/baselabs/request_seal)
[![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

RequestSeal signs and verifies HTTP messages ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)) and compact JOSE tokens in TypeScript. You choose trusted keys, required coverage, freshness, body integrity, and replay rules. Verification reports what those checks establish; your application decides access. The package uses WebCrypto, has no runtime dependencies, and runs on Node, Deno, Bun, and supported browsers.

## Why use RequestSeal with the agents you already run

Your agents already call APIs, receive webhooks and act for you. RequestSeal does not replace them, their prompts or their tools. It works one layer down, on each HTTP request, and answers the two questions every receiver has: who really sent this, and is it exactly what they sent?

An API key works like a house key: whoever holds a copy gets in. A signature works like a signed, dated check: it covers one request, it is good for a short time, and a copy is refused.

**A real case.** Your agent places orders through a supplier's API over the internet. A proxy, a debugging tool or a log on the way keeps a copy of one order request. Later someone sends that copy ten more times and changes the quantity on one of them.

- *With an API key:* every copy carries the valid key, so the supplier accepts eleven orders, one with the wrong quantity.
- *With RequestSeal:* the supplier's API checks each signature. The edited copy fails because the signed body no longer matches. The resent copies fail because replay protection has already seen that signature. Any copy sent after a minute fails because it is outside the freshness window.

RequestSeal refused the copies and the edit. Whether the original order was a good one is still for your agent's logic and the supplier's own rules to decide. Verification returns a result, and your handler refuses the request when it fails.

| | Your agents today | With RequestSeal added |
| --- | --- | --- |
| What proves the sender | An API key. Anyone who copies it from a log, a leaked environment or a tool the agent was tricked into calling can act as your agent. | A signature from a WebCrypto key imported as non-extractable, so there is no secret string to copy out of the process. |
| A captured request | Can be sent again, or edited and sent, while the key is valid. | Changing any signed part (method, path, chosen headers, body) breaks the signature. With replay protection on, a second copy is refused, across instances when the store is shared. |
| How long it works | Until the key is rotated or expires, often months. | Inside the freshness window your verifier sets, for example 60 seconds. |
| Agents and crawlers calling your site | The User-Agent header and IP ranges. Any client can send any User-Agent. | Web Bot Auth: the agent signs, you check its key against agent directories you chose to trust, and you get the verified agent. |
| Bounded Authority calls | The service and client agree on the authenticated fields and track request use. | Management and decision profiles share replay claims with Elixir. Decision responses bind to the signed request. |
| Tenant routes on Node | The service needs the tenant for a verified request. | Bind the verified principal to the tenant in the signed path and refuse competing selectors. [Node HTTP guide](docs/guides/node-http.md#bind-the-tenant-from-the-signed-path) |
| Who sets the rules | Often the request itself, for example a header that names its own key. | Your policy: algorithms, keys, signed parts, freshness, body checks and replay. A key ID or URL in a request never picks the key. |

**Where RequestSeal adds little**

- Your agents only call your own services over mutual TLS with short-lived credentials. The connection already proves the sender.
- The API you call does not check signatures. Signing helps only when the receiver verifies.

**Where RequestSeal earns its place**

- Requests that cross company lines, where the receiver cannot trust your network or your logs.
- Actions with real effect, such as payments, orders and deletions, where a copied or altered request must fail.
- Sites that receive agent and crawler traffic and want to know which agent is calling.

**What RequestSeal does not do**

- Decide access. A verified request from your own agent can still be a bad request. Permissions and business rules stay in your application.
- Limit what an agent decides to do. It checks the request the agent sends, not the reasoning behind it.

**Related open protocols.** Each does one job and can be used without the others. [ABP](https://github.com/baselabs/agent_blueprint_protocol) describes an agent and its declared limits so a host can check them. [CAP](https://github.com/baselabs/charter_agreement_protocol) records what the parties agreed and which version is in force. [BAP](https://github.com/baselabs/bounded_authority_protocol) lets a service check a signed grant for each action an agent attempts. [RequestSeal](https://github.com/baselabs/request_seal) lets a receiver check which key signed each HTTP request or response and that the signed parts arrived unchanged.

## Install

```sh
npm install @request-seal/core
```

## Verify an RFC 9421 request

Save the example as `example.ts` and follow the [run instructions](docs/guides/getting-started.md#install).

Build an explicit policy, then call `verify(message, policy, { label: "sig" })`. This bodyless example signs a GET, verifies it with a configured key, and rejects a changed method. The [strict RFC 9421 recipe](docs/guides/policy-recipes.md#strict-rfc-9421) also checks a body digest and rejects a second use.

```ts
import assert from "node:assert/strict";
import { Custody, Message, Policy, ok, sign, verify, type Result } from "@request-seal/core";
const must = <T>(r: Result<T>): T => { assert.ok(r.ok); return (r as { value: T }).value; };
const key = must(await Custody.local("hmac-sha256", { hmac: crypto.getRandomValues(new Uint8Array(32)) }));
const components = '("@method" "@authority" "@path")';
const policy = must(Policy.create({ algorithms: ["hmac-sha256"], components, keyResolver: () => ok({ algorithm: "hmac-sha256", key }), freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true }, content: "not_required", replay: "not_required" }));
const signed = must(await sign(must(await Message.request("GET", "https://api.example/documents", [], "")), { label: "sig", components, algorithm: "hmac-sha256", expiresIn: 60 }, key));
must(await verify(signed, policy, { label: "sig" }));
const altered = must(Message.create({ ...signed, method: "DELETE" }));
const rejected = await verify(altered, policy, { label: "sig" });
assert.ok(!rejected.ok && rejected.error.kind === "core" && rejected.error.reason === "invalid_signature");
```

## Documentation

Use the [management request guide](docs/guides/service-profile.md) or [decision exchange guide](docs/guides/bounded-authority.md) for Bounded Authority.

- Tutorials: [sign and verify your first request](docs/guides/getting-started.md), [verify an agent request in Express or Hono](docs/guides/web-bot-auth-http.md).
- Topics: [signing policies](docs/guides/policy-recipes.md), [replay protection](docs/guides/replay-protection.md), [stored responses](docs/guides/stored-responses.md), [signature quorums](docs/guides/quorum.md), [key custody](docs/guides/key-custody.md), [one-time approval](docs/guides/one-time-approval.md), and the [threat model](docs/design/threat-model.md).
- How-to: [sign with Fetch](docs/guides/fetch.md), [capture with Node HTTP](docs/guides/node-http.md), [send again after a lost answer](docs/guides/send-journal.md), [rotate keys or deny a leaked one](docs/guides/key-rotation.md), [keep and check verification records](docs/guides/verification-records.md), [test an integration](docs/guides/testing.md), [verify a release](docs/guides/verifying-releases.md), and [upgrade to 0.7.0](docs/guides/upgrading-to-0.7.0.md).
- Reference: [generated TypeDoc](https://baselabs.github.io/request_seal/), [error reasons](docs/reference/errors.md), and [wire contracts](docs/reference/wire.md).

See [compatibility](docs/reference/compatibility.md) for supported runtimes, integrations, and release lines.

## License

[Apache-2.0](LICENSE), maintained by BaseLabs Holdings LLC. See [NOTICE](NOTICE) and [IPR.md](IPR.md) for attribution and contributions.
