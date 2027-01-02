<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# RequestSeal™

![CI](https://img.shields.io/github/actions/workflow/status/baselabs/request_seal/ci.yml)
[![Hex](https://img.shields.io/hexpm/v/request_seal)](https://hex.pm/packages/request_seal)
[![Docs](https://img.shields.io/badge/docs-HexDocs-blue)](https://request-seal.hexdocs.pm)
![REUSE](https://api.reuse.software/badge/github.com/baselabs/request_seal)
[![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

RequestSeal signs and verifies HTTP requests and responses in Elixir with RFC 9421 HTTP Message Signatures, for teams that receive webhooks, call signed APIs, or identify AI agents and crawlers with Web Bot Auth.

## Why use RequestSeal with the agents you already run

Your agents already call APIs, receive webhooks and act for you. RequestSeal does not replace them, their prompts or their tools. It works one layer down, on each HTTP request, and answers the two questions every receiver has: who really sent this, and is it exactly what they sent?

An API key works like a house key: whoever holds a copy gets in. A signature works like a signed, dated check: it covers one request, it is good for a short time, and a copy is refused.

**A real case.** Your agent places orders through a supplier's API over the internet. A proxy, a debugging tool or a log on the way keeps a copy of one order request. Later someone sends that copy ten more times and changes the quantity on one of them.

- *With an API key:* every copy carries the valid key, so the supplier accepts eleven orders, one with the wrong quantity.
- *With RequestSeal:* the supplier's API checks each signature. The edited copy fails because the signed body no longer matches. The resent copies fail because replay protection has already seen that signature. Any copy sent after a minute fails because it is outside the freshness window.

RequestSeal refused the copies and the edit. Whether the original order was a good one is still for your agent's logic and the supplier's own rules to decide.

| | Your agents today | With RequestSeal added |
| --- | --- | --- |
| What proves the sender | An API key. Anyone who copies it from a log, a leaked environment or a tool the agent was tricked into calling can act as your agent. | A signature from a key held in a separate process. Code that signs gets a handle, never the key bytes, so there is no secret string to copy. |
| A captured request | Can be sent again, or edited and sent, while the key is valid. | Changing any signed part (method, path, chosen headers, body) breaks the signature. With replay protection on, a second copy is refused. |
| How long it works | Until the key is rotated or expires, often months. | Inside the freshness window your verifier sets, for example 60 seconds. |
| Approval before a sensitive call | An instruction in the prompt, such as "ask before refunds over $100". The model usually follows it. | Optional: the key holder signs only after your approval function admits that exact request, and each approval works once. |
| Agents and crawlers calling your site | The User-Agent header and IP ranges. Any client can send any User-Agent. | Web Bot Auth: the agent signs, you check its key against agent directories you chose to trust, and you get the verified agent. |
| The record afterwards | Your logs, which you control and can edit. | Optional: a verification record anyone can check later with the public key, without trusting your systems. |
| Who sets the rules | Often the request itself, for example a header that names its own key. | Your policy: algorithms, keys, signed parts, freshness, body checks and replay. A key ID or URL in a request never picks the key. |

**Where RequestSeal adds little**

- Your agents only call your own services over mutual TLS with short-lived credentials. The connection already proves the sender.
- The API you call does not check signatures. Signing helps only when the receiver verifies.

**Where RequestSeal earns its place**

- Requests that cross company lines, where the receiver cannot trust your network or your logs.
- Actions with real effect, such as payments, orders and deletions, where a copied or altered request must fail.
- Sites that receive agent and crawler traffic and want to know which agent is calling.
- Disputes later, when someone else needs to check a record without taking your word for it.

**What RequestSeal does not do**

- Decide access. A verified request from your own agent can still be a bad request. Permissions and business rules stay in your application.
- Limit what an agent decides to do. It checks the request the agent sends, not the reasoning behind it.

**Related open protocols.** Each does one job and can be used without the others. [ABP](https://github.com/baselabs/agent_blueprint_protocol) describes an agent and its declared limits so a host can check them. [CAP](https://github.com/baselabs/charter_agreement_protocol) records what the parties agreed and which version is in force. [BAP](https://github.com/baselabs/bounded_authority_protocol) lets a service check a signed grant for each action an agent attempts. [RequestSeal](https://github.com/baselabs/request_seal) lets a receiver check which key signed each HTTP request or response and that the signed parts arrived unchanged.

**What a successful verification tells you:** the covered parts of the message you received, rebuilt byte for byte from that message, were signed by a key your policy trusts, inside your freshness window when your policy sets one; the body matches its digest when your policy requires one; and, when you require replay protection, this is the first time the request was accepted. Every rule comes from the policy you write, never from the request.

It integrates with Plug and Phoenix, Req, Finch, and Ash, and includes compact JWS and JWE (JSON Object Signing and Encryption).

Use it to:

- Verify signed webhooks and service-to-service calls.
- Sign outgoing API requests.
- Identify and verify AI agents and crawlers with Web Bot Auth.
- Turn a verified caller into an Ash actor and tenant, including tenant context from a signed Plug path.
- Protect against replayed requests and migrate between replay stores.
- Bind custody keys to a purpose and require single-use approval before signing.
- Require [a quorum of signers](documentation/topics/security/quorum.md) and retain [public-key verification records](documentation/tutorials/signing-and-verifying.md#retain-a-public-key-verification-record).
- [Recover a stored response](documentation/topics/security/idempotency.md) or [journal an uncertain send](documentation/how-to/journaled-requests.md).
- [Seal webhook keys](documentation/how-to/webhook-key-custody.md) and [generate or derive keys inside custody](documentation/topics/security/key-generation-and-derivation.md).

## Installation

Add `{:request_seal, "~> 2.0"}` to `deps/0` in `mix.exs`, then fetch from Hex:

```sh
mix deps.get
```

## Hello world

Sign a request and verify it. Run this in `iex -S mix` in a project that has RequestSeal installed:

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
components = ~s[("@method" "@scheme" "@authority" "@path")]
{:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", [], nil)
spec = %{label: "sig", algorithm: "ed25519", components: components, expires_in: 60}
{:ok, signed} = RequestSeal.sign(message, spec, handle)
resolve = fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end
clock = fn -> System.system_time(:second) end

{:ok, policy} =
  RequestSeal.Policy.new(%{
    algorithms: ["ed25519"],
    components: components,
    key_resolver: resolve,
    freshness: %{clock: clock, max_age: 60, skew: 5, require_expires: true},
    content: :not_required,
    replay: :not_required
  })

{:ok, verification} = RequestSeal.verify(signed, policy, label: "sig")
IO.inspect(verification.signature.crypto)
```

Expected output:

```text
:valid
```

The examples cover `@scheme` as well as `@authority`: default HTTP port 80 and
HTTPS port 443 are omitted from the authority, so authority alone does not bind
the scheme. See [coverage choices](documentation/tutorials/signing-and-verifying.md).

## Documentation

- Tutorials: [sign and verify HTTP messages](documentation/tutorials/signing-and-verifying.md), [integrate HTTP signatures](documentation/tutorials/integrating-http-signatures.md), [work with JOSE](documentation/tutorials/jose.md), and [run a Livebook](livebooks/overview.md).
- Integrations: [Plug and Phoenix](documentation/tutorials/phoenix-and-plug.md), [Req and Finch](documentation/tutorials/req-and-finch.md), [Ash](documentation/how-to/ash.md), [ash_hooks](documentation/how-to/ash-hooks.md), and [Web Bot Auth](documentation/tutorials/web-bot-auth.md).
- Topics: [architecture](documentation/topics/foundations/architecture.md), [trust boundaries](documentation/topics/security/threat-model.md), [key discovery](documentation/topics/security/key-discovery.md), [key custody](documentation/topics/security/key-custody.md), [replay protection](documentation/topics/security/replay-protection.md), and [the glossary](documentation/topics/foundations/glossary.md).
- How-to: [rotate a key](documentation/how-to/key-rotation.md), [test your integration](documentation/how-to/testing-your-integration.md), [upgrade from 1.x](documentation/how-to/upgrading-to-2.0.md), and [verify and issue JWTs](documentation/how-to/verifying-jwts.md).
- Application recipes: [keep keys in a credential proxy](documentation/how-to/credential-proxy.md) or [bind a signed decision to its request](documentation/how-to/decision-hook.md).
- Bounded Authority: [sign requests and verify responses](documentation/how-to/bounded-authority.md) or [sign and verify service calls](documentation/how-to/service-profile.md).
- Reference: [generated API documentation](https://request-seal.hexdocs.pm), [standards and entry points](documentation/topics/foundations/standards.md), and [usage rules](usage-rules.md).

See [compatibility and deprecation](documentation/topics/foundations/compatibility.md) for supported runtimes, dependencies, and release lines.

## License

[Apache-2.0](LICENSE), maintained by BaseLabs Holdings LLC. See NOTICE and IPR.md for attribution, contributions, and use of the name.
