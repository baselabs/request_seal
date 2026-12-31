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

## Why use RequestSeal

Use RequestSeal for signed webhooks, API calls, and Web Bot Auth traffic.
For example, a receiver can require a signed order to cover its method,
target, and body digest. An edit to a covered value fails verification.
A freshness policy rejects stale signatures, and a replay policy with a
shared store prevents the same accepted operation from being spent again.

- Select trusted keys, algorithms, covered values, freshness, body checks,
  and replay requirements in caller policy.
- Use caller-owned key handles for signing. A custodian can require
  single-use admission for a specific request.
- Check crawler and agent keys against trusted Web Bot Auth directories
  or held keys. Key attribution depends on how the verifier trusts the key.
- Capture a public-key verification record for later checking. The
  application still decides access and any effect of the request.
- Integrate with Plug, Phoenix, Req, Finch, or Ash, including tenant context
  from a signed path. Use compact JWS and JWE for JOSE tokens.

Signing requires a receiver that verifies. For traffic within one service
boundary, mutual TLS may already meet the application's needs.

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

- Tutorials: [sign and verify HTTP messages](documentation/tutorials/signing-and-verifying.md), [integrate HTTP signatures](documentation/tutorials/integrating-http-signatures.md), and [run a Livebook](livebooks/overview.md).
- Topics: [architecture](documentation/topics/foundations/architecture.md), [trust boundaries](documentation/topics/security/threat-model.md), and [the glossary](documentation/topics/foundations/glossary.md).
- How-to: [rotate a key](documentation/how-to/key-rotation.md), [test your integration](documentation/how-to/testing-your-integration.md), and [upgrade from 1.x](documentation/how-to/upgrading-to-2.0.md).
- Reference: [generated API documentation](https://request-seal.hexdocs.pm).

See [compatibility and deprecation](documentation/topics/foundations/compatibility.md) for supported runtimes, dependencies, and release lines.

## License

[Apache-2.0](LICENSE), maintained by BaseLabs Holdings LLC. See NOTICE and IPR.md for attribution, contributions, and use of the name.
