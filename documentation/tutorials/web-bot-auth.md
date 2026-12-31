<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign and verify Web Bot Auth agents

Follow this tutorial to sign a Web Bot Auth agent request, verify it against a held key, and
authenticate an agent URL with trusted HTTPS discovery.

Install RequestSeal; the held-key example needs no framework or network. The implemented revision is
[draft-ietf-webbotauth-httpsig-protocol-00](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-00.html);
select this revision explicitly when checking interoperability.

## Set up the key and request

Generate an example Ed25519 key. In your application, reuse a long-lived key handle and configure trust in its public key independently.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
{:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
signer = handle
```

Build the request once, retaining its exact JSON bytes and digest. This held-key policy leaves body integrity unchecked:

```elixir
{:ok, message} =
  RequestSeal.Message.request(
    "POST",
    "https://api.example.com/webhooks",
    [],
    ~s({"event":"created"}),
    digest: ["sha-256"]
  )
```

## 1. Sign and verify with a held key

```elixir
now = System.system_time(:second)

{:ok, agent_request} =
  RequestSeal.WebBotAuth.sign(
    message,
    %{
      label: "agent",
      agent: %{location: "https://agent.example", type: :directory},
      key: key,
      algorithm: "ed25519",
      created: now,
      expires: now + 60,
      nonce: Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
    },
    signer
  )
```

Trust the key by its thumbprint and select the verified signature from the envelope:

```elixir
{:ok, agent_policy} =
  RequestSeal.WebBotAuth.Policy.new(%{
    algorithms: ["ed25519"],
    agents: fn _ -> :error end,
    cache: nil,
    unresolved:
      {:held_keys,
       fn
         %{keyid: ^thumbprint} -> {:ok, %{algorithm: "ed25519", key: key}}
         _ -> :error
       end},
    freshness: %{clock: fn -> System.system_time(:second) end, max_age: 60, skew: 5},
    content: :not_required,
    replay: :not_required
  })

{:ok, envelope} = RequestSeal.WebBotAuth.verify(agent_request, agent_policy)
verification = envelope.signatures["agent"]
```

`agents: fn _ -> :error end` intentionally trusts no agent URL. `unresolved: {:held_keys, ...}`
explicitly permits only the pinned public key. It does not certify the advertised URL. The result is
an envelope; select a verified label from `envelope.signatures`.

To accept each agent request only once, give the policy a replay map. The commitment receives one
facts map: the nonce as `identifier`, `keyid`, `agent` (with `identifier` for an authenticated
agent URL; held keys have none), `algorithm`, `created`, `expires`, and `profile`. Commit to the
nonce, key ID, and agent identifier, never the label:

```elixir
{:ok, replay_pid} = RequestSeal.Replay.ETS.start_link(max_entries: 10_000)

agent_replay = %{
  identifier: :nonce,
  namespace: "agents",
  commitment: fn facts ->
    key = {facts.identifier, facts.keyid, facts.agent[:identifier]}
    {:ok, :crypto.hash(:sha256, :erlang.term_to_binary(key))}
  end,
  store: RequestSeal.Replay.ETS.store(replay_pid),
  timeout: 5_000
}

{:ok, once_policy} =
  RequestSeal.WebBotAuth.Policy.new(%{
    algorithms: ["ed25519"],
    agents: fn _ -> :error end,
    cache: nil,
    unresolved:
      {:held_keys,
       fn
         %{keyid: ^thumbprint} -> {:ok, %{algorithm: "ed25519", key: key}}
         _ -> :error
       end},
    freshness: %{clock: fn -> System.system_time(:second) end, max_age: 60, skew: 5},
    content: :not_required,
    replay: agent_replay
  })

{:ok, _first} = RequestSeal.WebBotAuth.verify(agent_request, once_policy)
RequestSeal.WebBotAuth.verify(agent_request, once_policy)
# => {:error, %RequestSeal.Error{reason: :replayed, layer: :replay}}
```

Callback replay accepts one selected signature. More than one returns `:unexpected_signature` at
`:policy` before any claim. Library-built replay requires one shared scope and identity.

For a library-built commitment, supply `identifier`, `scope`, `namespace`, `store` and `timeout`. Use `scope: :key` to share the claim across associations of the same verified
key, or `scope: :principal` to use the attributed agent identifier or held-key thumbprint. Use
`identifier: :nonce` for a nonce claim or `{:operation, identifiers}` for a claim over covered
values required by the policy. By default the claim is kept until no signature with that creation time
could still be accepted. Set `retain_until` to fix an exclusive retention end instead.

## 2. Authenticate an agent URL

Configure `:my_app, :agent_jwks_url` with an HTTPS publisher that serves the public key above, `:agent_ca_roots` with `:os` or trusted DER CA certificates, and `:agent_permitted_addresses` with `[]` for public hosts or explicit IP tuples for a trusted private deployment. Configure your source independently of the received request:

```elixir
jwks_url = Application.fetch_env!(:my_app, :agent_jwks_url)
trust_roots = Application.fetch_env!(:my_app, :agent_ca_roots)
permitted_addresses = Application.fetch_env!(:my_app, :agent_permitted_addresses)
{:ok, _apps} = Application.ensure_all_started(:ssl)

{:ok, source} =
  RequestSeal.Discovery.Source.new(%{
    type: :jwks_uri,
    location: jwks_url,
    cacerts: trust_roots,
    permitted_addresses: permitted_addresses,
    timeout: 5_000
  })

{:ok, key_set} = RequestSeal.Discovery.fetch(source)
```

Sign and verify against that configured association:

```elixir
{:ok, discovered_agent_policy} =
  RequestSeal.WebBotAuth.Policy.new(%{
    algorithms: ["ed25519"],
    cache: nil,
    agents: fn
      %{location: location, type: :jwks_uri} when location == key_set.source.location ->
        {:ok, key_set}

      _ ->
        :error
    end,
    freshness: %{clock: fn -> System.system_time(:second) end, max_age: 60, skew: 5},
    content: :not_required,
    replay: :not_required
  })
```

Sign with the same key and verify the association to the configured URL:

```elixir
now = System.system_time(:second)

{:ok, discovered_request} =
  RequestSeal.WebBotAuth.sign(
    message,
    %{
      label: "agent",
      agent: %{location: key_set.source.location, type: :jwks_uri},
      key: key,
      algorithm: "ed25519",
      created: now,
      expires: now + 60,
      nonce: nil
    },
    signer
  )

{:ok, discovered_envelope} =
  RequestSeal.WebBotAuth.verify(
    discovered_request,
    discovered_agent_policy
  )

discovered_envelope.signatures["agent"].principal.kind
# => :agent
```

Instead of a fetched KeySet, your `agents` trust function may return a configured `Discovery.Source`
and use a caller-started `cache`. The received URL never selects an arbitrary network destination.
Directory proofs establish key possession; your chosen source policy establishes the trusted
association. Discovery supports directories, JWKS, and CIMD;
[key discovery](../topics/security/key-discovery.md) covers source configuration and caching.

## Match verified identities to application records

An agent identity belongs to the selected, verified signature label and the key that verified that
signature. Read its principal from `envelope.signatures[label]`; an unrelated label or a raw
`Signature-Agent` field establishes no identity. A raw [RFC
7638](https://www.rfc-editor.org/rfc/rfc7638.html) key thumbprint identifies a key; successful
verification proves possession of that key only, not which agent label it signed under.

In held-key mode the principal therefore contains only the thumbprint, even if the request advertises an
agent URL.

Match a verified agent principal's `identifier` to your configured agent records,
or a held-key principal's `thumbprint` to your registered key records. Handle a
missing record as an application rejection; neither lookup grants authorization:

```elixir
agent_records = %{key_set.source.location => %{id: "configured-agent"}}
key_records = %{thumbprint => %{id: "held-key"}}
selected = Map.fetch!(discovered_envelope.signatures, "agent")

{:ok, agent_record} = Map.fetch(agent_records, selected.principal.identifier)
{:ok, key_record} = Map.fetch(key_records, verification.principal.thumbprint)
{agent_record.id, key_record.id}
# => {"configured-agent", "held-key"}
```

## Draft rules and options

Every selected `web-bot-auth` signature independently needs created/expires, a SHA-256 JWK thumbprint key
ID, authority or target URI coverage, and its matching dictionary `Signature-Agent` member when present.
Legacy string fields reject. Signing adds the matching member and always covers authority and agent
identity; extra `components:` adds coverage. HMAC is forbidden.

Signing lifetimes are positive and at most 86,400 seconds; verification bounds the lifetime (expiration minus creation) by the
policy's optional `max_lifetime` (default 86,400 seconds, at most 604,800).
`RequestSeal.WebBotAuth.verify/3` accepts `timeout:` (default 5,000 ms) as one deadline for trust and
discovery. Published test keys reject by default.

Nested signatures cover the inner Signature-Input and all inner components independently. `evidence`
records inner labels, without implying delegation. Callback replay accepts one selected
signature. A nested envelope therefore needs `replay: :not_required` or a library-built policy under
which every selected signature shares one scope and identity. A claim runs after all signatures pass
and never includes an uncovered label. See [replay
protection](../topics/security/replay-protection.md).

Held-key mode waives field presence only when the field is absent; a present dictionary still needs the
selected member. `untagged: :ignore` records unrelated labels in `ignored`; choose `:reject` to forbid
them.

Set policy `require_issued_for:` to the purpose your held-key resolver must
return in `issued_for:`. Discovered keys have no trusted purpose assignment
and fail this requirement with `:key_issued_for_mismatch`.

## Errors

`RequestSeal.Error` remains bounded. `:agent_unresolved` identifies association failures such as
`:missing_member`, `:untrusted_agent`, `:source_mismatch`, `:unknown_key`, or `:timeout`; it is not a
claim of invalid cryptography. `:invalid_signature_agent` means the field grammar or dictionary members
violate this draft. `:lifetime_exceeded` rejects the timestamp window; `:nested_coverage_incomplete`
rejects incomplete inner coverage; `:test_key_rejected` rejects a known published test key.

A request with no signature fields at all rejects with `:missing_signature_input`;
`:no_web_bot_auth_signature` means signatures are present but none carries `tag="web-bot-auth"`.
`:invalid_keyid` means the key ID is not a SHA-256 JWK thumbprint. `:missing_required_component` means
authority or target URI coverage, or the matching `signature-agent` member, is not covered.
`:unexpected_signature` means `untagged: :reject` found another label, or callback replay found more
than one selected signature. Library-built replay can claim a shared scope and identity across labels.

Protocol-00 appendix examples contain member-label and lifetime contradictions. [Testing and evidence](../../CONTRIBUTING.md#web-bot-auth-evidence) explains which published bytes verify generically and which profile checks reject them. Local examples establish construction and configured verification, not acceptance by a deployed agent provider.

Module docs: `RequestSeal.WebBotAuth`, `RequestSeal.WebBotAuth.Policy`,
`RequestSeal.WebBotAuth.Verification`, `RequestSeal.Discovery`, `RequestSeal.Error`.

## Directory trust over clock intervals

A freshness clock such as `fn -> {lower, upper} end` applies to the request, its resolved key, and any
signed directory proof. Discovery checks starts against `lower` and expiration against `upper`, on fetch
and cached lookup. A later lookup can use narrower bounds to establish a key's validity from the same
snapshot. With the default `test_keys: :reject`, published test keys cannot sign a request or its
relied-on directory proof. Both sets of signers must also pass any configured `RequestSeal.DenySet`.

Previously stored signed snapshots need their proof signer identities for these checks. Source
revocations apply to those proof signers even on an explicitly supplied snapshot. A signed snapshot with
unknown proof signers rejects when source revocations are configured.
