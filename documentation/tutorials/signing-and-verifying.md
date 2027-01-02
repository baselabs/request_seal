<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign and verify HTTP messages

Follow this tutorial to sign an HTTP request and verify it under an explicit policy in Elixir. It
generates a local key and requires no framework or network.

Install RequestSeal first. These examples use locally generated keys and
[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) with
[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) body integrity.

## 1. Generate an example key

RFC 9421 [Section 2.2.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.2.3) lowercases the
authority host and omits default ports (HTTP 80 and HTTPS 443). Covering `@authority` without
`@scheme` or `@target-uri` can accept the same signature across `http://example.com`,
`http://example.com:80`, `https://example.com`, and `https://example.com:443` when other covered
values match. Cover `@scheme` (or `@target-uri`) whenever scheme matters; the examples below cover
`@scheme`.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
{:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
signer = handle
```

Reuse the handle in a long-lived owner in your application; see
[key custody](../topics/security/key-custody.md). Trust the public key through configuration, not a
message-supplied key ID.

## 2. Build the request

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

The builder preserves header order, repeats, case, nondefault ports, percent escapes, and query bytes. It
keeps the URL's scheme and authority spelling, including host case and an explicit default port, so
`@target-uri` signs the URL as written; `@authority` and `@scheme` normalize during signature-base
derivation. Req and Finch keep host case but omit the scheme's default port, matching the Host header
Mint sends. `nil` and `""` both retain empty content.

Its optional `digest:` adds Content-Digest over those exact bytes. Transport declarations remain unknown
and trailers unavailable; it does not establish a connection. Invalid values return
`RequestSeal.Message.Error` through the same validation as `Message.new/1`. Bodies use `Body.new/1`'s 1
MiB retention limit. Existing digest headers reject when generating a digest; omit `digest:` to preserve
them.

For a response, retain its exact body and optionally link the request:

```elixir
{:ok, response} =
  RequestSeal.Message.response(200, [{"content-type", "text/plain"}], "accepted",
    request: message,
    digest: ["sha-256"]
  )
```

The linked request supplies components selected with `req`; no request is inferred.

## 3. Choose acceptance rules

```elixir
{:ok, policy} =
  RequestSeal.Policy.new(%{
    algorithms: ["ed25519"],
    components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
    key_resolver: fn
      %{keyid: "demo-key"} -> {:ok, %{algorithm: "ed25519", key: key}}
      _ -> :error
    end,
    freshness: %{
      clock: fn -> System.system_time(:second) end,
      max_age: 60,
      skew: 5,
      require_expires: true
    },
    content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
    replay: :not_required
  })
```

All six choices are required: algorithms, components, key resolver, freshness, content, and replay.
`algorithms:` takes tokens from `RequestSeal.Crypto.algorithms/0` (`"ed25519"`, `"ecdsa-p256-sha256"`,
`"ecdsa-p384-sha384"`, `"rsa-pss-sha512"`, `"rsa-v1_5-sha256"`, `"hmac-sha256"`) or an explicit `{:jws,
name}` selection. `RequestSeal.Policy.new/1` documents every option. `extra_components: :reject` requires
exactly your selected coverage; the default allows additional coverage.

A representation digest needs an explicitly selected complete representation; a content body does not
substitute. For streams, feed `Digest.init/3` and `update/2` through EOF, then pass `digest_state:`.

## 4. Sign and verify

```elixir
signing = %{
  label: "sig",
  algorithm: "ed25519",
  components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
  expires_in: 60,
  keyid: "demo-key",
  digest: ["sha-256"]
}

{:ok, signed} = RequestSeal.sign(message, signing, handle)
```

Core signing requires label, algorithm, components, and a positive integer expires_in. Defaults are
created true, nonce random, alg true (false for JWS algorithm tuples), keyid/tag/digest nil, and
field_schemas an empty map. Pass `clock:` (an arity-zero function returning integer Unix seconds from 0
through 253,402,300,799) to replace the default system clock. Req and Finch accept the same defaulted
signing spec; see [Req and Finch](req-and-finch.md).

The shared pipeline adds or checks Content-Digest and supplies covered Content-Length only over retained
bytes. Existing conflicting digests reject. It refuses `host` and trailer components; cover `@authority`
instead. Responses can cover related-request components.

Spec signing takes an algorithm-bound custody handle. A handle whose algorithm differs from the spec's
`algorithm` returns `:signer_algorithm_mismatch` at `:input`. Both signing APIs use monitored custody
workers; `signing_timeout:` defaults to 5,000 ms and accepts 1 to 300,000 ms. Optional `nonce:` supplies
caller-owned 32-byte entropy instead of generating it; callers must provide fresh entropy for each
signing attempt.

It is ignored when the spec sets `nonce: nil`; omitting `nonce` keeps the default `:random`, which uses
this option. Unknown or duplicate options, callback faults, malformed results, and reused labels reject
with bounded `RequestSeal.Error` values.

```elixir
{:ok, verification} = RequestSeal.verify(signed, policy, label: "sig")
verification.signature.crypto
# => :valid
verification.authorization
# => :not_evaluated
```

The label selects exactly one signature. Policy still requires all six acceptance
choices; construction and signing do not select verification or authorization rules.

## Several signatures on one message

A message can carry several signatures under different labels. `RequestSeal.verify/3` verifies the
label you name. To require a joint verdict from several independent signers, use
[quorum verification](../topics/security/quorum.md). Mapping a verified signer to an application
identity or permission is your application's decision.

## Build messages by hand

Use `Message.new/1` for other target forms, separate trailers, body availability,
retention bounds, provenance, or transport declarations. This path preserves every
caller-supplied value and runs the same validation as the builders. Compute a
content digest explicitly when needed:

```elixir
{:ok, body} = RequestSeal.Body.new(%{state: :retained, bytes: ~s({"event":"created"})})
{:ok, digest} = RequestSeal.Digest.compute(body, ["sha-256"])
{:ok, digest_wire} = RequestSeal.Digest.serialize(digest)

{:ok, digest_field} =
  RequestSeal.FieldOccurrence.new(%{
    name: "content-digest",
    value: digest_wire,
    section: :headers
  })
```

Supply the fields and authoritative origin without inferring them from headers:

```elixir
{:ok, transport} = RequestSeal.TransportFacts.new(%{})

{:ok, message} =
  RequestSeal.Message.new(%{
    kind: :request,
    method: "POST",
    raw_target: "/webhooks",
    target_form: :origin,
    scheme: "https",
    authority: "api.example.com",
    fields: [digest_field],
    trailers: :unavailable,
    body: body,
    transport: transport
  })
```

To control the exact signature metadata, pass `sign/4` an explicit signature input.
It accepts a serialized Inner List or `StructuredFields.Value` and appends the
signature fields without generating parameters. This example intentionally omits
freshness; the earlier freshness policy would reject it:

```elixir
{:ok, low_level_signed} =
  RequestSeal.sign(
    message,
    %{
      label: "manual",
      algorithm: "ed25519",
      signature_input:
        ~s[("@method" "@scheme" "@authority" "@path" "content-digest");alg="ed25519";keyid="demo-key"]
    },
    signer,
    field_schemas: %{}
  )
```

The explicit-input path takes a `RequestSeal.KeyHandle`, with `signing_timeout` from 1 to 300,000
ms (default 5,000). See [key custody](../topics/security/key-custody.md) for algorithm binding,
bounded errors, and supervised ownership. Use the spec path to generate parameters.

## Read the result

`RequestSeal.Verification` reports the selected label, profile, covered identifiers, authoritative
algorithm, signature parameters, digest checks, freshness checks, and
[replay status](../topics/security/replay-protection.md). Generic results have
`principal: :unattributed` and `authorization: :not_evaluated`. A cryptographically valid
shared-secret signature also supplies no identity attribution. Do not log parameters or key IDs;
default inspection hides them.

## Errors and next steps

| Reason | Meaning and action |
| --- | --- |
| `:invalid_policy` | Supply all six valid policy choices. |
| `:unknown_key` | Configure a trusted resolver entry for this key ID. |
| `:missing_required_component` | Require the sender to cover the needed identifier and parameters. |
| `:invalid_signature` | Reject: signed bytes or the selected key differ. |
| `:digest_mismatch` | Reject: body bytes differ from the signed digest. |
| `:expired` | Reject: the expiration is exclusive; check your clocks and validity window. |
| `:too_old` | Reject: created plus `max_age` has passed; check clocks or `max_age`. |
| `:created_in_future` | Reject: the sender's clock is ahead by more than `skew`. |
| `:missing_created`, `:missing_expires` | The sender must include the parameter your freshness policy requires. |
| `:unknown_label` | No `Signature-Input`/`Signature` member has this label. |
| `:digest_not_covered` | The sender must cover the exact digest field your content policy selects. |
| `:algorithm_not_permitted` | The algorithm is outside `algorithms:`; add it only if you trust it. |
| `:unexpected_component` | Coverage exceeds the policy under `extra_components: :reject`. |
| `:label_in_use` | Signing would reuse an existing label; choose another. |
| `:invalid_options` | Fix the signing specification or options. |
| `:signer_failed` | The signature cannot be serialized. |
| `:signing_failed` | The custody operation failed. Read the bounded custody reason in `source`, for example `:key_not_found`. |

See [the public contract](../topics/foundations/architecture.md) for the signature, trust and replay
layers. Use the [Bounded Authority wire contracts](../topics/foundations/bounded-authority-profiles.md)
for those profiles. Other providers can implement their own rules and trusted attribution through
`RequestSeal.Profile` under the [compatibility policy](../topics/foundations/compatibility.md).

Module docs: `RequestSeal`, `RequestSeal.Message`, `RequestSeal.SignatureBase`,
`RequestSeal.Policy`, `RequestSeal.Verification`, `RequestSeal.Digest`, `RequestSeal.Profile`,
`RequestSeal.Error`. `RequestSeal.Error` lists every reason by layer, and the
[errors guide](../topics/security/errors.md) shows how to diagnose them.
[Testing](../../CONTRIBUTING.md#what-each-kind-of-evidence-establishes) distinguishes published
vectors, local round trips, independent verifiers, and deployed-peer acceptance.

## Inspect a signature base

Call `RequestSeal.SignatureBase.components(message, ~s[("@method")])` to inspect the ordered
identifier and value pairs before signing. To inspect saved bytes, pass the result of
`RequestSeal.SignatureBase.build(message, ~s[("@method")])` to `RequestSeal.SignatureBase.parse/1`
after unwrapping `{:ok, base}`. The parser requires byte-exact reconstruction and preserves
internal horizontal tabs in field values. It performs no signature or provenance check.

## Use a trusted clock interval

If the trusted clock bounds the current Unix second, use a freshness clock such as
`fn -> {1_760_000_000, 1_760_000_002} end` in the policy example above. Substitute the clock's live
bounds each time it is called. Creation, expiration, and maximum age all use the upper endpoint
and the policy's skew. `verification.freshness.now` records that endpoint and `checked?` states
whether verification checked a bound. The same interval input works with Web Bot Auth.

## Retain a public-key verification record

To record why the request passed verification, use [decision evidence](../how-to/reviewing-decision-evidence.md).

Run the [verification records notebook](../../livebooks/verification-records.livemd) to capture
and reverify a signature in Livebook.

Use this when you need to check accepted signature bytes after the message
or original key-discovery context is gone. With the public-key policy from
the example above, capture and encode the result.

```elixir
{:ok, captured} = RequestSeal.verify(signed, policy, label: "sig", capture: true)
{:ok, record} = RequestSeal.VerificationRecord.from_verification(captured)
{:ok, saved_bytes} = RequestSeal.VerificationRecord.encode(record)
:ok = RequestSeal.VerificationRecord.reverify(saved_bytes)
```

Version 1 uses [RFC 8785 canonical JSON](https://www.rfc-editor.org/rfc/rfc8785.html).
An ordinary public key stores JWK members directly in `key`. A PSS-only key
stores SPKI DER and its restrictions. The profile includes its revision and
any extension selectors. Use `RequestSeal.VerificationRecord.digest/1` to
compute the record object's checksum for comparison with a trusted value.

A record checks the signature against the retained public key. Live trust,
freshness, replay and body digest checks require the original context. A
record carries no authorization. After retirement or compromise, an old
key may still verify mathematically. Restrict access to the saved bytes
because covered field values may be sensitive.

Capture also supports asymmetric verification handles that export the public key used for the
signature and approve the operation. For Web Bot Auth, the record uses the
established directory origin and fetch time. A supplied `directory: resolution`
must agree with both facts. A Web Bot Auth held-key result rejects an explicit
directory. Generic HTTP capture can use a supplied resolution for the verified key.

When inspecting a signature base, the parser checks derived value syntax, canonical field framing
and Structured Fields encoding, and the 1,024-byte nonce limit. It preserves internal tabs and the
separator for a final empty occurrence. It stops beyond the 256-component ceiling. Explicit signing
also applies the nonce limit before custody signs. To check that the covered values match a
particular message, verify that message with its related request and field schemas.
