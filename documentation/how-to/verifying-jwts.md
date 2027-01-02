<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verify and issue signed JWTs

Use `RequestSeal.JWT` to check a partner's signed compact JWT or issue one from your own
custody handle. The receiving policy binds one issuer and its enrolled keys to the intended
audience, token type, subject and ID rules, and a trusted clock.

For client authentication, authorization grants, or ID-JAG, use the
[OAuth assertion profiles](oauth-assertions.md).

## Enroll the issuer and sign a token

Enroll `Ed25519` or `EdDSA` as the issuer uses it. Signing and single-key or pinned
verification accept either exact name, including for RFC 7523 and ID-JAG. A JWK with
`alg: "Ed25519"` verifies an `Ed25519` token when the policy lists it. A JWK with
no `alg` can serve either name when explicitly enrolled.

This example uses one Ed25519 key to demonstrate both sides. At a receiving service, enroll
the issuer's public key and expected claims through trusted configuration. Choose the policy
from trusted application context before you read the token.

```elixir
alias RequestSeal.{Custody, JWT}

{:ok, handle} = Custody.Local.generate({:jws, "EdDSA"}, issued_for: :partner_jwt)

try do
  {:ok, key} = Custody.public_key(handle)
  now = System.system_time(:second)

  rules = %{
    profile: :jwt,
    issuer: "https://issuer.example.test",
    audience: {:sole, "https://receiver.example.test"},
    typ: {:exact, "partner+jwt"},
    algorithms: ["EdDSA"],
    time: %{
      clock: fn -> System.system_time(:second) end,
      max_clock_width: 0,
      skew: 0,
      exp: :required,
      nbf: :optional,
      iat: :required,
      max_age: 60,
      max_future_exp: 300
    },
    subject: :required,
    jti: :required,
    timeout: 5_000,
    deny: :none
  }

  pins = %{"partner-1" => %{algorithm: "EdDSA", key: key, purpose: :unassigned}}
  verifier_attrs = Map.put(rules, :key_source, {:pinned, pins})
  {:ok, verifier} = JWT.Policy.new(verifier_attrs)

  {:ok, issuer} =
    JWT.SigningPolicy.new(
      Map.put(rules, :signer, %{
        algorithm: "EdDSA",
        handle: handle,
        kid: "partner-1",
        purpose: {:exact, :partner_jwt}
      })
    )

  claims = %{
    "iss" => rules.issuer,
    "aud" => "https://receiver.example.test",
    "sub" => "account-17",
    "jti" => "example-token-1",
    "iat" => now,
    "exp" => now + 60
  }

  {:ok, compact} = JWT.sign(claims, issuer)
  {:ok, verified} = JWT.verify(compact, verifier)
  "account-17" = verified.claims["sub"]
  :not_evaluated = verified.authorization
  :not_required = verified.replay
after
  Custody.release(handle)
end
```

Use a separate policy for each issuer spelling and use. Enroll rotating keys under distinct
IDs in a pinned map. A single-key source binds an exact protected `kid` or its explicit
absence. An unknown ID fails before key use. Use a dedicated purpose or key for each use and
an exact protected type for new deployments. Legacy deployments choose `:absent` explicitly.
Issuer, audience, and subject comparisons use decoded UTF-8 bytes without URI normalization.

## Set the time and claim rules

Use whole Unix seconds for `exp`, `nbf`, and `iat`. The clock returns either one second or an
inclusive interval `{lower, upper}`. Set its maximum width and skew explicitly, in seconds
from 0 to 300. Expiration is exclusive at `upper >= exp + skew`; `nbf` is checked against the
lower endpoint plus skew. An `iat` later than the upper endpoint plus skew fails. Maximum age
is inclusive at the upper endpoint. A token may omit expiration only under a policy with
required issuance time and a finite maximum age. Fractional and exponent NumericDate forms
are refused. [RFC 7519, Sections 2 and 4.1](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1)

Use `{:sole, value}` to require exactly one recipient and `{:member, value}` to permit multiple
recipients. The result preserves a scalar audience or an array. Select `:absent` only for an
issuer and use where the sender cannot issue these tokens for another recipient. Select
`:required` or `:not_required` for the ID. A present ID is always checked as a bounded string.
Issuance validates supplied claims, then checks their validity again after signing.

## Accept a token once

Use `{:claim, namespace, store}` for `:jti` with `time.exp: :required`. Give each replica the
same namespace and a store that provides atomic claims across replicas. The example uses the
same verifier attributes and signed token as above. Supply `shared_store` from your service's
supervision and store configuration.

```elixir
claim = {:claim, "partner-intake", shared_store}

{:ok, verifier} =
  RequestSeal.JWT.Policy.new(%{verifier_attrs | jti: claim})

{:ok, %{replay: :claimed}} = RequestSeal.JWT.verify(compact, verifier)
{:error, %{reason: :replayed}} = RequestSeal.JWT.verify(compact, verifier)
```

The claim binds the verified issuer and `jti` within the namespace. Rotating the signing key
does not reopen the ID. Each claim lasts until `exp + 300` seconds, exclusive, even when the
verifier uses a shorter acceptance window. [RFC 7519, Section 4.1.7](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.7)

A refusal before the store call leaves the ID available. After the store call, the row survives
a later refusal such as expiry or timeout. A new attempt needs a newly issued token with a new
`jti`. A store timeout is nonretryable because the store may already have committed the claim.
See [Replay protection](../topics/security/replay-protection.md) for store and sweep setup.

## Use keys from a configured JWKS

Create the [discovery cache](../topics/security/key-discovery.md) under your supervision tree.
Pass its `cache` reference and a trusted `jwks_uri` configuration as `jwks_settings`. Select
one asymmetric algorithm that discovery supports and require the publisher to send its key ID in the
protected header. A configured JWKS policy with `Ed25519` returns `:invalid_policy`. Enroll a single
key or pins for a partner using that name.
Use `key_id: :directory` in the source when the publisher supplies its own key IDs.

```elixir
{:ok, source} = RequestSeal.Discovery.Source.new(jwks_settings)
key_source = {:discovery, %{cache: cache, source: source, fetch: true}}
{:ok, verifier} = RequestSeal.JWT.Policy.new(%{verifier_attrs | key_source: key_source})
{:ok, verified} = RequestSeal.JWT.verify(compact, verifier)
:valid = verified.crypto
```

Set `fetch: false` to use fresh cached keys only. A missing or expired snapshot then refuses
verification. The JWT clock and deadline apply to lookup, and the resolved key must still be
valid when verification finishes.

Enroll a JWKS for one issuer. JWT refuses key sets that attach an `issuer` member to individual
keys. Use the issuer's own JWKS URI or pin its keys. Obtain the URI from trusted configuration or
independently validated metadata. [RFC 8414, Section 2](https://www.rfc-editor.org/rfc/rfc8414.html#section-2)

## Use the verified result

Read successful claims explicitly from `verified.claims`. The result's inspection view omits
claims. Decide how the subject maps to a local account, validate any extra claims your application
uses, and make authorization decisions in your application. A present `cnf` is refused,
including when its value is JSON null.

JWT uses attached compact JWS. It refuses every token that carries `jku`, so an issuer that always
sends that header is not supported. Use a separate policy for each issuer spelling you accept, and
choose the policy from trusted context.

Raw `RequestSeal.JOSE.JWS.verify/2` authenticates the envelope and leaves claim validation to the
caller. [RFC 8725, Section 3](https://www.rfc-editor.org/rfc/rfc8725.html#section-3)
