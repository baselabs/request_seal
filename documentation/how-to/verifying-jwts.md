<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verify and issue signed JWTs

Use `RequestSeal.JWT` to check a partner's signed compact JWT or issue one from your own
custody handle. The receiving policy binds one issuer and its enrolled keys to the intended
audience, token type, subject and ID rules, and a trusted clock.

## Enroll the issuer and sign a token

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

  {:ok, verifier} =
    JWT.Policy.new(
      Map.put(rules, :key_source, {:pinned, %{
        "partner-1" => %{algorithm: "EdDSA", key: key, purpose: :unassigned}
      }})
    )

  {:ok, issuer} =
    JWT.SigningPolicy.new(
      Map.put(rules, :signer, %{
        algorithm: "EdDSA", handle: handle, kid: "partner-1", purpose: {:exact, :partner_jwt}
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

## Use the verified result

Read successful claims explicitly from `verified.claims`. The result's inspection view omits
claims. Decide how the subject maps to a local account, validate any extra claims your application
uses, and make authorization and replay decisions in your application. A present `cnf` is refused,
including when its value is JSON null.

JWT uses attached compact JWS and refuses tokens with `jku`, including tokens that carry
that header as documented by [SAP XSUAA](https://sap.github.io/cloud-sdk/docs/js/guides/retrieve-jwt).
Use a separate policy for each issuer spelling you accept, for example the two spellings
documented for [Google ID tokens](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token).
Choose the policy from trusted context.

Raw `RequestSeal.JOSE.JWS.verify/2` authenticates the envelope and leaves claim validation to the
caller. [RFC 8725, Section 3](https://www.rfc-editor.org/rfc/rfc8725.html#section-3)
