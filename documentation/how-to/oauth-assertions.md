<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign and verify OAuth assertions

Use the JWT policy constructors to enroll client authentication assertions, authorization
grants, and Identity Assertion JWT Authorization Grants (ID-JAGs). Choose the policy from
trusted request context. Enroll the issuer's public key on the receiving server and keep
the signing key in the issuer's custody.

## Authenticate an OAuth client

Use the registered OAuth client ID as the subject. When the client signs its own assertion,
use that ID as the issuer too. A third party that issues the client's assertion uses its
own enrolled issuer and the same client subject.

Use the authorization server's issuer identifier as the sole audience. The token
endpoint URL is the submission address. The client credentials and assertion transport
follow [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html#section-2) and
[RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html#section-4).

```elixir
alias RequestSeal.{Custody, JWT}

{:ok, handle} = Custody.Local.generate({:jws, "RS256"}, bits: 2048)

try do
  {:ok, key} = Custody.public_key(handle)
  now = System.system_time(:second)
  issuer = "batch-client"
  audience = "https://as.example"

  rules = %{
    profile: :rfc7523_client_authentication,
    issuer: issuer,
    audience: {:sole, audience},
    typ: {:exact, "client-authentication+jwt"},
    algorithms: ["RS256"],
    subject: {:exact, issuer},
    jti: :not_required,
    client_id: issuer,
    issuance: {:self_issued, issuer},
    time: %{
      clock: fn -> System.system_time(:second) end,
      max_clock_width: 0,
      skew: 0,
      exp: :required,
      nbf: :optional,
      iat: :required,
      max_age: 60,
      max_future_exp: 60
    },
    timeout: 5_000,
    deny: :none
  }

  pin = %{algorithm: "RS256", kid: :absent, purpose: :unassigned}
  key_source = {:single, Map.put(pin, :key, key)}
  {:ok, verifier} = JWT.Policy.new(Map.put(rules, :key_source, key_source))
  signer = Map.put(pin, :handle, handle)
  {:ok, signing} = JWT.SigningPolicy.new(Map.put(rules, :signer, signer))

  claims = %{
    "iss" => issuer,
    "aud" => audience,
    "sub" => issuer,
    "iat" => now,
    "exp" => now + 60
  }

  {:ok, compact} = JWT.sign(claims, signing)
  {:ok, verified} = JWT.verify(compact, verifier)
  :rfc7523_client_authentication = verified.profile
  ^claims = verified.claims
after
  Custody.release(handle)
end
```

## Verify a JWT authorization grant

Choose the exact authorization server issuer identifier or token endpoint URL from the
deployment agreement. A token endpoint can include its registered query. For a client
acting for itself, enroll the client as the issuer and subject. The example enrolls a
third-party issuer and requires a subject for the caller to map to a resource owner.

[RFC 7521, Section 5.2](https://www.rfc-editor.org/rfc/rfc7521.html#section-5.2)
and [RFC 10070, Section 4](https://www.rfc-editor.org/rfc/rfc10070.html#section-4)
define these rules.

```elixir
alias RequestSeal.{Custody, JWT}

{:ok, handle} = Custody.Local.generate({:jws, "RS256"}, bits: 2048)

try do
  {:ok, key} = Custody.public_key(handle)
  now = System.system_time(:second)
  issuer = "https://issuer.example"
  audience = "https://as.example/token?realm=accounts"

  rules = %{
    profile: :rfc7523_authorization_grant,
    issuer: issuer,
    audience: {:sole, audience},
    typ: {:exact, "account-grant+jwt"},
    algorithms: ["RS256"],
    subject: :required,
    jti: :not_required,
    audience_kind: :token_endpoint,
    issuance: :trusted_issuer,
    time: %{
      clock: fn -> System.system_time(:second) end,
      max_clock_width: 0,
      skew: 0,
      exp: :required,
      nbf: :optional,
      iat: :required,
      max_age: 60,
      max_future_exp: 60
    },
    timeout: 5_000,
    deny: :none
  }

  pin = %{algorithm: "RS256", kid: :absent, purpose: :unassigned}
  key_source = {:single, Map.put(pin, :key, key)}
  {:ok, verifier} = JWT.Policy.new(Map.put(rules, :key_source, key_source))
  signer = Map.put(pin, :handle, handle)
  {:ok, signing} = JWT.SigningPolicy.new(Map.put(rules, :signer, signer))

  claims = %{
    "iss" => issuer,
    "aud" => audience,
    "sub" => "account-17",
    "iat" => now,
    "exp" => now + 60
  }

  {:ok, compact} = JWT.sign(claims, signing)
  {:ok, verified} = JWT.verify(compact, verifier)
  :rfc7523_authorization_grant = verified.profile
  ^claims = verified.claims
after
  Custody.release(handle)
end
```

## Verify and issue an ID-JAG

The identity provider signs the ID-JAG. The Resource Authorization Server verifies the
signature, the enrolled issuer and recipient, and the ID of the independently
authenticated presenting client. This profile implements the signed subset of
[draft-ietf-oauth-identity-assertion-authz-grant-06](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html#section-3)
and returns that exact revision in the result.

Resolve the recipient tenant first and choose the client registration inside that
tenant, including when the assertion omits `aud_tenant`. Enroll that registration's
client ID. Enroll the issuer tenant as `absent` for a single-tenant issuer or use an
exact value for a multi-tenant issuer. The recipient tenant can require an exact
value, allow omission with an optional match, or require absence. A present JSON
null never satisfies a tenant rule.

```elixir
alias RequestSeal.{Custody, JWT}

{:ok, handle} = Custody.Local.generate({:jws, "RS256"}, bits: 2048)

try do
  {:ok, key} = Custody.public_key(handle)
  now = System.system_time(:second)
  issuer = "https://idp.example"
  audience = "https://resource-as.example"

  rules = %{
    profile: :oauth_id_jag_06,
    issuer: issuer,
    audience: {:sole, audience},
    typ: {:exact, "oauth-id-jag+jwt"},
    algorithms: ["RS256"],
    subject: :required,
    jti: :required,
    client_id: "worker-at-resource",
    issuer_tenant: {:exact, "idp-tenant"},
    recipient_tenant: {:optional_match, "resource-tenant"},
    time: %{
      clock: fn -> System.system_time(:second) end,
      max_clock_width: 0,
      skew: 0,
      exp: :required,
      nbf: :optional,
      iat: :required,
      max_age: 60,
      max_future_exp: 60
    },
    timeout: 5_000,
    deny: :none
  }

  pin = %{algorithm: "RS256", kid: :absent, purpose: :unassigned}
  key_source = {:single, Map.put(pin, :key, key)}
  {:ok, verifier} = JWT.Policy.new(Map.put(rules, :key_source, key_source))
  signer = Map.put(pin, :handle, handle)
  {:ok, signing} = JWT.SigningPolicy.new(Map.put(rules, :signer, signer))

  claims = %{
    "iss" => issuer,
    "aud" => audience,
    "sub" => "user-22",
    "iat" => now,
    "exp" => now + 60,
    "client_id" => "worker-at-resource",
    "tenant" => "idp-tenant",
    "jti" => "id-jag-example"
  }

  {:ok, compact} = JWT.sign(claims, signing)
  {:ok, verified} = JWT.verify(compact, verifier)
  "draft-ietf-oauth-identity-assertion-authz-grant-06" = verified.profile
  ^claims = verified.claims
after
  Custody.release(handle)
end
```

## Apply the OAuth and authorization rules

Verification accepts a scalar audience or a singleton array and preserves the
received form. Signing requires a scalar audience. For server issuer identifiers,
use an HTTPS URL without a query or fragment. Comparisons preserve the exact
enrolled spelling. Client IDs can be plain strings.

Use different key material for client authentication and authorization grants that
share an absent or custom protected type. Independent policies cannot detect that
you enrolled the same key for both roles. Use the standard client
authentication type for new deployments and select explicit absence for untyped
peers. A typed policy requires the enrolled spelling.

For client authentication, reconcile any OAuth request client ID with the verified
subject. For grants, decide whether to authenticate the client and map the subject.
For ID-JAGs, resolve the subject inside the recipient tenant and check any
`sub_id` mapping, actor, resource, scope, and authorization details. The application
handles OAuth requests, protocol errors, token exchange, and access token issuance.
A grant's successful verification leaves the authorization decision with the caller.

ID-JAG requires `iat`, expiration, an asymmetric signature, a finite maximum age,
and `jti`. Choose required ID presence to allow resubmission, or enroll an atomic
claim to accept an ID once. A token with `cnf` is refused. This JWT path has no DPoP,
mTLS, or other possession check.
