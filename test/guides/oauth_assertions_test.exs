defmodule RequestSeal.GuideOAuthAssertionsTest do
  use ExUnit.Case, async: true

  alias RequestSeal.DocsExamples, as: E

  test "issue and verify each OAuth assertion profile" do
    binding = []

    E.eval(
      ~S'''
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
      ''',
      binding,
      "documentation/how-to/oauth-assertions.md",
      1
    )

    E.eval(
      ~S'''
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
      ''',
      binding,
      "documentation/how-to/oauth-assertions.md",
      2
    )

    E.eval(
      ~S'''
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
      ''',
      binding,
      "documentation/how-to/oauth-assertions.md",
      3
    )

    E.assert_fences("documentation/how-to/oauth-assertions.md", 3)
  end
end
