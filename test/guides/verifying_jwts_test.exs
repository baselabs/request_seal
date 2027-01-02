defmodule RequestSeal.GuideVerifyingJWTsTest do
  use ExUnit.Case, async: true

  alias RequestSeal.DocsExamples, as: E

  test "issue and verify a JWT with whole-second claims and pinned issuer trust" do
    binding = []

    E.eval(
      ~S'''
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
      ''',
      binding,
      "documentation/how-to/verifying-jwts.md",
      1
    )

    E.assert_fences("documentation/how-to/verifying-jwts.md", 1)
  end
end
