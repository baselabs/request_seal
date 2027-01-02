Code.require_file("../support/discovery_peer_helper.exs", __DIR__)

defmodule RequestSeal.GuideVerifyingJWTsTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody, PublicKey}
  alias RequestSeal.Discovery.Cache
  alias RequestSeal.DiscoveryPeer, as: Peer
  alias RequestSeal.DocsExamples, as: E
  alias RequestSeal.JOSE.JWS
  alias RequestSeal.Replay.ETS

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
      ''',
      binding,
      "documentation/how-to/verifying-jwts.md",
      1
    )

    {:ok, handle} = Custody.Local.generate({:jws, "EdDSA"}, [])

    try do
      {:ok, key} = Custody.public_key(handle)
      {:ok, jwk} = PublicKey.export(key, :jwk)
      {:ok, kid} = PublicKey.thumbprint(key)
      protected = [{"alg", "EdDSA"}, {"kid", kid}]
      {:ok, compact} = JWS.sign(protected, ~s({"iss":"guide","jti":"1","exp":140}), handle)

      verifier_attrs = %{
        profile: :jwt,
        issuer: "guide",
        audience: :absent,
        typ: :absent,
        algorithms: ["EdDSA"],
        time: %{
          clock: fn -> 100 end,
          max_clock_width: 0,
          skew: 0,
          exp: :required,
          nbf: :optional,
          iat: :optional,
          max_age: :not_required,
          max_future_exp: 300
        },
        subject: :not_required,
        jti: :required,
        timeout: 5_000,
        deny: :none,
        key_source: {:single, %{algorithm: "EdDSA", key: key, kid: kid, purpose: :unassigned}}
      }

      shared_store = ETS.store(start_supervised!({ETS, max_entries: 4}))
      binding = [verifier_attrs: verifier_attrs, shared_store: shared_store, compact: compact]

      E.eval(
        ~S'''
        claim = {:claim, "partner-intake", shared_store}

        {:ok, verifier} =
          RequestSeal.JWT.Policy.new(%{verifier_attrs | jti: claim})

        {:ok, %{replay: :claimed}} = RequestSeal.JWT.verify(compact, verifier)
        {:error, %{reason: :replayed}} = RequestSeal.JWT.verify(compact, verifier)
        ''',
        binding,
        "documentation/how-to/verifying-jwts.md",
        2
      )

      peer =
        Peer.start(fn socket, _request ->
          Peer.reply(socket, Peer.directory([jwk]), [
            {"Content-Type", "application/jwk-set+json"},
            {"Cache-Control", "max-age=30"}
          ])
        end)

      on_exit(fn -> Peer.stop(peer) end)
      cache = start_supervised!({Cache, clock: fn -> 100 end})

      jwks_settings = %{
        type: :jwks_uri,
        location: "https://localhost:#{peer.port}/keys",
        cacerts: peer.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
      }

      binding = [
        verifier_attrs: verifier_attrs,
        jwks_settings: jwks_settings,
        cache: cache,
        compact: compact
      ]

      E.eval(
        ~S'''
        {:ok, source} = RequestSeal.Discovery.Source.new(jwks_settings)
        key_source = {:discovery, %{cache: cache, source: source, fetch: true}}
        {:ok, verifier} = RequestSeal.JWT.Policy.new(%{verifier_attrs | key_source: key_source})
        {:ok, verified} = RequestSeal.JWT.verify(compact, verifier)
        :valid = verified.crypto
        ''',
        binding,
        "documentation/how-to/verifying-jwts.md",
        3
      )
    after
      Custody.release(handle)
    end

    E.assert_fences("documentation/how-to/verifying-jwts.md", 3)
  end
end
