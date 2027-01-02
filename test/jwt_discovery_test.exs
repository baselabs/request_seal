Code.require_file("support/discovery_peer_helper.exs", __DIR__)

defmodule RequestSeal.JWTDiscoveryTest do
  use ExUnit.Case, async: false

  alias RequestSeal.{Custody, DenySet, JWT, PublicKey}
  alias RequestSeal.Discovery.{Cache, Source}
  alias RequestSeal.DiscoveryPeer, as: Peer
  alias RequestSeal.JOSE.JWS
  alias RequestSeal.Replay.{Claim, ETS}

  @claims %{"iss" => "issuer.example", "exp" => 140, "jti" => "id"}

  defmodule ObservedStore do
    def claim({store, owner}, claim, context) do
      result = ETS.claim(store.ref, claim, context)
      send(owner, {:claim_deadline, context.deadline, result})
      Process.sleep(450)
      result
    end

    def sweep({store, _}, now, context), do: ETS.sweep(store.ref, now, context)
  end

  setup do
    {:ok, handle} = Custody.Local.generate({:jws, "EdDSA"}, [])
    {:ok, key} = Custody.public_key(handle)
    {:ok, jwk} = PublicKey.export(key, :jwk)
    {:ok, kid} = PublicKey.thumbprint(key)
    time = :atomics.new(1, [])
    :atomics.put(time, 1, 100)
    %{handle: handle, jwk: jwk, kid: kid, time: time, clock: fn -> :atomics.get(time, 1) end}
  end

  test "JWT verifies a key fetched from its configured TLS JWKS", fixture do
    {cache, source} = cache(fixture)
    jwt = compact(fixture.handle, fixture.kid)

    assert {:ok, %{checked_at: 100, replay: :not_required}} =
             JWT.verify(jwt, policy(fixture, cache, source))
  end

  test "JWT policy refuses Ed25519 with a configured JWKS before lookup", fixture do
    {cache, source} = cache(fixture)
    p = attrs(fixture, cache, source)
    assert {:ok, _} = JWT.Policy.new(p)
    assert {:error, %{reason: :invalid_policy}} = JWT.Policy.new(%{p | algorithms: ["Ed25519"]})
    refute_received :published_jwks
  end

  test "cache-only JWT cannot fetch a missing snapshot", fixture do
    {cache, source} = cache(fixture)
    jwt = compact(fixture.handle, fixture.kid)
    verifier = policy(fixture, cache, source, fetch: false)
    assert {:error, %{reason: :key_resolver_failed, layer: :key}} = JWT.verify(jwt, verifier)
    refute_received :published_jwks
  end

  test "cache-only JWT refuses an expired snapshot", fixture do
    {cache, source} = cache(fixture)
    jwt = compact(fixture.handle, fixture.kid)
    assert {:ok, _} = Cache.refresh(cache, source)
    assert_received :published_jwks
    verifier = policy(fixture, cache, source, fetch: false)
    assert {:ok, _} = JWT.verify(jwt, verifier)
    :atomics.put(fixture.time, 1, 130)

    assert {:error, %{reason: :key_resolver_failed, layer: :key}} = JWT.verify(jwt, verifier)
    refute_received :published_jwks
  end

  test "discovery requires a protected kid", fixture do
    {cache, source} = cache(fixture)

    assert {:error, %{reason: :unknown_key, layer: :key}} =
             JWT.verify(compact(fixture.handle, nil), policy(fixture, cache, source))

    refute_received :published_jwks
  end

  test "discovery refuses an unknown protected kid", fixture do
    {cache, source} = cache(fixture)
    unknown = Base.url_encode64(<<77::256>>, padding: false)
    assert {:ok, _} = Cache.refresh(cache, source)

    assert {:error, %{reason: :unknown_key, layer: :key}} =
             JWT.verify(compact(fixture.handle, unknown), policy(fixture, cache, source))
  end

  test "discovery does not enroll a symmetric algorithm", fixture do
    {cache, source} = cache(fixture)
    attrs = %{attrs(fixture, cache, source) | algorithms: ["HS256"]}
    assert {:error, %{reason: :invalid_policy}} = JWT.Policy.new(attrs)
    refute_received :published_jwks
  end

  test "a thumbprint revoked by discovery gives key_denied", fixture do
    {cache, source} = cache(fixture, %{revoked: [fixture.kid]})
    jwt = compact(fixture.handle, fixture.kid)

    assert {:error, %{reason: :key_denied, layer: :key}} =
             JWT.verify(jwt, policy(fixture, cache, source))

    refute_received :published_jwks
  end

  test "a revoked directory alias that discovery removed gives unknown_key", fixture do
    fixture = %{fixture | jwk: Map.put(fixture.jwk, "kid", "published")}
    {cache, source} = cache(fixture, %{key_id: :directory})
    jwt = compact(fixture.handle, "published")
    verifier = policy(fixture, cache, source)
    assert {:ok, _} = JWT.verify(jwt, verifier)
    assert :ok = Cache.remove(cache, source, fixture.kid)
    assert {:error, %{reason: :unknown_key, layer: :key}} = JWT.verify(jwt, verifier)
  end

  test "the JWT deny set also applies to discovered keys", fixture do
    {cache, source} = cache(fixture)
    {:ok, deny} = DenySet.new([fixture.kid])
    {:ok, verifier} = JWT.Policy.new(%{attrs(fixture, cache, source) | deny: deny})

    assert {:error, %{reason: :key_denied, layer: :key}} =
             JWT.verify(compact(fixture.handle, fixture.kid), verifier)
  end

  test "JWT refuses a JWKS that restricts keys to individual issuers", fixture do
    fixture = %{fixture | jwk: Map.put(fixture.jwk, "issuer", "other.example")}
    {cache, source} = cache(fixture)
    jwt = compact(fixture.handle, fixture.kid)

    assert {:error, %{reason: :key_resolver_failed}} =
             JWT.verify(jwt, policy(fixture, cache, source))

    assert {:ok, _} = Cache.resolve(cache, source, fixture.kid, fetch: false)

    assert {:error, %{reason: :key_resolver_failed}} =
             JWT.verify(jwt, policy(fixture, cache, source, fetch: false))
  end

  test "a discovered key must remain valid at the final clock sample", fixture do
    fixture = %{fixture | jwk: Map.put(fixture.jwk, "exp", 120)}
    {cache, source} = cache(fixture)
    assert {:ok, _} = Cache.refresh(cache, source)
    store = ETS.store(start_supervised!({ETS, max_entries: 1}))
    reads = :atomics.new(1, [])
    clock = fn -> if :atomics.add_get(reads, 1, 1) < 3, do: 100, else: 120 end
    verifier = attrs(%{fixture | clock: clock}, cache, source, false)
    {:ok, policy} = JWT.Policy.new(%{verifier | jti: {:claim, "jwt", store}})
    jwt = compact(fixture.handle, fixture.kid)

    assert {:error, %{reason: :unknown_key, layer: :key}} = JWT.verify(jwt, policy)
    assert {:ok, _} = JWT.verify(jwt, policy(fixture, cache, source, fetch: false))

    fields = [@claims["iss"], @claims["jti"]]
    {:ok, key} = RequestSeal.Fingerprint.digest("request-seal jwt replay v1", fields)

    assert :already_claimed =
             RequestSeal.Replay.claim(
               store,
               %Claim{namespace: "jwt", key: key, retain_until: 440},
               timeout: 500
             )
  end

  test "TLS lookup, verification and claim consume the original deadline", fixture do
    {cache, source} = cache(fixture, %{}, 200)
    store = ETS.store(start_supervised!({ETS, max_entries: 1}))
    observed = %RequestSeal.Replay.Store{adapter: ObservedStore, ref: {store, self()}}
    config = attrs(fixture, cache, source)
    {:ok, policy} = JWT.Policy.new(%{config | jti: {:claim, "jwt", observed}, timeout: 550})
    jwt = compact(fixture.handle, fixture.kid)
    started = System.monotonic_time(:millisecond)

    assert {:error, %{reason: :store_timeout, retryable: false}} = JWT.verify(jwt, policy)
    assert_received :published_jwks
    assert_received {:claim_deadline, deadline, :claimed}
    assert deadline in (started + 550)..(started + 600)
  end

  defp cache(fixture, overrides \\ %{}, delay \\ 0) do
    owner = self()

    server =
      Peer.start(fn socket, _ ->
        send(owner, :published_jwks)
        if delay > 0, do: Process.sleep(delay)

        Peer.reply(socket, Peer.directory([fixture.jwk]), [
          {"Content-Type", "application/jwk-set+json"},
          {"Cache-Control", "max-age=30"}
        ])
      end)

    on_exit(fn -> Peer.stop(server) end)

    {:ok, source} =
      Source.new(
        Map.merge(
          %{
            type: :jwks_uri,
            location: "https://localhost:#{server.port}/keys",
            cacerts: server.cacerts,
            permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
          },
          overrides
        )
      )

    {start_supervised!({Cache, clock: fixture.clock}), source}
  end

  defp policy(fixture, cache, source, options \\ []) do
    fetch = Keyword.get(options, :fetch, true)
    {:ok, policy} = JWT.Policy.new(attrs(fixture, cache, source, fetch))
    policy
  end

  defp attrs(fixture, cache, source, fetch \\ true) do
    %{
      profile: :jwt,
      issuer: @claims["iss"],
      audience: :absent,
      typ: :absent,
      algorithms: ["EdDSA"],
      time: %{
        clock: fixture.clock,
        max_clock_width: 0,
        skew: 0,
        exp: :required,
        nbf: :optional,
        iat: :optional,
        max_age: :not_required,
        max_future_exp: 300
      },
      subject: :not_required,
      jti: :not_required,
      timeout: 5_000,
      deny: :none,
      key_source: {:discovery, %{cache: cache, source: source, fetch: fetch}}
    }
  end

  defp compact(handle, kid) do
    header = [{"alg", "EdDSA"}]
    header = if kid == nil, do: header, else: header ++ [{"kid", kid}]
    {:ok, token} = JWS.sign(header, IO.iodata_to_binary(:json.encode(@claims)), handle)
    token
  end
end
