Code.require_file("support/discovery_peer_helper.exs", __DIR__)

defmodule RequestSeal.DiscoveryCacheTest do
  use ExUnit.Case, async: false
  alias RequestSeal.{Discovery, PublicKey}
  alias RequestSeal.Discovery.{Source, Cache}
  alias RequestSeal.DiscoveryPeer, as: Peer

  defp setup_cache(attrs \\ %{}, opts \\ []) do
    publisher =
      start_supervised!(
        Supervisor.child_spec(
          {Agent, fn -> %{keys: [Peer.public_jwk()], cache: "max-age=1", status: 200} end},
          id: make_ref()
        )
      )

    p =
      Peer.start(fn socket, request ->
        doc = Agent.get(publisher, & &1)
        type = Map.get(attrs, :type, :directory)
        host = Regex.run(~r/\r\nHost: ([^\r]+)\r\n/, request) |> Enum.at(1)

        body =
          if type == :cimd,
            do:
              :json.encode(%{
                "client_id" => "https://" <> host <> "/client",
                "jwks" => %{"keys" => doc.keys}
              })
              |> IO.iodata_to_binary(),
            else: Peer.directory(doc.keys)

        media =
          if type == :directory,
            do: "application/http-message-signatures-directory+json",
            else: "application/json"

        Peer.reply(
          socket,
          body,
          [
            {"Content-Type", media},
            {"Cache-Control", doc.cache},
            {"Expires", Map.get(doc, :expires)}
          ]
          |> Enum.reject(fn {_, value} -> value == nil end),
          doc.status
        )
      end)

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(
        Map.merge(
          %{
            type: :directory,
            location:
              "https://localhost:#{p.port}" <>
                if(Map.get(attrs, :type) == :cimd, do: "/client", else: ""),
            cacerts: p.cacerts,
            permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
            require_signed_directory: false
          },
          attrs
        )
      )

    {:ok, cache} = Cache.start_link(opts)
    {:ok, public} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, kid} = PublicKey.thumbprint(public)
    {p, publisher, source, cache, kid}
  end

  test "cache-only lookups stay independent of a live TLS refresh" do
    owner = self()
    {:ok, clock} = Agent.start_link(fn -> System.system_time(:second) end)

    peer =
      Peer.start(fn socket, _request ->
        send(owner, {:refresh_entered, self()})

        receive do
          :release ->
            Peer.reply(socket, Peer.directory(), [
              {"Content-Type", "application/json"},
              {"Cache-Control", "max-age=60"}
            ])
        after
          5_000 -> :ok
        end
      end)

    on_exit(fn -> Peer.stop(peer) end)

    {:ok, source} =
      Source.new(%{
        type: :jwks_uri,
        location: "https://localhost:#{peer.port}/keys",
        cacerts: peer.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
      })

    cache = start_supervised!({Cache, clock: fn -> Agent.get(clock, & &1) end})
    {:ok, public} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, kid} = PublicKey.thumbprint(public)
    resolver = Discovery.resolver({cache, source}, algorithms: ["ed25519"], fetch: false)
    miss = {:error, %Discovery.Error{reason: :not_cached, retryable: false}}

    assert Cache.resolve(cache, source, kid, fetch: false) == miss
    assert resolver.(%{keyid: kid}) == :error

    assert Discovery.resolver({cache, source}, algorithms: ["ed25519"], at: 0).(%{keyid: kid}) ==
             :error

    refute_receive {:accepted, _}

    refresh = Task.async(fn -> Cache.refresh(cache, source) end)
    assert_receive {:accepted, _}, 2_000
    assert_receive {:refresh_entered, peer_worker}, 2_000
    lookup = Task.async(fn -> Cache.resolve(cache, source, kid, fetch: false) end)
    assert Task.await(lookup, 1_000) == miss
    refute_receive {:accepted, _}
    send(peer_worker, :release)
    assert {:ok, set} = Task.await(refresh)

    assert Discovery.resolver(set, algorithms: ["ed25519"], at: 0).(%{keyid: kid}) == :error

    assert {:ok, %Discovery.Resolution{key: ^public} = resolution} =
             Cache.resolve(cache, source, kid, fetch: false)

    assert {:ok, ^resolution} = Cache.resolve(cache, source, kid)
    assert {:ok, %{algorithm: "ed25519", key: ^public}} = resolver.(%{keyid: kid})
    refute_receive {:accepted, _}
    assert {:error, %{reason: :invalid_options}} = Cache.resolve(cache, source, kid, fetch: nil)

    # A refresh blocked at the TLS peer leaves the existing snapshot usable.
    refresh = Task.async(fn -> Cache.refresh(cache, source) end)
    assert_receive {:accepted, _}, 2_000
    assert_receive {:refresh_entered, peer_worker}, 2_000
    assert {:ok, ^resolution} = Cache.resolve(cache, source, kid, fetch: false, timeout: 1_000)
    refute_receive {:accepted, _}
    send(peer_worker, :release)
    assert {:ok, _} = Task.await(refresh)

    Agent.update(clock, &(&1 + 61))
    assert Cache.resolve(cache, source, kid, fetch: false) == miss
    refute_receive {:accepted, _}

    fetch = Task.async(fn -> Cache.resolve(cache, source, kid) end)
    assert_receive {:accepted, _}, 2_000
    assert_receive {:refresh_entered, peer_worker}, 2_000
    send(peer_worker, :release)
    assert {:ok, %{key: ^public}} = Task.await(fetch)
    assert :ok = Cache.invalidate(cache, source)
    assert Cache.resolve(cache, source, kid, fetch: false) == miss
    assert :ok = Cache.remove(cache, source, kid)
    assert {:error, %{reason: :revoked_key}} = Cache.resolve(cache, source, kid, fetch: false)
    refute_receive {:accepted, _}
  end

  test "an explicit wall clock bounds key validity despite a frozen cache clock" do
    now = System.system_time(:second)
    past = now - 3600
    {_, publisher, source, cache, kid} = setup_cache(%{}, clock: fn -> past end)

    Agent.update(
      publisher,
      &%{&1 | cache: "max-age=7200", keys: [Map.put(Peer.public_jwk(), "exp", now - 1)]}
    )

    assert {:ok, _} = Cache.refresh(cache, source)
    assert accepts() == 1
    # The cache's own clock intentionally still considers this key fresh.
    assert {:ok, resolution} = Cache.resolve(cache, source, kid, algorithms: ["ed25519"])
    assert resolution.expires_at == now - 1
    assert accepts() == 0

    assert {:error, %{reason: :not_cached}} =
             Cache.resolve(cache, source, kid, fetch: false, clock: fn -> now end)

    assert accepts() == 0

    assert {:error, %{reason: :unknown_key}} =
             Cache.resolve(cache, source, kid,
               algorithms: ["ed25519"],
               clock: fn -> System.system_time(:second) end
             )

    assert accepts() == 1
  end

  test "cache fetches enforce same-origin redirects and explicit any-HTTPS permission" do
    target =
      Peer.start(fn socket, _ ->
        Peer.reply(socket, Peer.directory(), [
          {"Content-Type", "application/json"},
          {"Cache-Control", "max-age=60"}
        ])
      end)

    on_exit(fn -> Peer.stop(target) end)

    publisher =
      Peer.start(fn socket, request ->
        cond do
          String.starts_with?(request, "GET /same ") ->
            Peer.reply(socket, "", [{"Location", "/keys"}], 302)

          String.starts_with?(request, "GET /cross ") ->
            Peer.reply(socket, "", [{"Location", "https://localhost:#{target.port}/keys"}], 302)

          true ->
            Peer.reply(socket, Peer.directory(), [
              {"Content-Type", "application/json"},
              {"Cache-Control", "max-age=60"}
            ])
        end
      end)

    on_exit(fn -> Peer.stop(publisher) end)

    {:ok, source} =
      Source.new(%{
        type: :jwks_uri,
        location: "https://localhost:#{publisher.port}/same",
        cacerts: publisher.cacerts ++ target.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
        max_redirects: 1
      })

    cache = start_supervised!({Cache, []})
    {:ok, key} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, kid} = PublicKey.thumbprint(key)
    assert {:ok, same} = Cache.resolve(cache, source, kid, algorithms: ["ed25519"])
    assert same.location == "https://localhost:#{publisher.port}/keys"
    assert same.origin == "https://localhost:#{publisher.port}"
    assert accepts() == 2
    cross = %{source | location: "https://localhost:#{publisher.port}/cross"}

    assert {:error, %{reason: :redirect_denied}} =
             Cache.resolve(cache, cross, kid, algorithms: ["ed25519"])

    assert accepts() == 1
    allowed = %{cross | redirect_scope: :any_https}
    assert {:ok, other} = Cache.resolve(cache, allowed, kid, algorithms: ["ed25519"])
    assert other.location == "https://localhost:#{target.port}/keys"
    assert other.origin == "https://localhost:#{target.port}"
    assert accepts() == 2
  end

  defp accepts do
    receive do
      {:accepted, _} -> 1 + accepts()
    after
      0 -> 0
    end
  end

  test "default freshness reuses the configured directory until 300 seconds elapse" do
    now = System.system_time(:second)
    clock = start_supervised!(Supervisor.child_spec({Agent, fn -> now end}, id: make_ref()))
    {_, publisher, source, cache, kid} = setup_cache(%{}, clock: fn -> Agent.get(clock, & &1) end)
    Agent.update(publisher, &%{&1 | cache: nil})
    resolver = Discovery.resolver({cache, source}, algorithms: ["ed25519"])
    assert {:ok, _} = resolver.(%{keyid: kid})
    assert accepts() == 1
    {:positive, set} = :sys.get_state(cache).entries[source]
    assert set.expires_at == now + 300
    Agent.update(clock, fn _ -> now + 299 end)
    assert {:ok, _} = resolver.(%{keyid: kid})
    assert accepts() == 0
    Agent.update(clock, fn _ -> now + 300 end)
    assert {:ok, _} = resolver.(%{keyid: kid})
    assert accepts() == 1
  end

  test "wide HTTP fetch and revalidation clocks cannot extend a relative deadline" do
    for mode <- [:complete, :conditional, :inherited] do
      owner = self()
      responses = :atomics.new(1, [])

      headers = [
        {"Content-Type", "application/http-message-signatures-directory+json"},
        {"Cache-Control", "max-age=10"},
        {"ETag", ~s("v1")}
      ]

      p =
        Peer.start(fn socket, request ->
          send(owner, {:conditional, String.contains?(request, ~s(If-None-Match: "v1"))})

          case {:atomics.add_get(responses, 1, 1), mode} do
            {1, _} -> Peer.reply(socket, Peer.directory(), headers)
            {2, :conditional} -> Peer.reply(socket, "", headers, 304)
            {2, :inherited} -> Peer.reply(socket, "", [{"ETag", ~s("v1")}], 304)
            _ -> Peer.reply(socket, "", [], 503)
          end
        end)

      on_exit(fn -> Peer.stop(p) end)

      {:ok, source} =
        Source.new(%{
          type: :directory,
          location: "https://localhost:#{p.port}",
          cacerts: p.cacerts,
          permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
          require_signed_directory: false
        })

      time = start_supervised!(Supervisor.child_spec({Agent, fn -> 90 end}, id: make_ref()))
      {:ok, cache} = Cache.start_link(clock: fn -> Agent.get(time, & &1) end)
      {:ok, key} = PublicKey.import(Peer.public_jwk(), :jwk)
      {:ok, kid} = PublicKey.thumbprint(key)

      if mode != :complete do
        assert {:ok, %{expires_at: 100}} = Cache.refresh(cache, source)
        assert_receive {:conditional, false}
      end

      Agent.update(time, fn _ -> {100, 110} end)
      assert {:ok, %{fetched_at: 110, expires_at: 110}} = Cache.refresh(cache, source)
      assert_receive {:conditional, conditional?}
      assert conditional? == (mode != :complete)

      Agent.update(time, fn _ -> 115 end)
      assert {:error, %{reason: :unexpected_status}} = Cache.resolve(cache, source, kid, [])
      assert_receive {:conditional, false}
    end
  end

  test "Expires keeps the directory cached only until its explicit expiry" do
    now = System.system_time(:second)
    clock = start_supervised!(Supervisor.child_spec({Agent, fn -> now end}, id: make_ref()))
    {_, publisher, source, cache, kid} = setup_cache(%{}, clock: fn -> Agent.get(clock, & &1) end)
    expires = Calendar.strftime(DateTime.from_unix!(now + 60), "%a, %d %b %Y %H:%M:%S GMT")
    Agent.update(publisher, &Map.merge(&1, %{cache: nil, expires: expires}))
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    {:positive, set} = :sys.get_state(cache).entries[source]
    assert set.expires_at == now + 60
    Agent.update(clock, fn _ -> now + 59 end)
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 0
    Agent.update(clock, fn _ -> now + 60 end)
    Agent.update(publisher, &%{&1 | status: 503})

    assert {:error, %{reason: :unexpected_status, retryable: true}} =
             Cache.resolve(cache, source, kid, [])

    assert accepts() == 1
    assert {:error, %{reason: :source_unavailable}} = Cache.resolve(cache, source, kid, [])
    assert {:error, %{reason: :not_cached}} = Cache.resolve(cache, source, kid, fetch: false)
    assert accepts() == 0
  end

  test "matching 304 preserves absolute Expires and an unidentified 304 refetches" do
    owner = self()
    type = {"Content-Type", "application/http-message-signatures-directory+json"}
    tag = {"ETag", ~s("v1")}

    date = fn seconds ->
      Calendar.strftime(DateTime.from_unix!(seconds), "%a, %d %b %Y %H:%M:%S GMT")
    end

    for mode <- [:matching, :missing] do
      requests = :atomics.new(1, [])

      p =
        Peer.start(fn socket, request ->
          send(owner, {:refresh_request, String.contains?(request, "If-None-Match:")})

          case {:atomics.add_get(requests, 1, 1), mode} do
            {1, _} ->
              fields = [type, tag, {"Date", date.(100)}, {"Expires", date.(110)}]
              Peer.reply(socket, Peer.directory(), fields)

            {2, :matching} ->
              Peer.reply(socket, "", [tag, {"Date", date.(110)}], 304)

            {2, :missing} ->
              Peer.reply(socket, "", [{"Cache-Control", "max-age=90"}], 304)

            {3, :missing} ->
              fields = [type, {"Cache-Control", "max-age=30"}]
              Peer.reply(socket, Peer.directory() <> "\n", fields)
          end
        end)

      on_exit(fn -> Peer.stop(p) end)

      {:ok, source} =
        Source.new(%{
          type: :directory,
          location: "https://localhost:#{p.port}",
          cacerts: p.cacerts,
          permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
          require_signed_directory: false
        })

      time = start_supervised!(Supervisor.child_spec({Agent, fn -> 100 end}, id: make_ref()))
      {:ok, cache} = Cache.start_link(clock: fn -> Agent.get(time, & &1) end)
      assert {:ok, %{expires_at: 110} = first} = Cache.refresh(cache, source)
      assert_receive {:refresh_request, false}
      Agent.update(time, fn _ -> 110 end)
      assert {:ok, next} = Cache.refresh(cache, source)
      assert_receive {:refresh_request, true}

      if mode == :matching do
        assert next.revision == first.revision
        assert next.fetched_at == 110 and next.expires_at == 110
        refute Map.has_key?(:sys.get_state(cache).entries, source)
        refute_received {:refresh_request, _}
      else
        assert_receive {:refresh_request, false}
        assert next.revision != first.revision
        assert next.expires_at == 140
      end
    end
  end

  test "a wide failure interval starts negative freshness at its lower endpoint" do
    {_, publisher, source, cache, kid} = setup_cache(%{negative_ttl: 300})
    Agent.update(publisher, &%{&1 | status: 503})

    assert {:error, %{reason: :unexpected_status}} =
             Cache.resolve(cache, source, kid, clock: fn -> {100, 200} end)

    assert accepts() == 1
    Agent.update(publisher, &%{&1 | status: 200})

    assert {:error, %{reason: :source_unavailable}} =
             Cache.resolve(cache, source, kid, clock: fn -> 399 end)

    assert accepts() == 0
    assert {:ok, _} = Cache.resolve(cache, source, kid, clock: fn -> 400 end)
    assert accepts() == 1
  end

  test "a redirected validator never reaches the configured URI even with equal tags" do
    owner = self()
    {:ok, redirected} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, redirected_id} = PublicKey.thumbprint(redirected)
    {:ok, direct} = PublicKey.import(File.read!("test/fixtures/crypto/ed25519_public.pem"), :pem)
    {:ok, direct_jwk} = PublicKey.export(direct, :jwk)
    {:ok, direct_id} = PublicKey.thumbprint(direct)
    changed = :atomics.new(1, [])
    tag = {"ETag", ~s("same")}
    fields = [{"Content-Type", "application/jwk-set+json"}, {"Cache-Control", "max-age=60"}, tag]

    p =
      Peer.start(fn socket, request ->
        conditional? = String.contains?(request, "If-None-Match:")

        case {String.starts_with?(request, "GET /configured "), :atomics.get(changed, 1)} do
          {true, 0} ->
            Peer.reply(socket, "", [{"Location", "/redirected"}], 302)

          {false, 0} ->
            Peer.reply(socket, Peer.directory(), fields)

          {true, 1} ->
            send(owner, {:configured_request, conditional?})

            if conditional?,
              do: Peer.reply(socket, "", [tag], 304),
              else: Peer.reply(socket, Peer.directory([direct_jwk]), fields)
        end
      end)

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(%{
        type: :jwks_uri,
        location: "https://localhost:#{p.port}/configured",
        max_redirects: 1,
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
      })

    {:ok, cache} = Cache.start_link(clock: fn -> 100 end)

    assert {:ok, %{keys: %{^redirected_id => _}, validator_uri: uri}} =
             Cache.refresh(cache, source)

    assert String.ends_with?(uri, "/redirected")
    :atomics.put(changed, 1, 1)

    assert {:ok, %{keys: %{^direct_id => _}, validator_uri: configured}} =
             Cache.refresh(cache, source)

    assert configured == source.location
    assert_receive {:configured_request, false}
  end

  test "an empty ETag permits recovery and a quoted empty tag revalidates" do
    owner = self()
    count = :atomics.new(1, [])
    tag = {"ETag", ~s("")}

    fields = [
      {"Content-Type", "application/jwk-set+json"},
      {"Cache-Control", "max-age=60"}
    ]

    p =
      Peer.start(fn socket, request ->
        send(owner, {:etag_request, String.contains?(request, ~s(If-None-Match: ""))})

        case :atomics.add_get(count, 1, 1) do
          1 -> Peer.reply(socket, Peer.directory(), fields ++ [{"ETag", ""}])
          2 -> Peer.reply(socket, Peer.directory(), fields ++ [tag])
          3 -> Peer.reply(socket, "", [tag], 304)
        end
      end)

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(%{
        type: :jwks_uri,
        location: "https://localhost:#{p.port}/keys",
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
      })

    {:ok, cache} = Cache.start_link(clock: fn -> 100 end)
    assert {:ok, %{etag: nil}} = Cache.refresh(cache, source)
    assert_receive {:etag_request, false}
    assert {:ok, %{etag: ~s(""), revision: revision}} = Cache.refresh(cache, source)
    assert_receive {:etag_request, false}
    assert {:ok, %{etag: ~s(""), revision: ^revision}} = Cache.refresh(cache, source)
    assert_receive {:etag_request, true}
  end

  test "quoted Cache-Control commas and escapes cannot extend absolute expiry on 200 or 304" do
    tag = {"ETag", ~s("v1")}

    date = fn seconds ->
      Calendar.strftime(DateTime.from_unix!(seconds), "%a, %d %b %Y %H:%M:%S GMT")
    end

    control = {"Cache-Control", ~S(extension="x\",max-age=600", public)}
    owner = self()

    p =
      Peer.start(fn socket, request ->
        if String.contains?(request, "If-None-Match:") do
          send(owner, :quoted_304)
          Peer.reply(socket, "", [tag, control, {"Date", date.(105)}], 304)
        else
          Peer.reply(socket, Peer.directory(), [
            tag,
            control,
            {"Date", date.(100)},
            {"Expires", date.(110)},
            {"Content-Type", "application/http-message-signatures-directory+json"}
          ])
        end
      end)

    on_exit(fn -> Peer.stop(p) end)
    source = test_source(p)
    time = :atomics.new(1, [])
    :atomics.put(time, 1, 100)
    {:ok, cache} = Cache.start_link(clock: fn -> :atomics.get(time, 1) end)
    assert {:ok, %{expires_at: 110}} = Cache.refresh(cache, source)
    :atomics.put(time, 1, 105)
    assert {:ok, %{expires_at: 110}} = Cache.refresh(cache, source)
    assert_receive :quoted_304
  end

  test "cached proofs reselect both sides of overlapping signer windows after 304" do
    {:ok, signer} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, signer_id} = PublicKey.thumbprint(signer)
    {:ok, leaf} = PublicKey.import(File.read!("test/fixtures/crypto/rsa_public.pem"), :pem)
    {:ok, leaf_jwk} = PublicKey.export(leaf, :jwk)
    {:ok, leaf_id} = PublicKey.thumbprint(leaf)
    owner = self()

    for reversed? <- [false, true] do
      stable = Map.merge(Peer.public_jwk(), %{"nbf" => 95, "exp" => 130})
      overlap = Map.merge(Peer.public_jwk(), %{"nbf" => 105, "exp" => 110})
      signers = if reversed?, do: [overlap, stable], else: [stable, overlap]
      body = Peer.directory([leaf_jwk | signers])
      tag = {"ETag", ~s("signed")}

      p =
        Peer.start(fn socket, request ->
          if String.contains?(request, "If-None-Match:") do
            send(owner, :proof_304)
            Peer.reply(socket, "", [tag], 304)
          else
            send(owner, :proof_200)
            signed = Peer.signed_message(request, body, nil, created: 95, expires: 125)
            fields = Enum.map(signed.fields, &{&1.name, &1.value})
            Peer.reply(socket, body, [tag | fields])
          end
        end)

      on_exit(fn -> Peer.stop(p) end)
      source = %{test_source(p) | require_signed_directory: true}
      time = :atomics.new(1, [])
      :atomics.put(time, 1, 100)
      {:ok, cache} = Cache.start_link(clock: fn -> :atomics.get(time, 1) end)
      assert {:ok, _} = Cache.refresh(cache, source)
      assert_receive :proof_200
      :atomics.put(time, 1, 101)
      assert {:ok, _} = Cache.refresh(cache, source)
      assert_receive :proof_304

      for {instant, valid?} <- [{104, true}, {105, false}, {109, false}, {110, true}],
          {kid, algorithm} <- [{signer_id, "ed25519"}, {leaf_id, "rsa-pss-sha512"}] do
        opts = [algorithms: [algorithm], clock: fn -> instant end]
        result = Cache.resolve(cache, source, kid, opts)

        if valid?,
          do: assert(match?({:ok, _}, result)),
          else: assert(match?({:error, %{reason: :unknown_key}}, result))
      end

      refute_received :proof_200
      refute_received :proof_304

      :atomics.put(time, 1, 106)
      assert {:ok, revalidated} = Cache.refresh(cache, source)
      assert_receive :proof_304
      assert :error = Discovery.KeySet.lookup_at(revalidated, leaf_id, ["rsa-pss-sha512"], 106)

      for instant <- [104, 110] do
        assert {:ok, _} =
                 Discovery.KeySet.lookup_at(revalidated, leaf_id, ["rsa-pss-sha512"], instant)
      end

      assert {:error, %{reason: :invalid_key_set}} =
               Discovery.fetch(source, clock: fn -> 106 end)

      assert_receive :proof_200

      :atomics.put(time, 1, 110)
      assert {:ok, later} = Cache.refresh(cache, source)
      assert_receive :proof_200

      assert :error =
               Discovery.KeySet.lookup_at(later, leaf_id, ["rsa-pss-sha512"], 109)
    end
  end

  test "stalled caller clocks never delay another source in the same cache" do
    {_, publisher, slow, cache, kid} = setup_cache()
    Agent.update(publisher, &%{&1 | cache: "max-age=60"})
    fast = %{slow | negative_ttl: 19}
    assert {:ok, _} = Cache.resolve(cache, fast, kid, [])
    owner = self()

    for sample <- [1, 4, 5] do
      assert :ok = Cache.invalidate(cache, slow)
      count = :atomics.new(1, [])

      clock = fn ->
        if :atomics.add_get(count, 1, 1) == sample do
          send(owner, {:clock_blocked, sample})
          Process.sleep(:infinity)
        end

        System.system_time(:second)
      end

      opts = [timeout: 2_000, clock: clock]
      waiting = Task.async(fn -> Cache.resolve(cache, slow, kid, opts) end)
      assert_receive {:clock_blocked, ^sample}, 1_500
      assert {:ok, _} = Cache.resolve(cache, fast, kid, timeout: 500)
      assert {:error, %{reason: :deadline_exceeded}} = Task.await(waiting)
    end
  end

  defp test_source(peer) do
    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: "https://localhost:#{peer.port}",
        cacerts: peer.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
        require_signed_directory: false
      })

    source
  end

  test "freshness refetches, rotation removes old keys and tombstones survive refresh/invalidation" do
    clock =
      start_supervised!(
        Supervisor.child_spec({Agent, fn -> System.system_time(:second) end}, id: make_ref())
      )

    {_, publisher, source, cache, kid} = setup_cache(%{}, clock: fn -> Agent.get(clock, & &1) end)
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 0
    Agent.update(clock, &(&1 + 1))
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    {:ok, rsa} = PublicKey.import(File.read!("test/fixtures/crypto/rsa_public.pem"), :pem)
    {:ok, jwk} = PublicKey.export(rsa, :jwk)
    {:ok, rotated} = PublicKey.thumbprint(rsa)
    Agent.update(publisher, &%{&1 | keys: [Peer.public_jwk(), jwk]})
    assert {:ok, _} = Cache.refresh(cache, source)
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert {:ok, _} = Cache.resolve(cache, source, rotated, [])
    Agent.update(publisher, &%{&1 | keys: [jwk]})
    assert {:ok, _} = Cache.refresh(cache, source)
    assert {:error, %{reason: :unknown_key}} = Cache.resolve(cache, source, kid, [])
    assert {:ok, _} = Cache.resolve(cache, source, rotated, [])
    assert :ok = Cache.remove(cache, source, rotated)
    assert {:error, %{reason: :revoked_key}} = Cache.resolve(cache, source, rotated, [])
    assert {:ok, removed_set} = Cache.refresh(cache, source)
    refute Map.has_key?(removed_set.keys, rotated)
    assert :ok = Cache.invalidate(cache, source)
    assert {:error, %{reason: :revoked_key}} = Cache.resolve(cache, source, rotated, [])
    resolver = Discovery.resolver({cache, source}, algorithms: ["rsa-pss-sha512"])
    assert :error = resolver.(%{keyid: rotated})
  end

  test "configured revocation denies published keys without accepting a connection" do
    {_, _, source, cache, kid} = setup_cache()
    revoked = %{source | revoked: [kid]}
    assert {:error, %{reason: :revoked_key}} = Cache.resolve(cache, revoked, kid, [])
    assert accepts() == 0
  end

  test "a proof signer tombstone removes dependent keys on hits and during 200 and 304 fetches" do
    {:ok, signer} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, signer_id} = PublicKey.thumbprint(signer)
    {:ok, key} = PublicKey.import(File.read!("test/fixtures/crypto/rsa_public.pem"), :pem)
    {:ok, key_jwk} = PublicKey.export(key, :jwk)
    {:ok, key_id} = PublicKey.thumbprint(key)
    refute signer_id == key_id
    body = Peer.directory([Peer.public_jwk(), key_jwk])
    owner = self()

    for mode <- [:cached, :fetching, :revalidating] do
      p =
        Peer.start(fn socket, request ->
          send(owner, {:directory_request, self(), request})

          receive do
            :complete ->
              message = Peer.signed_message(request, body, nil, created: 100, expires: 220)
              fields = Enum.map(message.fields, &{&1.name, &1.value})
              Peer.reply(socket, body, [{"ETag", ~s("v1")} | fields])

            :unchanged ->
              Peer.reply(socket, "", [{"Cache-Control", "max-age=30"}, {"ETag", ~s("v1")}], 304)
          after
            5_000 -> :ok
          end
        end)

      on_exit(fn -> Peer.stop(p) end)

      {:ok, source} =
        Source.new(%{
          type: :directory,
          location: "https://localhost:#{p.port}",
          cacerts: p.cacerts,
          permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
        })

      time = :atomics.new(1, [])
      :atomics.put(time, 1, 100)
      {:ok, cache} = Cache.start_link(clock: fn -> :atomics.get(time, 1) end)
      resolve = fn -> Cache.resolve(cache, source, key_id, algorithms: ["rsa-pss-sha512"]) end

      if mode != :fetching do
        initial = Task.async(resolve)
        assert_receive {:directory_request, connection, _}, 1_000
        send(connection, :complete)
        assert {:ok, %{proof_signers: [^signer_id]}} = Task.await(initial)
        assert {:ok, %{thumbprint: ^key_id}} = resolve.()
      end

      if mode == :cached do
        assert :ok = Cache.remove(cache, source, signer_id)
      else
        if mode == :revalidating, do: :atomics.put(time, 1, 131)
        pending = Task.async(resolve)
        assert_receive {:directory_request, connection, request}, 1_000
        conditional? = mode == :revalidating
        assert String.contains?(request, ~s(If-None-Match: "v1")) == conditional?
        assert :ok = Cache.remove(cache, source, signer_id)
        send(connection, if(conditional?, do: :unchanged, else: :complete))
        assert {:error, %{reason: :unknown_key}} = Task.await(pending)
      end

      assert {:error, %{reason: :unknown_key}} = resolve.()
      assert {:error, %{reason: :revoked_key}} = Cache.resolve(cache, source, signer_id, [])
      refute_received {:directory_request, _, _}
    end
  end

  test "no-store responses never enter the cache and unknown IDs do not trigger refetch floods" do
    {_, publisher, source, cache, kid} = setup_cache()
    Agent.update(publisher, &%{&1 | cache: "no-store, max-age=300"})
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 2
    refute Map.has_key?(:sys.get_state(cache).entries, source)
    Agent.update(publisher, &%{&1 | cache: "max-age=300"})
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    unknown = Base.url_encode64(:crypto.hash(:sha256, "unpublished thumbprint"), padding: false)
    assert {:error, %{reason: :unknown_key}} = Cache.resolve(cache, source, unknown, [])
    assert accepts() == 0
  end

  test "no-store completion across a clock tick retains key expiry without creating freshness" do
    for type <- [:directory, :jwks_uri, :cimd], expired <- [false, true] do
      now = System.system_time(:second)
      ticks = start_supervised!(Supervisor.child_spec({Agent, fn -> 0 end}, id: make_ref()))

      clock = fn ->
        Agent.get_and_update(ticks, fn tick -> {now + if(tick >= 3, do: 2, else: 0), tick + 1} end)
      end

      {_, publisher, source, cache, kid} = setup_cache(%{type: type}, clock: clock)
      key = if expired, do: Map.put(Peer.public_jwk(), "exp", now + 1), else: Peer.public_jwk()
      Agent.update(publisher, &%{&1 | cache: "no-store, max-age=60", keys: [key]})

      if expired do
        assert {:error, %{reason: :unknown_key}} = Cache.resolve(cache, source, kid, [])
      else
        assert {:ok, resolution} = Cache.resolve(cache, source, kid, [])
        assert resolution.expires_at > now + 2
      end

      refute Map.has_key?(:sys.get_state(cache).entries, source)
    end
  end

  test "expiry plus outage never serves stale and negative entries stop new accepts" do
    clock =
      start_supervised!(
        Supervisor.child_spec({Agent, fn -> System.system_time(:second) end}, id: make_ref())
      )

    {_, publisher, source, cache, kid} = setup_cache(%{}, clock: fn -> Agent.get(clock, & &1) end)
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    Agent.update(clock, &(&1 + 1))
    Agent.update(publisher, &%{&1 | status: 500})
    assert {:error, %{reason: :unexpected_status}} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    assert {:error, %{reason: :source_unavailable}} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 0
    Agent.update(publisher, &%{&1 | status: 200})
    assert {:ok, _} = Cache.refresh(cache, source)
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    Agent.update(clock, &(&1 + 1))
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
  end

  test "a stored ETag drives conditional revalidation on refresh" do
    now = System.system_time(:second)
    clock = start_supervised!(Supervisor.child_spec({Agent, fn -> now end}, id: make_ref()))

    seen =
      start_supervised!(
        Supervisor.child_spec(
          {Agent, fn -> %{requests: 0, conditional: false} end},
          id: make_ref()
        )
      )

    media = {"Content-Type", "application/http-message-signatures-directory+json"}

    p =
      Peer.start(fn socket, request ->
        Agent.update(seen, fn st ->
          %{
            st
            | requests: st.requests + 1,
              conditional: st.conditional or request =~ ~r[\r\nIf-None-Match: "v1"\r\n]
          }
        end)

        if Agent.get(seen, & &1.requests) == 1 do
          Peer.reply(socket, Peer.directory(), [
            media,
            {"Cache-Control", "max-age=60"},
            {"ETag", ~s("v1")}
          ])
        else
          fields = [media, {"Cache-Control", "max-age=60"}, {"ETag", ~s("v1")}]
          Peer.reply(socket, "", fields, 304)
        end
      end)

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: "https://localhost:#{p.port}",
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
        require_signed_directory: false
      })

    {:ok, cache} = Cache.start_link(clock: fn -> Agent.get(clock, & &1) end)
    {:ok, public} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, kid} = PublicKey.thumbprint(public)

    assert {:ok, first} = Cache.refresh(cache, source)
    assert first.etag == ~s("v1")

    # Stale cache: revalidation sends If-None-Match; the 304 keeps the key set
    # and extends freshness under the 304's own directives.
    Agent.update(clock, &(&1 + 61))

    assert {:ok, resolution} = Cache.resolve(cache, source, kid, algorithms: ["ed25519"])
    assert resolution.thumbprint == kid

    state = :sys.get_state(cache)
    assert {:positive, stored} = state.entries[source]
    assert stored.etag == ~s("v1")
    assert stored.keys == first.keys
    assert stored.expires_at > first.expires_at

    assert Agent.get(seen, & &1.requests) == 2
    assert Agent.get(seen, & &1.conditional)

    Agent.update(clock, &(&1 + 30))
    assert {:ok, _} = Cache.resolve(cache, source, kid, algorithms: ["ed25519"])
    assert Agent.get(seen, & &1.requests) == 2
  end

  test "a stored ETag stops driving revalidation once any stored key expires" do
    now = System.system_time(:second)
    clock = start_supervised!(Supervisor.child_spec({Agent, fn -> now end}, id: make_ref()))

    seen =
      start_supervised!(
        Supervisor.child_spec(
          {Agent, fn -> %{requests: 0, conditional: false} end},
          id: make_ref()
        )
      )

    media = {"Content-Type", "application/http-message-signatures-directory+json"}

    # The key's own exp lapses well before the set's max-age freshness does.
    expiring =
      Map.put(Peer.public_jwk(), "exp", now + 60)

    p =
      Peer.start(fn socket, request ->
        Agent.update(seen, fn st ->
          %{
            st
            | requests: st.requests + 1,
              conditional: st.conditional or request =~ ~r[\r\nIf-None-Match: "v1"\r\n]
          }
        end)

        if Agent.get(seen, & &1.requests) == 1 do
          Peer.reply(socket, Peer.directory([expiring]), [
            media,
            {"Cache-Control", "max-age=600"},
            {"ETag", ~s("v1")}
          ])
        else
          # Any later request must be an unconditional full fetch.
          Peer.reply(socket, Peer.directory(), [media, {"Cache-Control", "max-age=600"}])
        end
      end)

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: "https://localhost:#{p.port}",
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
        require_signed_directory: false
      })

    {:ok, cache} = Cache.start_link(clock: fn -> Agent.get(clock, & &1) end)
    {:ok, public} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, kid} = PublicKey.thumbprint(public)

    assert {:ok, _} = Cache.refresh(cache, source)
    assert Agent.get(seen, & &1.requests) == 1

    # Past both the key's exp and the set freshness: the dead key forces a full
    # fetch instead of a 304 that would keep carrying it forward.
    Agent.update(clock, &(&1 + 700))

    assert {:ok, _} = Cache.resolve(cache, source, kid, algorithms: ["ed25519"])
    assert Agent.get(seen, & &1.requests) == 2
    refute Agent.get(seen, & &1.conditional)
  end

  test "a failed refresh retains the observed directory without extending its freshness" do
    now = System.system_time(:second)
    clock = start_supervised!(Supervisor.child_spec({Agent, fn -> now end}, id: make_ref()))
    {_, publisher, source, cache, kid} = setup_cache(%{}, clock: fn -> Agent.get(clock, & &1) end)
    Agent.update(publisher, &%{&1 | cache: "max-age=60"})
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    {:positive, original} = :sys.get_state(cache).entries[source]
    Agent.update(publisher, &%{&1 | status: 500})
    assert {:error, %{reason: :unexpected_status}} = Cache.refresh(cache, source)
    assert {:positive, ^original} = :sys.get_state(cache).entries[source]
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    Agent.update(clock, &(&1 + 61))
    assert {:error, %{reason: :unexpected_status}} = Cache.resolve(cache, source, kid, [])
    assert {:positive, ^original} = :sys.get_state(cache).entries[source]
    assert {:error, %{reason: :source_unavailable}} = Cache.resolve(cache, source, kid, [])
  end

  test "CIMD errors are not cached, and the next real document can recover immediately" do
    {_, publisher, source, cache, kid} = setup_cache(%{type: :cimd})
    Agent.update(publisher, &%{&1 | status: 500})
    assert {:error, %{reason: :unexpected_status}} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    assert {:error, %{reason: :unexpected_status}} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
    Agent.update(publisher, &%{&1 | status: 200})
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    assert accepts() == 1
  end

  test "concurrent resolves share one fetch, flood cap rejects and dead waiters cancel the fetch" do
    owner = self()

    p =
      Peer.start(fn socket, _ ->
        send(owner, {:blocked, self()})

        receive do
          :release ->
            Peer.reply(socket, Peer.directory(), [
              {"Content-Type", "application/http-message-signatures-directory+json"},
              {"Cache-Control", "max-age=60"}
            ])
        after
          5_000 -> :ok
        end
      end)

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: "https://localhost:#{p.port}",
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
        require_signed_directory: false
      })

    {:ok, cache} = Cache.start_link(max_in_flight: 1)
    {:ok, key} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, kid} = PublicKey.thumbprint(key)
    tasks = for _ <- 1..12, do: Task.async(fn -> Cache.resolve(cache, source, kid, []) end)
    assert_receive {:blocked, connection}, 1_000
    other = %{source | negative_ttl: 29}
    assert {:error, %{reason: :cache_overloaded}} = Cache.resolve(cache, other, kid, [])
    send(connection, :release)
    assert Enum.all?(Task.await_many(tasks), &match?({:ok, _}, &1))
    assert accepts() == 1
    assert :ok = Cache.invalidate(cache, source)
    caller = spawn(fn -> Cache.resolve(cache, source, kid, []) end)
    assert_receive {:blocked, connection}, 1_000
    caller_ref = Process.monitor(caller)
    Process.exit(caller, :kill)
    assert_receive {:DOWN, ^caller_ref, :process, ^caller, :killed}, 1_000
    # The waiter monitor must release the single-flight slot without a timer.
    monitor = Process.monitor(connection)
    send(connection, :release)
    assert_receive {:DOWN, ^monitor, _, _, _}, 1_000
    refresh = Task.async(fn -> Cache.refresh(cache, other) end)
    assert_receive {:blocked, connection}, 1_000
    send(connection, :release)
    assert {:ok, _} = Task.await(refresh)
  end

  test "fetcher crash releases every waiter and closes its real TLS connection" do
    owner = self()

    p =
      Peer.start(fn socket, _ ->
        send(owner, {:connected, self()})
        send(owner, {:socket_closed, :ssl.recv(socket, 0, 5_000)})
      end)

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: "https://localhost:#{p.port}",
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
        require_signed_directory: false
      })

    {:ok, cache} = Cache.start_link()
    {:ok, key} = PublicKey.import(Peer.public_jwk(), :jwk)
    {:ok, kid} = PublicKey.thumbprint(key)
    tasks = for _ <- 1..2, do: Task.async(fn -> Cache.resolve(cache, source, kid, []) end)
    assert_receive {:connected, _}, 1_000
    wait_for_waiters(cache, source, 2, System.monotonic_time(:millisecond) + 1_000)
    flight = :sys.get_state(cache).pending[source]
    Process.exit(flight.pid, :kill)

    assert Enum.all?(
             Task.await_many(tasks),
             &match?({:error, %{reason: :source_unavailable}}, &1)
           )

    assert_receive {:socket_closed, {:error, :closed}}, 1_000
    assert :sys.get_state(cache).pending == %{}
  end

  defp wait_for_waiters(cache, source, count, deadline) do
    pending = :sys.get_state(cache).pending

    if pending[source] != nil and map_size(pending[source].waiters) == count do
      :ok
    else
      assert System.monotonic_time(:millisecond) < deadline
      Process.sleep(5)
      wait_for_waiters(cache, source, count, deadline)
    end
  end

  test "every operation on a stopped cache reports the same retryable unavailability" do
    {:ok, cache} = Cache.start_link()

    {:ok, source} =
      Source.new(%{type: :jwks_uri, location: "https://keys.example/jwks.json"})

    thumbprint = Base.url_encode64(:crypto.hash(:sha256, "stopped cache"), padding: false)
    :ok = GenServer.stop(cache)
    unavailable = {:error, %Discovery.Error{reason: :source_unavailable, retryable: true}}

    assert Cache.resolve(cache, source, thumbprint, algorithms: ["ed25519"]) == unavailable
    assert Cache.refresh(cache, source) == unavailable
    assert Cache.remove(cache, source, thumbprint) == unavailable
    assert Cache.invalidate(cache, source) == unavailable
  end

  test "bounded source enrollment and cache options reject safely" do
    {_, _, source, cache, kid} = setup_cache(%{}, max_sources: 1)
    assert {:ok, _} = Cache.resolve(cache, source, kid, [])
    other = %{source | negative_ttl: 10}
    assert {:error, %{reason: :cache_overloaded}} = Cache.resolve(cache, other, kid, [])
    assert {:error, %{reason: :invalid_options}} = Cache.resolve(cache, source, kid, timeout: 0)
    assert {:error, %{reason: :unknown_key}} = Cache.resolve(cache, source, "https://canary", [])
    assert {:error, %{reason: :invalid_options}} = Cache.start_link(max_sources: 0)
    assert {:error, %{reason: :invalid_options}} = Cache.start_link(max_in_flight: 0)
  end
end
