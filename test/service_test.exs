# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.ServiceTest do
  use ExUnit.Case, async: false
  alias RequestSeal.{Custody, DenySet, FieldOccurrence, Idempotency, Message, PublicKey, Replay}
  alias RequestSeal.{Service, Verification}
  alias RequestSeal.Replay.{ETS, Pending, Receipt}
  alias RequestSeal.Service.Policy

  @origin "https://management.example.test"
  @label "ba-management"
  @created 1_700_000_000
  @now 1_700_000_030
  @published_key File.read!(Path.join(__DIR__, "fixtures/crypto/ed25519_public.pem"))

  setup do
    {:ok, handle} = Custody.Local.generate("ed25519", [])
    {:ok, public} = Custody.public_key(handle)
    on_exit(fn -> Custody.Local.release(handle) end)
    %{handle: handle, public: public}
  end

  test "a GET signs the read shape over the empty body and verifies", ctx do
    {:ok, signed} = sign_read(ctx.handle, "/api/management/tenants")
    headers = headers(signed)
    assert headers["content-digest"] == "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
    refute Map.has_key?(headers, "idempotency-key")

    assert headers["signature-input"] =~
             ~r/^ba-management=\("@method" "@target-uri" "content-digest"\);created=1700000000;expires=1700000060;nonce="[A-Za-z0-9_-]{24}";keyid="tenant:00000000-0000-4000-8000-000000000001";alg="ed25519";tag="ba-management"$/

    assert {:ok, %Verification{profile: %{kind: :read}}} =
             Service.verify(signed, policy(ctx.public))
  end

  test "a signed GET also verifies when the read's path carries a raw query", ctx do
    {:ok, signed} = sign_read(ctx.handle, "/api/management/tenants?page=2&raw=%2F")
    assert {:ok, %Verification{}} = Service.verify(signed, policy(ctx.public))
  end

  # -- freshness window at one clock and at the upper end of an interval ----------

  test "a correct peer's created inside the clock interval is accepted", ctx do
    {:ok, signed} = sign_read(ctx.handle, "/api/management/tenants", lifetime: 60)

    verify = fn interval ->
      Service.verify(
        signed,
        policy(ctx.public, %{freshness: %{clock: fn -> interval end, skew: 1}})
      )
    end

    assert {:ok, _} = verify.({@created - 4, @created + 2})
    assert_error(verify.({@created - 8, @created - 2}), :created_in_future, :freshness)
  end

  test "the window is at most 300 seconds and is checked at the clock's upper end", ctx do
    {:ok, signed} = sign_read(ctx.handle, "/api/management/tenants", lifetime: 60)

    verify = fn now ->
      Service.verify(signed, policy(ctx.public, %{freshness: %{clock: fn -> now end, skew: 5}}))
    end

    assert {:ok, _} = verify.(@created + 64)
    assert_error(verify.(@created + 65), :expired, :freshness)
    assert {:ok, _} = verify.(@created - 5)
    assert_error(verify.(@created - 6), :created_in_future, :freshness)
    assert {:ok, _} = verify.({@created - 5, @created + 64})
    assert {:ok, _} = verify.({@created - 6, @created + 30})
    assert_error(verify.({@created - 10, @created - 6}), :created_in_future, :freshness)
    assert_error(verify.({@created, @created + 65}), :expired, :freshness)
    assert_error(verify.({@created + 10, @created}), :invalid_clock, :freshness)

    {:ok, long} = sign_read(ctx.handle, "/api/management/tenants", lifetime: 300)

    assert {:ok, _} =
             Service.verify(
               long,
               policy(ctx.public, %{freshness: %{clock: fn -> @created + 304 end, skew: 5}})
             )

    assert_error(
      Service.sign(read_message("/x"), spec(nil), ctx.handle, lifetime: 301),
      :invalid_options,
      :input
    )

    assert_error(
      Service.sign(read_message("/x"), spec(nil), ctx.handle, lifetime: 0),
      :invalid_options,
      :input
    )

    over =
      explicit(
        read_message("/x"),
        read_params(created: @created, expires: @created + 301),
        ctx.handle
      )

    assert_error(Service.verify(over, policy(ctx.public)), :window_exceeded, :profile)

    flat =
      explicit(read_message("/x"), read_params(created: @created, expires: @created), ctx.handle)

    assert_error(Service.verify(flat, policy(ctx.public)), :window_exceeded, :profile)
  end

  # -- the closed shape -------------------------------------------------------------

  test "exactly one member with the profile label", ctx do
    {:ok, signed} = sign_read(ctx.handle, "/x")

    relabeled =
      rewrite(
        rewrite(
          signed,
          "signature-input",
          String.replace(headers(signed)["signature-input"], "ba-management=", "sig1=")
        ),
        "signature",
        String.replace(headers(signed)["signature"], "ba-management=", "sig1=")
      )

    assert_error(Service.verify(relabeled, policy(ctx.public)), :unexpected_label, :profile)

    {:ok, doubled} =
      RequestSeal.sign(
        signed,
        %{
          label: "sig2",
          algorithm: "ed25519",
          components: ~s[("@method")],
          expires_in: 60,
          keyid: "k"
        },
        ctx.handle,
        clock: fn -> @created end
      )

    assert_error(
      Service.verify(doubled, policy(ctx.public)),
      :invalid_header,
      :profile,
      :signature_input
    )

    joined =
      Enum.map(doubled.fields, &{&1.name, &1.value})
      |> Enum.reject(&(String.downcase(elem(&1, 0)) in ["signature-input", "signature"]))
      |> Kernel.++([
        {"signature-input", Enum.join(occurrences(doubled, "signature-input"), ", ")},
        {"signature", Enum.join(occurrences(doubled, "signature"), ", ")}
      ])

    {:ok, two_members} = Message.request("GET", @origin <> "/x", joined, "")
    assert_error(Service.verify(two_members, policy(ctx.public)), :limit, :input)

    assert_error(
      Service.verify(read_message("/x"), policy(ctx.public)),
      :invalid_header,
      :profile,
      :content_digest
    )

    {:ok, digested} = Message.request("GET", @origin <> "/x", [], "", digest: ["sha-256"])

    assert_error(
      Service.verify(digested, policy(ctx.public)),
      :invalid_header,
      :profile,
      :signature_input
    )
  end

  test "parameters are exactly created, expires, nonce, keyid, alg and tag in that order", ctx do
    for params <- [
          read_params(alg: false),
          read_params(tag: false),
          read_params(extra: ";x=1"),
          read_params(nonce: "bad nonce"),
          read_params(nonce: String.duplicate("n", 129)),
          read_params(keyid: "tenant:0000 0001"),
          read_params(keyid: "tenant:0000/0001"),
          read_params(keyid: String.duplicate("k", 129)),
          read_params(components: ~s[("@method" "@target-uri")]),
          read_params(components: ~s[("@method" "@target-uri" "content-digest" "accept")])
        ] do
      signed = explicit(read_message("/x"), params, ctx.handle)

      assert_error(
        Service.verify(signed, policy(ctx.public)),
        :invalid_signature_params,
        :profile
      )
    end

    for keyid <- [
          "platform:00000000-0000-4000-8000-000000000001",
          "application:evidence:handle-1",
          "application:decision-export:a.b~c",
          "tenant:00000000-0000-4000-8000-00000000000A",
          "other:00000000-0000-4000-8000-000000000001",
          String.duplicate("k", 128)
        ] do
      signed = explicit(read_message("/x"), read_params(keyid: keyid), ctx.handle)

      assert {:ok, %Verification{signature: %{keyid: ^keyid}}} =
               Service.verify(signed, policy(ctx.public))
    end
  end

  test "the idempotency key is required on a mutation and refused on a read", ctx do
    assert_error(
      Service.sign(post_message("/x", "{}"), spec(nil), ctx.handle),
      :idempotency_key_required,
      :profile
    )

    assert_error(
      Service.sign(read_message("/x"), spec("k1"), ctx.handle),
      :unexpected_idempotency_key,
      :profile
    )

    assert_error(
      Service.sign(post_message("/x", "{}"), spec("bad key"), ctx.handle),
      :invalid_idempotency_key,
      :profile
    )

    assert_error(
      Service.sign(post_message("/x", "{}"), spec(String.duplicate("k", 129)), ctx.handle),
      :invalid_idempotency_key,
      :profile
    )

    {:ok, read} = sign_read(ctx.handle, "/x")

    {:ok, with_key} =
      Message.request(
        "GET",
        @origin <> "/x",
        Enum.map(read.fields, &{&1.name, &1.value}) ++ [{"idempotency-key", "k1"}],
        ""
      )

    assert_error(
      Service.verify(with_key, policy(ctx.public)),
      :unexpected_idempotency_key,
      :profile
    )

    {:ok, mutation} =
      Service.sign(post_message("/x", "{}"), spec("k1"), ctx.handle, clock: fn -> @created end)

    {:ok, without} =
      Message.request(
        "POST",
        @origin <> "/x",
        Enum.reject(
          Enum.map(mutation.fields, &{&1.name, &1.value}),
          &(String.downcase(elem(&1, 0)) == "idempotency-key")
        ),
        "{}"
      )

    assert_error(Service.verify(without, policy(ctx.public)), :idempotency_key_required, :profile)

    posted_as_read =
      explicit(
        elem(Message.request("POST", @origin <> "/x", [{"idempotency-key", "k1"}], "{}"), 1),
        read_params(),
        ctx.handle
      )

    assert_error(
      Service.verify(posted_as_read, policy(ctx.public)),
      :invalid_signature_params,
      :profile
    )
  end

  test "a read carries no body and every request carries one sha-256 content digest", ctx do
    assert_error(
      Service.sign(
        Message.request("GET", @origin <> "/x", [], "{}") |> elem(1),
        spec(nil),
        ctx.handle
      ),
      :body_not_empty,
      :profile
    )

    bodied =
      explicit(
        elem(Message.request("GET", @origin <> "/x", [], "{}", digest: ["sha-256"]), 1),
        read_params(),
        ctx.handle
      )

    assert_error(Service.verify(bodied, policy(ctx.public)), :body_not_empty, :profile)

    {:ok, signed} = sign_read(ctx.handle, "/x")
    fields = Enum.map(signed.fields, &{&1.name, &1.value})

    {:ok, no_digest} =
      Message.request(
        "GET",
        @origin <> "/x",
        Enum.reject(fields, &(String.downcase(elem(&1, 0)) == "content-digest")),
        ""
      )

    assert_error(
      Service.verify(no_digest, policy(ctx.public)),
      :invalid_header,
      :profile,
      :content_digest
    )

    {:ok, twice} =
      Message.request(
        "GET",
        @origin <> "/x",
        fields ++ [{"content-digest", headers(signed)["content-digest"]}],
        ""
      )

    assert_error(
      Service.verify(twice, policy(ctx.public)),
      :invalid_header,
      :profile,
      :content_digest
    )

    {:ok, sha512} = Message.request("POST", @origin <> "/x", [], "{}", digest: ["sha-512"])

    assert_error(
      Service.sign(sha512, spec("k1"), ctx.handle),
      :invalid_header,
      :profile,
      :content_digest
    )

    {:ok, mutation} =
      Service.sign(post_message("/x", "{}"), spec("k1"), ctx.handle, clock: fn -> @created end)

    {:ok, tampered} =
      Message.request(
        "POST",
        @origin <> "/x",
        Enum.map(mutation.fields, &{&1.name, &1.value}),
        "{ }"
      )

    assert_error(Service.verify(tampered, policy(ctx.public)), :digest_mismatch, :content)
  end

  test "the target is the admitted origin plus the raw path and query", ctx do
    {:ok, elsewhere} = Message.request("GET", "https://other.example.test/x", [], "")
    assert_error(Service.sign(elsewhere, spec(nil), ctx.handle), :target_mismatch, :profile)
    {:ok, plain} = Message.request("GET", "http://management.example.test/x", [], "")
    assert_error(Service.sign(plain, spec(nil), ctx.handle), :target_mismatch, :profile)

    {:ok, signed} = sign_read(ctx.handle, "/x")

    assert_error(
      Service.verify(signed, policy(ctx.public, %{origin: "https://other.example.test"})),
      :target_mismatch,
      :profile
    )

    for origin <- [
          "http://management.example.test",
          "https://Management.example.test",
          "https://management.example.test:443",
          "https://management.example.test/",
          "https://user@management.example.test",
          "https://management.example.test?x",
          String.duplicate("https://a", 70)
        ] do
      assert_error(Policy.new(attrs(ctx.public, %{origin: origin})), :invalid_policy, :input)
    end

    for origin <- [
          "https://management.example.test:8443",
          "https://[2001:db8::1]",
          "https://127.0.0.1"
        ] do
      assert {:ok, _} = Policy.new(attrs(ctx.public, %{origin: origin}))
    end
  end

  test "methods outside the read and mutation sets are refused on both sides", ctx do
    for method <- ["PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] do
      {:ok, m} = Message.request(method, @origin <> "/x", [], "{}")
      assert_error(Service.sign(m, spec("k1"), ctx.handle), :method_not_permitted, :profile)
    end

    signed =
      explicit(
        elem(
          Message.request("PUT", @origin <> "/x", [{"idempotency-key", "k1"}], "{}",
            digest: ["sha-256"]
          ),
          1
        ),
        mutation_params(),
        ctx.handle
      )

    assert_error(Service.verify(signed, policy(ctx.public)), :method_not_permitted, :profile)

    assert_error(
      Policy.new(Map.put(attrs(ctx.public), :methods, ["GET", "POST", "PUT"])),
      :invalid_policy,
      :input
    )
  end

  # -- keys and principals ------------------------------------------------------------

  test "the resolver's principal is attributed and published test keys are refused", ctx do
    {:ok, signed} = sign_read(ctx.handle, "/x")

    assert_error(
      Service.verify(signed, policy(ctx.public, %{key_resolver: fn _ -> :error end})),
      :unknown_key,
      :key
    )

    assert_error(
      Service.verify(
        signed,
        policy(ctx.public, %{key_resolver: fn _ -> {:ok, %{key: ctx.public}} end})
      ),
      :key_resolver_failed,
      :key
    )

    assert_error(
      Service.verify(
        signed,
        policy(ctx.public, %{key_resolver: fn _ -> {:ok, %{key: ctx.public, principal: ""}} end})
      ),
      :key_resolver_failed,
      :key
    )

    assert_error(
      Service.verify(signed, policy(ctx.public, %{key_resolver: fn _ -> raise "boom" end})),
      :key_resolver_failed,
      :key
    )

    {:ok, rsa} =
      PublicKey.import(File.read!(Path.join(__DIR__, "fixtures/crypto/rsa_public.pem")), :pem)

    assert_error(
      Service.verify(
        signed,
        policy(ctx.public, %{key_resolver: fn _ -> {:ok, %{key: rsa, principal: "p"}} end})
      ),
      :key_resolver_failed,
      :key
    )

    {:ok, other} =
      PublicKey.import({:ed25519, elem(:crypto.generate_key(:eddsa, :ed25519), 0)}, :raw)

    assert_error(
      Service.verify(
        signed,
        policy(ctx.public, %{key_resolver: fn _ -> {:ok, %{key: other, principal: "p"}} end})
      ),
      :invalid_signature,
      :crypto
    )

    {:ok, published} = PublicKey.import(@published_key, :pem)

    {:ok, seed_pem} =
      Custody.Local.import(
        "ed25519",
        File.read!(Path.join(__DIR__, "fixtures/crypto/ed25519_private.pem")),
        :pem
      )

    {:ok, with_published} =
      Service.sign(read_message("/x"), spec(nil), seed_pem, clock: fn -> @created end)

    Custody.Local.release(seed_pem)
    resolver = fn _ -> {:ok, %{key: published, principal: "p"}} end

    assert_error(
      Service.verify(with_published, policy(ctx.public, %{key_resolver: resolver})),
      :test_key_rejected,
      :profile
    )

    assert {:ok, _} =
             Service.verify(
               with_published,
               policy(ctx.public, %{key_resolver: resolver, test_keys: :allow})
             )
  end

  # -- the Ash adapter admits the stamp only through its allowlist -------------------------

  test "the Ash adapter admits the service stamp only when the binding names it", ctx do
    {:ok, signed} = sign_read(ctx.handle, "/x")
    {:ok, verification} = Service.verify(signed, policy(ctx.public))
    binding = %{actor: fn p -> {:ok, p.value} end, unattributed: :reject, tenant: :none}
    assert_error(RequestSeal.Ash.scope(verification, binding), :invalid_verification, :binding)

    assert {:ok, scope} =
             RequestSeal.Ash.scope(
               verification,
               Map.put(binding, :profiles, [{:baselabs, :service}])
             )

    assert scope.actor == "principal:tenant:00000000-0000-4000-8000-000000000001"
    assert scope.context.request_seal.profile == %{name: {:baselabs, :service}, kind: :read}

    assert_error(
      RequestSeal.Ash.scope(verification, Map.put(binding, :profiles, [{:other, :service}])),
      :invalid_verification,
      :binding
    )

    for bad <- [:all, [{:baselabs, "service"}], List.duplicate({:a, :b}, 17)] do
      assert_error(
        RequestSeal.Ash.scope(verification, Map.put(binding, :profiles, bad)),
        :invalid_binding,
        :binding
      )
    end
  end

  # -- replay -------------------------------------------------------------------------

  test "the library-built replay form scopes by the principal across a key rotation, or by the key",
       ctx do
    pid = start_supervised!({ETS, max_entries: 16})
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, rotated} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
    {:ok, rotated_public} = RequestSeal.Custody.public_key(rotated)
    on_exit(fn -> RequestSeal.Custody.Local.release(rotated) end)

    # One principal holds two keys; the resolver tells them apart by the signature's key.
    resolver = fn _ ->
      key = Process.get(:service_key)
      {:ok, %{key: key, principal: "operator-1"}}
    end

    replay = fn scope, namespace ->
      %{
        identifier: :nonce,
        scope: scope,
        namespace: namespace,
        store: ETS.store(pid),
        timeout: 1_000
      }
    end

    verify = fn signed, key, scope, namespace ->
      Process.put(:service_key, key)

      Service.verify(
        signed,
        policy(ctx.public, %{key_resolver: resolver, replay: replay.(scope, namespace)})
      )
    end

    {:ok, first} = sign_read(ctx.handle, "/x", nonce: "rotation-nonce")
    {:ok, second} = sign_read(rotated, "/x", nonce: "rotation-nonce")

    assert {:ok, %Verification{replay: %RequestSeal.Replay.Receipt{}}} =
             verify.(first, ctx.public, :principal, "by-principal")

    assert_error(verify.(second, rotated_public, :principal, "by-principal"), :replayed, :replay)

    assert {:ok, _} = verify.(first, ctx.public, :key, "by-key")
    assert {:ok, _} = verify.(second, rotated_public, :key, "by-key")

    operation = %{
      identifier: {:operation, [~s("@method"), ~s("@target-uri")]},
      scope: :principal,
      namespace: "by-operation",
      store: ETS.store(pid),
      timeout: 1_000
    }

    Process.put(:service_key, ctx.public)
    p = policy(ctx.public, %{key_resolver: resolver, replay: operation})
    {:ok, a} = sign_read(ctx.handle, "/y", nonce: "n-a")
    {:ok, b} = sign_read(ctx.handle, "/y", nonce: "n-b")
    assert {:ok, _} = Service.verify(a, p)
    assert_error(Service.verify(b, p), :replayed, :replay)

    assert_error(
      Policy.new(
        attrs(ctx.public, %{replay: %{operation | identifier: {:operation, [~s("@authority")]}}})
      ),
      :invalid_policy,
      :input
    )
  end

  test "required replay claims the nonce once through the generic port", ctx do
    pid = start_supervised!({ETS, max_entries: 16})

    parent = self()

    replay = %{
      identifier: :nonce,
      namespace: "service",
      commitment: fn f ->
        send(parent, {:facts, f})
        {:ok, f.identifier <> "|" <> f.principal}
      end,
      store: ETS.store(pid),
      timeout: 1_000
    }

    p = policy(ctx.public, %{replay: replay})
    {:ok, signed} = sign_read(ctx.handle, "/x")

    assert {:ok, %Verification{replay: %RequestSeal.Replay.Receipt{retain_until: 1_700_000_065}}} =
             Service.verify(signed, p)

    assert_error(Service.verify(signed, p), :replayed, :replay)

    assert_receive {:facts,
                    %{
                      profile: %{name: {:baselabs, :service}, kind: :read},
                      identifier: nonce,
                      keyid: "tenant:00000000-0000-4000-8000-000000000001",
                      principal: "principal:tenant:00000000-0000-4000-8000-000000000001",
                      created: @created,
                      expires: 1_700_000_060
                    } = facts}

    assert map_size(facts) == 6 and is_binary(nonce)

    assert_error(
      Policy.new(attrs(ctx.public, %{replay: %{identifier: :nonce}})),
      :invalid_policy,
      :input
    )
  end

  # -- construction and options ---------------------------------------------------------

  test "policy construction is explicit and bounded", ctx do
    assert {:ok, %Policy{}} = Policy.new(attrs(ctx.public))

    for bad <- [
          Map.delete(attrs(ctx.public), :origin),
          Map.put(attrs(ctx.public), :unknown, 1),
          Map.put(attrs(ctx.public), :freshness, %{clock: fn -> @now end}),
          Map.put(attrs(ctx.public), :freshness, %{clock: fn -> @now end, skew: -1}),
          Map.put(attrs(ctx.public), :freshness, %{clock: fn -> @now end, skew: 86_401}),
          Map.put(attrs(ctx.public), :methods, ["GET", "POST"]),
          Map.put(attrs(ctx.public), :replay, %{identifier: :nonce}),
          Map.put(attrs(ctx.public), :test_keys, :maybe),
          Map.put(attrs(ctx.public), :key_resolver, fn -> :error end)
        ] do
      assert_error(Policy.new(bad), :invalid_policy, :input)
    end

    assert_error(Policy.new(:nope), :invalid_policy, :input)

    valid = policy(ctx.public)

    for malformed <- [Map.put(valid, :extra, 1), Map.delete(valid, :origin)] do
      assert_error(Service.verify(read_message("/x"), malformed), :invalid_policy, :input)
    end

    assert_error(Service.verify(read_message("/x"), %{}), :invalid_policy, :input)
    assert_error(Service.verify(:nope, policy(ctx.public)), :invalid_message, :input)

    assert_error(
      Service.verify(read_message("/x"), policy(ctx.public), [:x]),
      :invalid_options,
      :input
    )

    assert_error(
      Service.verify(elem(Message.response(200, [], ""), 1), policy(ctx.public)),
      :invalid_message,
      :input
    )

    refute inspect(policy(ctx.public)) =~ "key_resolver"
  end

  test "signing options and specs are validated before custody", ctx do
    m = read_message("/x")
    assert_error(Service.sign(m, %{origin: @origin}, ctx.handle), :invalid_options, :input)

    assert_error(
      Service.sign(m, Map.put(spec(nil), :extra, 1), ctx.handle),
      :invalid_options,
      :input
    )

    assert_error(
      Service.sign(m, spec(nil), ctx.handle, nonce: "bad nonce"),
      :invalid_nonce,
      :profile
    )

    assert_error(
      Service.sign(m, spec(nil), ctx.handle, nonce: String.duplicate("n", 129)),
      :invalid_nonce,
      :profile
    )

    assert_error(
      Service.sign(m, %{spec(nil) | keyid: "tenant:0000 0001"}, ctx.handle),
      :invalid_keyid,
      :profile
    )

    assert {:ok, _} = Service.sign(m, %{spec(nil) | keyid: "tenant:t"}, ctx.handle)

    assert_error(Service.sign(m, spec(nil), ctx.handle, unknown: 1), :invalid_options, :input)

    assert_error(
      Service.sign(m, spec(nil), ctx.handle, clock: fn -> -1 end),
      :invalid_clock,
      :freshness
    )

    {:ok, signed} = Service.sign(m, spec(nil), ctx.handle, clock: fn -> @created end)
    assert_error(Service.sign(signed, spec(nil), ctx.handle), :label_in_use, :fields)

    {:ok, hmac} = Custody.Local.new("hmac-sha256", {:hmac, :crypto.strong_rand_bytes(32)})
    assert_error(Service.sign(m, spec(nil), hmac), :signer_algorithm_mismatch, :input)
    Custody.Local.release(hmac)

    assert_error(
      Service.sign(m, spec(nil), fn _, _ -> flunk("function signer invoked") end),
      :invalid_options,
      :input
    )
  end

  test "signing refuses an overflowing expiry, owned trailers and another signature label", ctx do
    message = read_message("/x")

    assert_error(
      Service.sign(message, spec(nil), ctx.handle, clock: fn -> 9_999_999_999 end),
      :invalid_clock,
      :freshness
    )

    {:ok, signed} = sign_read(ctx.handle, "/x")

    for {name, detail} <- [
          {"content-digest", :content_digest},
          {"idempotency-key", :idempotency_key},
          {"signature-input", :signature_input},
          {"signature", :signature}
        ] do
      {:ok, trailer} = FieldOccurrence.new(%{name: name, value: "value", section: :trailers})

      assert_error(
        Service.sign(%{message | trailers: [trailer]}, spec(nil), ctx.handle),
        :invalid_header,
        :profile,
        detail
      )

      assert_error(
        Service.verify(%{signed | trailers: [trailer]}, policy(ctx.public)),
        :invalid_header,
        :profile,
        detail
      )
    end

    spec = %{label: "other", signature_input: ~s[("@method")], algorithm: "ed25519"}
    {:ok, other} = RequestSeal.sign(message, spec, ctx.handle)
    assert_error(Service.sign(other, spec(nil), ctx.handle), :unexpected_label, :profile)
  end

  test "signing and verification require the trusted purpose and honor the deny set", ctx do
    {:ok, handle} = Custody.Local.generate("ed25519", issued_for: :service)
    {:ok, key} = Custody.public_key(handle)
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    {:ok, deny} = DenySet.new([thumbprint])
    message = read_message("/x")
    spec = Map.put(spec(nil), :issued_for, :service)

    assert_error(Service.sign(message, spec(nil), handle), :issued_for_mismatch, :input)
    assert_error(Service.sign(message, spec, ctx.handle), :issued_for_mismatch, :input)
    assert_error(Service.sign(message, Map.put(spec, :deny, deny), handle), :key_denied, :input)

    {:ok, signed} = Service.sign(message, spec, handle, clock: fn -> @created end)
    result = %{key: key, principal: "trusted-operator", issued_for: :service}
    resolver = fn _ -> {:ok, result} end
    overrides = %{key_resolver: resolver, require_issued_for: :service}
    assert {:ok, %Verification{}} = Service.verify(signed, policy(key, overrides))

    for required <- [nil, :other] do
      p = policy(key, %{overrides | require_issued_for: required})
      assert_error(Service.verify(signed, p), :key_issued_for_mismatch, :key)
    end

    p = policy(key, Map.put(overrides, :deny, deny))
    assert_error(Service.verify(signed, p), :key_denied, :key)

    p = policy(key, %{key_resolver: fn _ -> {:ok, %{result | issued_for: nil}} end})
    error = assert_error(Service.verify(signed, p), :key_resolver_failed, :key)
    refute inspect(error) =~ "trusted-operator"
    refute inspect(error) =~ spec.keyid
    assert :ok = Custody.release(handle)
  end

  test "credential scope spans key rotations and refuses a missing identity", ctx do
    store = start_supervised!({ETS, max_entries: 16}) |> ETS.store()

    replay = %{
      scope: :credential,
      identifier: :nonce,
      namespace: "credential",
      timeout: 1_000,
      store: store
    }

    {:ok, signed} = sign_read(ctx.handle, "/x", nonce: "same")
    p = policy(ctx.public, %{replay: replay})
    assert_error(Service.verify(signed, p), :ambiguous_replay_scope, :replay)

    credential = fn key ->
      fn _ -> {:ok, %{key: key, principal: "operator", credential_id: "credential-1"}} end
    end

    {:ok, rotated} = Custody.Local.generate("ed25519", [])
    {:ok, rotated_key} = Custody.public_key(rotated)
    {:ok, second} = sign_read(rotated, "/x", nonce: "same")

    assert {:ok, %{replay: %Receipt{}}} =
             Service.verify(signed, %{p | key_resolver: credential.(ctx.public)})

    assert_error(
      Service.verify(second, %{p | key_resolver: credential.(rotated_key)}),
      :replayed,
      :replay
    )

    assert :ok = Custody.release(rotated)
  end

  test "scoped replay admits only identifiers common to both request shapes", ctx do
    store = start_supervised!({ETS, max_entries: 16}) |> ETS.store()

    replay = %{
      scope: :principal,
      identifier: :nonce,
      namespace: "operations",
      timeout: 1_000,
      store: store
    }

    for identifiers <- [[~s("@method"), ~s("@method")], [~s("@path")], [~s("idempotency-key")]] do
      invalid = %{replay | identifier: {:operation, identifiers}}
      assert_error(Policy.new(attrs(ctx.public, %{replay: invalid})), :invalid_policy, :input)
    end

    invalid = %{replay | scope: :namespace}
    assert_error(Policy.new(attrs(ctx.public, %{replay: invalid})), :invalid_policy, :input)

    caller = replay |> Map.delete(:scope) |> Map.put(:commitment, fn _ -> {:ok, "key"} end)

    for {option, value} <- [encoding: :digest, retain_until: @created + 100] do
      assert_error(
        Policy.new(attrs(ctx.public, %{replay: Map.put(caller, option, value)})),
        :invalid_policy,
        :input
      )
    end
  end

  test "a nonce is independent across principals and single-use under concurrency", ctx do
    store = start_supervised!({ETS, max_entries: 16}) |> ETS.store()

    replay = %{
      scope: :principal,
      identifier: :nonce,
      namespace: "principals",
      timeout: 5_000,
      store: store
    }

    {:ok, signed} = sign_read(ctx.handle, "/x", nonce: "same")

    policies =
      for principal <- ["a", "b"] do
        resolver = fn _ -> {:ok, %{key: ctx.public, principal: principal}} end
        policy(ctx.public, %{replay: replay, key_resolver: resolver})
      end

    results =
      policies
      |> List.duplicate(8)
      |> List.flatten()
      |> Task.async_stream(&Service.verify(signed, &1), timeout: 10_000)
      |> Enum.map(fn {:ok, result} -> result end)

    assert Enum.frequencies_by(results, fn
             {:ok, %Verification{replay: %Receipt{}, principal: %{value: principal}}} -> principal
             {:error, %RequestSeal.Error{reason: :replayed, layer: :replay}} -> :replayed
           end) == %{"a" => 1, "b" => 1, replayed: 14}
  end

  test "caller spend composes with reservations in either order and rechecks freshness", ctx do
    replay_store = start_supervised!({ETS, max_entries: 16}) |> ETS.store()

    idempotency_store =
      start_supervised!({Idempotency.ETS, max_entries: 16, clock: fn -> @now end})
      |> Idempotency.ETS.store()

    time = :atomics.new(1, [])
    :ok = :atomics.put(time, 1, @now)
    freshness = %{clock: fn -> :atomics.get(time, 1) end, skew: 0}

    replay = %{
      scope: :principal,
      identifier: :nonce,
      namespace: "reserve",
      timeout: 1_000,
      store: replay_store,
      spend: :caller
    }

    for {order, encoding} <- [spend_first: :digest, reserve_first: :framed] do
      idem = Atom.to_string(order)

      policy =
        policy(ctx.public, %{replay: Map.put(replay, :encoding, encoding), freshness: freshness})

      assert {:ok, signed} =
               Service.sign(post_message("/x", "{}"), spec(idem), ctx.handle,
                 clock: fn -> @created end,
                 nonce: idem
               )

      assert {:ok, %Verification{replay: %Pending{} = pending} = verified} =
               Service.verify(signed, policy)

      binding = %{
        actor: fn _ -> {:ok, :actor} end,
        tenant: :none,
        unattributed: :reject,
        profiles: [{:baselabs, :service}]
      }

      assert_error(RequestSeal.Ash.scope(verified, binding), :invalid_options, :input)

      key_opts =
        if encoding == :framed, do: [encoding: :framed, namespace: replay.namespace], else: []

      scope = {:principal, verified.principal.value}
      assert {:ok, key} = Replay.key(signed, verified, scope, :nonce, key_opts)

      assert key == pending.claim.key

      assert {:ok, record} =
               Idempotency.facts(signed, verified,
                 namespace: "operations",
                 principal: verified.principal.value,
                 retention: 60,
                 now: @now
               )

      reserve = fn -> Idempotency.reserve(idempotency_store, record, timeout: 1_000) end

      if order == :spend_first do
        assert {:ok, %Receipt{}} = Replay.spend(pending)
        assert {:reserved, _} = reserve.()
      else
        assert {:reserved, _} = reserve.()
        assert {:ok, %Receipt{}} = Replay.spend(pending)
      end

      assert :in_progress = reserve.()
      assert_error(Replay.spend(pending), :replayed, :replay)
    end

    p = policy(ctx.public, %{replay: replay, freshness: freshness})
    {:ok, signed} = sign_read(ctx.handle, "/x", nonce: "late")
    assert {:ok, %{replay: %Pending{} = pending}} = Service.verify(signed, p)

    too_short = %{p | replay: Map.put(replay, :retain_until, @created + 59)}
    assert_error(Service.verify(signed, too_short), :retention_exceeded, :replay)

    :ok = :atomics.put(time, 1, @created + 60)
    assert_error(Replay.spend(pending), :expired, :freshness)
  end

  test "verification owner death before caller spend leaves the store available", ctx do
    store = start_supervised!({ETS, max_entries: 16}) |> ETS.store()

    replay = %{
      scope: :principal,
      identifier: :nonce,
      namespace: "owner-death",
      timeout: 1_000,
      store: store,
      spend: :caller
    }

    p = policy(ctx.public, %{replay: replay})
    {:ok, signed} = sign_read(ctx.handle, "/x")
    test_pid = self()

    {owner, monitor} =
      spawn_monitor(fn ->
        send(test_pid, {:verified, self(), Service.verify(signed, p)})

        receive do
          :stop -> :ok
        end
      end)

    assert_receive {:verified, ^owner, {:ok, %{replay: %Pending{}}}}, 1_000
    Process.exit(owner, :kill)
    assert_receive {:DOWN, ^monitor, :process, ^owner, :killed}, 1_000

    verification_policy = %{p | replay: %{replay | spend: :verification}}
    assert {:ok, %{replay: %Receipt{}}} = Service.verify(signed, verification_policy)
    assert_error(Service.verify(signed, verification_policy), :replayed, :replay)
  end

  # -- helpers ----------------------------------------------------------------------------

  defp attrs(public, overrides \\ %{}) do
    Map.merge(
      %{
        origin: @origin,
        key_resolver: fn %{keyid: keyid} ->
          {:ok, %{key: public, principal: "principal:" <> keyid}}
        end,
        freshness: %{clock: fn -> @now end, skew: 5},
        replay: :not_required,
        test_keys: :reject
      },
      overrides
    )
  end

  defp policy(public, overrides \\ %{}) do
    {:ok, p} = Policy.new(attrs(public, overrides))
    p
  end

  defp spec(idempotency_key),
    do: %{
      origin: @origin,
      keyid: "tenant:00000000-0000-4000-8000-000000000001",
      idempotency_key: idempotency_key
    }

  defp read_message(path) do
    {:ok, m} = Message.request("GET", @origin <> path, [{"accept", "application/json"}], "")
    m
  end

  defp post_message(path, body) do
    {:ok, m} =
      Message.request("POST", @origin <> path, [{"content-type", "application/json"}], body)

    m
  end

  defp sign_read(handle, path, opts \\ []) do
    Service.sign(
      read_message(path),
      spec(nil),
      handle,
      Keyword.merge([clock: fn -> @created end], opts)
    )
  end

  defp explicit(message, params, handle) do
    message =
      if Enum.any?(message.fields, &(String.downcase(&1.name) == "content-digest")),
        do: message,
        else:
          elem(
            Message.request(
              message.method,
              message.scheme <> "://" <> message.authority <> message.raw_target,
              Enum.map(message.fields, &{&1.name, &1.value}),
              message.body.bytes,
              digest: ["sha-256"]
            ),
            1
          )

    {:ok, signed} =
      RequestSeal.sign(
        message,
        %{label: @label, signature_input: params, algorithm: "ed25519"},
        handle
      )

    signed
  end

  defp read_params(opts \\ []), do: params(~s[("@method" "@target-uri" "content-digest")], opts)

  defp mutation_params(opts \\ []),
    do: params(~s[("@method" "@target-uri" "content-digest" "idempotency-key")], opts)

  defp params(default_components, opts) do
    created = Keyword.get(opts, :created, @created)
    expires = Keyword.get(opts, :expires, created + 60)

    Keyword.get(opts, :components, default_components) <>
      ";created=#{created};expires=#{expires}" <>
      ~s(;nonce="#{Keyword.get(opts, :nonce, "nonce-1")}") <>
      ~s(;keyid="#{Keyword.get(opts, :keyid, "tenant:00000000-0000-4000-8000-000000000001")}") <>
      if(Keyword.get(opts, :alg, true), do: ~s(;alg="ed25519"), else: "") <>
      if(Keyword.get(opts, :tag, true), do: ~s(;tag="ba-management"), else: "") <>
      Keyword.get(opts, :extra, "")
  end

  defp headers(message), do: Map.new(message.fields, &{String.downcase(&1.name), &1.value})

  defp occurrences(message, name),
    do: for(f <- message.fields, String.downcase(f.name) == name, do: f.value)

  defp rewrite(message, name, value) do
    fields =
      Enum.map(message.fields, fn f ->
        if String.downcase(f.name) == name, do: {f.name, value}, else: {f.name, f.value}
      end)

    {:ok, m} =
      Message.request(
        message.method,
        message.scheme <> "://" <> message.authority <> message.raw_target,
        fields,
        message.body.bytes
      )

    m
  end

  defp assert_error(result, reason, layer, detail \\ nil) do
    assert {:error, %RequestSeal.Error{reason: ^reason, layer: ^layer} = error} = result
    assert error.detail == detail
    error
  end
end
