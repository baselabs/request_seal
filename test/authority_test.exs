# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.AuthorityTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Authority, Custody, Error, FieldOccurrence, Message}
  alias RequestSeal.Custody.Local

  @origin "https://authority.example.test"
  @installation "00000000-0000-4000-8000-000000000001.1"
  @keyid "deployment/primary@1"
  @clock 1_700_000_000
  @options [clock: &__MODULE__.clock/0, nonce: "authority-1"]

  @read ~w("@method" "@target-uri" "bounded-authority-version" "bounded-authority-installation" "content-digest")
  @mutation ~w("@method" "@target-uri" "content-type" "content-digest" "bounded-authority-version" "bounded-authority-installation" "idempotency-key")
  @with_grant @mutation ++ ~w("ba-grant" "ba-proof")
  @content_type {"content-type", "application/vnd.api+json"}
  @body ~s({"data":{"type":"decisions"}})

  def clock, do: @clock

  setup do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, signer} = Local.new("ed25519", {:ed25519, seed})
    {:ok, key} = Custody.public_key(signer)
    on_exit(fn -> Local.release(signer) end)
    %{signer: signer, key: key}
  end

  test "a signed read verifies the installation as a raw value", %{signer: signer, key: key} do
    assert {:ok, signed} = Authority.sign(request("GET"), spec(), signer, @options)

    assert {:ok, verification} = Authority.verify(signed, policy(key))

    assert verification.profile == %{
             name: {:baselabs, :authority},
             kind: :read,
             grant: false,
             installation: @installation
           }

    assert verification.principal == %{kind: {:baselabs, :authority_principal}, value: "sender"}
    assert verification.signature.keyid == @keyid
    assert verification.authorization == :not_evaluated
    assert verification.replay == :not_required
  end

  test "a correct peer's created inside the clock interval is accepted", ctx do
    {:ok, signed} = Authority.sign(request("GET"), spec(), ctx.signer, @options)

    verify = fn interval ->
      Authority.verify(
        signed,
        policy(ctx.key, %{freshness: %{clock: fn -> interval end, skew: 1}})
      )
    end

    assert {:ok, _} = verify.({@clock - 4, @clock + 2})

    assert {:error, %Error{reason: :created_in_future, layer: :freshness}} =
             verify.({@clock - 8, @clock - 2})
  end

  test "signing enforces the ten-digit expiry ceiling", %{signer: signer} do
    assert {:error, %Error{layer: :freshness, reason: :invalid_clock}} =
             Authority.sign(request("GET"), spec(), signer,
               clock: fn -> 9_999_999_999 end,
               lifetime: 1
             )
  end

  test "POST and PATCH verify with or without the opaque grant pair", ctx do
    for method <- ["POST", "PATCH"], grant <- [nil, %{grant: "a.b.c", proof: "d.e.f"}] do
      spec = %{spec() | idempotency_key: "a key", grant: grant}
      {:ok, signed} = Authority.sign(mutation(method), spec, ctx.signer, @options)
      assert {:ok, verified} = Authority.verify(signed, policy(ctx.key))
      assert %{kind: :mutation, grant: has_grant, installation: @installation} = verified.profile
      assert has_grant == (grant != nil)
      assert verified.signature.covered == if(grant == nil, do: @mutation, else: @with_grant)
    end
  end

  test "idempotency uses bounded printable bytes without outer spaces", ctx do
    for value <- [String.duplicate("k", 255), "interior space"] do
      spec = %{spec() | idempotency_key: value}
      assert {:ok, signed} = Authority.sign(mutation(), spec, ctx.signer, @options)
      assert {:ok, _} = Authority.verify(signed, policy(ctx.key))
    end

    spec = %{spec() | idempotency_key: "original"}
    {:ok, signed} = Authority.sign(mutation(), spec, ctx.signer, @options)

    for value <- [String.duplicate("k", 256), " leading", "trailing ", <<9>>] do
      assert {:error, %Error{reason: :invalid_idempotency_key, layer: :profile}} =
               Authority.sign(mutation(), %{spec | idempotency_key: value}, ctx.signer, @options)

      message = signed |> field("idempotency-key", value) |> seal(@mutation, ctx.signer)

      assert {:error, %Error{reason: :invalid_idempotency_key, layer: :profile}} =
               Authority.verify(message, policy(ctx.key))
    end

    for value <- [<<1>>, <<255>>] do
      assert {:error, %Error{reason: :invalid_idempotency_key, layer: :profile}} =
               Authority.sign(mutation(), %{spec | idempotency_key: value}, ctx.signer, @options)
    end

    assert {:error, %Error{reason: :invalid_idempotency_key, layer: :profile}} =
             signed |> field("idempotency-key", <<255>>) |> Authority.verify(policy(ctx.key))
  end

  test "installation is a single canonical UUID and positive 18-digit epoch", ctx do
    name = "bounded-authority-installation"
    {:ok, signed} = Authority.sign(request("GET"), spec(), ctx.signer, @options)
    uuid = "ffffffff-ffff-ffff-ffff-ffffffffffff"

    for value <- [
          String.upcase(uuid) <> ".1",
          uuid <> ".0",
          uuid <> ".01",
          uuid <> ".1234567890123456789",
          uuid <> ".1, " <> uuid <> ".2",
          uuid <> ". 1"
        ] do
      assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_installation}} =
               Authority.sign(
                 request("GET"),
                 %{spec() | installation: value},
                 ctx.signer,
                 @options
               )

      tampered = signed |> field(name, value) |> seal(@read, ctx.signer)

      assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_installation}} =
               Authority.verify(tampered, policy(ctx.key))
    end

    uncovered = List.delete(@read, ~s["bounded-authority-installation"])

    for tampered <- [
          seal(signed, uncovered, ctx.signer),
          signed |> drop(name) |> seal(uncovered, ctx.signer)
        ] do
      assert {:error, %Error{layer: :profile}} = Authority.verify(tampered, policy(ctx.key))
    end

    duplicate = %{
      signed
      | fields: signed.fields ++ [occurrence("Bounded-Authority-Installation", @installation)]
    }

    assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_installation}} =
             Authority.verify(duplicate, policy(ctx.key))

    assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_installation}} =
             Authority.sign(
               request("GET", [{"Bounded-Authority-Installation", @installation}]),
               spec(),
               ctx.signer,
               @options
             )
  end

  test "grants and proofs have a 65,536-byte ceiling", ctx do
    for field <- [:grant, :proof] do
      pair = %{grant: "a.b.c", proof: "d.e.f"}
      largest = String.duplicate("a", 65_532) <> ".b.c"
      spec = %{spec() | idempotency_key: "retry-1", grant: Map.put(pair, field, largest)}
      assert {:ok, signed} = Authority.sign(mutation(), spec, ctx.signer, @options)
      assert {:ok, %{profile: %{grant: true}}} = Authority.verify(signed, policy(ctx.key))

      assert {:error, %Error{reason: :invalid_header, layer: :profile}} =
               Authority.sign(
                 mutation(),
                 %{spec | grant: Map.put(pair, field, largest <> "a")},
                 ctx.signer,
                 @options
               )
    end
  end

  test "version requires a real date and an optional canonical positive suffix", ctx do
    for version <- ["2026-11-26", "2026-11-26.1"] do
      assert {:ok, signed} =
               Authority.sign(request("GET"), %{spec() | version: version}, ctx.signer, @options)

      assert {:ok, _} = Authority.verify(signed, policy(ctx.key))
    end

    {:ok, signed} = Authority.sign(request("GET"), spec(), ctx.signer, @options)

    for version <- ["2026-11-26.0", "2026-11-26.01", "2026-02-30"] do
      assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_version}} =
               Authority.sign(request("GET"), %{spec() | version: version}, ctx.signer, @options)

      signed = signed |> field("bounded-authority-version", version) |> seal(@read, ctx.signer)

      assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_version}} =
               Authority.verify(signed, policy(ctx.key))
    end
  end

  test "each position in each component order is enforced before crypto", ctx do
    read = {request("GET"), spec(), @read}
    post = {mutation(), %{spec() | idempotency_key: "retry"}, @mutation}

    patch =
      {mutation("PATCH"),
       %{spec() | idempotency_key: "retry", grant: %{grant: "a.b.c", proof: "d.e.f"}},
       @with_grant}

    for {message, spec, components} <- [read, post, patch] do
      {:ok, signed} = Authority.sign(message, spec, ctx.signer, @options)

      for index <- 0..(length(components) - 2) do
        first = Enum.at(components, index)
        second = Enum.at(components, index + 1)

        reordered =
          components |> List.replace_at(index, second) |> List.replace_at(index + 1, first)

        assert {:error, %Error{reason: :invalid_signature_params, layer: :profile}} =
                 signed |> seal(reordered, ctx.signer) |> Authority.verify(policy(ctx.key))
      end
    end
  end

  test "the exact label, tag, algorithm, parameter order and window are enforced", ctx do
    spec = spec()
    message = request("GET")

    {:ok, signed} =
      Authority.sign(message, spec, ctx.signer, Keyword.put(@options, :lifetime, 300))

    assert {:ok, _} = Authority.verify(signed, policy(ctx.key))

    assert {:error, %Error{reason: :window_exceeded}} =
             signed
             |> seal(@read, ctx.signer, &String.replace(&1, "1700000060", "1700000301"))
             |> Authority.verify(policy(ctx.key))

    wrong = fn params -> String.replace(params, ~s[tag="ba-authority"], ~s[tag="other"]) end

    assert {:error, %Error{reason: :invalid_signature_params}} =
             signed |> seal(@read, ctx.signer, wrong) |> Authority.verify(policy(ctx.key))

    reordered = fn params ->
      String.replace(
        params,
        "created=1700000000;expires=1700000060",
        "expires=1700000060;created=1700000000"
      )
    end

    assert {:error, %Error{reason: :invalid_signature_params}} =
             signed |> seal(@read, ctx.signer, reordered) |> Authority.verify(policy(ctx.key))

    read_input = header(signed, "signature-input")

    wrong_alg =
      field(
        signed,
        "signature-input",
        String.replace(read_input, ~s[alg="ed25519"], ~s[alg="hmac-sha256"])
      )

    assert {:error, %Error{layer: :profile}} = Authority.verify(wrong_alg, policy(ctx.key))

    wrong_label =
      signed
      |> field("signature-input", String.replace_prefix(read_input, "ba-authority", "other"))
      |> field(
        "signature",
        String.replace_prefix(header(signed, "signature"), "ba-authority", "other")
      )

    assert {:error, %Error{reason: :unexpected_label}} =
             Authority.verify(wrong_label, policy(ctx.key))
  end

  test "method, origin, body and digest checks are separate", ctx do
    assert {:error, %Error{reason: :method_not_permitted}} =
             Authority.sign(request("PUT"), spec(), ctx.signer, @options)

    assert {:error, %Error{reason: :body_not_empty}} =
             Authority.sign(request("GET", [], @body), spec(), ctx.signer, @options)

    {:ok, signed} =
      Authority.sign(mutation(), %{spec() | idempotency_key: "retry-1"}, ctx.signer, @options)

    assert {:error, %Error{reason: :target_mismatch}} =
             Authority.verify(signed, policy(ctx.key, %{origin: "https://other.example.test"}))

    {:ok, other} = Message.request("POST", @origin <> "/api/decisions?x=%2F", [], "different")

    assert {:error, %Error{reason: :digest_mismatch, layer: :content}} =
             Authority.verify(%{signed | body: other.body}, policy(ctx.key))

    assert {:error, %Error{reason: :invalid_header, detail: :content_digest}} =
             Authority.verify(field(signed, "content-digest", "sha-256=:nope:"), policy(ctx.key))

    assert {:error, %Error{reason: :invalid_header, detail: :content_type}} =
             Authority.sign(
               mutation("POST", [@content_type, @content_type]),
               %{spec() | idempotency_key: "retry"},
               ctx.signer,
               @options
             )
  end

  test "the replay commitment runs once after authenticated coverage and body checks", ctx do
    {:ok, pid} = start_supervised({RequestSeal.Replay.ETS, max_entries: 16})
    test_pid = self()

    replay = %{
      identifier: :nonce,
      namespace: "authority-tests",
      commitment: fn facts ->
        send(test_pid, {:commitment, facts})
        {:ok, facts.identifier}
      end,
      store: RequestSeal.Replay.ETS.store(pid),
      timeout: 1_000
    }

    policy = policy(ctx.key, %{replay: replay})
    {:ok, signed} = Authority.sign(request("GET"), spec(), ctx.signer, @options)
    bad_target = %{signed | raw_target: "/api/other"}
    assert {:error, %Error{layer: :crypto}} = Authority.verify(bad_target, policy)
    refute_received {:commitment, _}

    assert {:ok, %{replay: %RequestSeal.Replay.Receipt{}}} = Authority.verify(signed, policy)

    assert_received {:commitment,
                     %{
                       profile: %{installation: @installation},
                       identifier: "authority-1",
                       keyid: @keyid,
                       principal: "sender",
                       created: @clock,
                       expires: 1_700_000_060
                     }}

    refute_received {:commitment, _}

    resolver = fn _ ->
      {:ok, %{key: ctx.key, principal: "sender", credential_id: "credential"}}
    end

    replay = %{replay | namespace: "authority-credential"}
    policy = policy(ctx.key, %{replay: replay, key_resolver: resolver})

    assert {:ok, %{replay: %RequestSeal.Replay.Receipt{}}} = Authority.verify(signed, policy)
    assert_received {:commitment, %{credential_id: "credential", issued_for: nil}}
  end

  test "request policies check their exact keys and refuse owned trailers", ctx do
    policy = policy(ctx.key)
    message = request("GET")
    {:ok, signed} = Authority.sign(message, spec(), ctx.signer, @options)

    for malformed <- [Map.put(policy, :extra, 1), Map.delete(policy, :origin)] do
      assert {:error, %Error{reason: :invalid_policy, layer: :input, detail: nil}} =
               Authority.verify(signed, malformed)
    end

    {:ok, trailer} =
      FieldOccurrence.new(%{name: "BA-Proof", value: "a.b.c", section: :trailers})

    assert {:error, %Error{reason: :invalid_header, layer: :profile, detail: :ba_proof}} =
             Authority.sign(%{message | trailers: [trailer]}, spec(), ctx.signer, @options)

    assert {:error, %Error{reason: :invalid_header, layer: :profile, detail: :ba_proof}} =
             Authority.verify(%{signed | trailers: [trailer]}, policy)
  end

  test "request signing rejects malformed identifiers and existing signatures", ctx do
    message = request("GET")

    assert {:error, %Error{reason: :invalid_keyid, layer: :profile, detail: nil}} =
             Authority.sign(message, %{spec() | keyid: "key~1"}, ctx.signer, @options)

    assert {:error, %Error{reason: :invalid_nonce, layer: :profile, detail: nil}} =
             Authority.sign(message, spec(), ctx.signer, nonce: "invalid nonce")

    assert {:error, %Error{reason: :idempotency_key_required, layer: :profile, detail: nil}} =
             Authority.sign(mutation(), spec(), ctx.signer, @options)

    {:ok, signed} = Authority.sign(message, spec(), ctx.signer, @options)

    assert {:error, %Error{reason: :label_in_use, layer: :fields, detail: nil}} =
             Authority.sign(signed, spec(), ctx.signer, @options)

    generic = %{label: "other", signature_input: ~s[("@method")], algorithm: "ed25519"}
    {:ok, other} = RequestSeal.sign(message, generic, ctx.signer)

    assert {:error, %Error{reason: :unexpected_label, layer: :profile, detail: nil}} =
             Authority.sign(other, spec(), ctx.signer, @options)

    assert {:error, %Error{reason: :limit, layer: :input, detail: nil}} =
             signed
             |> add_signature_member("signature-input")
             |> add_signature_member("signature")
             |> Authority.verify(policy(ctx.key))
  end

  test "grant and proof are paired on writes and refused on reads", ctx do
    {:ok, signed} =
      Authority.sign(
        mutation(),
        %{spec() | idempotency_key: "write", grant: %{grant: "a.b.c", proof: "d.e.f"}},
        ctx.signer,
        @options
      )

    for name <- ["ba-proof", "ba-grant"] do
      assert {:error, %Error{reason: :incomplete_grant, layer: :profile, detail: nil}} =
               signed |> drop(name) |> Authority.verify(policy(ctx.key))
    end

    {:ok, signed} = Authority.sign(request("GET"), spec(), ctx.signer, @options)

    for name <- ["ba-proof", "ba-grant"] do
      assert {:error, %Error{reason: :unexpected_grant, layer: :profile, detail: nil}} =
               signed |> field(name, "a.b.c") |> Authority.verify(policy(ctx.key))
    end

    assert {:error, %Error{reason: :unexpected_idempotency_key, layer: :profile, detail: nil}} =
             signed |> field("idempotency-key", "read") |> Authority.verify(policy(ctx.key))
  end

  defp mutation(method \\ "POST", fields \\ [@content_type]), do: request(method, fields, @body)

  defp seal(message, components, signer, transform \\ &Function.identity/1) do
    message = message |> drop("signature-input") |> drop("signature")
    component_list = Enum.join(components, " ")

    params =
      ~s[(#{component_list});created=1700000000;expires=1700000060;nonce="authority-1";keyid="#{@keyid}";alg="ed25519";tag="ba-authority"]

    {:ok, signed} =
      RequestSeal.sign(
        message,
        %{label: "ba-authority", signature_input: transform.(params), algorithm: "ed25519"},
        signer
      )

    signed
  end

  defp occurrence(name, value) do
    {:ok, field} = FieldOccurrence.new(%{name: name, value: value, section: :headers})
    field
  end

  defp add_signature_member(message, name) do
    original = header(message, name)
    second = String.replace_prefix(original, "ba-authority=", "other=")
    field(message, name, original <> ", " <> second)
  end

  defp field(message, name, value) do
    message = drop(message, name)
    %{message | fields: message.fields ++ [occurrence(name, value)]}
  end

  defp drop(message, name),
    do: %{message | fields: Enum.reject(message.fields, &(String.downcase(&1.name) == name))}

  defp header(message, name),
    do:
      Enum.find_value(message.fields, fn f -> if String.downcase(f.name) == name, do: f.value end)

  defp request(method, fields \\ [], body \\ "") do
    {:ok, message} = Message.request(method, @origin <> "/api/decisions?x=%2F", fields, body)
    message
  end

  defp spec do
    %{
      origin: @origin,
      keyid: @keyid,
      version: "2026-11-26",
      installation: @installation,
      idempotency_key: nil,
      grant: nil
    }
  end

  defp policy(key, changes \\ %{}) do
    attrs = %{
      origin: @origin,
      key_resolver: fn %{keyid: @keyid} -> {:ok, %{key: key, principal: "sender"}} end,
      freshness: %{clock: &__MODULE__.clock/0, skew: 0},
      replay: :not_required,
      test_keys: :reject
    }

    {:ok, policy} = Authority.Policy.new(Map.merge(attrs, changes))
    policy
  end
end
