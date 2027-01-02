defmodule RequestSeal.JWEJSONTest do
  use ExUnit.Case, async: false
  alias RequestSeal.{Custody, JOSE.JWE}
  alias RequestSeal.JOSE.JWE.Coordinator
  alias RequestSeal.Test.JWEOpenBlockingCustodian
  import RequestSeal.JOSEVectors

  defmodule ObservedCustodian do
    @moduledoc false
    @behaviour Custody
    def unwrap(ref, algorithm, items, sink, context) do
      {observer, mode} = :persistent_term.get(__MODULE__)
      send(observer, :unwrap_entered)
      if mode == :raise, do: raise("private custodian diagnostic")
      Custody.Local.unwrap(ref, algorithm, items, sink, context)
    end

    def sign(_, _, _, _), do: {:error, :unsupported_operation}
    def wrap(ref, algorithm, cek, context), do: Custody.Local.wrap(ref, algorithm, cek, context)
    def public_key(ref), do: Custody.Local.public_key(ref)
    def identity(ref), do: Custody.Local.identity(ref)
    def release(ref, context), do: Custody.Local.release(ref, context)
  end

  @header [{"alg", "A256KW"}, {"enc", "A128GCM"}]
  @flat [serialization: :flattened]
  @failure {:error,
            %RequestSeal.JOSE.Error{reason: :decryption_failed, layer: :crypto, retryable: false}}

  defp policy(handle, alg \\ "A256KW", enc \\ "A128GCM") do
    %{
      algorithms: [alg],
      encryption: [enc],
      max_plaintext: 1_048_576,
      timeout: 5_000,
      resolve_timeout: 1_000,
      unwrap_timeout: 1_000,
      protected: %{expected: %{}, permitted: ~w(kid typ)},
      key_resolver: fn _ -> {:ok, %{algorithm: alg, key: handle}} end
    }
  end

  defp wrap_key, do: local({:jwe, "A256KW"}, {:aes, :crypto.strong_rand_bytes(32)})
  defp encode(value), do: RequestSeal.JOSE.Support.json_encode(value)

  defp seal(key, opts \\ @flat) do
    {:ok, wire} = JWE.encrypt_json(@header, "secret payload", [%{key: key}], opts)
    wire
  end

  defp observed(handle, mode \\ :open) do
    :persistent_term.put(ObservedCustodian, {self(), mode})
    on_exit(fn -> :persistent_term.erase(ObservedCustodian) end)
    %{handle | custodian: ObservedCustodian}
  end

  # The runtime skips call tracing in sensitive processes, which run custody and
  # authentication. The coordinator records the outcome of each authentication.
  defp authentications(open) do
    operation = {Coordinator, :result, 5}
    Code.ensure_loaded!(Coordinator)
    assert :erlang.trace_pattern(operation, true, [:local]) == 1
    :erlang.trace(:new_processes, true, [:call])

    try do
      answer = open.()
      ref = :erlang.trace_delivered(:all)
      assert_receive {:trace_delivered, :all, ^ref}, 1_000
      {answer, recorded([])}
    after
      :erlang.trace(:new_processes, false, [:call])
      :erlang.trace_pattern(operation, false, [:local])
    end
  end

  defp recorded(outcomes) do
    receive do
      {:trace, _, :call, {Coordinator, :result, [_, _, _, _, outcome]}} ->
        recorded([outcome | outcomes])
    after
      0 -> outcomes
    end
  end

  test "RFC 7520 sections 5.8, 5.10 and 5.11 open published flattened and General JWE" do
    for {file, placement} <- [
          {"5_8.key_wrap_using_aes-keywrap_with_aes-gcm.json", []},
          {"5_10.including_additional_authentication_data.json", [aad: :present]},
          {"5_11.protecting_specific_header_fields.json", [key_management: :pinned_unprotected]}
        ],
        {shape, field} <- [{:flattened, "json_flat"}, {:general, "json"}] do
      v = fixture(file)
      %{"key" => key, "alg" => alg, "enc" => enc, "plaintext" => plaintext} = v["input"]
      wire = v["output"][field]
      opts = [serialization: shape] ++ placement
      opts = if shape == :general, do: [recipient: 0] ++ opts, else: opts

      opts =
        if Keyword.has_key?(opts, :key_management),
          do: [recipient_algorithm: alg] ++ opts,
          else: opts

      assert {:ok, opened} = JWE.decrypt_json(encode(wire), jwe_policy(key, alg, enc), opts)
      assert opened.plaintext == plaintext
      assert opened.aad == if(wire["aad"], do: b64(wire["aad"]))
      assert opened.protected == wire["protected"]
    end
  end

  test "General opens one configured RSA, ECDH or AES-KW recipient with authenticated AAD" do
    rsa = local({:jwe, "RSA-OAEP-256"}, rsa(fixture("rfc7516.json")["key"]))
    {:ok, rsa_public} = Custody.public_key(rsa)
    ec = local({:jwe, "ECDH-ES+A256KW"}, {:ec, "P-256", <<1::256>>})
    {:ok, ec_public} = Custody.public_key(ec)
    symmetric = wrap_key()
    local_keys = [rsa, ec, symmetric, ec]
    keys = [rsa_public, ec_public, symmetric, ec_public]
    algs = ~w(RSA-OAEP-256 ECDH-ES+A256KW A256KW ECDH-ES+A256KW)
    rows = Enum.zip_with(keys, algs, &%{key: &1, header: [{"alg", &2}, {"kid", "label"}]})
    opts = [serialization: :general, key_management: :pinned_unprotected, aad: "context"]

    assert {:ok, wire} = JWE.encrypt_json([{"enc", "A128GCM"}], "payload", rows, opts)
    object = :json.decode(wire)
    [_, one, _, two] = object["recipients"]
    refute one["header"]["epk"] == two["header"]["epk"]
    assert byte_size(b64(object["iv"])) == 12

    for {{key, alg}, index} <- Enum.with_index(Enum.zip(local_keys, algs)) do
      opts = [
        serialization: :general,
        recipient: index,
        key_management: :pinned_unprotected,
        recipient_algorithm: alg,
        aad: {:exact, "context"}
      ]

      assert {:ok, opened} = JWE.decrypt_json(wire, policy(key, alg), opts)
      assert opened.plaintext == "payload"
      assert opened.aad == "context"
      assert opened.header == %{"enc" => "A128GCM"}
      assert opened.algorithm == alg
      refute inspect(opened) =~ ~r/payload|context|protected|label|algorithm/
    end
  end

  test "changed protected bytes, ciphertext, tag and AAD each fail authentication" do
    key = wrap_key()
    p = policy(key)
    wire = seal(key, @flat ++ [aad: "context"]) |> :json.decode()
    opts = @flat ++ [aad: :present]
    assert {:ok, _} = JWE.decrypt_json(encode(wire), p, opts)

    for {field, replacement} <- [
          {"protected",
           enc(encode(%{"alg" => "A256KW", "enc" => "A128GCM", "typ" => "changed"}))},
          {"ciphertext", enc(:binary.copy(<<0>>, byte_size(b64(wire["ciphertext"]))))},
          {"tag", enc(:binary.copy(<<0>>, 16))},
          {"aad", enc("changed")}
        ] do
      assert JWE.decrypt_json(encode(Map.put(wire, field, replacement)), p, opts) == @failure
    end
  end

  test "AAD policy gates release in absent, present and exact modes" do
    key = wrap_key()
    p = policy(key)
    without = seal(key)
    with_aad = seal(key, @flat ++ [aad: "context"])

    for {mode, absent_ok?, present_ok?} <- [
          {:absent, true, false},
          {:present, false, true},
          {{:exact, "context"}, false, true},
          {{:exact, "wrong"}, false, false}
        ] do
      opts = @flat ++ [aad: mode]
      assert match?({:ok, _}, JWE.decrypt_json(without, p, opts)) == absent_ok?
      assert match?({:ok, _}, JWE.decrypt_json(with_aad, p, opts)) == present_ok?
      empty = encode(Map.put(:json.decode(with_aad), "aad", ""))
      assert {:error, %{reason: :invalid_serialization}} = JWE.decrypt_json(empty, p, opts)
    end

    assert {:error, %{reason: :invalid_options}} =
             JWE.encrypt_json(@header, "payload", [%{key: key}], @flat ++ [aad: ""])
  end

  test "recipient indices and algorithm pins are supplied by the caller" do
    key = wrap_key()
    p = policy(key)
    flat = seal(key)
    general = seal(key, serialization: :general)
    assert JWE.decrypt_json(general, p, serialization: :general, recipient: 1) == @failure

    for {wire, opts} <- [
          {general, [serialization: :general]},
          {flat, @flat ++ [recipient: 0]},
          {flat, @flat ++ [recipient_algorithm: "A256KW"]},
          {flat, @flat ++ [key_management: :pinned_unprotected]},
          {flat, @flat ++ [key_management: :pinned_unprotected, recipient_algorithm: "A128KW"]}
        ] do
      assert {:error, %{reason: :invalid_options}} = JWE.decrypt_json(wire, p, opts)
    end

    p = %{p | algorithms: ~w(A128KW A256KW)}
    opts = @flat ++ [key_management: :pinned_unprotected, recipient_algorithm: "A128KW"]
    assert JWE.decrypt_json(flat, p, opts) == @failure
    assert JWE.decrypt_json(flat, %{p | algorithms: ["A128KW"]}, @flat) == @failure
  end

  test "disjoint headers and forbidden members are checked across every recipient" do
    key = wrap_key()
    wire = :json.decode(seal(key))
    p = policy(key)

    for {name, reason} <- [
          {"crit", :unsupported_critical_header},
          {"zip", :compression_unsupported},
          {"b64", :unsupported_header},
          {"jku", :unsupported_header},
          {"x5u", :unsupported_header},
          {"jwk", :unsupported_header}
        ],
        part <- ~w(protected unprotected header) do
      header = %{name => "refused"}

      value =
        if part == "protected",
          do: enc(encode(Map.merge(Map.new(@header), header))),
          else: header

      assert {:error, %{reason: ^reason}} =
               JWE.decrypt_json(encode(Map.put(wire, part, value)), p, @flat)
    end

    for field <- ~w(header unprotected) do
      assert {:error, %{reason: :duplicate_member}} =
               JWE.decrypt_json(encode(Map.put(wire, field, %{"enc" => "A128GCM"})), p, @flat)

      shifted =
        wire
        |> Map.put(field, %{"enc" => "A128GCM"})
        |> Map.put("protected", enc(encode(%{"alg" => "A256KW"})))

      assert {:error, %{reason: :unsupported_header}} =
               JWE.decrypt_json(encode(shifted), p, @flat)
    end

    label = %{"kid" => "label"}
    both = Map.merge(wire, %{"unprotected" => label, "header" => label})
    assert {:error, %{reason: :duplicate_member}} = JWE.decrypt_json(encode(both), p, @flat)
  end

  test "mixed forms, present-empty members and escaped duplicates fail before custody" do
    key = wrap_key()
    wire = seal(key)
    token = :json.decode(wire)
    p = %{policy(key) | key_resolver: fn _ -> flunk("structural failure entered custody") end}

    empty = [{"recipients", [%{}]}, {"header", %{}}, {"unprotected", %{}}, {"encrypted_key", ""}]

    for {field, value} <- empty do
      assert {:error, %{reason: :invalid_serialization}} =
               JWE.decrypt_json(encode(Map.put(token, field, value)), p, @flat)
    end

    duplicate = "{\"t\\u0061g\":\"ignored\"," <> binary_part(wire, 1, byte_size(wire) - 1)
    assert {:error, %{reason: :duplicate_member}} = JWE.decrypt_json(duplicate, p, @flat)

    assert {:ok, _} =
             JWE.decrypt_json(encode(Map.put(token, "extension", [nil, 7])), policy(key), @flat)
  end

  test "recipient count, wire size and configured name byte limits are inclusive" do
    key = wrap_key()
    p = policy(key)
    opts = [serialization: :general]

    for count <- [1, 32] do
      rows = List.duplicate(%{key: key}, count)
      assert {:ok, wire} = JWE.encrypt_json(@header, "payload", rows, opts)
      assert {:ok, _} = JWE.decrypt_json(wire, p, opts ++ [recipient: count - 1])
    end

    assert {:error, %{reason: :limit}} =
             JWE.encrypt_json(@header, "payload", List.duplicate(%{key: key}, 33), opts)

    wire = seal(key)
    bounded = wire <> String.duplicate(" ", 1_048_576 - byte_size(wire))
    assert {:ok, _} = JWE.decrypt_json(bounded, p, @flat)
    assert {:error, %{reason: :limit}} = JWE.decrypt_json(bounded <> " ", p, @flat)

    permitted = [String.duplicate("a", 8192), String.duplicate("b", 8192)]
    limits = %{expected: %{}, permitted: permitted}
    assert {:ok, _} = JWE.decrypt_json(wire, %{p | protected: limits}, @flat)

    too_many = %{limits | permitted: [String.duplicate("a", 9000), String.duplicate("b", 9000)]}

    assert {:error, %{reason: :invalid_policy}} =
             JWE.decrypt_json(wire, %{p | protected: too_many}, @flat)
  end

  test "protected, shared and recipient algorithm placement is explicit in both profiles" do
    key = wrap_key()
    alg = "A256KW"
    p = policy(key)
    pinned = @flat ++ [key_management: :pinned_unprotected, recipient_algorithm: alg]

    for placement <- [:protected, :shared, :recipient] do
      header = if placement == :protected, do: @header, else: [{"enc", "A128GCM"}]
      row = if placement == :recipient, do: %{key: key, header: [{"alg", alg}]}, else: %{key: key}
      opts = @flat ++ [key_management: :pinned_unprotected]
      opts = if placement == :shared, do: opts ++ [unprotected: [{"alg", alg}]], else: opts

      assert {:ok, wire} = JWE.encrypt_json(header, "plaintext", [row], opts)
      assert {:ok, _} = JWE.decrypt_json(wire, p, pinned)

      if placement == :protected do
        assert {:ok, _} = JWE.decrypt_json(wire, p, @flat)
      else
        assert {:error, %{reason: :unsupported_header}} = JWE.decrypt_json(wire, p, @flat)
      end
    end
  end

  test "malformed selected agreement parameters and forbidden multi-recipient direct modes" do
    alg = "ECDH-ES+A256KW"
    key = local({:jwe, alg}, {:ec, "P-256", <<1::256>>})
    {:ok, public} = Custody.public_key(key)
    opts = @flat ++ [key_management: :pinned_unprotected]

    row = %{key: public, header: [{"alg", alg}]}
    assert {:ok, token} = JWE.encrypt_json([{"enc", "A128GCM"}], "plaintext", [row], opts)

    wire = :json.decode(token)
    p = policy(key, alg)
    open_opts = opts ++ [recipient_algorithm: alg]
    assert {:ok, _} = JWE.decrypt_json(token, p, open_opts)

    for {member, bad} <- [{"epk", %{"kty" => "oct"}}, {"apu", "!"}, {"apv", "!"}] do
      changed = put_in(wire["header"][member], bad)
      assert JWE.decrypt_json(encode(changed), p, open_opts) == @failure
    end

    for field <- ["apu", "apv"] do
      exact = row.header ++ [{field, enc(:binary.copy("x", 1_024))}]
      over = row.header ++ [{field, enc(:binary.copy("x", 1_025))}]

      assert {:ok, at_limit} =
               JWE.encrypt_json([{"enc", "A128GCM"}], "plaintext", [%{row | header: exact}], opts)

      assert {:ok, %{plaintext: "plaintext"}} = JWE.decrypt_json(at_limit, p, open_opts)

      assert {:error, %{reason: :invalid_header}} =
               JWE.encrypt_json([{"enc", "A128GCM"}], "plaintext", [%{row | header: over}], opts)
    end

    for direct <- ["dir", "ECDH-ES"] do
      common = Map.drop(wire, ["header", "encrypted_key"])
      rows = [%{"header" => %{"alg" => direct}}, Map.take(wire, ["header", "encrypted_key"])]

      opts = [
        serialization: :general,
        key_management: :pinned_unprotected,
        recipient: 1,
        recipient_algorithm: alg
      ]

      assert {:error, %{reason: :algorithm_not_permitted}} =
               JWE.decrypt_json(encode(Map.put(common, "recipients", rows)), p, opts)
    end
  end

  test "single direct modes omit their encrypted key and present-empty remains invalid" do
    direct = fixture("5_6.direct_encryption_using_aes-gcm.json")
    [protected, "", iv, ct, tag] = String.split(direct["output"]["compact"], ".")
    token = %{"protected" => protected, "iv" => iv, "ciphertext" => ct, "tag" => tag}
    p = jwe_policy(direct["input"]["key"], "dir", "A128GCM")
    expected = direct["input"]["plaintext"]
    assert {:ok, %{plaintext: ^expected}} = JWE.decrypt_json(encode(token), p, @flat)
    empty = encode(Map.put(token, "encrypted_key", ""))
    assert {:error, %{reason: :invalid_serialization}} = JWE.decrypt_json(empty, p, @flat)

    alg = "ECDH-ES"
    key = local({:jwe, alg}, {:ec, "P-256", <<1::256>>})
    {:ok, public} = Custody.public_key(key)
    header = [{"alg", alg}, {"enc", "A128GCM"}]

    assert {:ok, wire} = JWE.encrypt_json(header, "direct agreement", [%{key: public}], @flat)
    refute Map.has_key?(:json.decode(wire), "encrypted_key")

    assert {:ok, %{plaintext: "direct agreement"}} =
             JWE.decrypt_json(wire, policy(key, alg), @flat)
  end

  test "one failed wrap emits no envelope" do
    key = wrap_key()
    failed = wrap_key()
    :ok = Custody.release(failed)
    rows = [%{key: key}, %{key: failed}]

    assert {:error, %{reason: :signer_failed, layer: :crypto}} =
             JWE.encrypt_json(@header, "plaintext", rows, serialization: :general)
  end

  test "wire and producer bound AAD, headers, recipient rows and structural extensions" do
    key = wrap_key()
    p = policy(key)
    aad = String.duplicate("x", 16_384)
    wire = seal(key, @flat ++ [aad: aad])
    assert {:ok, %{aad: ^aad}} = JWE.decrypt_json(wire, p, @flat ++ [aad: {:exact, aad}])

    assert {:error, %{reason: :limit}} =
             JWE.encrypt_json(@header, "plaintext", [%{key: key}], @flat ++ [aad: aad <> "x"])

    plain = seal(key)
    root = :json.decode(plain)
    assert {:ok, _} = JWE.decrypt_json(encode(Map.put(root, "extension", aad)), p, @flat)

    oversized = [
      {"extension", aad <> "x"},
      {"aad", enc(aad <> "x")},
      {"encrypted_key", enc(:binary.copy(<<0>>, 1025))}
    ]

    for {name, value} <- oversized do
      assert {:error, %{reason: :limit}} =
               JWE.decrypt_json(encode(Map.put(root, name, value)), p, @flat)
    end

    oversized_for_wrap = encode(Map.put(root, "encrypted_key", enc(:binary.copy(<<0>>, 1024))))
    assert JWE.decrypt_json(oversized_for_wrap, p, @flat) == @failure

    for field <- ["header", "unprotected"] do
      bounded = %{"kid" => String.duplicate("x", 16_374)}
      assert byte_size(encode(bounded)) == 16_384
      assert {:ok, _} = JWE.decrypt_json(encode(Map.put(root, field, bounded)), p, @flat)
      oversized = Map.update!(bounded, "kid", &(&1 <> "x"))

      assert {:error, %{reason: :limit}} =
               JWE.decrypt_json(encode(Map.put(root, field, oversized)), p, @flat)
    end

    general = :json.decode(seal(key, serialization: :general))
    [row] = general["recipients"]

    too_many = encode(%{general | "recipients" => List.duplicate(row, 33)})

    assert {:error, %{reason: :limit}} =
             JWE.decrypt_json(too_many, p, serialization: :general, recipient: 0)
  end

  test "protected header, content, IV and tag widths, object count and container depth" do
    key = wrap_key()
    p = policy(key)
    base_pairs = @header ++ [{"typ", ""}]
    room = 16_384 - byte_size(encode(Map.new(base_pairs)))
    exact_header = @header ++ [{"typ", :binary.copy("x", room)}]
    large_header = @header ++ [{"typ", :binary.copy("x", room + 1)}]
    assert {:ok, raw} = JWE.encrypt_json(exact_header, "42", [%{key: key}], @flat)
    assert byte_size(:json.decode(raw)["protected"]) == 21_846
    assert {:ok, _} = JWE.decrypt_json(raw, %{p | max_plaintext: 2}, @flat)
    assert {:error, %{reason: :limit}} = JWE.decrypt_json(raw, %{p | max_plaintext: 1}, @flat)

    assert {:error, %{reason: :limit}} =
             JWE.encrypt_json(large_header, "42", [%{key: key}], @flat)

    root = :json.decode(seal(key))

    for {member, width, reason} <- [{"iv", 13, :invalid_iv}, {"tag", 17, :invalid_tag}] do
      bad = encode(Map.put(root, member, enc(:binary.copy(<<0>>, width))))
      assert {:error, %{reason: ^reason}} = JWE.decrypt_json(bad, p, @flat)
    end

    for count <- [64, 65] do
      members = Map.new(1..(count - map_size(root)), fn n -> {Integer.to_string(n), nil} end)
      framed = encode(Map.merge(root, members))
      assert match?({:ok, _}, JWE.decrypt_json(framed, p, @flat)) == (count == 64)
    end

    for depth <- [6, 7] do
      extension = Enum.reduce(1..depth, "leaf", fn _, nested -> [nested] end)
      input = encode(Map.put(root, "extension", extension))
      assert match?({:ok, _}, JWE.decrypt_json(input, p, @flat)) == (depth == 6)
    end

    for count <- [64, 65] do
      framed = encode(Map.put(root, "extension", List.duplicate(nil, count)))
      assert match?({:ok, _}, JWE.decrypt_json(framed, p, @flat)) == (count == 64)
    end

    for depth <- [3, 4] do
      nested = Enum.reduce(1..depth, "leaf", fn _, list -> [list] end)
      framed = encode(Map.put(root, "header", %{"extension" => nested}))
      assert match?({:ok, _}, JWE.decrypt_json(framed, p, @flat)) == (depth == 3)
    end

    for size <- [16_384, 16_385] do
      extension = :binary.copy("x", size)
      framed = encode(Map.put(root, extension, nil))
      assert match?({:ok, _}, JWE.decrypt_json(framed, p, @flat)) == (size == 16_384)

      digits = :binary.copy("1", size)
      base = encode(root)
      framed = binary_part(base, 0, byte_size(base) - 1) <> ",\"extension\":" <> digits <> "}"
      assert match?({:ok, _}, JWE.decrypt_json(framed, p, @flat)) == (size == 16_384)
    end
  end

  test "unprotected labels cannot satisfy protected expectations and AAD gates object decoding" do
    key = wrap_key()
    opts = @flat ++ [aad: "context", unprotected: [{"kid", "peer"}]]
    assert {:ok, wire} = JWE.encrypt_json(@header, "not a JSON object", [%{key: key}], opts)
    p = Map.put(policy(key), :content, :object)

    assert JWE.decrypt_json(wire, p, @flat ++ [aad: {:exact, "different"}]) == @failure

    assert {:error, %{reason: :invalid_header}} =
             JWE.decrypt_json(wire, p, @flat ++ [aad: {:exact, "context"}])

    expect_kid = %{p | protected: %{expected: %{"kid" => "peer"}, permitted: []}}

    assert {:error, %{reason: :protected_mismatch}} =
             JWE.decrypt_json(wire, expect_kid, @flat ++ [aad: {:exact, "context"}])
  end

  test "producer envelope size and configured expectation bounds refuse one extra byte" do
    key = wrap_key()
    rows = [%{key: key}]
    assert {:ok, blank} = JWE.encrypt_json(@header, "", rows, @flat)
    maximum = div((1_048_576 - byte_size(blank)) * 3, 4)
    data = :binary.copy("x", maximum)

    assert {:ok, wire} = JWE.encrypt_json(@header, data, rows, @flat)
    assert byte_size(wire) in 1_048_575..1_048_576

    assert {:error, %{reason: :limit}} = JWE.encrypt_json(@header, data <> "x", rows, @flat)

    small = seal(key)
    p = policy(key)

    for {size, reason} <- [{16_374, :protected_mismatch}, {16_375, :invalid_policy}] do
      expected = %{"kid" => :binary.copy("x", size)}
      configured = %{p | protected: %{expected: expected, permitted: []}}
      assert {:error, %{reason: ^reason}} = JWE.decrypt_json(small, configured, @flat)
    end

    for {count, reason} <- [{64, :protected_mismatch}, {65, :invalid_policy}] do
      names = Enum.map(1..count, &Integer.to_string/1)
      configured = %{p | protected: %{expected: Map.new(names, &{&1, nil}), permitted: []}}
      assert {:error, %{reason: ^reason}} = JWE.decrypt_json(small, configured, @flat)
      configured = %{p | protected: %{expected: %{}, permitted: names}}
      assert match?({:ok, _}, JWE.decrypt_json(small, configured, @flat)) == (count == 64)
    end
  end

  test "resolver refusal, fault, expiry and wrong handle use one authentication and no unwrap" do
    key = wrap_key()
    wire = seal(key)
    other = observed(local({:jwe, "A128KW"}, {:aes, :crypto.strong_rand_bytes(16)}))
    parent = self()

    for answer <- [:refuse, :raise, :wait, :wrong_handle] do
      resolver = fn _ ->
        send(parent, {:resolved, answer})

        case answer do
          :refuse -> :error
          :raise -> raise "private callback diagnostic"
          :wait -> Process.sleep(:infinity)
          :wrong_handle -> {:ok, %{algorithm: "A256KW", key: other}}
        end
      end

      p = %{policy(key) | key_resolver: resolver, resolve_timeout: 200}
      opened = authentications(fn -> JWE.decrypt_json(wire, p, @flat) end)
      assert opened == {@failure, [:failed]}
      assert_received {:resolved, ^answer}
      refute_received {:resolved, _}
      refute_received :unwrap_entered
    end
  end

  test "wrong key, unwrap fault and expiry each attempt one unwrap and one authentication" do
    key = wrap_key()
    wire = seal(key)

    for {handle, mode} <- [{wrap_key(), :open}, {key, :raise}] do
      p = policy(observed(handle, mode))
      opened = authentications(fn -> JWE.decrypt_json(wire, p, @flat) end)
      assert opened == {@failure, [:failed]}
      assert_receive :unwrap_entered, 1_000
      refute_received :unwrap_entered
    end

    observer_key = {JWEOpenBlockingCustodian, :observer}
    :persistent_term.put(observer_key, self())
    on_exit(fn -> :persistent_term.erase(observer_key) end)

    p = %{policy(%{key | custodian: JWEOpenBlockingCustodian}) | unwrap_timeout: 100}
    opened = authentications(fn -> JWE.decrypt_json(wire, p, @flat) end)
    assert opened == {@failure, [:failed]}
    assert_receive {:custody_entered, pid}, 1_000
    refute Process.alive?(pid)
    refute_received {:custody_entered, _}
  end

  test "caller death ends the one selected resolver" do
    key = wrap_key()
    wire = seal(key)
    parent = self()

    resolve = fn _ ->
      send(parent, {:resolver, self()})
      Process.sleep(:infinity)
    end

    p = %{policy(key) | key_resolver: resolve}

    {caller, ref} =
      spawn_monitor(fn -> send(parent, {:result, JWE.decrypt_json(wire, p, @flat)}) end)

    assert_receive {:resolver, resolver}, 1_000
    resolver_ref = Process.monitor(resolver)
    Process.exit(caller, :kill)
    assert_receive {:DOWN, ^ref, :process, ^caller, :killed}
    assert_receive {:DOWN, ^resolver_ref, :process, ^resolver, :killed}, 1_000
    refute_received {:result, _}
  end

  test "late resolution adds no custody or authentication and JSON open emits no telemetry" do
    key = wrap_key()
    wire = seal(key)
    observer = self()
    events = [[:request_seal, :jose, :content_authentication], [:request_seal, :custody, :unwrap]]
    id = {__MODULE__, make_ref()}

    relay = fn event, _, _, pid -> send(pid, {:event, event}) end
    :ok = :telemetry.attach_many(id, events, relay, observer)

    on_exit(fn -> :telemetry.detach(id) end)

    p = policy(key)
    assert {:ok, _} = JWE.decrypt_json(wire, p, @flat)

    resolve = fn request ->
      send(observer, {:late_resolver, self()})
      Process.sleep(300)
      p.key_resolver.(request)
    end

    assert JWE.decrypt_json(wire, %{p | resolve_timeout: 150, key_resolver: resolve}, @flat) ==
             @failure

    assert_received {:late_resolver, pid}
    refute Process.alive?(pid)
    refute_received {:event, _}

    assert {:ok, compact} = JWE.encrypt(@header, "plain", key)
    assert {:ok, _} = JWE.decrypt(compact, p)
    assert_received {:event, [:request_seal, :jose, :content_authentication]}
    assert_received {:event, [:request_seal, :custody, :unwrap]}
  end

  test "a resolver completing within R still gets the unwrap budget" do
    key = wrap_key()
    wire = seal(key)
    p = policy(key)

    until_r = fn request ->
      Process.sleep(360)
      p.key_resolver.(request)
    end

    p = %{p | resolve_timeout: 500, key_resolver: until_r}

    assert {{:ok, %{plaintext: "secret payload"}}, [:ok]} =
             authentications(fn -> JWE.decrypt_json(wire, p, @flat) end)
  end
end
