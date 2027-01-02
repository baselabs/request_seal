defmodule RequestSeal.JOSE.JWSJsonTest do
  use ExUnit.Case, async: true
  alias RequestSeal.{Crypto, KeyHandle, PublicKey}
  alias RequestSeal.Custody.Local
  alias RequestSeal.JOSE.{Error, JWS}
  alias RequestSeal.JOSE.JWS.JsonResult
  import RequestSeal.JOSEVectors, only: [enc: 1, b64: 1]

  @flat [serialization: :flattened]
  @general [serialization: :general]
  @alg {:jws, "EdDSA"}
  @max 1_048_576

  defmodule ShortSignature do
    def sign(ref, alg, input, _) do
      {:ok, signature} = Crypto.sign(alg, input, {:ed25519, ref.()})
      {:ok, binary_part(signature, 0, 63)}
    end

    def public_key(_), do: {:error, :no_public_key}
    def identity(_), do: {:error, :unavailable}
  end

  defp create do
    {public_raw, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, key} = Local.new(@alg, {:ed25519, seed})
    {:ok, public} = PublicKey.import({:ed25519, public_raw}, :raw)
    protected = ~s({ "alg" : "EdDSA" })
    signer = %{key: key, protected: {:json, protected}}
    payload = "original payload"
    {:ok, wire} = JWS.sign_json(payload, [signer], @flat)
    {signer, policy(public), payload, wire}
  end

  defp policy(key, expected \\ %{}) do
    %{
      algorithms: ["EdDSA"],
      timeout: 5_000,
      protected: %{expected: expected, permitted: [], embedded_key: :refuse},
      key_resolver: fn _ -> {:ok, %{algorithm: "EdDSA", key: key}} end
    }
  end

  defp observe(policy) do
    owner = self()
    ref = make_ref()

    observing = fn request ->
      send(owner, {ref, request})
      policy.key_resolver.(request)
    end

    {%{policy | key_resolver: observing}, ref}
  end

  defp wire(value), do: value |> :json.encode() |> IO.iodata_to_binary()

  test "flattened preserves exact protected bytes and exposes only protected evidence" do
    {%{protected: {:json, protected}}, policy, payload, signed} = create()
    segment = enc(protected)

    assert {:ok,
            %JsonResult{
              serialization: :flattened,
              payload: ^payload,
              signatures: [%{header: %{"alg" => "EdDSA"}, protected: ^segment}]
            } = result} = JWS.verify_json(signed, policy, @flat)

    refute inspect(result) =~ segment
    refute inspect(result) =~ payload
    assert {:error, %Error{reason: :unsupported_serialization}} = JWS.verify(signed, policy)
  end

  test "attached and detached empty payloads include assigned verification" do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, key} = Local.new(@alg, {:ed25519, seed})
    {:ok, assigned} = Local.new(@alg, {:ed25519, seed}, issued_for: :audit)
    signer = %{key: key, protected: {:pairs, [{"alg", "EdDSA"}]}}
    policy = Map.put(policy(assigned), :require_issued_for, :audit)

    for detached <- [false, true] do
      assert {:ok, signed} =
               JWS.sign_json("", [signer], detached: detached, serialization: :flattened)

      opts = if detached, do: [{:detached_payload, ""} | @flat], else: @flat
      assert {:ok, %JsonResult{payload: ""}} = JWS.verify_json(signed, policy, opts)

      if detached do
        assert {:error, %Error{reason: :detached_payload}} = JWS.verify_json(signed, policy, @flat)

        present = signed |> :json.decode() |> Map.put("payload", "") |> wire()

        assert {:error, %Error{reason: :unexpected_payload}} =
                 JWS.verify_json(present, policy, opts)
      else
        assert {:error, %Error{reason: :unexpected_payload}} =
                 JWS.verify_json(signed, policy, detached_payload: "", serialization: :flattened)
      end
    end

    signer = %{signer | key: assigned} |> Map.put(:issued_for, :audit)
    assert {:error, %Error{reason: :signer_failed}} = JWS.sign_json("", [signer], @flat)
  end

  test "General returns every pinned signature in order and admits all policies before resolution" do
    {left, raw_left_policy, payload, _} = create()
    {right, raw_right_policy, _, _} = create()
    right = %{right | protected: {:pairs, [{"alg", "EdDSA"}, {"kid", "right"}]}}
    {left_policy, ref} = observe(raw_left_policy)
    right_policy = put_in(raw_right_policy.protected.expected, %{"kid" => "right"})

    policy = %{
      timeout: 5_000,
      signatures: Enum.map([left_policy, right_policy], &Map.delete(&1, :timeout))
    }

    assert {:ok, signed} = JWS.sign_json(payload, [left, right], @general)

    assert {:ok, %JsonResult{payload: ^payload, signatures: [first, second]}} =
             JWS.verify_json(signed, policy, @general)

    refute Map.has_key?(first.header, "kid")
    assert second.header["kid"] == "right"
    assert_received {^ref, _}
    %{"signatures" => [a, b]} = object = :json.decode(signed)

    assert {:error, %Error{reason: :unexpected_member}} =
             JWS.verify_json(wire(%{object | "signatures" => [b, a]}), policy, @general)

    for slots <- [[a], [a, b, b]] do
      assert {:error, %Error{reason: :quorum_not_met, layer: :crypto}} =
               JWS.verify_json(wire(%{object | "signatures" => slots}), policy, @general)
    end

    refute_received {^ref, _}
    <<first, rest::binary>> = b64(b["signature"])
    changed = %{b | "signature" => enc(<<Bitwise.bxor(first, 1), rest::binary>>)}

    assert {:error, %Error{reason: :invalid_signature, correlation: nil}} =
             JWS.verify_json(wire(%{object | "signatures" => [a, changed]}), policy, @general)

    assert_received {^ref, _}
  end

  test "duplicate and mixed members refuse before resolution and an unprotected kid stays inert" do
    {_, policy, payload, signed} = create()
    {observing, ref} = observe(policy)
    object = :json.decode(signed)
    with_kid = wire(Map.put(object, "header", %{"kid" => "inert"}))
    assert {:ok, %JsonResult{payload: ^payload}} = JWS.verify_json(with_kid, observing, @flat)
    assert_received {^ref, %{header: %{"alg" => "EdDSA"} = header}}
    refute Map.has_key?(header, "kid")
    expected = put_in(observing.protected.expected, %{"kid" => "inert"})

    assert {:error, %Error{reason: :protected_mismatch}} =
             JWS.verify_json(with_kid, expected, @flat)

    duplicate = binary_part(signed, 0, byte_size(signed) - 1) <> ~S(,"payl\u006fad":""})

    for {token, reason} <- [
          {duplicate, :duplicate_member},
          {wire(Map.put(object, "header", %{"alg" => "EdDSA"})), :duplicate_member},
          {wire(Map.put(object, "signatures", [])), :invalid_serialization}
        ] do
      assert {:error, %Error{reason: ^reason}} = JWS.verify_json(token, observing, @flat)
    end

    refute_received {^ref, _}
  end

  test "JOSE control members refuse in either header before resolution" do
    {_, policy, _, signed} = create()
    {policy, ref} = observe(policy)
    object = :json.decode(signed)

    for {name, reason} <- [
          {"crit", :unsupported_critical_header},
          {"zip", :compression_unsupported},
          {"b64", :unsupported_header},
          {"jku", :unsupported_header},
          {"x5u", :unsupported_header},
          {"enc", :unsupported_header},
          {"jwk", :unsupported_header}
        ] do
      protected = %{"alg" => "EdDSA", name => nil} |> wire() |> enc()
      unprotected = Map.put(object, "header", %{name => nil})

      for token <- [wire(%{object | "protected" => protected}), wire(unprotected)] do
        assert {:error, %Error{reason: ^reason, layer: :input}} =
                 JWS.verify_json(token, policy, @flat)
      end
    end

    refute_received {^ref, _}
  end

  test "handle-only signing rejects a callback and checks its real provider signature width" do
    {signer, policy, payload, signed} = create()
    {policy, ref} = observe(policy)
    object = :json.decode(signed)
    short = object["signature"] |> b64() |> binary_part(0, 63) |> enc()

    assert {:error, %Error{reason: :invalid_signature}} =
             JWS.verify_json(wire(%{object | "signature" => short}), policy, @flat)

    refute_received {^ref, _}
    owner = self()
    callback = fn _, _ -> send(owner, :unexpected_callback) end

    assert {:error, %Error{reason: :invalid_options}} =
             JWS.sign_json(payload, [%{signer | key: callback}], @flat)

    refute_received :unexpected_callback
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, bad} = KeyHandle.new(ShortSignature, @alg, [:sign], fn -> seed end)

    assert {:error, %Error{reason: :invalid_signature, layer: :crypto}} =
             JWS.sign_json(payload, [%{signer | key: bad}], @flat)
  end

  test "envelope, unknown extensions and header bounds are inclusive in UTF-8 bytes" do
    {signer, policy, payload, signed} = create()
    object = :json.decode(signed)
    padded = signed <> String.duplicate(" ", @max - byte_size(signed))
    assert {:ok, _} = JWS.verify_json(padded, policy, @flat)
    assert {:error, %Error{reason: :limit}} = JWS.verify_json(padded <> " ", policy, @flat)

    assert {:error, %Error{reason: :invalid_serialization}} =
             JWS.verify_json(<<123, 34, 255, 34, 125>>, policy, @flat)

    allowed = String.duplicate("é", 8_192)

    for key <- ["extension", allowed] do
      at = if key == allowed, do: Map.put(object, key, nil), else: Map.put(object, key, allowed)

      over =
        if key == allowed,
          do: Map.put(object, key <> "x", nil),
          else: Map.put(object, key, allowed <> "x")

      assert {:ok, _} = JWS.verify_json(wire(at), policy, @flat)
      assert {:error, %Error{reason: :limit}} = JWS.verify_json(wire(over), policy, @flat)
    end

    for {at, over} <- [
          {Enum.reduce(1..6, nil, fn _, x -> [x] end), Enum.reduce(1..7, nil, fn _, x -> [x] end)},
          {List.duplicate(nil, 64), List.duplicate(nil, 65)}
        ] do
      assert {:ok, _} = JWS.verify_json(wire(Map.put(object, "extension", at)), policy, @flat)

      assert {:error, %Error{reason: :limit}} =
               JWS.verify_json(wire(Map.put(object, "extension", over)), policy, @flat)
    end

    bound = String.duplicate("é", 8_188)
    assert byte_size(wire(%{"x" => bound})) == 16_384
    assert {:ok, token} = JWS.sign_json(payload, [Map.put(signer, :header, [{"x", bound}])], @flat)
    assert {:ok, _} = JWS.verify_json(token, policy, @flat)

    assert {:error, %Error{reason: :limit}} =
             JWS.sign_json(payload, [Map.put(signer, :header, [{"x", bound <> "x"}])], @flat)

    names = [String.duplicate("a", 8_192), String.duplicate("b", 8_192)]
    bounded_policy = put_in(policy.protected.permitted, names)
    assert {:ok, _} = JWS.verify_json(signed, bounded_policy, @flat)

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify_json(signed, put_in(policy.protected.permitted, ["x" | names]), @flat)
  end

  test "General shares one verification deadline across slots" do
    {signer, policy, payload, _} = create()
    assert {:ok, wire} = JWS.sign_json(payload, [signer, signer], @general)
    owner = self()
    ref = make_ref()

    slow = fn request ->
      send(owner, {ref, self()})
      Process.sleep(150)
      policy.key_resolver.(request)
    end

    slot = policy |> Map.put(:key_resolver, slow) |> Map.delete(:timeout)
    config = %{timeout: 250, signatures: [slot, slot]}

    assert {:error, %Error{reason: :deadline_exceeded, retryable: true}} =
             JWS.verify_json(wire, config, @general)

    assert_received {^ref, worker}
    assert_received {^ref, ^worker}
  end
end
