defmodule RequestSeal.JOSE.JWSJsonTest do
  use ExUnit.Case, async: true
  alias RequestSeal.{Custody, KeyHandle, PublicKey}
  alias RequestSeal.Custody.Local
  alias RequestSeal.JOSE.{Error, JWS}
  alias RequestSeal.JOSE.JWS.JsonResult
  import RequestSeal.JOSEVectors, only: [enc: 1, b64: 1]

  @flat [serialization: :flattened]
  @general [serialization: :general]
  @alg {:jws, "EdDSA"}
  @max 1_048_576

  defmodule ShortSignature do
    def sign(ref, _, input, context) do
      handle = ref.()
      {:ok, signature} = Custody.gate_sign(handle, input, context)
      {:ok, binary_part(signature, 0, byte_size(signature) - 1)}
    end

    def public_key(ref), do: Custody.public_key(ref.())
    def identity(_), do: {:error, :unavailable}
  end

  defmodule ObservedSigner do
    def sign(ref, _, bytes, context) do
      {handle, owner, marker} = ref.()
      send(owner, {marker, context.deadline})
      Process.sleep(150)
      RequestSeal.Custody.gate_sign(handle, bytes, context)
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
        assert {:error, %Error{reason: :detached_payload}} =
                 JWS.verify_json(signed, policy, @flat)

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

  test "General admits every policy before resolution and returns pinned slots in order" do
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

  test "duplicate and mixed members refuse and an unprotected kid stays inert" do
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
    {:ok, bad} = KeyHandle.new(ShortSignature, @alg, [:sign], fn -> signer.key end)

    assert {:error, %Error{reason: :invalid_signature, layer: :crypto}} =
             JWS.sign_json(payload, [%{signer | key: bad}], @flat)
  end

  test "RSA signer output must match its disclosed modulus width" do
    fixture = RequestSeal.JOSEVectors.fixture("rfc7515.json")["A.2"]
    alg = {:jws, "RS256"}
    {:ok, key} = Local.import(alg, fixture["key"], :jwk)
    {:ok, short} = KeyHandle.new(ShortSignature, alg, [:sign], fn -> key end)
    signer = %{key: short, protected: {:pairs, [{"alg", "RS256"}]}}

    assert {:error, %Error{reason: :invalid_signature, layer: :crypto}} =
             JWS.sign_json("payload", [signer], @flat)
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

    depth_six = Enum.reduce(1..6, nil, fn _, x -> [x] end)

    for {at, over} <- [
          {depth_six, [depth_six]},
          {List.duplicate(nil, 64), List.duplicate(nil, 65)}
        ] do
      assert {:ok, _} = JWS.verify_json(wire(Map.put(object, "extension", at)), policy, @flat)

      assert {:error, %Error{reason: :limit}} =
               JWS.verify_json(wire(Map.put(object, "extension", over)), policy, @flat)
    end

    bound = String.duplicate("é", 8_188)
    assert byte_size(wire(%{"x" => bound})) == 16_384
    descriptor = Map.put(signer, :header, [{"x", bound}])
    assert {:ok, token} = JWS.sign_json(payload, [descriptor], @flat)
    assert {:ok, _} = JWS.verify_json(token, policy, @flat)

    assert {:error, %Error{reason: :limit}} =
             JWS.sign_json(payload, [Map.put(signer, :header, [{"x", bound <> "x"}])], @flat)

    names = [String.duplicate("a", 8_192), String.duplicate("b", 8_192)]
    bounded_policy = put_in(policy.protected.permitted, names)
    assert {:ok, _} = JWS.verify_json(signed, bounded_policy, @flat)

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify_json(signed, put_in(policy.protected.permitted, ["x" | names]), @flat)
  end

  test "the signed and detached envelope share the inclusive byte ceiling" do
    {signer, policy, _, _} = create()
    minimal = %{signer | protected: {:pairs, [{"alg", "EdDSA"}]}}
    payload = :binary.copy("p", 786_319)

    assert {:ok, attached} = JWS.sign_json(payload, [minimal], @flat)
    assert byte_size(attached) == @max
    assert {:ok, %JsonResult{payload: ^payload}} = JWS.verify_json(attached, policy, @flat)

    assert {:error, %Error{reason: :limit}} = JWS.sign_json(payload <> "p", [minimal], @flat)

    assert {:ok, detached} =
             JWS.sign_json(payload, [minimal], detached: true, serialization: :flattened)

    assert {:ok, %JsonResult{payload: ^payload}} =
             JWS.verify_json(detached, policy,
               detached_payload: payload,
               serialization: :flattened
             )

    assert {:error, %Error{reason: :limit}} =
             JWS.verify_json(detached, policy,
               detached_payload: payload <> "p",
               serialization: :flattened
             )
  end

  test "protected header bytes, member depth, and signature bytes have independent bounds" do
    {signer, policy, payload, signed} = create()
    protected = ~s({"alg":"EdDSA"})
    at = protected <> :binary.copy(" ", 16_384 - byte_size(protected))
    assert {:ok, wire} = JWS.sign_json(payload, [%{signer | protected: {:json, at}}], @flat)
    assert {:ok, _} = JWS.verify_json(wire, policy, @flat)
    object = :json.decode(wire)
    assert byte_size(object["protected"]) == 21_846
    over = wire(%{object | "protected" => enc(at <> " ")})
    assert {:error, %Error{reason: :limit}} = JWS.verify_json(over, policy, @flat)

    assert {:error, %Error{reason: :limit}} =
             JWS.sign_json(payload, [%{signer | protected: {:json, at <> " "}}], @flat)

    members = for n <- 1..64, do: {Integer.to_string(n), n}

    for {boundary, over} <- [
          {members, [{"extra", nil} | members]},
          {[{"x", [[[1]]]}], [{"x", [[[[1]]]]}]},
          {[{"x", 999_999_999_999_999}], [{"x", 1_000_000_000_000_000}]}
        ] do
      assert {:ok, token} = JWS.sign_json(payload, [Map.put(signer, :header, boundary)], @flat)
      assert {:ok, _} = JWS.verify_json(token, policy, @flat)

      assert {:error, %Error{reason: :limit}} =
               JWS.sign_json(payload, [Map.put(signer, :header, over)], @flat)
    end

    object = :json.decode(signed)
    max_signature = wire(%{object | "signature" => enc(:binary.copy(<<0>>, 1_024))})
    over_signature = wire(%{object | "signature" => enc(:binary.copy(<<0>>, 1_025))})

    assert {:error, %Error{reason: :invalid_signature}} =
             JWS.verify_json(max_signature, policy, @flat)

    assert {:error, %Error{reason: :limit}} = JWS.verify_json(over_signature, policy, @flat)
  end

  test "configured policy and producer slot counts have independent caps" do
    {signer, policy, payload, signed} = create()
    names = Enum.map(1..64, &Integer.to_string/1)
    allowed = put_in(policy.protected.permitted, names)
    assert {:ok, _} = JWS.verify_json(signed, allowed, @flat)

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify_json(signed, put_in(policy.protected.permitted, ["extra" | names]), @flat)

    max_expected = %{"x" => :binary.copy("a", 16_376)}
    at = put_in(policy.protected.expected, max_expected)
    over = put_in(policy.protected.expected, %{"x" => max_expected["x"] <> "a"})
    assert {:error, %Error{reason: :protected_mismatch}} = JWS.verify_json(signed, at, @flat)
    assert {:error, %Error{reason: :invalid_policy}} = JWS.verify_json(signed, over, @flat)

    signers = List.duplicate(signer, 32)
    slots = List.duplicate(Map.delete(policy, :timeout), 32)
    assert {:ok, general} = JWS.sign_json(payload, signers, @general)

    assert {:ok, %JsonResult{signatures: evidence}} =
             JWS.verify_json(general, %{timeout: 5_000, signatures: slots}, @general)

    assert length(evidence) == 32
    assert {:error, %Error{reason: :limit}} = JWS.sign_json(payload, [signer | signers], @general)

    too_many = %{timeout: 5_000, signatures: [hd(slots) | slots]}

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify_json(general, too_many, @general)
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

  test "General shares one signing deadline across slots" do
    {signer, _, payload, _} = create()
    owner = self()
    ref = make_ref()
    {:ok, key} = KeyHandle.new(ObservedSigner, @alg, [:sign], fn -> {signer.key, owner, ref} end)
    slow = %{signer | key: key}

    assert {:error, %Error{reason: :deadline_exceeded, retryable: true}} =
             JWS.sign_json(payload, [slow, slow], serialization: :general, timeout: 250)

    assert_received {^ref, deadline}
    assert_received {^ref, ^deadline}
  end

  test "Ed25519 and EdDSA select the exact handle in compact and JSON JWS" do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, modern} = Local.new({:jws, "Ed25519"}, {:ed25519, seed})
    {:ok, legacy} = Local.new(@alg, {:ed25519, seed})
    {:ok, public} = Custody.public_key(modern)
    payload = "bound payload"

    for {alg, handle, other, opposite} <- [
          {"Ed25519", modern, "EdDSA", legacy},
          {"EdDSA", legacy, "Ed25519", modern}
        ] do
      pairs = [{"alg", alg}]
      signer = %{protected: {:pairs, pairs}, key: handle}
      p = named_policy(alg, public)
      {:ok, compact} = JWS.sign(pairs, payload, handle)
      {:ok, json} = JWS.sign_json(payload, [signer], @flat)

      assert {:unverified, %{header: %{"alg" => ^alg}}} = JWS.peek(compact)
      assert {:ok, %{algorithm: ^alg}} = JWS.verify(compact, p)
      assert {:ok, %{signatures: [%{algorithm: ^alg}]}} = JWS.verify_json(json, p, @flat)

      assert {:error, %Error{reason: :algorithm_mismatch, layer: :key}} =
               JWS.sign(pairs, payload, opposite)

      assert {:error, %Error{reason: :algorithm_mismatch, layer: :key}} =
               JWS.sign_json(payload, [%{signer | key: opposite}], @flat)

      for resolver <- [
            fn _ -> {:ok, %{algorithm: alg, key: opposite}} end,
            fn _ -> {:ok, %{algorithm: other, key: public}} end
          ] do
        probe = %{p | key_resolver: resolver}

        assert {:error, %Error{reason: :algorithm_mismatch, layer: :key}} =
                 JWS.verify(compact, probe)

        assert {:error, %Error{reason: :algorithm_mismatch, layer: :key}} =
                 JWS.verify_json(json, probe, @flat)
      end
    end
  end

  test "Ed25519 preserves embedded-key admission in compact and JSON JWS" do
    selector = {:jws, "Ed25519"}
    {:ok, handle} = Local.generate(selector, [])
    {:ok, public} = Custody.public_key(handle)
    {:ok, jwk} = PublicKey.export(public, :jwk)
    conflict = Map.merge(jwk, %{"use" => "enc", "key_ops" => ["verify"]})
    assert {:error, %{reason: :invalid_key}} = PublicKey.import(conflict, :jwk)
    {:ok, ec} = Local.generate({:jws, "ES256"}, [])
    {:ok, ec_public} = Custody.public_key(ec)
    {:ok, ec_jwk} = PublicKey.export(ec_public, :jwk)
    p = named_policy("Ed25519", :embedded)
    p = put_in(p.protected.embedded_key, :require)
    payload = enc("payload")

    for {embedded, reason, layer} <- [
          {jwk, nil, nil},
          {Map.put(jwk, "alg", "EdDSA"), :invalid_header, :input},
          {ec_jwk, :algorithm_mismatch, :key}
        ] do
      protected = enc(wire(%{"alg" => "Ed25519", "jwk" => embedded}))
      base = protected <> "." <> payload
      {:ok, signature} = Custody.sign(handle, base, [])
      signature = enc(signature)
      token = base <> "." <> signature
      json = wire(%{"protected" => protected, "payload" => payload, "signature" => signature})

      for result <- [JWS.verify(token, p), JWS.verify_json(json, p, @flat)] do
        case reason do
          nil -> assert {:ok, %{payload: "payload"}} = result
          _ -> assert {:error, %Error{reason: ^reason, layer: ^layer}} = result
        end
      end
    end
  end

  test "Ed25519 custody produces the RFC 8032 section 7.1 signatures" do
    vectors = File.read!("corpus/sources/rfc8032/rfc8032.json") |> :json.decode()

    for vector <- vectors do
      material = %{
        "kty" => "OKP",
        "crv" => "Ed25519",
        "alg" => "Ed25519",
        "x" => enc(Base.decode16!(vector["PUBLIC KEY:"], case: :mixed)),
        "d" => enc(Base.decode16!(vector["SECRET KEY:"], case: :mixed))
      }

      {:ok, handle} = Local.import({:jws, "Ed25519"}, material, :jwk)

      try do
        expected = Base.decode16!(vector["SIGNATURE:"], case: :mixed)
        bytes = Base.decode16!(vector["MESSAGE"], case: :mixed)
        assert {:ok, ^expected} = Custody.sign(handle, bytes)
      after
        :ok = Custody.release(handle)
      end
    end
  end

  test "Ed25519 supports purpose, deny screening, detached verification and quorum" do
    alg = "Ed25519"
    {:ok, handle} = Local.generate({:jws, alg}, issued_for: :release)
    {:ok, key} = Custody.public_key(handle)
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    {:ok, deny} = RequestSeal.DenySet.new([thumbprint])
    assert :ok = Custody.confirm(handle, key, issued_for: :release)
    payload = "release payload"
    pairs = [{"alg", alg}, {"kid", "release"}]
    signer = %{key: handle, protected: {:pairs, pairs}, issued_for: :release}
    opts = [issued_for: :release]
    p = Map.put(named_policy(alg, handle), :require_issued_for, :release)
    p = put_in(p.protected.permitted, ["kid"])
    {:ok, compact} = JWS.sign(pairs, payload, handle, opts)
    {:ok, json} = JWS.sign_json(payload, [signer], @flat)
    [protected, _, signature] = String.split(compact, ".")

    assert {:ok, %{payload: ^payload}} = JWS.verify(compact, p)

    assert {:ok, %{payload: ^payload}} =
             JWS.verify_detached(protected <> ".." <> signature, payload, p)

    assert {:ok, %{payload: ^payload}} = JWS.verify_json(json, p, @flat)

    assert {:error, %Error{reason: :issued_for_mismatch}} =
             JWS.sign(pairs, payload, handle)

    assert {:error, %Error{reason: :issued_for_mismatch}} =
             JWS.sign_json(payload, [%{signer | issued_for: :other}], @flat)

    assert {:error, %Error{reason: :key_denied}} =
             JWS.sign(pairs, payload, handle, Keyword.put(opts, :deny, deny))

    assert {:error, %Error{reason: :key_denied}} =
             JWS.sign_json(payload, [signer], Keyword.put(@flat, :deny, deny))

    assert {:error, %Error{reason: :key_denied, layer: :key}} =
             JWS.verify(compact, Map.put(p, :deny, deny))

    assert {:error, %Error{reason: :key_denied, layer: :key}} =
             JWS.verify_json(json, Map.put(p, :deny, deny), @flat)

    pin = %{algorithm: alg, key: key}

    quorum = %{
      mode: :all,
      timeout: 5_000,
      protected: %{p.protected | permitted: []},
      signers: %{"release" => pin}
    }

    assert {:ok, %{payload: ^payload}} = JWS.verify_quorum([compact], quorum)
    {:ok, jwk} = PublicKey.export(key, :jwk)
    {:ok, other} = PublicKey.import(Map.put(jwk, "alg", "EdDSA"), :jwk)

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify_quorum([compact], put_in(quorum.signers["release"].key, other))

    assert :ok = Custody.release(handle)
    assert {:error, %{reason: :key_not_found}} = Custody.binding(handle)
  end

  defp named_policy(algorithm, key) do
    %{
      algorithms: [algorithm],
      timeout: 5_000,
      protected: %{expected: %{}, permitted: [], embedded_key: :refuse},
      key_resolver: fn _ -> {:ok, %{algorithm: algorithm, key: key}} end
    }
  end
end
