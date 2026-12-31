defmodule RequestSeal.JOSE.JWSInputsTest do
  use ExUnit.Case, async: true
  alias RequestSeal.JOSE.{Error, JWS}
  alias RequestSeal.{DenySet, PublicKey}
  alias RequestSeal.JOSE.JWS.{Result, Unverified}
  import RequestSeal.JOSEVectors

  test "peek returns exact attached bytes and labels all decoded data unverified" do
    vector = fixture("rfc7515.json")["A.2"]
    [protected, encoded_payload, signature] = String.split(vector["compact"], ".")

    expected = %Unverified{
      trust: :unverified,
      header: :json.decode(b64(protected)),
      untrusted_payload: b64(encoded_payload)
    }

    assert JWS.peek(vector["compact"]) == {:unverified, expected}
    refute match?({:ok, %Result{}}, JWS.peek(vector["compact"]))

    assert JWS.peek(replace(vector["compact"], 2, change_byte(b64(signature)) |> enc())) ==
             {:unverified, expected}
  end

  test "inspecting a peek result hides printable header and payload markers" do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    header_marker = "public-header-marker"
    payload_marker = "public-payload-marker"
    header = ~s({"alg":"EdDSA","kid":"#{header_marker}"})
    token = sign_ed25519(seed, header, payload_marker)

    assert {:unverified, %Unverified{} = decoded} = JWS.peek(token)
    assert inspect(decoded.header) =~ header_marker
    assert inspect(decoded.untrusted_payload) =~ payload_marker
    refute inspect(decoded) =~ header_marker
    refute inspect(decoded) =~ payload_marker
  end

  test "peek enforces compact and header bounds, canonical encoding and unique members" do
    token = fixture("rfc7515.json")["A.2"]["compact"]

    for {compact, reason} <- [
          {nil, :invalid_serialization},
          {"{}", :unsupported_serialization},
          {replace(token, 1, ""), :detached_payload},
          {replace(token, 1, "aA="), :invalid_base64},
          {replace(token, 2, "aA="), :invalid_base64},
          {replace(token, 2, ""), :invalid_signature},
          {header(token, ~s({"alg":"RS256","alg":"RS256"})), :duplicate_member},
          {header(token, ~s({"alg":42})), :invalid_header},
          {header(token, ~s({"alg":"RS256","crit":["x"]})), :unsupported_critical_header},
          {header(token, ~s({"alg":"RS256","zip":"DEF"})), :compression_unsupported},
          {header(token, ~s({"alg":"RS256","jku":"https://example.org"})), :unsupported_header},
          {replace(token, 0, :binary.copy("a", 21_847)), :limit},
          {:binary.copy("a", 1_048_577), :limit}
        ] do
      assert {:error, %Error{reason: ^reason}} = JWS.peek(compact)
    end
  end

  test "RFC 7520 detached signature covers exact external bytes" do
    vector = detached_vector()
    compact = vector["output"]["compact"]
    payload = vector["input"]["payload"]
    policy = jws_policy(vector["input"]["key"], "HS256")
    [protected, "", signature] = String.split(compact, ".")

    assert {:ok, %Result{protected: ^protected, payload: ^payload, crypto: :valid}} =
             JWS.verify_detached(compact, payload, policy)

    assert {:error, %Error{reason: :invalid_signature}} =
             JWS.verify_detached(compact, change_byte(payload), policy)

    assert {:error, %Error{reason: :invalid_signature}} =
             JWS.verify_detached(
               replace(compact, 2, enc(change_byte(b64(signature)))),
               payload,
               policy
             )

    {observed, ref} = observe_resolution(policy)
    assert {:error, %Error{reason: :detached_payload}} = JWS.verify(compact, observed)
    refute_received {^ref, _}
  end

  test "detached verification checks serialization and size before resolving keys" do
    vector = detached_vector()
    compact = vector["output"]["compact"]
    payload = vector["input"]["payload"]
    {policy, ref} = observe_resolution(jws_policy(vector["input"]["key"], "HS256"))

    for {token, external, reason} <- [
          {replace(compact, 1, enc(payload)), payload, :unexpected_payload},
          {compact, :binary.copy("a", 1_048_577), :limit},
          {compact, :binary.copy("a", 786_432), :limit},
          {:binary.copy("a", 1_048_577), payload, :limit},
          {compact, nil, :invalid_serialization},
          {replace(compact, 2, "aA="), payload, :invalid_base64}
        ] do
      assert {:error, %Error{reason: ^reason, correlation: nil}} =
               JWS.verify_detached(token, external, policy)
    end

    refute_received {^ref, _}
  end

  test "detached verification accepts exactly one MiB of reconstructed compact data" do
    {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {policy, ref} = observe_resolution(ed25519_policy(public))
    # The 22-byte protected segment, 86-byte signature and two separators
    # leave 1,048,466 bytes for unpadded Base64url payload encoding.
    payload = :binary.copy("p", 786_349)
    header = ~s({"alg":"EdDSA"}) <> " "
    exact = sign_ed25519(seed, header, payload)
    over = sign_ed25519(seed, header <> " ", payload)

    assert byte_size(exact) == 1_048_576
    assert byte_size(over) == 1_048_577

    assert {:ok, %Result{payload: ^payload}} =
             JWS.verify_detached(replace(exact, 1, ""), payload, policy)

    assert_received {^ref, %{algorithm: "EdDSA"}}

    assert {:error, %Error{reason: :limit}} =
             JWS.verify_detached(replace(over, 1, ""), payload, policy)

    refute_received {^ref, _}
  end

  test "attached and detached resolvers run before checking the resolved fingerprint" do
    {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, key} = PublicKey.import({:ed25519, public}, :raw)
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    {:ok, deny} = DenySet.new([thumbprint])
    {policy, ref} = observe_resolution(ed25519_policy(public))
    payload = "authenticated input"
    compact = sign_ed25519(seed, ~s({"alg":"EdDSA","kid":"local"}), payload)
    [_, _, signature] = String.split(compact, ".")
    bad = replace(compact, 2, signature |> b64() |> change_byte() |> enc())
    expected = %{algorithm: "EdDSA", header: %{"alg" => "EdDSA", "kid" => "local"}}

    for verify <- [
          fn input, p -> JWS.verify(input, p) end,
          fn input, p -> JWS.verify_detached(replace(input, 1, ""), payload, p) end
        ] do
      assert {:ok, %Result{payload: ^payload}} = verify.(compact, policy)
      assert_received {^ref, ^expected}
      assert {:error, %Error{reason: :invalid_signature}} = verify.(bad, policy)
      assert_received {^ref, ^expected}

      assert {:error, %Error{reason: :key_denied, layer: :key, correlation: nil}} =
               verify.(bad, Map.put(policy, :deny, deny))

      assert_received {^ref, ^expected}
      refute_received {^ref, _}
    end
  end

  test "an explicitly supplied zero-length detached payload can be authenticated" do
    {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    policy = ed25519_policy(public)
    token = sign_ed25519(seed, ~s({"alg":"EdDSA"}), "")

    assert {:ok, %Result{payload: ""}} = JWS.verify_detached(token, "", policy)
    assert {:error, %Error{reason: :detached_payload}} = JWS.verify(token, policy)
  end

  test "a protected type is exact and opt-in for attached and detached verification" do
    {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    payload = <<0, 255, 46, 10>>
    policy = ed25519_policy(public)
    {observed, ref} = observe_resolution(policy)
    protected = %{expected: %{"typ" => "JOSE"}, permitted: ["kid"], embedded_key: :refuse}
    expected = %{observed | protected: protected}
    matching = sign_ed25519(seed, ~s({"alg":"EdDSA","typ":"JOSE"}), payload)

    assert {:ok, %Result{payload: ^payload}} = JWS.verify(matching, expected)
    assert_received {^ref, %{header: %{"typ" => "JOSE"}}}

    assert {:ok, %Result{payload: ^payload}} =
             JWS.verify_detached(replace(matching, 1, ""), payload, expected)

    assert_received {^ref, %{header: %{"typ" => "JOSE"}}}

    for header <- [
          ~s({"alg":"EdDSA","typ":"jose"}),
          ~s({"alg":"EdDSA","typ":"application/JOSE"}),
          ~s({"alg":"EdDSA","typ":42}),
          ~s({"alg":"EdDSA"})
        ] do
      token = sign_ed25519(seed, header, payload)
      assert {:ok, %Result{payload: ^payload}} = JWS.verify(token, policy)

      assert {:error, %Error{reason: :protected_mismatch, correlation: nil}} =
               JWS.verify(token, expected)

      assert {:error, %Error{reason: :protected_mismatch, correlation: nil}} =
               JWS.verify_detached(replace(token, 1, ""), payload, expected)
    end

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify(matching, Map.put(observed, :typ, "JOSE"))

    refute_received {^ref, _}
  end

  test "peek exposes an embedded key as data while detached verification binds it" do
    {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    jwk = %{"kty" => "OKP", "crv" => "Ed25519", "x" => enc(public)}
    header = %{"alg" => "EdDSA", "jwk" => jwk} |> :json.encode() |> IO.iodata_to_binary()
    token = sign_ed25519(seed, header, "payload")

    assert {:unverified, %Unverified{header: %{"jwk" => ^jwk}}} = JWS.peek(token)
    refute inspect(elem(JWS.peek(token), 1)) =~ jwk["x"]

    policy = ed25519_policy(public)
    policy = put_in(policy.protected.embedded_key, :require)

    resolver = fn %{embedded_key: %PublicKey{}} ->
      {:ok, %{algorithm: "EdDSA", key: :embedded}}
    end

    policy = %{policy | key_resolver: resolver}

    assert {:ok, %Result{payload: "payload"}} =
             JWS.verify_detached(replace(token, 1, ""), "payload", policy)
  end

  test "detached verification retains purpose checks for a custody handle" do
    {public, seed} = :crypto.generate_key(:eddsa, :ed25519)

    {:ok, handle} =
      RequestSeal.Custody.Local.new({:jws, "EdDSA"}, {:ed25519, seed}, issued_for: :artifact)

    on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)
    token = sign_ed25519(seed, ~s({"alg":"EdDSA"}), "")
    policy = ed25519_policy(public)
    policy = %{policy | key_resolver: fn _ -> {:ok, %{algorithm: "EdDSA", key: handle}} end}

    assert {:ok, %Result{payload: ""}} =
             JWS.verify_detached(token, "", Map.put(policy, :require_issued_for, :artifact))

    assert {:error, %Error{reason: :issued_for_mismatch}} =
             JWS.verify_detached(token, "", policy)
  end

  defp detached_vector do
    File.read!("corpus/sources/rfc7520/4_5.signature_with_detached_content.json")
    |> :json.decode()
  end

  defp change_byte(<<first, rest::binary>>), do: <<Bitwise.bxor(first, 1), rest::binary>>

  defp ed25519_policy(public) do
    {:ok, key} = PublicKey.import({:ed25519, public}, :raw)

    %{
      algorithms: ["EdDSA"],
      timeout: 5_000,
      protected: %{expected: %{}, permitted: ~w(kid typ), embedded_key: :refuse},
      key_resolver: fn _ -> {:ok, %{algorithm: "EdDSA", key: key}} end
    }
  end

  defp sign_ed25519(seed, header, payload) do
    base = enc(header) <> "." <> enc(payload)
    signature = :crypto.sign(:eddsa, :none, base, [seed, :ed25519])
    base <> "." <> enc(signature)
  end

  defp observe_resolution(policy) do
    owner = self()
    ref = make_ref()

    resolver = fn request ->
      send(owner, {ref, request})
      policy.key_resolver.(request)
    end

    {%{policy | key_resolver: resolver}, ref}
  end
end
