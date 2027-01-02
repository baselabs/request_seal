defmodule RequestSeal.JWTTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody, DenySet, JWT, PublicKey}
  alias RequestSeal.Conformance, as: C
  alias RequestSeal.Custody.Local
  alias RequestSeal.JOSE.JWS
  alias RequestSeal.JOSEVectors, as: V

  @header [{"alg", "EdDSA"}, {"typ", "example+jwt"}, {"kid", "enrolled"}]
  @claims %{"iss" => "issuer.example", "aud" => "reader", "exp" => 140}
  @time %{
    clock: nil,
    max_clock_width: 0,
    skew: 0,
    exp: :required,
    nbf: :optional,
    iat: :optional,
    max_age: :not_required,
    max_future_exp: 300
  }

  defmodule LateSigner do
    def sign(ref, algorithm, bytes, context) do
      {inner, owner} = ref.()
      {:ok, _} = signed = Local.sign(inner.ref, algorithm, bytes, context)
      send(owner, :signed_under_deadline)
      Process.sleep(max(1, Custody.Context.remaining(context) + 1))
      signed
    end

    def public_key(ref) do
      {inner, _} = ref.()
      Local.public_key(inner.ref)
    end

    def identity(ref) do
      {inner, _} = ref.()
      Local.identity(inner.ref)
    end
  end

  setup do
    {:ok, handle} = Local.generate({:jws, "EdDSA"}, [])
    {:ok, public} = Custody.public_key(handle)
    %{handle: handle, attrs: policy_attrs(public)}
  end

  test "signs and verifies through a single issuer policy with safe results", %{
    handle: handle,
    attrs: attrs
  } do
    claims = Map.merge(@claims, %{"aud" => ["reader"], "private" => %{"note" => "hidden-value"}})
    {:ok, signing} = JWT.SigningPolicy.new(signing_attrs(attrs, handle))
    {:ok, verification} = JWT.Policy.new(attrs)
    assert {:ok, compact} = JWT.sign(claims, signing)
    assert {:ok, result} = JWT.verify(compact, verification)
    assert result.claims == claims
    assert result.checked_at == 100
    assert result.crypto == :valid
    assert result.replay == :not_required
    assert result.authorization == :not_evaluated
    refute inspect(result) =~ "hidden-value"
    refute inspect(verification) =~ "issuer.example"
    refute inspect(signing) =~ "enrolled"
  end

  test "Ed25519 signs JWTs and binds single and named pins to the exact wire name" do
    alg = "Ed25519"
    {:ok, handle} = Local.generate({:jws, alg}, [])
    {:ok, key} = Custody.public_key(handle)
    {:ok, jwk} = PublicKey.export(key, :jwk)
    {:ok, exact} = PublicKey.import(Map.put(jwk, "alg", alg), :jwk)
    {:ok, other} = PublicKey.import(Map.put(jwk, "alg", "EdDSA"), :jwk)
    attrs = policy_attrs(exact, alg)
    signing = signing_attrs(attrs, handle)
    assert {:ok, signing} = JWT.SigningPolicy.new(put_in(signing.signer.algorithm, alg))
    assert {:ok, token} = JWT.sign(@claims, signing)
    assert {:ok, %{algorithm: ^alg}} = JWT.verify(token, policy(attrs))

    {:single, entry} = attrs.key_source
    pin = Map.delete(entry, :kid)
    aliases = %{"enrolled" => pin}
    all = ~w(RS256 PS256 PS384 PS512 ES256 ES384 EdDSA Ed25519)
    pinned = %{attrs | algorithms: all, key_source: {:pinned, aliases}}
    assert {:ok, %{algorithm: ^alg}} = JWT.verify(token, policy(pinned))

    assert {:error, %{reason: :invalid_policy}} =
             JWT.Policy.new(%{attrs | key_source: {:single, %{entry | key: other}}})

    same = %{
      "enrolled" => %{pin | key: key},
      "other" => %{pin | key: key, algorithm: "EdDSA"}
    }

    assert {:error, %{reason: :invalid_policy}} =
             JWT.Policy.new(%{pinned | key_source: {:pinned, same}})
  end

  test "a pinned kid shared by two issuers never selects the other issuer's key", %{
    handle: a,
    attrs: a_attrs
  } do
    {:ok, b} = Local.generate({:jws, "EdDSA"}, [])
    {:ok, b_public} = Custody.public_key(b)
    {_kind, a_entry} = a_attrs.key_source
    a_entry = Map.delete(a_entry, :kid)
    b_entry = %{a_entry | key: b_public}
    a_policy = policy(%{a_attrs | key_source: {:pinned, %{"enrolled" => a_entry}}})

    b_policy =
      policy(%{
        a_attrs
        | issuer: "other.example",
          key_source: {:pinned, %{"enrolled" => b_entry}}
      })

    a_token = compact(a)
    assert {:ok, _} = JWT.verify(a_token, a_policy)
    assert {:error, %{reason: :invalid_signature}} = JWT.verify(a_token, b_policy)
    assert {:error, %{reason: :issuer_mismatch}} = JWT.verify(compact(b), b_policy)
    assert {:ok, _} = JWT.verify(compact(b, %{@claims | "iss" => "other.example"}), b_policy)
  end

  test "a permitted algorithm cannot be used with a different pinned algorithm", %{
    handle: ed,
    attrs: attrs
  } do
    {:ok, ec} = Local.generate({:jws, "ES256"}, [])
    {:ok, ec_public} = Custody.public_key(ec)
    {:single, original} = attrs.key_source
    ed_pin = Map.delete(original, :kid)
    ec_pin = %{ed_pin | key: ec_public, algorithm: "ES256"}
    pins = %{"enrolled" => ed_pin, "alternative" => ec_pin}
    p = policy(%{attrs | algorithms: ~w(EdDSA ES256), key_source: {:pinned, pins}})

    assert {:error, %{reason: :algorithm_mismatch}} =
             JWT.verify(compact(ec, @claims, [{"alg", "ES256"} | tl(@header)]), p)

    assert {:ok, _} = JWT.verify(compact(ed), p)
  end

  test "three protected types remain distinct and reserved types cannot be enrolled", %{
    handle: handle,
    attrs: attrs
  } do
    for reserved <- [
          "client-authentication+jwt",
          "Client-Authentication+JWT",
          "APPLICATION/CLIENT-AUTHENTICATION+JWT",
          "oauth-id-jag+jwt",
          "Application/OAUTH-ID-JAG+JWT"
        ] do
      assert {:error, %{reason: :invalid_policy}} =
               JWT.Policy.new(%{attrs | typ: {:exact, reserved}})

      header = List.keyreplace(@header, "typ", 0, {"typ", reserved})

      assert {:error, %{reason: :protected_mismatch}} =
               JWT.verify(compact(handle, @claims, header), policy(attrs))
    end

    assert {:error, %{reason: :protected_mismatch}} =
             JWT.verify(compact(handle), policy(%{attrs | typ: :absent}))

    maximum = String.duplicate("x", 127)
    assert {:ok, _} = JWT.Policy.new(%{attrs | typ: {:exact, maximum}})

    assert {:error, %{reason: :invalid_policy}} =
             JWT.Policy.new(%{attrs | typ: {:exact, maximum <> "x"}})
  end

  test "unknown kid never trials a matching public key and an altered signature is refused", %{
    handle: handle,
    attrs: attrs
  } do
    p = policy(attrs)
    unknown = compact(handle, @claims, [{"kid", "unknown"} | List.keydelete(@header, "kid", 0)])
    assert {:error, %{reason: :unknown_key}} = JWT.verify(unknown, p)
    token = compact(handle)
    [_, _, signature] = String.split(token, ".")
    <<first, rest::binary>> = V.b64(signature)
    changed = V.replace(token, 2, V.enc(<<Bitwise.bxor(first, 1), rest::binary>>))
    assert {:error, %{reason: :invalid_signature}} = JWT.verify(changed, p)
  end

  test "a denied key cannot verify or issue", %{handle: handle, attrs: attrs} do
    {:single, %{key: key}} = attrs.key_source
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    {:ok, deny} = DenySet.new([thumbprint])
    p = policy(%{attrs | deny: deny})
    {:ok, signing} = JWT.SigningPolicy.new(signing_attrs(%{attrs | deny: deny}, handle))
    assert {:error, %{reason: :key_denied}} = JWT.verify(compact(handle), p)
    assert {:error, %{reason: :key_denied}} = JWT.sign(@claims, signing)
  end

  test "none is refused before custody even when the signing input has a valid signature", %{
    handle: handle,
    attrs: attrs
  } do
    forged_header = ~s({"alg":"none","typ":"example+jwt","kid":"enrolled"})

    assert {:error, %{reason: :algorithm_not_permitted}} =
             JWT.verify(exact(handle, forged_header, :json.encode(@claims)), policy(attrs))
  end

  test "x5t fields are bounded data and cannot select a key", %{handle: handle, attrs: attrs} do
    p = policy(attrs)
    thumbprint = String.duplicate("t", 128)
    assert {:ok, _} = JWT.verify(compact(handle, @claims, @header ++ [{"x5t", thumbprint}]), p)

    assert {:ok, _} =
             JWT.verify(compact(handle, @claims, @header ++ [{"x5t#S256", thumbprint}]), p)

    assert {:error, %{reason: :limit}} =
             JWT.verify(compact(handle, @claims, @header ++ [{"x5t#S256", thumbprint <> "t"}]), p)
  end

  test "key IDs accept printable spaces at the inclusive size limit", %{
    handle: handle,
    attrs: attrs
  } do
    id = String.duplicate(" ", 256)
    {:single, pin} = attrs.key_source
    {:ok, p} = JWT.Policy.new(%{attrs | key_source: {:single, %{pin | kid: id}}})
    header = List.keydelete(@header, "kid", 0)
    assert {:ok, _} = JWT.verify(compact(handle, @claims, header ++ [{"kid", id}]), p)

    assert {:error, %{reason: :invalid_header}} =
             JWT.verify(compact(handle, @claims, header ++ [{"kid", id <> " "}]), p)
  end

  test "protected and payload segments accept exactly their byte caps", %{
    handle: handle,
    attrs: attrs
  } do
    p = policy(attrs)
    header = :json.encode(Map.new(@header)) |> IO.iodata_to_binary()
    claims = :json.encode(@claims) |> IO.iodata_to_binary()
    full_header = String.pad_trailing(header, 2048)
    full_claims = String.pad_trailing(claims, 32_768)
    assert {:ok, _} = JWT.verify(exact(handle, full_header, full_claims), p)

    assert {:error, %{reason: :limit}} =
             JWT.verify(exact(handle, full_header <> " ", full_claims), p)

    assert {:error, %{reason: :limit}} =
             JWT.verify(exact(handle, full_header, full_claims <> " "), p)

    outer = String.duplicate("A", 65_536)
    assert {:error, %{reason: :invalid_serialization}} = JWT.verify(outer, p)
    assert {:error, %{reason: :limit}} = JWT.verify(outer <> "A", p)
  end

  @tag timeout: 120_000
  test "a real 8192-bit RSA signature reaches the signature byte cap" do
    private = :public_key.generate_key({:rsa, 8192, 65_537})
    {:ok, key} = PublicKey.import({:rsa, elem(private, 2), elem(private, 3)}, :raw)
    attrs = policy_attrs(key, "RS256")
    p = policy(attrs)
    header = ~s({"alg":"RS256","typ":"example+jwt","kid":"enrolled"})
    base = V.enc(header) <> "." <> V.enc(:json.encode(@claims) |> IO.iodata_to_binary())
    signature = :public_key.sign(base, :sha256, private)
    assert byte_size(signature) == 1024
    assert {:ok, _} = JWT.verify(base <> "." <> V.enc(signature), p)
    assert {:error, %{reason: :limit}} = JWT.verify(base <> "." <> V.enc(signature <> <<0>>), p)
    {:single, single} = attrs.key_source
    pin = Map.delete(single, :kid)
    same_identity = %{"rs" => pin, "ps" => %{pin | algorithm: "PS256"}}

    assert {:error, %{reason: :invalid_policy}} =
             JWT.Policy.new(%{
               attrs
               | algorithms: ~w(RS256 PS256),
                 key_source: {:pinned, same_identity}
             })
  end

  test "verify and sign bound JSON arrays, objects, nesting, strings, and integers", %{
    handle: handle,
    attrs: attrs
  } do
    {:ok, signing} = JWT.SigningPolicy.new(signing_attrs(attrs, handle))
    p = policy(attrs)

    for {at, past} <- [
          {%{"extra" => List.duplicate(nil, 256)}, %{"extra" => List.duplicate(nil, 257)}},
          {%{"extra" => [%{"x" => []}]}, %{"extra" => [%{"x" => [[]]}]}},
          {%{"extra" => String.duplicate("a", 16_384)},
           %{"extra" => String.duplicate("a", 16_385)}},
          {%{String.duplicate("a", 16_384) => nil}, %{String.duplicate("a", 16_385) => nil}},
          {%{"extra" => 999_999_999_999_999}, %{"extra" => 1_000_000_000_000_000}},
          {Map.new(1..61, &{Integer.to_string(&1), true}),
           Map.new(1..62, &{Integer.to_string(&1), true})}
        ] do
      in_bounds = Map.merge(@claims, at)
      out_of_bounds = Map.merge(@claims, past)
      assert {:ok, _} = JWT.sign(in_bounds, signing)
      assert {:ok, _} = JWT.verify(compact(handle, in_bounds), p)
      assert {:error, %{reason: :limit}} = JWT.sign(out_of_bounds, signing)
      assert {:error, %{reason: :limit}} = JWT.verify(compact(handle, out_of_bounds), p)
    end

    assert {:error, %{reason: :limit}} =
             JWT.sign(Map.put(@claims, "extra", String.duplicate(<<0>>, 5500)), signing)
  end

  test "identifier and audience bounds preserve URI bytes and array shape", %{
    handle: handle,
    attrs: attrs
  } do
    audience = ["reader" | Enum.map(1..15, &Integer.to_string/1)]
    member = policy(%{attrs | audience: {:member, "reader"}})
    assert {:ok, result} = JWT.verify(compact(handle, %{@claims | "aud" => audience}), member)
    assert result.claims["aud"] == audience

    for invalid <- [["reader" | audience], audience ++ ["sixteen"], [], ["reader", nil]] do
      assert {:error, %{reason: :invalid_claims}} =
               JWT.verify(compact(handle, %{@claims | "aud" => invalid}), member)
    end

    uri = "https://User@[2001:db8::1]:443/a%2Fb#fragment"
    expected = policy(%{attrs | subject: {:exact, uri}})
    assert {:ok, _} = JWT.verify(compact(handle, Map.put(@claims, "sub", uri)), expected)

    for invalid <- [
          "https://host/%zz",
          "urn:has space",
          "x://[2001:::1]",
          "x://[v1.host",
          "https://a/#x#y"
        ] do
      assert {:error, %{reason: :invalid_claims}} =
               JWT.verify(compact(handle, Map.put(@claims, "sub", invalid)), member)
    end

    for {name, length} <- [{"sub", 1024}, {"jti", 256}] do
      largest = String.duplicate("a", length)
      assert {:ok, _} = JWT.verify(compact(handle, Map.put(@claims, name, largest)), member)

      assert {:error, %{reason: :invalid_claims}} =
               JWT.verify(compact(handle, Map.put(@claims, name, largest <> "a")), member)
    end
  end

  test "an optional expiration requires a finite age and the interval endpoints stay distinct", %{
    handle: handle,
    attrs: attrs
  } do
    time = %{attrs.time | exp: :optional}
    assert {:error, %{reason: :invalid_policy}} = JWT.Policy.new(%{attrs | time: time})

    time = %{
      time
      | iat: :required,
        clock: fn -> {97, 100} end,
        max_clock_width: 3,
        max_age: 10,
        skew: 2
    }

    p = policy(%{attrs | time: time})
    claims = @claims |> Map.delete("exp") |> Map.merge(%{"nbf" => 99, "iat" => 88})
    assert {:ok, %{checked_at: 100}} = JWT.verify(compact(handle, claims), p)
    assert {:ok, _} = JWT.verify(compact(handle, %{claims | "iat" => 102}), p)

    assert {:error, %{reason: :too_old}} =
             JWT.verify(compact(handle, %{claims | "iat" => 87}), p)

    assert {:error, %{reason: :issued_in_future}} =
             JWT.verify(compact(handle, %{claims | "iat" => 103}), p)

    assert {:error, %{reason: :not_yet_valid}} =
             JWT.verify(compact(handle, %{claims | "nbf" => 100}), p)
  end

  test "late signing returns deadline_exceeded even after signing with a real key", %{
    handle: handle,
    attrs: attrs
  } do
    parent = self()
    held = %{handle | custodian: LateSigner, ref: fn -> {handle, parent} end}
    {:ok, signing} = JWT.SigningPolicy.new(signing_attrs(%{attrs | timeout: 1000}, held))
    assert {:error, %{reason: :deadline_exceeded, layer: :crypto}} = JWT.sign(@claims, signing)
    assert_received :signed_under_deadline
  end

  test "signing samples the clock again before releasing the token", %{
    handle: handle,
    attrs: attrs
  } do
    samples = :atomics.new(1, [])
    clock = fn -> if :atomics.add_get(samples, 1, 1) == 1, do: 100, else: 140 end
    time = %{attrs.time | clock: clock}
    {:ok, signing} = JWT.SigningPolicy.new(signing_attrs(%{attrs | time: time}, handle))
    assert {:error, %{reason: :expired}} = JWT.sign(@claims, signing)
    assert :atomics.get(samples, 1) == 2
  end

  test "direct policies bind assigned custody independently of the claim type", %{attrs: attrs} do
    {:ok, handle} = Local.generate({:jws, "EdDSA"}, issued_for: :partner)
    signer = signing_attrs(attrs, handle)
    assert {:error, %{reason: :invalid_policy}} = JWT.SigningPolicy.new(signer)
    signer = put_in(signer.signer.purpose, {:exact, :partner})
    {:ok, signing} = JWT.SigningPolicy.new(signer)

    {:single, pin} = attrs.key_source
    source = {:single, %{pin | key: handle, purpose: {:exact, :partner}}}
    p = policy(%{attrs | key_source: source})

    assert {:ok, token} = JWT.sign(@claims, signing)
    assert {:ok, _} = JWT.verify(token, p)
  end

  test "pin and time policy bounds take their largest supported values", %{attrs: attrs} do
    {:single, pin} = attrs.key_source
    pins = Map.new(1..32, &{Integer.to_string(&1), Map.delete(pin, :kid)})
    attrs = %{attrs | key_source: {:pinned, pins}, timeout: 300_000}
    assert {:ok, _} = JWT.Policy.new(attrs)
    assert {:error, %{reason: :invalid_policy}} = JWT.Policy.new(%{attrs | timeout: 300_001})

    extra = Map.put(pins, "33", Map.delete(pin, :kid))

    assert {:error, %{reason: :invalid_policy}} =
             JWT.Policy.new(%{attrs | key_source: {:pinned, extra}})

    for {field, at, past} <- [
          {:max_clock_width, 300, 301},
          {:skew, 300, 301},
          {:max_age, 2_592_000, 2_592_001},
          {:max_future_exp, 2_592_000, 2_592_001}
        ] do
      time = %{attrs.time | iat: :required}
      assert {:ok, _} = JWT.Policy.new(%{attrs | time: Map.put(time, field, at)})

      assert {:error, %{reason: :invalid_policy}} =
               JWT.Policy.new(%{attrs | time: Map.put(time, field, past)})
    end
  end

  test "the NumericDate ceiling and the future expiration ceiling are inclusive", %{
    handle: handle,
    attrs: attrs
  } do
    p = policy(attrs)
    assert {:ok, _} = JWT.verify(compact(handle, %{@claims | "exp" => 400}), p)
    last = 253_402_300_799
    time = %{attrs.time | clock: fn -> last - 1 end}
    p = policy(%{attrs | time: time})
    assert {:ok, _} = JWT.verify(compact(handle, %{@claims | "exp" => last}), p)

    assert {:error, %{reason: :invalid_claims}} =
             JWT.verify(compact(handle, %{@claims | "exp" => last + 1}), p)
  end

  for path <- Path.wildcard("corpus/cases/jwt/*.json") do
    test "shared corpus #{Path.basename(path, ".json")}" do
      manifest = unquote(path) |> File.read!() |> C.json()
      result = RequestSeal.Conformance.Surfaces.run("corpus", manifest)

      case manifest["class"] do
        "verify_only" ->
          assert result == {:ok, manifest["expected"]}

        "rejection" ->
          assert {:error, error} = result
          assert C.rule_id(error) == manifest["expected"]["rule_id"]
      end
    end
  end

  defp policy_attrs(key, algorithm \\ "EdDSA") do
    %{
      profile: :jwt,
      issuer: "issuer.example",
      audience: {:sole, "reader"},
      typ: {:exact, "example+jwt"},
      algorithms: [algorithm],
      time: %{@time | clock: fn -> 100 end},
      jti: :not_required,
      subject: :not_required,
      timeout: 5000,
      deny: :none,
      key_source: {
        :single,
        %{kid: "enrolled", algorithm: algorithm, key: key, purpose: :unassigned}
      }
    }
  end

  defp signing_attrs(attrs, handle) do
    pin = %{kid: "enrolled", algorithm: "EdDSA", handle: handle, purpose: :unassigned}
    attrs |> Map.delete(:key_source) |> Map.put(:signer, pin)
  end

  defp policy(attrs) do
    {:ok, result} = JWT.Policy.new(attrs)
    result
  end

  defp compact(handle, claims \\ @claims, header \\ @header) do
    {:ok, token} = JWS.sign(header, RequestSeal.JOSE.Support.json_encode(claims), handle)
    token
  end

  defp exact(handle, header, claims) do
    base = V.enc(header) <> "." <> V.enc(IO.iodata_to_binary(claims))
    {:ok, signature} = Custody.sign(handle, base, operation: :jws)
    base <> "." <> V.enc(signature)
  end
end
