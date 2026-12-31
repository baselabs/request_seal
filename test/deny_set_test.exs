defmodule RequestSeal.DenySetTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Conformance, Crypto, Custody, DenySet, Message, PublicKey, WebBotAuth}
  alias RequestSeal.Custody.{Local, SSHAgent}
  alias RequestSeal.JOSE.{JWE, JWS}
  alias RequestSeal.JOSEVectors, as: V

  @thumbprint "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
  @other Base.url_encode64(<<0::256>>, padding: false)
  @jwk :json.decode(File.read!("corpus/sources/rfc8037/rfc8037.json"))

  doctest DenySet

  defmodule ObservedCustodian do
    @moduledoc false
    @behaviour Custody

    @impl true
    def sign(ref, algorithm, bytes, context) do
      {local, _, observer} = ref.()
      send(observer, :sign_called)
      Local.sign(local.ref, algorithm, bytes, context)
    end

    @impl true
    def verify(ref, algorithm, bytes, signature, context) do
      {local, _, observer} = ref.()
      send(observer, :verify_called)
      Local.verify(local.ref, algorithm, bytes, signature, context)
    end

    @impl true
    def wrap(ref, algorithm, bytes, context) do
      {local, _, observer} = ref.()
      send(observer, :wrap_called)
      Local.wrap(local.ref, algorithm, bytes, context)
    end

    @impl true
    def public_key(ref), do: {:ok, elem(ref.(), 1)}

    @impl true
    def identity(ref), do: Local.identity(elem(ref.(), 0).ref)
  end

  defmodule BoundCustodian do
    @moduledoc false
    @behaviour Custody

    @impl true
    defdelegate sign(ref, algorithm, bytes, context), to: ObservedCustodian
    @impl true
    defdelegate verify(ref, algorithm, bytes, signature, context), to: ObservedCustodian
    @impl true
    defdelegate public_key(ref), to: ObservedCustodian
    @impl true
    defdelegate identity(ref), to: ObservedCustodian

    @impl true
    def binding(ref, context), do: Local.binding(elem(ref.(), 0).ref, context)
  end

  test "direct verification checks denial before the signature and refuses anonymous keys" do
    handle = local("ed25519")
    {:ok, key} = Custody.public_key(handle)
    {:ok, signature} = Custody.sign(handle, "payload")
    {:ok, empty} = DenySet.new([])
    deny = deny_key(key)

    assert :ok = Crypto.verify("ed25519", "payload", signature, key, deny: empty)
    assert :ok = Custody.verify(handle, "payload", signature, deny: empty)

    assert {:error, %{reason: :key_denied}} =
             Crypto.verify("ed25519", "payload", <<0>>, key, deny: deny)

    assert {:error, %{reason: :key_denied}} =
             Custody.verify(handle, "payload", <<0>>, deny: deny)

    for opts <- [[deny: []], [deny: deny, deny: nil]] do
      assert {:error, %{reason: :invalid_options}} =
               Crypto.verify("ed25519", "payload", signature, key, opts)

      assert {:error, %{reason: :invalid_options}} =
               Custody.verify(handle, "payload", signature, opts)
    end

    secret = :crypto.strong_rand_bytes(32)
    {:ok, local} = Local.new("hmac-sha256", {:hmac, secret})
    on_exit(fn -> Local.release(local) end)
    {:ok, tag} = Custody.sign(local, "payload")
    assert :ok = Custody.verify(local, "payload", tag)

    assert {:error, %{reason: :key_fingerprint_unknown}} =
             Crypto.verify("hmac-sha256", "payload", tag, {:hmac, secret}, deny: empty)

    assert {:error, %{reason: :key_fingerprint_unknown}} =
             Custody.verify(local, "payload", tag, deny: empty)
  end

  test "screening honors the binding and retains legacy verification approval" do
    first = local("ed25519")
    second = local("ed25519")
    {:ok, advertised} = Custody.public_key(first)
    {:ok, bound_key} = Custody.public_key(second)
    {:ok, first_signature} = Custody.sign(first, "payload")
    {:ok, second_signature} = Custody.sign(second, "payload")
    {:ok, empty} = DenySet.new([])
    legacy = observed(second, advertised, ObservedCustodian)
    bound = %{legacy | custodian: BoundCustodian}

    assert :ok = Custody.verify(legacy, "payload", second_signature)
    assert_received :verify_called

    assert {:error, %{reason: :key_denied}} =
             Custody.verify(legacy, "payload", first_signature, deny: deny_key(advertised))

    refute_received :verify_called

    assert {:error, %{reason: :invalid_signature}} =
             Custody.verify(legacy, "payload", first_signature, deny: empty)

    assert_received :verify_called

    assert {:error, %{reason: :invalid_signature}} =
             Custody.verify(legacy, "payload", second_signature, deny: empty)

    assert_received :verify_called
    assert :ok = Custody.verify(bound, "payload", second_signature, deny: deny_key(advertised))
    assert_received :verify_called

    assert {:error, %{reason: :key_denied}} =
             Custody.verify(bound, "payload", second_signature, deny: deny_key(bound_key))

    refute_received :verify_called
  end

  test "HTTP and Web Bot Auth refuse the bound signer before invoking it" do
    local = local("ed25519")
    other = local("ed25519")
    {:ok, public} = Custody.public_key(local)
    {:ok, declared} = Custody.public_key(other)
    signer = observed(local, declared, BoundCustodian)
    deny = deny_key(public)
    {:ok, empty} = DenySet.new([])
    {:ok, message} = Message.request("GET", "https://example.test/", [], nil)
    clock = [clock: fn -> 1_760_000_000 end]

    for {spec, opts} <- [
          {%{label: "sig", algorithm: "ed25519", signature_input: ~s[("@method")]}, []},
          {%{
             label: "sig",
             algorithm: "ed25519",
             components: ~s[("@method")],
             expires_in: 60,
             nonce: nil
           }, clock},
          {%{
             label: "sig",
             algorithm: "ed25519",
             components: ~s[("@method")],
             parameters: %{expires_in: 60, nonce: nil}
           }, clock}
        ] do
      assert {:error, %{reason: :key_denied, layer: :input}} =
               RequestSeal.sign(message, Map.put(spec, :deny, deny), signer, opts)

      refute_received :sign_called
      assert {:ok, signed} = RequestSeal.sign(message, spec, signer, opts)
      assert_received :sign_called

      assert {:ok, ^signed} =
               RequestSeal.sign(message, Map.put(spec, :deny, empty), signer, opts)

      assert_received :sign_called
    end

    spec = %{
      label: "agent",
      agent: %{location: "https://crawler.example", type: :directory},
      key: declared,
      algorithm: "ed25519",
      created: 1_760_000_000,
      expires: 1_760_000_060,
      nonce: "crawl",
      deny: deny
    }

    assert {:error, %{reason: :key_denied}} = WebBotAuth.sign(message, spec, signer)
    refute_received :sign_called

    spec = %{spec | key: public, deny: nil}
    assert {:ok, signed} = WebBotAuth.sign(message, spec, signer)
    assert_received :sign_called
    assert {:ok, ^signed} = WebBotAuth.sign(message, %{spec | deny: empty}, signer)
    assert_received :sign_called
  end

  test "both JWS signing forms use the bound key and keep allowed Ed25519 bytes" do
    local = local({:jws, "EdDSA"})
    {:ok, public} = Custody.public_key(local)
    signer = observed(local, public, BoundCustodian)
    deny = deny_key(public)
    {:ok, empty} = DenySet.new([])
    pairs = [{"alg", "EdDSA"}]
    json = ~s[{"alg":"EdDSA"}]

    for {sign, header} <- [{&JWS.sign/4, pairs}, {&JWS.sign_protected/4, json}] do
      assert {:error, %{reason: :key_denied, layer: :input}} =
               sign.(header, "payload", signer, deny: deny)

      refute_received :sign_called
      assert {:ok, compact} = sign.(header, "payload", signer, [])
      assert_received :sign_called
      assert {:ok, ^compact} = sign.(header, "payload", signer, deny: empty)
      assert_received :sign_called
    end

    symmetric = local({:jws, "HS256"})
    assert {:ok, token} = JWS.sign([{"alg", "HS256"}], "payload", symmetric)

    assert {:error, %{reason: :key_fingerprint_unknown}} =
             JWS.sign_protected(~s[{"alg":"HS256"}], "payload", symmetric, deny: empty)

    policy = %{
      algorithms: ["HS256"],
      timeout: 5000,
      protected: %{expected: %{}, permitted: [], embedded_key: :refuse},
      key_resolver: fn _ -> {:ok, %{algorithm: "HS256", key: symmetric}} end
    }

    assert {:ok, _} = JWS.verify(token, policy)

    assert {:error, %{reason: :key_fingerprint_unknown, layer: :key}} =
             JWS.verify(token, Map.put(policy, :deny, empty))
  end

  test "JWS workers screen the full deny-set capacity" do
    handle = local({:jws, "EdDSA"})
    {:ok, public} = Custody.public_key(handle)
    {:ok, thumbprint} = PublicKey.thumbprint(public)
    {:ok, jwk} = PublicKey.export(public, :jwk)
    {:ok, compact} = JWS.sign([{"alg", "EdDSA"}], "payload", handle)
    entries = for i <- 1..65_535, do: Base.url_encode64(<<i::256>>, padding: false)
    {:ok, deny} = DenySet.new([thumbprint | entries])

    assert {:error, %{reason: :key_denied, layer: :key}} =
             JWS.verify(compact, Map.put(V.jws_policy(jwk, "EdDSA"), :deny, deny))

    assert {:error, %{reason: :key_denied}} =
             JWS.sign([{"alg", "EdDSA"}], "payload", handle, deny: deny)
  end

  test "randomized JWS algorithms retain independently verified protected input" do
    for {algorithm, verify} <- [{"ES256", &verify_ecdsa/3}, {"PS512", &verify_pss/3}] do
      local = local({:jws, algorithm})
      {:ok, public} = Custody.public_key(local)
      signer = observed(local, public, BoundCustodian)
      deny = deny_key(public)
      {:ok, empty} = DenySet.new([])
      pairs = [{"alg", algorithm}]
      json = ~s[{"alg":"#{algorithm}"}]

      for {sign, header} <- [{&JWS.sign/4, pairs}, {&JWS.sign_protected/4, json}] do
        assert {:error, %{reason: :key_denied}} = sign.(header, "payload", signer, deny: deny)
        refute_received :sign_called

        for opts <- [[], [deny: empty]] do
          assert {:ok, compact} = sign.(header, "payload", signer, opts)
          assert_received :sign_called
          [protected, payload, signature] = String.split(compact, ".")
          assert V.b64(protected) == json
          assert V.b64(payload) == "payload"
          assert verify.(public, protected <> "." <> payload, V.b64(signature))
        end
      end
    end
  end

  test "JWE screens before wrap and retains independently decryptable protected input" do
    {:ok, empty} = DenySet.new([])
    [entry] = :public_key.pem_decode(File.read!("test/fixtures/crypto/rsa_private.pem"))
    private = :public_key.pem_entry_decode(entry)
    {:ok, rsa} = PublicKey.import(File.read!("test/fixtures/crypto/rsa_public.pem"), :pem)
    header = [{"alg", "RSA-OAEP-256"}, {"enc", "A128GCM"}]

    assert {:error, %{reason: :key_denied}} =
             JWE.encrypt(header, "payload", rsa, deny: deny_key(rsa))

    for opts <- [[], [deny: empty]] do
      assert {:ok, compact} = JWE.encrypt(header, "payload", rsa, opts)
      [protected, wrapped, iv, ciphertext, tag] = String.split(compact, ".")
      assert V.b64(protected) == ~s[{"alg":"RSA-OAEP-256","enc":"A128GCM"}]

      cek =
        :public_key.decrypt_private(V.b64(wrapped), private,
          rsa_padding: :rsa_pkcs1_oaep_padding,
          rsa_oaep_md: :sha256,
          rsa_mgf1_md: :sha256
        )

      assert "payload" ==
               :crypto.crypto_one_time_aead(
                 :aes_128_gcm,
                 cek,
                 V.b64(iv),
                 V.b64(ciphertext),
                 protected,
                 V.b64(tag),
                 false
               )
    end

    handle = local({:jwe, "A128KW"})
    signer = observed(handle, nil, ObservedCustodian)
    header = [{"alg", "A128KW"}, {"enc", "A128GCM"}]

    assert {:error, %{reason: :key_fingerprint_unknown}} =
             JWE.encrypt(header, "payload", signer, deny: empty)

    refute_received :wrap_called
    assert {:ok, _} = JWE.encrypt(header, "payload", signer)
    assert_received :wrap_called
  end

  defp local(algorithm) do
    opts =
      case algorithm do
        {:jwe, "A128KW"} -> [capabilities: [:wrap]]
        {:jws, "PS512"} -> [bits: 2048]
        _ -> []
      end

    {:ok, handle} = Local.generate(algorithm, opts)
    on_exit(fn -> Local.release(handle) end)
    handle
  end

  defp observed(handle, advertised, custodian) do
    observer = self()
    %{handle | custodian: custodian, ref: fn -> {handle, advertised, observer} end}
  end

  defp deny_key(key) do
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    {:ok, deny} = DenySet.new([thumbprint])
    deny
  end

  defp verify_ecdsa(%PublicKey{material: {:ec, "P-256", point}}, bytes, <<r::256, s::256>>) do
    der = :public_key.der_encode(:"ECDSA-Sig-Value", {:"ECDSA-Sig-Value", r, s})
    :crypto.verify(:ecdsa, :sha256, bytes, der, [point, :secp256r1])
  end

  defp verify_pss(%PublicKey{material: {:rsa, modulus, exponent}}, bytes, signature) do
    :public_key.verify(bytes, :sha512, signature, {:RSAPublicKey, modulus, exponent},
      rsa_padding: :rsa_pkcs1_pss_padding,
      rsa_pss_saltlen: 64,
      rsa_mgf1_md: :sha512
    )
  end

  test "set admission requires canonical SHA-256 thumbprints" do
    {:ok, key} = PublicKey.import(Map.delete(@jwk, "d"), :jwk)
    {:ok, set} = DenySet.new([@thumbprint, @thumbprint])
    {:ok, empty} = DenySet.new([])
    assert {:error, :key_denied} = DenySet.check(set, key)
    assert :ok = DenySet.check(empty, key)
    assert {:error, :key_fingerprint_unknown} = DenySet.check(empty, nil)
    assert {:error, :invalid_options} = DenySet.check([], key)
    assert :ok = DenySet.check(nil, nil)

    # The final sextet has two unused bits.
    noncanonical = binary_part(@thumbprint, 0, 42) <> "l"

    for entries <- [
          nil,
          [@thumbprint | :bad_tail],
          [noncanonical],
          [@thumbprint <> "="],
          [@thumbprint <> "x"],
          List.duplicate(@thumbprint, 65_537)
        ] do
      assert {:error, %{reason: :invalid_options}} = DenySet.new(entries)
    end

    assert {:ok, _} = DenySet.new(DenySet.published_test_keys())
  end

  test "verification screens the public key and still requires custody approval" do
    {:ok, deny} = DenySet.new([])
    {:ok, signing} = Local.generate("ed25519", capabilities: [:sign])
    {:ok, public} = Custody.public_key(signing)
    {:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", [], nil)

    spec = %{label: "sig", algorithm: "ed25519", signature_input: ~s[("@method")]}
    {:ok, signed} = RequestSeal.sign(message, spec, signing)

    attrs = %{
      algorithms: ["ed25519"],
      components: "()",
      key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: public}} end,
      content: :not_required,
      freshness: :not_evaluated,
      replay: :not_required,
      deny: deny
    }

    {:ok, policy} = RequestSeal.Policy.new(attrs)
    assert {:ok, _} = RequestSeal.verify(signed, policy, label: "sig")
    assert {:ok, _} = RequestSeal.verify(signed, Map.delete(policy, :deny), label: "sig")

    # The handle claims verification. The real holder still grants signing only.
    handle = %{signing | capabilities: [:verify]}
    policy = %{policy | key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: handle}} end}

    assert {:error, %{reason: :verifier_failed}} =
             RequestSeal.verify(signed, policy, label: "sig")

    assert {:error, %{reason: :verifier_failed}} =
             RequestSeal.verify(signed, policy, label: "sig", capture: true)

    assert {:error, %{reason: :verifier_failed}} =
             RequestSeal.verify(signed, %{policy | deny: nil}, label: "sig", capture: true)

    assert :ok = Custody.release(signing)
    {:ok, jws_signing} = Local.generate({:jws, "EdDSA"}, capabilities: [:sign])
    {:ok, jws_public} = Custody.public_key(jws_signing)
    {:ok, jwk} = PublicKey.export(jws_public, :jwk)
    {:ok, compact} = JWS.sign([{"alg", "EdDSA"}], "payload", jws_signing)
    jws_policy = Map.put(V.jws_policy(jwk, "EdDSA"), :deny, deny)
    assert {:ok, _} = JWS.verify(compact, jws_policy)

    jws_handle = %{jws_signing | capabilities: [:verify]}

    jws_policy = %{
      jws_policy
      | key_resolver: fn _ -> {:ok, %{algorithm: "EdDSA", key: jws_handle}} end
    }

    assert {:error, %{reason: :invalid_signature}} = JWS.verify(compact, jws_policy)
    assert :ok = Custody.release(jws_signing)
  end

  test "policy rejects forged deny maps including text thumbprints" do
    {:ok, public} = PublicKey.import(Map.delete(@jwk, "d"), :jwk)

    attrs = %{
      algorithms: ["ed25519"],
      components: "()",
      key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: public}} end,
      content: :not_required,
      freshness: :not_evaluated,
      replay: :not_required
    }

    raw = Base.url_decode64!(@thumbprint, padding: false)
    seed = Base.url_decode64!(@jwk["d"], padding: false)
    vector = V.fixture("rfc7515.json")["A.2"]
    jws_policy = V.jws_policy(vector["key"], "RS256")

    for entries <- [%{@thumbprint => true}, %{raw => false}, MapSet.new([{raw, true}]), %URI{}] do
      forged = %DenySet{entries: entries}

      assert {:error, %{reason: :invalid_policy}} =
               RequestSeal.Policy.new(Map.put(attrs, :deny, forged))

      assert {:error, %{reason: :invalid_policy}} =
               JWS.verify(vector["compact"], Map.put(jws_policy, :deny, forged))

      assert {:error, %{reason: :invalid_options}} =
               Local.new("ed25519", {:ed25519, seed}, deny: forged)

      assert {:error, :invalid_options} = DenySet.check(forged, public)
    end
  end

  test "local screening precedes the private RSA possession probe" do
    [entry] = :public_key.pem_decode(File.read!("test/fixtures/crypto/rsa_private.pem"))
    private = :public_key.pem_entry_decode(entry)
    broken = {:rsa, put_elem(private, 5, 1)}
    {:ok, key} = PublicKey.import(File.read!("test/fixtures/crypto/rsa_public.pem"), :pem)
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    {:ok, deny} = DenySet.new([thumbprint])

    assert {:error, %{reason: :invalid_key}} = Local.new("rsa-v1_5-sha256", broken)
    assert {:error, %{reason: :key_denied}} = Local.new("rsa-v1_5-sha256", broken, deny: deny)

    assert {:error, %{reason: :key_mismatch}} =
             Local.new("rsa-v1_5-sha256", broken, expected_thumbprint: @other)
  end

  test "local seed and import compare custody-derived key before admission" do
    seed = Base.url_decode64!(@jwk["d"], padding: false)
    {:ok, deny} = DenySet.new([@thumbprint])
    {:ok, handle} = Local.new("ed25519", {:ed25519, seed}, expected_thumbprint: @thumbprint)
    assert {:ok, key} = Custody.public_key(handle)
    assert {:ok, @thumbprint} = PublicKey.thumbprint(key)
    assert :ok = Local.release(handle)

    for {opts, reason} <- [
          {[expected_thumbprint: @other], :key_mismatch},
          {[expected_thumbprint: nil], :invalid_options},
          {[deny: ["raw list"]], :invalid_options},
          {[deny: deny, expected_thumbprint: @thumbprint], :key_denied}
        ] do
      assert {:error, %{reason: ^reason}} = Local.new("ed25519", {:ed25519, seed}, opts)
      assert {:error, %{reason: ^reason}} = Local.import("ed25519", @jwk, :jwk, opts)
    end

    assert {:error, %{reason: :key_fingerprint_unknown}} =
             Local.new("hmac-sha256", {:hmac, :crypto.strong_rand_bytes(32)}, deny: deny)

    assert {:error, %{reason: :key_denied}} =
             SSHAgent.new("ed25519", "/unused-agent.sock", key, deny: deny)
  end

  test "JWS verifies allowed material and rejects the same published signature when denied" do
    v = V.fixture("rfc7515.json")["A.2"]
    p = V.jws_policy(v["key"], "RS256")
    key = V.public(v["key"])
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    {:ok, deny} = DenySet.new([thumbprint])
    assert {:ok, _} = JWS.verify(v["compact"], p)

    assert {:error, %{layer: :key, reason: :key_denied}} =
             JWS.verify(v["compact"], Map.put(p, :deny, deny))
  end

  test "generic deny policy keys on resolved material and rejects symmetric handles" do
    for {name, reason} <- [
          {"deny-allow-other-key", nil},
          {"deny-resolved-key", :key_denied},
          {"deny-symmetric-key", :key_fingerprint_unknown}
        ] do
      manifest = Conformance.json(File.read!("corpus/cases/verify/#{name}.json"))

      case Conformance.Surfaces.verify("corpus", manifest) do
        {:ok, _} -> assert reason == nil
        {:error, %{layer: :key, reason: actual}} -> assert actual == reason
      end
    end
  end
end
