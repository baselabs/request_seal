defmodule RequestSeal.PublicKeyFormatsTest do
  use ExUnit.Case, async: true
  alias RequestSeal.{Crypto, DenySet, PublicKey}
  alias RequestSeal.Conformance, as: C
  alias RequestSeal.JOSE.{JWE, Support}
  alias RequestSeal.JOSE.KeyManagement.Agreement

  @root Path.expand("../corpus", __DIR__)

  for {curve, algorithm} <- [{"P-256", "ES256"}, {"P-384", "ES384"}] do
    test "#{curve} verifies the RFC 6979 signature and uses one deny entry across formats" do
      curve = unquote(curve)
      algorithm = {:jws, unquote(algorithm)}

      vector =
        @root
        |> C.read_file("sources/rfc6979/ecdsa-public-vectors.json")
        |> C.json()
        |> Map.fetch!(curve)

      message = C.bytes(vector["data"])
      signature = C.bytes(vector["signature"])
      assert {:ok, original} = PublicKey.import({:ec, curve, C.bytes(vector["key"])}, :raw)
      assert {:ok, jwk} = PublicKey.export(original, :jwk)
      assert {:ok, point} = PublicKey.export(original, :sec1_compressed)
      assert {:ok, cose} = PublicKey.export(original, :cose_key)
      assert {:ok, thumbprint} = PublicKey.thumbprint(original)
      assert {:ok, deny} = DenySet.new([thumbprint])

      for {material, format} <- [{jwk, :jwk}, {point, :sec1_compressed}, {cose, :cose_key}] do
        assert {:ok, key} = PublicKey.import(material, format)
        assert {:ok, ^thumbprint} = PublicKey.thumbprint(key)
        assert :ok = Crypto.verify(algorithm, message, signature, key)

        assert {:error, %Crypto.Error{reason: :key_denied}} =
                 Crypto.verify(algorithm, message, signature, key, deny: deny)
      end
    end
  end

  test "Wycheproof compressed SPKI requires explicit point extraction" do
    sample =
      @root
      |> C.read_file("sources/wycheproof/ecdh_secp256r1_test.json")
      |> C.json()
      |> Map.fetch!("testGroups")
      |> Enum.flat_map(& &1["tests"])
      |> Enum.find(&(&1["tcId"] == 2))

    spki = Base.decode16!(sample["public"], case: :mixed)
    point = binary_part(spki, byte_size(spki) - 33, 33)
    assert point == fixture_bytes!("sec1-wycheproof")
    assert {:ok, _key} = PublicKey.import({"P-256", point}, :sec1_compressed)
    assert {:error, %Crypto.Error{reason: :invalid_key}} = PublicKey.import(spki, :der)
  end

  test "the 64-byte COSE key ID is discarded while verify survives export" do
    key = fixture!("cose-kid-64")
    case_ = @root |> C.read_file("cases/public_key/cose-redundant-use.json") |> C.json()
    expected = C.bytes(case_["expected"]["bytes"])
    assert {:ok, ^expected} = PublicKey.export(key, :cose_key)
  end

  test "COSE Ed25519 and EdDSA labels enforce the exact JOSE name on a real signature" do
    signature =
      Base.decode16!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" <>
          "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        case: :lower
      )

    for {selected, other, label} <- [{"Ed25519", "EdDSA", 19}, {"EdDSA", "Ed25519", 8}] do
      key = fixture!("cose-ed25519-alg-#{label}")
      assert :ok = Crypto.verify({:jws, selected}, "", signature, key)

      assert {:error, %Crypto.Error{reason: :key_mismatch}} =
               Crypto.verify({:jws, other}, "", signature, key)
    end
  end

  test "COSE RSA encryption requires the admitted algorithm and public operation" do
    header = [{"alg", "RSA-OAEP-256"}, {"enc", "A128GCM"}]
    encrypt = fixture!("cose-rsa-alg-41")
    signing = fixture!("cose-rsa-verify")
    assert {:ok, _token} = JWE.encrypt(header, "recipient payload", encrypt)

    assert {:error, %RequestSeal.JOSE.Error{reason: :algorithm_mismatch, layer: :key}} =
             JWE.encrypt(header, "recipient payload", signing)

    assert {:error, %RequestSeal.JOSE.Error{reason: :algorithm_mismatch, layer: :key}} =
             JWE.encrypt([{"alg", "RSA-OAEP"}, {"enc", "A128GCM"}], "recipient payload", encrypt)
  end

  test "reduced low-order X25519 imports and fails agreement; unreduced X25519 fails import" do
    header = [{"alg", "ECDH-ES"}, {"enc", "A128GCM"}]
    assert {:ok, _token} = JWE.encrypt(header, "payload", fixture!("cose-x25519"))

    assert {:error, %RequestSeal.JOSE.Error{reason: :decryption_failed, layer: :crypto}} =
             JWE.encrypt(header, "payload", fixture!("cose-x25519-low-order"))

    assert {:error, %Crypto.Error{reason: :invalid_key}} =
             PublicKey.import(fixture_bytes!("cose-x25519-unreduced"), :cose_key)
  end

  test "invalid EC recipient and ephemeral points retain their agreement verdicts" do
    key = fixture!("cose-p-256-unrestricted")
    assert ^key = Support.safe(fn -> Agreement.recipient!("ECDH-ES", key) end)
    scalar = <<1::256>>
    assert <<_::256>> = Agreement.shared_secret(key, {:ec, "P-256", scalar})
    invalid = %{key | material: {:ec, "P-256", <<4, 0::512>>}}

    assert {:error, %RequestSeal.JOSE.Error{reason: :algorithm_mismatch, layer: :key}} =
             Support.safe(fn -> Agreement.recipient!("ECDH-ES", invalid) end)

    assert {:error, %RequestSeal.JOSE.Error{reason: :invalid_header, layer: :input}} =
             Support.safe(fn -> Agreement.shared_secret(invalid, {:ec, "P-256", scalar}) end)
  end

  test "PSS-only public key export cannot become ordinary RSA" do
    pem = File.read!("test/fixtures/crypto/rsa_pss_public.pem")
    # The fixture names rsaEncryption. RFC 4055 Section 3.1 gives the PSS-only identifier.
    assert {:ok, %{material: {:rsa, n, e}} = rsa} = PublicKey.import(pem, :pem)
    assert {:ok, _cose} = PublicKey.export(rsa, :cose_key)
    assert {:ok, key} = PublicKey.import({:rsa_pss, n, e}, :raw)
    assert {:ok, der} = PublicKey.export(key, :der)
    assert {:ok, ^key} = PublicKey.import(der, :der)
    assert {:error, %Crypto.Error{reason: :unsupported_format}} = PublicKey.export(key, :cose_key)
  end

  defp fixture!(id) do
    {:ok, key} = PublicKey.import(fixture_bytes!(id), :cose_key)
    key
  end

  defp fixture_bytes!(id) do
    manifest = @root |> C.read_file("cases/public_key/#{id}.json") |> C.json()
    C.bytes(manifest["inputs"]["key"])
  end
end
