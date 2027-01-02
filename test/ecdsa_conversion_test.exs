defmodule RequestSeal.ECDSAConversionTest do
  use ExUnit.Case, async: true
  alias RequestSeal.{Crypto, PublicKey}
  alias RequestSeal.Conformance, as: C

  @root Path.expand("../corpus", __DIR__)
  @vectors "sources/rfc6979/ecdsa-public-vectors.json"
  @profiles [
    {"P-256", "ecdsa-p256-sha256", :secp256r1, :sha256},
    {"P-384", "ecdsa-p384-sha384", :secp384r1, :sha384}
  ]

  for {curve, algorithm, otp_curve, digest} <- @profiles do
    test "#{curve} RFC 6979 high-S signature converts exactly and verifies" do
      curve = unquote(curve)
      algorithm = unquote(algorithm)
      case_path = "cases/crypto/ecdsa-conversion-rfc6979-#{String.downcase(curve)}-der.json"
      manifest = C.read_file(@root, case_path) |> C.json()
      der = C.bytes(manifest["inputs"]["signature"])
      vector = C.read_file(@root, @vectors) |> C.json() |> Map.fetch!(curve)
      expected = C.bytes(vector["signature"])
      message = C.bytes(vector["data"])
      assert {:ok, key} = PublicKey.import({:ec, curve, C.bytes(vector["key"])}, :raw)

      assert {:ok, ^expected} = Crypto.convert_ecdsa_signature(curve, der, :der, :p1363)
      assert {:ok, ^der} = Crypto.convert_ecdsa_signature(curve, expected, :p1363, :der)
      assert :ok = Crypto.verify(algorithm, message, expected, key)

      assert {:error, %Crypto.Error{reason: :invalid_signature}} =
               Crypto.verify(algorithm, message, der, key)
    end

    test "#{curve} exchanges DER and fixed-width signatures with OTP" do
      curve = unquote(curve)
      algorithm = unquote(algorithm)
      otp_curve = unquote(otp_curve)
      digest = unquote(digest)
      {point, private} = :crypto.generate_key(:ecdh, otp_curve)
      message = "signed bytes"
      assert {:ok, key} = PublicKey.import({:ec, curve, point}, :raw)
      received = :crypto.sign(:ecdsa, digest, message, [private, otp_curve])
      assert {:ok, fixed} = Crypto.convert_ecdsa_signature(curve, received, :der, :p1363)
      assert :ok = Crypto.verify(algorithm, message, fixed, key)

      assert {:ok, produced} = Crypto.sign(algorithm, message, {:ec, curve, private})
      assert {:ok, der} = Crypto.convert_ecdsa_signature(curve, produced, :p1363, :der)
      assert :crypto.verify(:ecdsa, digest, message, der, [point, otp_curve])
    end
  end
end
