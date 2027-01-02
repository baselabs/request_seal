defmodule RequestSeal.GuideConvertingECDSASignaturesTest do
  use ExUnit.Case, async: true
  alias RequestSeal.DocsExamples, as: E

  test "the DER conversion and verification example executes with real signatures" do
    binding = []

    binding =
      E.eval(
        ~S'''
        alias RequestSeal.{Crypto, PublicKey}

        message = "exact signed bytes"
        {point, private} = :crypto.generate_key(:ecdh, :secp256r1)
        received_der = :crypto.sign(:ecdsa, :sha256, message, [private, :secp256r1])
        {:ok, trusted_key} = PublicKey.import({:ec, "P-256", point}, :raw)

        {:ok, signature} = Crypto.convert_ecdsa_signature("P-256", received_der, :der, :p1363)
        :ok = Crypto.verify("ecdsa-p256-sha256", message, signature, trusted_key)
        {:ok, ^received_der} = Crypto.convert_ecdsa_signature("P-256", signature, :p1363, :der)
        ''',
        binding,
        "documentation/how-to/converting-ecdsa-signatures.md",
        1
      )

    assert is_list(binding)
    E.assert_fences("documentation/how-to/converting-ecdsa-signatures.md", 1)
  end
end
