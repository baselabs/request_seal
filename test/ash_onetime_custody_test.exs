# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshOnetime.KeyCustody.Conformance) do
  defmodule RequestSeal.AshOnetimeCustodyTest do
    use ExUnit.Case, async: true
    alias AshOnetime.KeyCustody.Conformance
    alias RequestSeal.AshOnetime.Custody
    alias RequestSeal.Custody.Local

    test "caller-owned handles pass the published token custody conformance suite" do
      materials = Conformance.materials()

      context =
        Map.new(materials, fn {{purpose, key_id} = binding, material} ->
          {:ok, handle} = Local.new(algorithm(material), descriptor(material, materials, key_id))
          {binding, %{handle | capabilities: [purpose]}}
        end)

      assert :ok = Conformance.run(Custody, context)

      for handle <- Map.values(context), do: assert(:ok = Local.release(handle))
    end

    defp algorithm(%{algorithm: :hmac_sha256}), do: "hmac-sha256"
    defp algorithm(%{algorithm: :ed25519}), do: "ed25519"

    defp descriptor(%{kind: :secret, key: key}, _, _) do
      # Zero-padding within the HMAC block preserves the RFC vector key.
      {:hmac, key <> :binary.copy(<<0>>, max(32 - byte_size(key), 0))}
    end

    defp descriptor(%{kind: :private, key: seed}, _, _), do: {:ed25519, seed}

    defp descriptor(%{kind: :public}, materials, key_id) do
      signing_id = if key_id == "ed-verify-only", do: "ed-sign-only", else: key_id
      {:ed25519, Map.fetch!(materials, {:sign, signing_id}).key}
    end
  end
end
