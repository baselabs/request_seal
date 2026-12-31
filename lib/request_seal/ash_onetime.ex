# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshOnetime.KeyCustody) do
  defmodule RequestSeal.AshOnetime.Custody do
    @moduledoc """
    Signs and verifies AshOnetime token bytes through caller-owned RequestSeal key handles.

    Pass a map keyed by `{:sign, key_id}` and `{:verify, key_id}` as AshOnetime's
    `:custody_context`. Each entry is an unbound `RequestSeal.KeyHandle`
    dedicated to this token protocol and authorized for the indicated operation.
    Bind the same key identifier to the same algorithm for both operations.
    Verification uses only the verification entry.
    """
    @behaviour AshOnetime.KeyCustody

    alias RequestSeal.{Custody, KeyHandle}

    @algorithms %{hmac_sha256: "hmac-sha256", ed25519: "ed25519"}

    @doc "Returns the supported AshOnetime token algorithms."
    @impl true
    def algorithms, do: [:hmac_sha256, :ed25519]

    @doc "Signs the supplied bytes with the context's signing handle for the key identifier."
    @impl true
    def sign(algorithm, key_id, bytes, context) do
      with {:ok, handle} <- handle(context, :sign, key_id, algorithm) do
        translate(Custody.sign(handle, bytes), :sign)
      end
    end

    @doc "Verifies the supplied signature with the context's verification handle."
    @impl true
    def verify(algorithm, key_id, bytes, signature, context) do
      with {:ok, handle} <- handle(context, :verify, key_id, algorithm) do
        translate(Custody.verify(handle, bytes, signature), :verify)
      end
    end

    defp handle(context, purpose, key_id, algorithm)
         when is_map(context) and is_binary(key_id) do
      with {:ok, name} <- Map.fetch(@algorithms, algorithm),
           %KeyHandle{algorithm: ^name, issued_for: nil} = handle <-
             Map.get(context, {purpose, key_id}) do
        {:ok, handle}
      else
        _ -> {:error, :key_unusable}
      end
    end

    defp handle(_, _, _, _), do: {:error, :key_unusable}

    defp translate({:ok, signature}, :sign), do: {:ok, signature}
    defp translate(:ok, :verify), do: :ok

    defp translate({:error, %Custody.Error{reason: :invalid_signature}}, :verify),
      do: {:error, :invalid_signature}

    defp translate({:error, %Custody.Error{reason: :deadline_exceeded}}, _),
      do: {:error, :timeout}

    defp translate({:error, %Custody.Error{reason: reason}}, _)
         when reason in [
                :unavailable,
                :custodian_unavailable,
                :custodian_failure,
                :custodian_protocol
              ],
         do: {:error, :unavailable}

    defp translate({:error, %Custody.Error{}}, _), do: {:error, :key_unusable}
  end
end
