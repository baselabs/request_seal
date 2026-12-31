# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) and Code.ensure_loaded?(Ash.Resource) do
  defmodule RequestSeal.AshHooks.Custody.Keyring do
    @moduledoc """
    Host-owned source of AES-256-GCM key-encryption keys for ash_hooks custody.

    Key IDs are nonempty UTF-8 identifiers of at most 128 bytes without NUL,
    and are stored with each sealed record. Use a distinct ID and key for each
    generation. Every custodian instance must be able to fetch the current and
    retiring keys by ID. Keep retiring keys available through re-sealing and
    until operations using the old records finish. Never log keyring results.
    """

    @type id :: String.t()
    @type key :: <<_::256>>
    @type error :: :unavailable | :unknown_key

    @doc "Returns the ID and 32 raw bytes of the active key-encryption key."
    @callback current_key() :: {:ok, id(), key()} | {:error, error()}

    @doc "Fetches the 32 raw bytes for a stored key ID."
    @callback fetch_key(id()) :: {:ok, key()} | {:error, error()}
  end
end
