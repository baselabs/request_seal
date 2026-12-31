# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) and Code.ensure_loaded?(Ash.Resource) do
  defmodule RequestSeal.AshHooks.Custody.Keyring.Directory do
    @moduledoc """
    Reads key-encryption keys for webhook signing keys from a host-owned directory.

    Configure a custodian with `keyring: {RequestSeal.AshHooks.Custody.Keyring.Directory, path}`.
    The `current` file contains the active ID, with an optional final newline.
    Each ID names a file containing exactly 32 raw bytes. Each call validates
    the directory again. Mount it read-only for the custodian.
    """

    alias RequestSeal.AshHooks.Custody.Keyring

    @projection_attempts 3

    @doc "Returns the current key after validating every entry in the ring."
    @spec current_key(Path.t()) :: {:ok, Keyring.id(), Keyring.key()} | {:error, :unavailable}
    def current_key(directory) do
      with {:ok, current, keys} <- read_ring(directory) do
        {:ok, current, Map.fetch!(keys, current)}
      end
    end

    @doc "Fetches a key by ID from a fully validated ring."
    @spec fetch_key(Path.t(), Keyring.id()) :: {:ok, Keyring.key()} | {:error, :unavailable}
    def fetch_key(directory, id) do
      with {:ok, _, keys} <- read_ring(directory),
           {:ok, key} <- Map.fetch(keys, id) do
        {:ok, key}
      else
        _ -> {:error, :unavailable}
      end
    end

    defp read_ring(directory) when is_binary(directory) do
      pointer = Path.join(directory, "..data")

      if match?({:ok, %{type: :symlink}}, File.lstat(pointer)) do
        read_projected_ring(directory, pointer, @projection_attempts)
      else
        read_generation(directory)
      end
    rescue
      _ -> {:error, :unavailable}
    end

    defp read_ring(_), do: {:error, :unavailable}

    defp read_generation(directory) do
      with {:ok, names} <- list_entries(directory),
           true <- "current" in names,
           {:ok, current_bytes} <- read_entry(directory, "current", 129),
           current = trim_final_newline(current_bytes),
           true <- valid_id?(current),
           {:ok, keys} <- read_keys(directory, List.delete(names, "current")),
           true <- Map.has_key?(keys, current) do
        {:ok, current, keys}
      else
        _ -> {:error, :unavailable}
      end
    rescue
      _ -> {:error, :unavailable}
    end

    defp list_entries(directory) do
      with {:ok, entries} <- :file.list_dir_all(directory) do
        {:ok, Enum.map(entries, &IO.chardata_to_string/1)}
      end
    end

    defp read_projected_ring(_directory, _pointer, 0), do: {:error, :unavailable}

    # A refresh can retire the backing directory while its files are being read.
    # Compare the pointer even after a failed read to distinguish that race from
    # a defect in the active generation.
    defp read_projected_ring(directory, pointer, attempts) do
      with {:ok, target} <- File.read_link(pointer) do
        result = read_projected_generation(directory, target)

        case File.read_link(pointer) do
          {:ok, ^target} -> result
          {:ok, _} -> read_projected_ring(directory, pointer, attempts - 1)
          {:error, _} -> {:error, :unavailable}
        end
      else
        _ -> {:error, :unavailable}
      end
    end

    defp read_projected_generation(directory, target) do
      with true <- Regex.match?(~r/\A\.\.[0-9]{4}(?:_[0-9]{2}){5}\.[0-9]+\z/, target),
           backing = Path.join(directory, target),
           {:ok, %{type: :directory}} <- File.lstat(backing) do
        read_generation(backing)
      else
        _ -> {:error, :unavailable}
      end
    end

    defp read_keys(directory, ids) do
      Enum.reduce_while(ids, {:ok, %{}}, fn id, {:ok, keys} ->
        with true <- valid_id?(id),
             {:ok, <<_::256>> = key} <- read_entry(directory, id, 32) do
          {:cont, {:ok, Map.put(keys, id, key)}}
        else
          _ -> {:halt, {:error, :unavailable}}
        end
      end)
    end

    defp read_entry(directory, name, max) do
      path = Path.join(directory, name)

      case File.lstat(path) do
        {:ok, %{type: :symlink}} ->
          with {:ok, target} <- File.read_link(path),
               true <- valid_id?(target) do
            read_regular(Path.join(directory, target), max)
          else
            _ -> {:error, :unavailable}
          end

        _ ->
          read_regular(path, max)
      end
    end

    defp read_regular(path, max) do
      with {:ok, %{type: :regular, size: size}} when size > 0 and size <= max <- File.lstat(path),
           {:ok, {:ok, bytes}} when byte_size(bytes) == size <-
             File.open(path, [:read, :binary, :raw], &:file.read(&1, max + 1)) do
        {:ok, bytes}
      else
        _ -> {:error, :unavailable}
      end
    end

    defp valid_id?(id) when is_binary(id) and id not in ["current", ".", ".."],
      do: Regex.match?(~r/\A[A-Za-z0-9._-]{1,128}\z/, id)

    defp valid_id?(_), do: false

    defp trim_final_newline(bytes) do
      size = byte_size(bytes) - 1

      if :binary.last(bytes) == ?\n, do: binary_part(bytes, 0, size), else: bytes
    end
  end
end
