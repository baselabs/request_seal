# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) and Code.ensure_loaded?(Ash.Resource) do
  defmodule RequestSeal.AshHooks.Custody.Schema do
    @moduledoc false
    use Spark.Dsl.Transformer

    alias Ash.Resource.Builder
    alias Spark.Dsl.Transformer

    @seal_fields [:sealed_ciphertext, :nonce, :kek_id]
    @kinds [
      :v1,
      :v1a,
      :sender_sha1,
      :sender_sha256,
      :sender_sha384,
      :sender_sha512,
      :legacy_sha256
    ]

    def before?(transformer) do
      transformer in [
        Ash.Resource.Transformers.DefaultAccept,
        Ash.Resource.Transformers.CachePrimaryKey,
        Ash.Resource.Transformers.AttributesByName,
        Ash.Resource.Transformers.CacheActionInputs,
        Ash.Resource.Transformers.SetPrimaryActions,
        Ash.Resource.Transformers.RequireUniqueActionNames
      ]
    end

    def transform(state) do
      state =
        Enum.reduce(attributes(), state, fn {name, type, opts}, state ->
          {:ok, state} = Builder.add_attribute(state, name, type, opts)
          state
        end)

      {:ok, state} =
        Builder.add_identity(state, :custody_nonce, [:kek_id, :nonce], all_tenants?: true)

      {:ok, state} =
        Builder.add_identity(state, :custody_tenant_ref, [:custody_tenant, :ref],
          all_tenants?: true,
          nils_distinct?: false
        )

      Enum.reduce_while(actions(), {:ok, state}, fn {type, name, opts}, {:ok, state} ->
        case Builder.build_action(type, name, Keyword.put(opts, :public?, false)) do
          {:ok, action} -> {:cont, {:ok, Transformer.add_entity(state, [:actions], action)}}
          {:error, error} -> {:halt, {:error, error}}
        end
      end)
    end

    defp attributes do
      [
        {:ref, :string,
         [
           primary_key?: true,
           allow_nil?: false,
           constraints: [min_length: 1, max_length: 40, trim?: false]
         ]},
        # Binary storage preserves exact UTF-8 (including empty text and NUL).
        {:custody_tenant, :binary, [sensitive?: true]},
        {:kind, :atom, [constraints: [one_of: @kinds]]},
        {:sealed_ciphertext, :binary, [sensitive?: true]},
        {:nonce, :binary, [sensitive?: true]},
        {:kek_id, :string, [constraints: [min_length: 1, max_length: 128, trim?: false]]},
        {:record_version, :integer,
         [allow_nil?: false, default: 1, constraints: [min: 1, max: 255]]},
        {:destroyed_at, :utc_datetime_usec, []},
        {:inserted_at, :utc_datetime_usec, [allow_nil?: false, default: &DateTime.utc_now/0]},
        {:updated_at, :utc_datetime_usec, [allow_nil?: false, default: &DateTime.utc_now/0]}
      ]
    end

    defp actions do
      [
        {:read, :custody_read, [primary?: true]},
        {:create, :custody_reserve,
         [
           accept: [:ref, :custody_tenant],
           upsert?: true,
           upsert_identity: :custody_tenant_ref,
           upsert_fields: [:ref]
         ]},
        {:update, :custody_seal,
         [accept: [:kind, :updated_at | @seal_fields], require_atomic?: false]},
        {:update, :custody_tombstone,
         [
           accept: [:kind, :destroyed_at, :updated_at | @seal_fields],
           require_atomic?: false
         ]}
      ]
    end
  end
end
