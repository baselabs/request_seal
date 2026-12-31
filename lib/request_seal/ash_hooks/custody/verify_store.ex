# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) and Code.ensure_loaded?(Ash.Resource) do
  defmodule RequestSeal.AshHooks.Custody.VerifyStore do
    @moduledoc false
    use Spark.Dsl.Verifier

    alias Ash.Resource.Info
    alias Spark.Dsl.Verifier
    alias Spark.Error.DslError

    def verify(state) do
      resource = Verifier.get_persisted(state, :module)
      tenant_setting = Verifier.get_option(state, [:custody], :tenant_setting)
      data_layer = Verifier.get_persisted(state, :data_layer)
      capabilities = [:transact, :upsert, {:lock, :for_update}]

      cond do
        Info.primary_key(state) != [:ref] ->
          invalid_store(resource, "ref must be the sole primary key")

        not supported_multitenancy?(state) ->
          invalid_store(resource, "custody supports attribute multitenancy on custody_tenant")

        Info.multitenancy_strategy(state) == :attribute and
            Verifier.get_option(state, [:multitenancy], :parse_attribute) not in [
              nil,
              {Ash.Resource.Dsl, :identity, []}
            ] ->
          invalid_store(resource, "custody requires the default multitenancy parse_attribute")

        tenant_setting &&
            not Regex.match?(~r/\A[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*\z/, tenant_setting) ->
          invalid_store(
            resource,
            "tenant_setting must be a lowercase PostgreSQL setting with two parts"
          )

        tenant_setting && data_layer != AshPostgres.DataLayer ->
          invalid_store(resource, "tenant_setting requires AshPostgres")

        Info.base_filter(state) != nil ->
          invalid_store(resource, "the custody resource cannot hide records with a base_filter")

        not Enum.all?(capabilities, &Ash.DataLayer.can?(&1, state)) ->
          invalid_store(
            resource,
            "the data layer must support transactions, upserts, and FOR UPDATE locks"
          )

        true ->
          :ok
      end
    end

    defp supported_multitenancy?(state) do
      case Info.multitenancy_strategy(state) do
        nil -> true
        :attribute -> Info.multitenancy_attribute(state) == :custody_tenant
        _ -> false
      end
    end

    defp invalid_store(resource, message) do
      {:error, DslError.exception(module: resource, path: [:custody], message: message)}
    end
  end
end
