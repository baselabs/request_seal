# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule RequestSeal.HooksCustodyVerifierTest do
    use ExUnit.Case, async: true

    import Spark.Test, only: [assert_dsl_error: 2]

    alias Spark.Error.DslError

    defmodule Domain do
      @moduledoc false
      use Ash.Domain, otp_app: nil, validate_config_inclusion?: false

      resources do
        allow_unregistered?(true)
      end
    end

    test "tenant_setting requires AshPostgres" do
      assert_dsl_error %DslError{
        path: [:custody],
        message: "tenant_setting requires AshPostgres"
      } do
        compile_store(
          NonPostgres,
          Ash.DataLayer.Ets,
          quote do
            custody do
              tenant_setting("app.tenant")
            end
          end
        )
      end
    end

    test "custody refuses context multitenancy" do
      assert_dsl_error %DslError{
        path: [:custody],
        message: "custody supports attribute multitenancy on custody_tenant"
      } do
        compile_store(
          ContextTenant,
          AshPostgres.DataLayer,
          quote do
            multitenancy do
              strategy(:context)
            end
          end
        )
      end
    end

    test "attribute multitenancy requires custody_tenant" do
      assert_dsl_error %DslError{
        path: [:custody],
        message: "custody supports attribute multitenancy on custody_tenant"
      } do
        compile_store(
          OtherTenantAttribute,
          AshPostgres.DataLayer,
          quote do
            attributes do
              attribute(:other_tenant, :binary)
            end

            multitenancy do
              strategy(:attribute)
              attribute(:other_tenant)
            end
          end
        )
      end
    end

    test "tenant_setting requires a lowercase PostgreSQL setting with two parts" do
      assert_dsl_error %DslError{
        path: [:custody],
        message: "tenant_setting must be a lowercase PostgreSQL setting with two parts"
      } do
        compile_store(
          BadSetting,
          AshPostgres.DataLayer,
          quote do
            custody do
              tenant_setting("App.Tenant")
            end
          end
        )
      end
    end

    test "custody refuses a custom parse_attribute" do
      assert_dsl_error %DslError{
        path: [:custody],
        message: "custody requires the default multitenancy parse_attribute"
      } do
        compile_store(
          CustomParser,
          AshPostgres.DataLayer,
          quote do
            multitenancy do
              strategy(:attribute)
              attribute(:custody_tenant)
              parse_attribute({String, :trim, []})
            end
          end
        )
      end
    end

    defp compile_store(name, data_layer, options) do
      postgres =
        if data_layer == AshPostgres.DataLayer do
          quote do
            postgres do
              table("requestseal_custody_verifier_test")
              repo(RequestSeal.OwnedRepo)
            end
          end
        end

      Code.compile_quoted(
        quote do
          defmodule unquote(Module.concat(__MODULE__, name)) do
            use Ash.Resource,
              domain: Domain,
              data_layer: unquote(data_layer),
              extensions: [RequestSeal.AshHooks.Custody]

            unquote(postgres)
            unquote(options)
          end
        end
      )
    end
  end
end
