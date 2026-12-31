# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule MyApp.Repo do
    @moduledoc false
    use AshPostgres.Repo, otp_app: :request_seal, warn_on_missing_ash_functions?: false
    def min_pg_version, do: %Version{major: 16, minor: 0, patch: 0}
  end

  defmodule MyApp.Webhooks do
    @moduledoc false
    use Ash.Domain, otp_app: nil, validate_config_inclusion?: false

    resources do
      allow_unregistered?(true)
    end
  end

  defmodule RequestSeal.GuideWebhookKeyCustodyTest do
    use ExUnit.Case, async: false
    @moduletag :postgres
    alias RequestSeal.DocsExamples, as: E
    alias RequestSeal.HooksCustodyTest.{Database, Lifecycle}

    setup_all do
      start_supervised!(
        {MyApp.Repo, url: System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"), log: false}
      )

      :ok
    end

    @tag :tmp_dir
    test "all custody examples execute against a host PostgreSQL store", %{tmp_dir: dir} do
      on_exit(fn -> File.rm_rf!(dir) end)
      File.write!(Path.join(dir, "first"), :crypto.strong_rand_bytes(32))
      File.write!(Path.join(dir, "current"), "first")
      Database.create!(MyApp.Repo, "webhook_key_custody")
      on_exit(fn -> Database.drop!(MyApp.Repo, "webhook_key_custody") end)

      # The fences define resources after the test environment consolidated Inspect.
      previous = Code.compiler_options(ignore_already_consolidated: true)
      on_exit(fn -> Code.compiler_options(previous) end)

      E.configure(:my_app, :webhook_keyring_directory, dir)
      binding = []

      binding =
        E.eval(
          ~S'''
          defmodule MyApp.Webhooks.KeyCustody do
            use Ash.Resource,
              domain: MyApp.Webhooks,
              data_layer: AshPostgres.DataLayer,
              extensions: [RequestSeal.AshHooks.Custody]

            postgres do
              table "webhook_key_custody"
              repo MyApp.Repo
            end

            multitenancy do
              strategy :attribute
              attribute :custody_tenant
            end

            custody do
              tenant_setting "app.tenant"
            end
          end
          ''',
          binding,
          "documentation/how-to/webhook-key-custody.md",
          1
        )

      binding =
        E.eval(
          ~S'''
          defmodule MyApp.Webhooks.Custodian do
            use RequestSeal.AshHooks.Custody.Custodian,
              store: MyApp.Webhooks.KeyCustody,
              keyring:
                {RequestSeal.AshHooks.Custody.Keyring.Directory,
                 Application.fetch_env!(:my_app, :webhook_keyring_directory)}
          end
          ''',
          binding,
          "documentation/how-to/webhook-key-custody.md",
          2
        )

      E.eval(
        ~S'''
        defmodule MyApp.Webhooks.KeyRegistry do
          use Ash.Resource,
            domain: MyApp.Webhooks,
            data_layer: AshPostgres.DataLayer,
            extensions: [AshHooks.KeyRegistry]

          postgres do
            table "webhook_key_registry"
            repo MyApp.Repo
          end

          attributes do
            attribute :tenant_id, :integer, allow_nil?: false
          end

          multitenancy do
            strategy :attribute
            attribute :tenant_id
          end
        end

        defmodule MyApp.Webhooks.Endpoint do
          use Ash.Resource,
            domain: MyApp.Webhooks,
            data_layer: AshPostgres.DataLayer,
            extensions: [AshHooks.Endpoint]

          postgres do
            table "webhook_endpoints"
            repo MyApp.Repo
          end

          attributes do
            attribute :tenant_id, :integer, allow_nil?: false
          end

          multitenancy do
            strategy :attribute
            attribute :tenant_id
          end

          actions do
            defaults [:read, :create, :update]
            default_accept :*
          end

          endpoint do
            key_lifecycle :on
            custodian MyApp.Webhooks.Custodian
            key_registry MyApp.Webhooks.KeyRegistry
          end
        end
        ''',
        binding,
        "documentation/how-to/webhook-key-custody.md",
        3
      )

      custodian = MyApp.Webhooks.Custodian
      endpoint = MyApp.Webhooks.Endpoint
      assert Spark.Dsl.Extension.get_opt(endpoint, [:endpoint], :custodian) == custodian
      assert Spark.Dsl.Extension.get_opt(endpoint, [:endpoint], :key_lifecycle) == :on

      registry = MyApp.Webhooks.KeyRegistry
      Lifecycle.create_endpoint_and_registry!(MyApp.Repo, endpoint, registry)

      on_exit(fn ->
        Database.drop!(MyApp.Repo, "webhook_endpoints")
        Database.drop!(MyApp.Repo, "webhook_key_registry")
      end)

      kind = {:standard_webhooks, :v1}
      tenant = 42
      canonical_tenant = Integer.to_string(tenant)

      assert {:ok, issued, _disclosure} =
               AshHooks.Endpoint.create_with_key(endpoint, %{url: "https://example.test/events"},
                 tenant: tenant,
                 generate: kind
               )

      ref = issued.secret_ref

      assert {:ok, signature} = apply(custodian, :sign, [ref, canonical_tenant, kind, "event"])

      File.write!(Path.join(dir, "next"), :crypto.strong_rand_bytes(32))
      File.write!(Path.join(dir, "current"), "next")

      assert {:ok, %{resealed: 1, remaining: :none}} =
               apply(custodian, :reseal_tenant, [canonical_tenant, 10])

      File.rm!(Path.join(dir, "first"))
      assert :ok = apply(custodian, :verify, [ref, canonical_tenant, kind, "event", signature])
      E.assert_fences("documentation/how-to/webhook-key-custody.md", 3)
    end
  end
end
