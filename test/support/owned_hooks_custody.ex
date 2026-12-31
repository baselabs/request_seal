# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule RequestSeal.HooksCustodyTest.Store do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [RequestSeal.AshHooks.Custody]

    postgres do
      table("requestseal_webhook_custody_test")
      repo(RequestSeal.OwnedRepo)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Domain do
    @moduledoc false
    use Ash.Domain, otp_app: nil, validate_config_inclusion?: false

    resources do
      resource(RequestSeal.HooksCustodyTest.Store)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Database do
    @moduledoc false

    @tenant_role "requestseal_custody_runtime"

    def create_tenant_role!(repo) do
      password = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)

      {:ok, _} =
        repo.transaction(fn ->
          repo.query!(
            "SELECT set_config('requestseal.test_role_password', $1, true)",
            [password],
            log: false,
            telemetry_event: nil
          )

          repo.query!("""
          DO $role$
          BEGIN
            EXECUTE format(
              'CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD %L',
              '#{@tenant_role}', current_setting('requestseal.test_role_password')
            );
          END;
          $role$
          """)
        end)

      [username: @tenant_role, password: password]
    end

    def drop_tenant_role! do
      opts = Ecto.Repo.Supervisor.parse_url(System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"))
      {:ok, connection} = Postgrex.start_link(opts)

      try do
        Postgrex.query!(connection, "DROP ROLE #{@tenant_role}", [])
      after
        GenServer.stop(connection)
      end
    end

    def create_tenant_table!(repo, table) do
      create!(repo, table)
      repo.query!("ALTER TABLE #{table} ALTER COLUMN custody_tenant SET NOT NULL")
      repo.query!("ALTER TABLE #{table} ENABLE ROW LEVEL SECURITY")
      repo.query!("ALTER TABLE #{table} FORCE ROW LEVEL SECURITY")

      repo.query!("""
      CREATE POLICY custody_tenant ON #{table} TO #{@tenant_role}
        USING (custody_tenant =
          convert_to(NULLIF(current_setting('app.tenant', true), ''), 'UTF8'))
        WITH CHECK (custody_tenant =
          convert_to(NULLIF(current_setting('app.tenant', true), ''), 'UTF8'))
      """)

      repo.query!("GRANT SELECT, INSERT, UPDATE ON #{table} TO #{@tenant_role}")
    end

    def restore_tenant_table!(repo, table) do
      {:ok, :ok} =
        repo.transaction(fn ->
          dump =
            repo
            |> Ecto.Adapters.SQL.stream("COPY #{table} TO STDOUT WITH (FORMAT binary)")
            |> Enum.flat_map(& &1.rows)

          drop!(repo, table)
          create_tenant_table!(repo, table)

          Enum.into(
            dump,
            Ecto.Adapters.SQL.stream(repo, "COPY #{table} FROM STDIN WITH (FORMAT binary)")
          )

          :ok
        end)

      :ok
    end

    def create!(repo, table) do
      repo.query!("""
      CREATE TABLE #{table} (
        ref text PRIMARY KEY,
        custody_tenant bytea,
        kind text,
        sealed_ciphertext bytea,
        nonce bytea,
        kek_id text,
        record_version bigint NOT NULL,
        destroyed_at timestamp(6),
        inserted_at timestamp(6) NOT NULL,
        updated_at timestamp(6) NOT NULL,
        UNIQUE NULLS NOT DISTINCT (custody_tenant, ref),
        UNIQUE (kek_id, nonce)
      )
      """)
    end

    def drop!(repo, table), do: repo.query!("DROP TABLE #{table}")
  end

  defmodule RequestSeal.HooksCustodyTest.Keyring do
    @moduledoc false
    @behaviour RequestSeal.AshHooks.Custody.Keyring

    def start_link(_opts) do
      Agent.start_link(fn -> {"first", %{"first" => :crypto.strong_rand_bytes(32)}, :ready} end,
        name: __MODULE__
      )
    end

    @impl true
    def current_key do
      case Agent.get(__MODULE__, & &1) do
        {id, keys, :ready} ->
          {:ok, id, Map.fetch!(keys, id)}

        {id, keys, {:pause, parent}} ->
          send(parent, {:sealing, self()})

          receive do
            :seal -> {:ok, id, Map.fetch!(keys, id)}
          after
            5_000 -> {:error, :unavailable}
          end

        {_, _, {:raise, marker}} ->
          raise marker
      end
    end

    @impl true
    def fetch_key(id) do
      case Agent.get(__MODULE__, & &1) do
        {_, _, {:raise, marker}} ->
          raise marker

        {_, keys, _} ->
          case Map.fetch(keys, id) do
            {:ok, key} -> {:ok, key}
            :error -> {:error, :unknown_key}
          end
      end
    end

    def rotate(id) do
      put_current(id, :crypto.strong_rand_bytes(32))
    end

    def put_current(id, key) do
      Agent.update(__MODULE__, fn {_, keys, mode} -> {id, Map.put(keys, id, key), mode} end)
    end

    def retire(id) do
      Agent.update(__MODULE__, fn {current, keys, mode} ->
        {current, Map.delete(keys, id), mode}
      end)
    end

    def mode(mode) do
      Agent.update(__MODULE__, fn {current, keys, _} -> {current, keys, mode} end)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Custodian do
    @moduledoc false
    use RequestSeal.AshHooks.Custody.Custodian,
      store: RequestSeal.HooksCustodyTest.Store,
      keyring: RequestSeal.HooksCustodyTest.Keyring
  end

  defmodule RequestSeal.HooksCustodyTest.Tenant.Repo do
    @moduledoc false
    use AshPostgres.Repo, otp_app: :request_seal, warn_on_missing_ash_functions?: false
    def min_pg_version, do: %Version{major: 16, minor: 0, patch: 0}
  end

  defmodule RequestSeal.HooksCustodyTest.Tenant.Store do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Tenant.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [RequestSeal.AshHooks.Custody]

    postgres do
      table("requestseal_custody_tenant_test")
      repo(RequestSeal.HooksCustodyTest.Tenant.Repo)
    end

    multitenancy do
      strategy(:attribute)
      attribute(:custody_tenant)
    end

    custody do
      tenant_setting("app.tenant")
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Tenant.GlobalStore do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Tenant.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [RequestSeal.AshHooks.Custody]

    postgres do
      table("requestseal_custody_global_test")
      repo(RequestSeal.HooksCustodyTest.Tenant.Repo)
    end

    custody do
      tenant_setting("app.tenant")
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Tenant.Domain do
    @moduledoc false
    use Ash.Domain, otp_app: nil, validate_config_inclusion?: false

    resources do
      resource(RequestSeal.HooksCustodyTest.Tenant.Store)
      resource(RequestSeal.HooksCustodyTest.Tenant.GlobalStore)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Tenant.Custodian do
    @moduledoc false
    use RequestSeal.AshHooks.Custody.Custodian,
      store: RequestSeal.HooksCustodyTest.Tenant.Store,
      keyring: RequestSeal.HooksCustodyTest.Keyring
  end

  defmodule RequestSeal.HooksCustodyTest.Tenant.GlobalCustodian do
    @moduledoc false
    use RequestSeal.AshHooks.Custody.Custodian,
      store: RequestSeal.HooksCustodyTest.Tenant.GlobalStore,
      keyring: RequestSeal.HooksCustodyTest.Keyring
  end
end
