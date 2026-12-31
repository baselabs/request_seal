if Code.ensure_loaded?(AshOnetime.Transaction) do
  defmodule RequestSeal.OwnedRepo do
    @moduledoc false
    use AshPostgres.Repo, otp_app: :request_seal, warn_on_missing_ash_functions?: false
    def min_pg_version, do: %Version{major: 16, minor: 0, patch: 0}
  end

  defmodule RequestSeal.OwnedReplayInstall do
    @moduledoc false
    use AshOnetime.Install, otp_app: :request_seal

    install do
      repo(RequestSeal.OwnedRepo)
      prefixes({Application, :fetch_env!, [:request_seal, :owned_replay_prefixes]})
      maintenance_role({:config, :request_seal, :owned_replay_role})
    end

    maintenance do
      runner(:external)
    end
  end

  defmodule RequestSeal.OwnedDatabase do
    @moduledoc false
    import ExUnit.Callbacks
    alias RequestSeal.OwnedRepo, as: Repo

    def start do
      start_supervised!(
        {Repo,
         url: System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"),
         pool_size: 16,
         queue_target: 1_000,
         log: false}
      )

      install_delegate()
    end

    def install_delegate do
      schema = create_schema()
      # Use the package's documented migration generator, then Ecto's migrator.
      migration = RequestSeal.OwnedRepo.Migrations.InstallAshOnetime

      unless Code.ensure_loaded?(migration) do
        source = Mix.Tasks.AshOnetime.Gen.Migrations.render(Repo, [])
        Code.compile_string(source)
      end

      :ok = Ecto.Migrator.up(Repo, 1, migration, prefix: schema, log: false)
      schema
    end

    def create_schema do
      schema = "requestseal_owned_#{System.unique_integer([:positive])}"
      Repo.query!("CREATE SCHEMA #{schema}")
      on_exit(fn -> drop(schema) end)
      schema
    end

    def start_install(prefix) do
      %{rows: [[role]]} = Repo.query!("SELECT current_user")
      Application.put_env(:request_seal, :owned_replay_role, role)
      Application.put_env(:request_seal, :owned_replay_prefixes, [prefix])

      on_exit(fn ->
        Application.delete_env(:request_seal, :owned_replay_prefixes)
        Application.delete_env(:request_seal, :owned_replay_role)
      end)

      start_supervised!(RequestSeal.OwnedReplayInstall)
    end

    defp drop(schema) do
      {:ok, connection} =
        Postgrex.start_link(
          Ecto.Repo.Supervisor.parse_url(System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"))
        )

      try do
        %{rows: namespaces} =
          Postgrex.query!(connection, routine_schema_query(), [
            "#{schema}.ash_onetime_nonce_cleanup_bound"
          ])

        Postgrex.query!(connection, "DROP SCHEMA #{schema} CASCADE", [])

        for [routine_schema] <- namespaces, routine_schema != schema do
          Postgrex.query!(connection, "DROP SCHEMA #{routine_schema} CASCADE", [])
        end
      after
        GenServer.stop(connection)
      end
    end

    def routine_schema_query do
      """
      SELECT quote_ident(n.nspname)
      FROM pg_trigger t
      JOIN pg_proc p ON p.oid = t.tgfoid
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE t.tgrelid = to_regclass($1) AND t.tgname = 'ash_onetime_nonce_bound_guard'
      """
    end
  end
end
