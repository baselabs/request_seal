if Code.ensure_loaded?(Postgrex) do
  defmodule RequestSeal.Journal.Postgres do
    @moduledoc """
    Retain journal entries and send attempts in a caller-owned PostgreSQL table.

    The caller supervises Postgrex and runs the table and retention-index DDL.
    Attempt writes compare the entry digest under a row lock and classify each
    attempt at most once, across pools and nodes.
    """
    @behaviour RequestSeal.Journal

    alias RequestSeal.Custody.Context
    alias RequestSeal.{Fingerprint, Journal}
    alias RequestSeal.Journal.{Entry, Error, Store}
    alias RequestSeal.Replay.Postgres, as: Database

    @doc "Build a reference to a running Postgrex pool and an existing journal table."
    @spec store(pid() | atom(), keyword()) :: Store.t() | {:error, Error.t()}
    def store(pool, table: name) when is_pid(pool) or (is_atom(pool) and pool != nil) do
      if table?(name), do: %Store{adapter: __MODULE__, ref: {pool, name}}, else: invalid()
    end

    def store(_, _), do: invalid()

    @doc "Return the SQL to create the journal table."
    @spec ddl(binary()) :: binary() | {:error, Error.t()}
    def ddl(name) do
      if table?(name) do
        """
        CREATE TABLE "#{name}" (
          namespace bytea NOT NULL,
          operation_key bytea NOT NULL,
          digest bytea NOT NULL,
          entry bytea NOT NULL,
          attempts bytea NOT NULL,
          retain_until bigint NOT NULL,
          PRIMARY KEY (namespace, operation_key)
        )
        """
      else
        invalid()
      end
    end

    @doc "Return the SQL to index retention ends for sweeps."
    @spec ddl_index(binary()) :: binary() | {:error, Error.t()}
    def ddl_index(name) do
      if table?(name),
        do: ~s(CREATE INDEX "#{name}_retain_until_idx" ON "#{name}" (retain_until)),
        else: invalid()
    end

    @impl Journal
    def record({pool, table}, %Entry{} = entry, %Context{} = context) do
      if table?(table) and Entry.valid?(entry) and entry.attempts == [] do
        params = [
          entry.namespace,
          entry.operation_key,
          entry.digest,
          Entry.encode_contents(entry),
          Entry.encode_attempts([]),
          entry.retain_until
        ]

        Database.transaction(pool, context, &insert_entry(&1, table, params, context))
      else
        {:error, :failure}
      end
    end

    def record(_, _, _), do: {:error, :failure}

    defp insert_entry(tx, table, [namespace, key, digest | _] = params, context) do
      sql = """
      INSERT INTO "#{table}" (namespace, operation_key, digest, entry, attempts, retain_until)
      VALUES ($1, $2, $3, $4, $5, $6)
      ON CONFLICT (namespace, operation_key) DO NOTHING
      """

      case Database.query(tx, sql, params, context) do
        {:ok, %{num_rows: 1}} ->
          :recorded

        {:ok, %{num_rows: 0}} ->
          select = ~s(SELECT digest FROM "#{table}" WHERE namespace = $1 AND operation_key = $2)

          case Database.query(tx, select, [namespace, key], context) do
            {:ok, %{rows: [[stored]]}} ->
              if Fingerprint.equal?(stored, digest), do: :already_recorded, else: :conflict

            {:ok, %{rows: []}} ->
              insert_entry(tx, table, params, context)

            {:error, _} = error ->
              error
          end

        {:error, _} = error ->
          error
      end
    end

    @impl Journal
    def load({pool, table}, {namespace, key}, %Context{} = context) do
      if table?(table) and Entry.bounded?(namespace) and Entry.bounded?(key) do
        sql = """
        SELECT digest, entry, attempts, retain_until
        FROM "#{table}" WHERE namespace = $1 AND operation_key = $2
        """

        Database.transaction(pool, context, fn tx ->
          case Database.query(tx, sql, [namespace, key], context) do
            {:ok, %{rows: []}} -> :not_found
            {:ok, %{rows: [row]}} -> {:ok, decode_entry(namespace, key, row)}
            {:error, _} = error -> error
          end
        end)
      else
        {:error, :failure}
      end
    end

    def load(_, _, _), do: {:error, :failure}

    defp decode_entry(namespace, key, [digest, contents, attempts, retention]) do
      with {:ok, parts} <- Entry.decode_contents(contents),
           {:ok, attempts} <- Entry.decode_attempts(attempts) do
        struct(
          Entry,
          Map.merge(parts, %{
            namespace: namespace,
            operation_key: key,
            digest: digest,
            attempts: attempts,
            retain_until: retention
          })
        )
      else
        _ -> :corrupt
      end
    end

    @impl Journal
    def sent(store, ref, {<<_::256>>, sent_at} = attempt, %Context{} = context) do
      if Entry.clock?(sent_at) do
        update_attempts(store, ref, context, &Entry.append_attempt(&1, attempt))
      else
        {:error, :failure}
      end
    end

    def sent(_, _, _, _), do: {:error, :failure}

    @impl Journal
    def outcome(store, ref, number, value, %Context{} = context)
        when value in [:answered, :refused, :unknown] do
      if Entry.attempt_number?(number) do
        update_attempts(store, ref, context, &Entry.classify_attempt(&1, number, value))
      else
        {:error, :failure}
      end
    end

    def outcome(_, _, _, _, _), do: {:error, :failure}

    defp update_attempts({pool, table}, {namespace, key, <<_::256>> = digest}, context, change) do
      if table?(table) and Entry.bounded?(namespace) and Entry.bounded?(key) do
        Database.transaction(pool, context, fn tx ->
          select = """
          SELECT digest, attempts FROM "#{table}"
          WHERE namespace = $1 AND operation_key = $2 FOR UPDATE
          """

          case Database.query(tx, select, [namespace, key], context) do
            {:ok, %{rows: [[stored, bytes]]}} ->
              with true <- Fingerprint.equal?(stored, digest),
                   {:ok, attempts} <- Entry.decode_attempts(bytes) do
                persist_attempts(tx, table, [namespace, key], change.(attempts), context)
              else
                false -> :not_found
                :error -> {:error, :failure}
              end

            {:ok, %{rows: _}} ->
              :not_found

            {:error, _} = error ->
              error
          end
        end)
      else
        {:error, :failure}
      end
    end

    defp update_attempts(_, _, _, _), do: {:error, :failure}

    defp persist_attempts(tx, table, key, {result, attempts}, context) when is_list(attempts) do
      sql = ~s(UPDATE "#{table}" SET attempts = $3 WHERE namespace = $1 AND operation_key = $2)

      case Database.query(tx, sql, key ++ [Entry.encode_attempts(attempts)], context) do
        {:ok, %{num_rows: 1}} -> result
        {:error, _} = error -> error
      end
    end

    defp persist_attempts(_, _, _, result, _), do: result

    @impl Journal
    def sweep({pool, table}, now, %Context{} = context)
        when is_integer(now) and now in 0..253_402_300_799 do
      if table?(table) do
        sql = ~s(DELETE FROM "#{table}" WHERE retain_until <= $1)
        delete(pool, sql, [now], context)
      else
        {:error, :failure}
      end
    end

    def sweep(_, _, _), do: {:error, :failure}

    @impl Journal
    def forget({pool, table}, {namespace, key}, %Context{} = context) do
      if table?(table) and Entry.bounded?(namespace) and Entry.bounded?(key) do
        sql = ~s(DELETE FROM "#{table}" WHERE namespace = $1 AND operation_key = $2)

        case delete(pool, sql, [namespace, key], context) do
          {:ok, _} -> :ok
          {:error, _} = error -> error
        end
      else
        {:error, :failure}
      end
    end

    def forget(_, _, _), do: {:error, :failure}

    defp delete(pool, sql, params, context) do
      Database.transaction(pool, context, fn tx ->
        case Database.query(tx, sql, params, context) do
          {:ok, %{num_rows: count}} -> {:ok, count}
          {:error, _} = error -> error
        end
      end)
    end

    defp table?(name) do
      is_binary(name) and byte_size(name) in 1..46 and Regex.match?(~r/\A[a-z][a-z0-9_]*\z/, name)
    end

    defp invalid, do: {:error, %Error{reason: :invalid_store}}
  end
end
