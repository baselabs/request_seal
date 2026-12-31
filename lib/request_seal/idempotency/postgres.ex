if Code.ensure_loaded?(Postgrex) do
  defmodule RequestSeal.Idempotency.Postgres do
    @moduledoc """
    Reserve and recover responses in a caller-owned PostgreSQL table.

    The caller supervises Postgrex and runs the table and retention-index DDL.
    Leases start on the database clock, are capped by retention and carry a
    fresh completion token each time. A connection loss after checkout can
    leave the operation's result indeterminate.
    """
    @behaviour RequestSeal.Idempotency

    alias RequestSeal.Custody.Context
    alias RequestSeal.{Fingerprint, Idempotency}
    alias RequestSeal.Idempotency.{Error, Record, Reservation, Store}
    alias RequestSeal.Replay.Postgres, as: Database

    @clock "floor(extract(epoch from clock_timestamp()))::bigint"

    @doc "Build a reference to a running Postgrex pool and an existing table."
    @spec store(pid() | atom(), keyword()) :: Store.t() | {:error, Error.t()}
    def store(pool, table: name) when is_pid(pool) or (is_atom(pool) and pool != nil) do
      if table?(name), do: %Store{adapter: __MODULE__, ref: {pool, name}}, else: invalid()
    end

    def store(_, _), do: invalid()

    @doc "Return the SQL to create an idempotency table."
    @spec ddl(binary()) :: binary() | {:error, Error.t()}
    def ddl(name) do
      if table?(name) do
        """
        CREATE TABLE "#{name}" (
          namespace bytea NOT NULL,
          principal bytea NOT NULL,
          key bytea NOT NULL,
          fingerprint bytea NOT NULL,
          retain_until bigint NOT NULL,
          in_progress_until bigint NOT NULL,
          response bytea,
          reservation_token bytea CHECK (octet_length(reservation_token) = 16),
          PRIMARY KEY (namespace, principal, key)
        )
        """
      else
        invalid()
      end
    end

    @doc "Return the SQL to index the retention end for sweeps."
    @spec ddl_index(binary()) :: binary() | {:error, Error.t()}
    def ddl_index(name) do
      if table?(name),
        do: ~s(CREATE INDEX "#{name}_retain_until_idx" ON "#{name}" (retain_until)),
        else: invalid()
    end

    @doc """
    Return the SQL to add the lease token column to an existing table.

    Stop old writers before applying this migration. Completed responses stay
    available. Unfinished leases without tokens must expire before callers can
    acquire a new token and complete them.
    """
    @spec token_ddl(binary()) :: binary() | {:error, Error.t()}
    def token_ddl(name) do
      if table?(name) do
        """
        ALTER TABLE "#{name}" ADD COLUMN IF NOT EXISTS
          reservation_token bytea CHECK (octet_length(reservation_token) = 16)
        """
      else
        invalid()
      end
    end

    @impl Idempotency
    def reserve({pool, table}, %Record{} = record, %Context{} = context) do
      if table?(table) and Record.valid?(record) do
        key = [record.namespace, record.principal, record.key]

        case Database.transaction(pool, context, fn tx ->
               reserve_row(tx, table, key, record, context)
             end) do
          {:error, :expired} -> :expired
          result -> result
        end
      else
        {:error, :failure}
      end
    end

    def reserve(_, _, _), do: {:error, :failure}

    defp reserve_row(tx, table, key, record, context) do
      sql = """
      INSERT INTO "#{table}"
        (namespace, principal, key, fingerprint, retain_until, in_progress_until)
      VALUES ($1, $2, $3, $4, $5, 0)
      ON CONFLICT (namespace, principal, key) DO NOTHING
      """

      case Database.query(tx, sql, key ++ [record.fingerprint, record.retain_until], context) do
        {:ok, %{num_rows: 1}} -> renew(tx, table, key, record, context)
        {:ok, %{num_rows: 0}} -> existing(tx, table, key, record, context)
        {:error, _} = error -> error
      end
    end

    defp existing(tx, table, key, record, context) do
      sql = """
      SELECT fingerprint, response, locked.in_progress_until > #{@clock}
      FROM (
        SELECT fingerprint, response, in_progress_until FROM "#{table}"
        WHERE namespace = $1 AND principal = $2 AND key = $3 FOR UPDATE
      ) AS locked
      """

      case Database.query(tx, sql, key, context) do
        {:ok, %{rows: [[fingerprint, response, live?]]}} ->
          cond do
            not Fingerprint.equal?(fingerprint, record.fingerprint) -> :conflict
            is_binary(response) -> {:stored, response}
            live? -> :in_progress
            true -> renew(tx, table, key, record, context)
          end

        {:ok, %{rows: []}} ->
          # A sweep deleted the conflicting row before this transaction could lock it.
          reserve_row(tx, table, key, record, context)

        {:error, _} = error ->
          error
      end
    end

    defp renew(tx, table, key, record, context) do
      token = :crypto.strong_rand_bytes(16)
      duration = record.in_progress_until - record.now

      sql = """
      WITH clock AS (SELECT #{@clock} AS now)
      UPDATE "#{table}"
      SET in_progress_until = LEAST(clock.now + $4::bigint, $5::bigint),
          retain_until = GREATEST(retain_until, $5),
          reservation_token = $6
      FROM clock
      WHERE namespace = $1 AND principal = $2 AND key = $3
        AND response IS NULL AND in_progress_until <= clock.now AND $5 > clock.now
      """

      case Database.query(tx, sql, key ++ [duration, record.retain_until, token], context) do
        {:ok, %{num_rows: 1}} -> {:reserved, token}
        {:ok, %{num_rows: 0}} -> {:error, :expired}
        {:error, _} = error -> error
      end
    end

    @impl Idempotency
    def store({pool, table}, %Reservation{} = reservation, bytes, %Context{} = context)
        when is_binary(bytes) do
      if table?(table) and Reservation.valid?(reservation) do
        record = reservation.record
        key = [record.namespace, record.principal, record.key]

        Database.transaction(pool, context, fn tx ->
          lock = """
          SELECT 1 FROM "#{table}"
          WHERE namespace = $1 AND principal = $2 AND key = $3 FOR UPDATE
          """

          case Database.query(tx, lock, key, context) do
            {:ok, %{num_rows: 1}} ->
              complete(tx, table, key ++ [record.fingerprint, reservation.token, bytes], context)

            {:ok, %{num_rows: 0}} ->
              :not_reserved

            {:error, _} = error ->
              error
          end
        end)
      else
        {:error, :failure}
      end
    end

    def store({_pool, _table}, %Record{}, _bytes, %Context{}), do: :not_reserved
    def store(_, _, _, _), do: {:error, :failure}

    defp complete(tx, table, params, context) do
      sql = """
      WITH clock AS (SELECT #{@clock} AS now)
      UPDATE "#{table}" SET response = $6, reservation_token = NULL
      FROM clock
      WHERE namespace = $1 AND principal = $2 AND key = $3 AND fingerprint = $4
        AND reservation_token = $5 AND response IS NULL
        AND in_progress_until > clock.now AND retain_until > clock.now
      """

      case Database.query(tx, sql, params, context) do
        {:ok, %{num_rows: 1}} -> :stored
        {:ok, %{num_rows: 0}} -> :not_reserved
        {:error, _} = error -> error
      end
    end

    @impl Idempotency
    def sweep({pool, table}, now, %Context{} = context)
        when is_integer(now) and now in 0..253_402_300_799 do
      if table?(table) do
        Database.transaction(pool, context, fn tx ->
          sql = ~s(DELETE FROM "#{table}" WHERE retain_until <= $1)

          case Database.query(tx, sql, [now], context) do
            {:ok, %{num_rows: count}} -> {:ok, count}
            {:error, _} = error -> error
          end
        end)
      else
        {:error, :failure}
      end
    end

    def sweep(_, _, _), do: {:error, :failure}

    defp table?(name) do
      is_binary(name) and byte_size(name) in 1..46 and Regex.match?(~r/\A[a-z][a-z0-9_]*\z/, name)
    end

    defp invalid, do: {:error, %Error{reason: :invalid_store}}
  end
end
