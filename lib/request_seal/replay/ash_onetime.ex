if Code.ensure_loaded?(AshOnetime.Transaction) do
  defmodule RequestSeal.Replay.AshOnetime do
    @moduledoc """
    Recommended durable replay store over `AshOnetime.Transaction.nonce/2`.

    The host supplies a supervised `AshOnetime.Install` for its repo and schema.
    Namespace and commitment bytes are base64url encoded into scope and key.

    Each claim owns a READ COMMITTED transaction under the remaining deadline.
    Direct calls inside an already open transaction for the repo are refused.
    This transaction commits independently of the verifier's application effect.
    To spend a nonce together with an effect, verify with replay explicitly
    `:not_required`, then call `AshOnetime.Transaction.nonce/2` with the install
    inside the application's transaction.

    AshOnetime enforces nonce uniqueness and its persisted cleanup bound.
    Duplicate claims never extend retention. A timeout or indeterminate result
    may leave a committed claim. Replay errors are nonretryable.

    Schedule cleanup through AshOnetime maintenance. See the
    [replay protection guide](replay-protection.html#choose-local-or-persistent-storage).
    """
    @behaviour RequestSeal.Replay
    alias RequestSeal.Custody.Context
    alias RequestSeal.Replay.{Claim, Error, Store}

    @context_size map_size(%Context{})
    # AshOnetime bounds retention plus its one-second clock skew to a signed 32-bit integer.
    @max_retained_seconds 2_147_483_646
    @type ref :: {module(), module(), binary(), binary()}

    @doc """
    Reference a host-managed install with an explicit logical partition and optional schema prefix.

    Building the reference does not contact the database; the repo module must be
    loaded and export `transaction/2` and `in_transaction?/0`.

    ## Parameters

      * `repo` - the caller's Ecto repo module.
      * `opts` - keyword list without duplicate keys; see Options.

    ## Options

      * `:install` - required: the host's `AshOnetime.Install` module.
      * `:partition` - required: the ash_onetime logical partition, a valid UTF-8
        string of 1 to 255 bytes without NUL bytes.
      * `:prefix` - optional schema prefix, a valid UTF-8 string of 1 to 63 bytes
        without NUL bytes. Omission or `nil` selects `"public"`.

    ## Returns

      * `RequestSeal.Replay.Store` - adapter `RequestSeal.Replay.AshOnetime` with
        `{repo, install, partition, prefix}` as its reference.
      * `{:error, %RequestSeal.Replay.Error{}}` - reason `:invalid_store` for an
        absent install, unknown, duplicate or malformed option, or an invalid repo.
        See `RequestSeal.Replay.Error`.

    ## Examples

        iex> RequestSeal.Replay.AshOnetime.store(Example.Repo, partition: "")
        {:error, %RequestSeal.Replay.Error{reason: :invalid_store, retryable: false}}

    Given a running repo and supervised install:

        store = RequestSeal.Replay.AshOnetime.store(Example.Repo,
          install: Example.Onetime, partition: "webhooks")
        claim = %RequestSeal.Replay.Claim{namespace: "orders", key: "nonce-7f3a", retain_until: 1_900_000_000}
        :claimed = RequestSeal.Replay.claim(store, claim, timeout: 2_000)
        :already_claimed = RequestSeal.Replay.claim(store, claim, timeout: 2_000)
    """
    @spec store(module(), keyword()) :: Store.t() | {:error, Error.t()}
    def store(repo, opts) when is_atom(repo) and is_list(opts) do
      with true <- Keyword.keyword?(opts),
           keys = Keyword.keys(opts),
           prefix = normalize_prefix(opts[:prefix]),
           true <- Enum.uniq(keys) == keys,
           true <- Enum.all?(keys, &(&1 in [:install, :partition, :prefix])),
           true <- valid_ref?(repo, opts[:install], opts[:partition], prefix) do
        %Store{adapter: __MODULE__, ref: {repo, opts[:install], opts[:partition], prefix}}
      else
        false -> {:error, Error.new(:invalid_store)}
      end
    end

    def store(_, _), do: {:error, Error.new(:invalid_store)}

    defp normalize_prefix(nil), do: "public"
    defp normalize_prefix(prefix), do: prefix

    @doc """
    Return SQL for one migration step in a legacy replay cutoff handover.

    Stop all claim writers and cleanup for the entire handover. Execute
    `:detach` before the AshOnetime upgrade migrations to remove the legacy
    trigger and function while keeping the cutoff table. Execute `:transfer`
    after the AshOnetime maintenance migration to raise the native bound
    and drop the legacy table. Run both host migrations as the installation
    owner with DDL transactions enabled.

    Pass the legacy store's schema or `nil` for `"public"`. Fresh stores skip
    both steps. An invalid schema or step returns `{:error, %RequestSeal.Replay.Error{}}`
    with reason `:invalid_store`.
    """
    @spec cleanup_handover_ddl(binary() | nil, :detach | :transfer) ::
            binary() | {:error, Error.t()}
    def cleanup_handover_ddl(prefix, step) when step in [:detach, :transfer] do
      if is_nil(prefix) or text?(prefix, 63) do
        body = handover_body(normalize_prefix(prefix), step)
        "DO E'" <> (body |> String.replace("\\", "\\\\") |> String.replace("'", "''")) <> "'"
      else
        {:error, Error.new(:invalid_store)}
      end
    end

    def cleanup_handover_ddl(_, _), do: {:error, Error.new(:invalid_store)}

    defp handover_body(prefix, :detach) do
      schema = quote_identifier(prefix)

      """
      DECLARE
        cutoff bigint;
      BEGIN
        SELECT swept_through INTO STRICT cutoff
        FROM #{schema}.request_seal_replay_cutoff WHERE singleton FOR UPDATE;
        DROP TRIGGER request_seal_record_replay_cleanup ON #{schema}.ash_onetime_nonce_claims;
        DROP FUNCTION #{schema}.request_seal_record_replay_cleanup();
      END;
      """
    end

    defp handover_body(prefix, :transfer) do
      schema = quote_identifier(prefix)

      # AshOnetime's maintenance migration puts its routines in a schema
      # named from the first 48 lowercase hex digits of the store schema's SHA-256.
      digest = :crypto.hash(:sha256, prefix) |> Base.encode16(case: :lower)
      routines = "ash_onetime_" <> binary_part(digest, 0, 48)

      """
      DECLARE
        cutoff bigint;
      BEGIN
        SELECT swept_through INTO STRICT cutoff
        FROM #{schema}.request_seal_replay_cutoff WHERE singleton FOR UPDATE;
        PERFORM #{routines}.ash_onetime_raise_nonce_cleanup_bound(pg_catalog.to_timestamp(cutoff));
        DROP TABLE #{schema}.request_seal_replay_cutoff;
      END;
      """
    end

    defp quote_identifier(name), do: "\"" <> String.replace(name, "\"", "\"\"") <> "\""

    @doc """
    Atomically claim an envelope in an independently committed transaction.

    Implements `c:RequestSeal.Replay.claim/3`; most callers use
    `RequestSeal.Replay.claim/3` with the store from `store/2`. The transaction and
    its queries use the remaining time of `context` as their timeout.

    ## Parameters

      * `ref` - `{repo, install, partition, prefix}`, the reference built by `store/2`.
      * `claim` - a `RequestSeal.Replay.Claim`.
      * `context` - a `RequestSeal.Custody.Context`.

    ## Returns

      * `:claimed` - ash_onetime admitted the nonce.
      * `:already_claimed` - ash_onetime reported `:nonce_already_used`.
      * `{:error, :timeout}` - the deadline had expired before the transaction; a
        lock or cancellation; a pool queue timeout (DBConnection
        `:queue_timeout`) or any failure observed after the deadline, such as a transaction rolled
        back when the pool closed the connection at the client timeout. The claim
        may have committed.
      * `{:error, :unavailable}` - the transaction callback never started, so
        no claim was sent. The repo may be stopped or have no usable connection.
      * `{:error, :indeterminate}` - the connection was lost after the
        transaction callback started and before the deadline, or ash_onetime
        could not confirm the outcome of a dispatched claim. The claim may have
        committed.
      * `{:error, :failure}` - an invalid claim, reference or context, an enclosing
        repo transaction, or another failure.
      * `{:error, :late_replay}` - the retention window has ended or AshOnetime
        refused the proof's nonce window.
      * `{:error, reason}` with `:maintenance_undeclared`, `:install_mismatch`,
        `:maintenance_unverified` or `:maintenance_overdue` - the install or its
        maintenance state prevented admission. See `RequestSeal.Replay.Error`.

    ## Examples

        iex> context = %RequestSeal.Custody.Context{
        ...>   owner: self(),
        ...>   deadline: System.monotonic_time(:millisecond) + 1_000
        ...> }
        iex> claim = %RequestSeal.Replay.Claim{namespace: "orders", key: "", retain_until: 100}
        iex> RequestSeal.Replay.AshOnetime.claim({Example.Repo, Example.Onetime, "webhooks", "public"}, claim, context)
        {:error, :failure}
    """
    @impl true
    @spec claim(ref(), Claim.t(), Context.t()) ::
            :claimed | :already_claimed | {:error, RequestSeal.Replay.claim_failure()}
    def claim(
          {repo, install, partition, prefix} = ref,
          %Claim{} = claim,
          %Context{owner: owner, deadline: deadline} = context
        )
        when map_size(context) == @context_size and is_pid(owner) and is_integer(deadline) do
      case attempt(ref, claim, context) do
        # The database may surface a client timeout without a timeout marker.
        {:error, reason} when reason in [:unavailable, :indeterminate, :failure] ->
          if valid_ref?(repo, install, partition, prefix) and Claim.valid?(claim) and
               Context.remaining(context) == 0,
             do: {:error, :timeout},
             else: {:error, reason}

        outcome ->
          outcome
      end
    end

    def claim(_, _, _), do: {:error, :failure}

    defp attempt({repo, install, partition, prefix}, claim, context) do
      cond do
        not Claim.valid?(claim) or not valid_ref?(repo, install, partition, prefix) ->
          {:error, :failure}

        Context.remaining(context) == 0 ->
          {:error, :timeout}

        not running_repo?(repo) ->
          {:error, :unavailable}

        repo.in_transaction?() ->
          {:error, :failure}

        true ->
          transaction(repo, context, :atomics.new(1, []), fn ->
            claim_nonce(repo, install, partition, prefix, claim, context)
          end)
      end
    rescue
      _ -> {:error, :failure}
    catch
      _, _ -> {:error, :failure}
    end

    defp transaction(repo, context, started, operation) do
      repo.transaction(
        fn ->
          # Preserve the phase after the callback returns, while Ecto commits.
          :atomics.put(started, 1, 1)
          operation.()
        end,
        timeout: Context.remaining(context)
      )
      |> result()
    rescue
      error in DBConnection.ConnectionError -> connection_error(error, started)
      error in Postgrex.Error -> database_error(error, started)
      DBConnection.OwnershipError -> connection_failure(started)
      _ -> {:error, :failure}
    catch
      :exit, {:timeout, _} -> {:error, :timeout}
      :exit, _ -> connection_failure(started)
      _, _ -> {:error, :failure}
    end

    defp claim_nonce(repo, install, partition, prefix, claim, context) do
      key = Base.url_encode64(claim.key, padding: false)
      scope = Base.url_encode64(claim.namespace, padding: false)

      %{rows: [[now]]} =
        Ecto.Adapters.SQL.query!(repo, "SELECT transaction_timestamp()", [],
          timeout: Context.remaining(context)
        )

      # Use whole seconds so a repeated claim derives the same cleanup deadline,
      # regardless of the fractional second at which it reaches PostgreSQL.
      issued_at = DateTime.truncate(now, :second)
      max_age = min(claim.retain_until - DateTime.to_unix(issued_at), @max_retained_seconds)

      with true <- max_age > 0,
           {:ok, verified} <-
             AshOnetime.Verified.new(
               key: key,
               issued_at: issued_at,
               verifier_id: "request_seal.replay.v1"
             ) do
        outcome =
          AshOnetime.Transaction.nonce(repo,
            install: install,
            operation: {__MODULE__, :claim},
            partition: partition,
            prefix: prefix,
            scope: scope,
            key: key,
            verified: [verified],
            max_age: max_age,
            clock_skew: 1
          )

        check_expiry(outcome, repo, claim.retain_until, context)
      else
        false -> repo.rollback(:late_replay)
        {:error, _} -> repo.rollback(:invalid_claim)
      end
    end

    defp check_expiry(outcome, repo, retain_until, context) do
      if outcome == :ok or match?({:error, %AshOnetime.Error{code: :nonce_already_used}}, outcome) do
        %{rows: [[now]]} =
          Ecto.Adapters.SQL.query!(repo, "SELECT clock_timestamp()", [],
            timeout: Context.remaining(context)
          )

        if retain_until <= DateTime.to_unix(now), do: repo.rollback(:late_replay)
      end

      outcome
    end

    defp valid_ref?(repo, install, partition, prefix) do
      is_atom(repo) and Code.ensure_loaded?(repo) and
        function_exported?(repo, :transaction, 2) and
        function_exported?(repo, :in_transaction?, 0) and
        is_atom(install) and install not in [nil, true, false] and
        text?(partition, 255) and text?(prefix, 63)
    end

    defp running_repo?(repo) do
      Ecto.Repo.Registry.lookup(repo.get_dynamic_repo())
      true
    rescue
      _ -> false
    end

    # DBConnection 2.10 marks a dropped queued request with reason :queue_timeout.
    defp connection_error(%DBConnection.ConnectionError{reason: :queue_timeout}, _),
      do: {:error, :timeout}

    defp connection_error(_, started), do: connection_failure(started)

    defp database_error(%Postgrex.Error{postgres: %{code: code}}, _)
         when code in [:query_canceled, :lock_not_available], do: {:error, :timeout}

    defp database_error(%Postgrex.Error{postgres: %{pg_code: <<"08", _::binary>>}}, started),
      do: connection_failure(started)

    defp database_error(%Postgrex.Error{postgres: %{code: code}}, started)
         when code in [
                :admin_shutdown,
                :crash_shutdown,
                :cannot_connect_now,
                :too_many_connections
              ],
         do: connection_failure(started)

    defp database_error(_, _), do: {:error, :failure}

    defp connection_failure(started) do
      if :atomics.get(started, 1) == 0, do: {:error, :unavailable}, else: {:error, :indeterminate}
    end

    @doc """
    Refuse to sweep because AshOnetime manages cleanup.

    Implements `c:RequestSeal.Replay.sweep/3` without touching the database.
    Use `mix ash_onetime.maintain` or `AshOnetime.Oban.MaintenanceWorker`.

    ## Parameters

      * `ref` - ignored.
      * `now` - ignored.
      * `context` - ignored.

    ## Returns

      * `{:error, :externally_managed}` - always.

    ## Examples

        iex> context = %RequestSeal.Custody.Context{
        ...>   owner: self(),
        ...>   deadline: System.monotonic_time(:millisecond) + 1_000
        ...> }
        iex> RequestSeal.Replay.AshOnetime.sweep({Example.Repo, Example.Onetime, "webhooks", "public"}, 1_900_000_000, context)
        {:error, :externally_managed}
    """
    @impl true
    @spec sweep(ref(), integer(), Context.t()) :: {:error, :externally_managed}
    def sweep(_ref, _now, _context), do: {:error, :externally_managed}

    defp result({:ok, :ok}), do: :claimed

    defp result({:ok, {:error, %AshOnetime.Error{code: :nonce_already_used}}}),
      do: :already_claimed

    defp result({:ok, {:error, %AshOnetime.Error{code: code}}}), do: delegate_error(code)
    defp result({:error, :late_replay}), do: {:error, :late_replay}
    defp result({:error, _}), do: {:error, :failure}
    defp result(_), do: {:error, :failure}

    defp delegate_error(code)
         when code in [
                :checkout_unavailable,
                :admission_unavailable,
                :disconnected,
                :dispatched_unknown
              ],
         do: {:error, :indeterminate}

    defp delegate_error(code)
         when code in [
                :maintenance_undeclared,
                :install_mismatch,
                :maintenance_unverified,
                :maintenance_overdue
              ],
         do: {:error, code}

    defp delegate_error(:invalid_nonce_window), do: {:error, :late_replay}
    defp delegate_error(:lock_timeout), do: {:error, :timeout}
    defp delegate_error(_), do: {:error, :failure}

    defp text?(s, max),
      do:
        is_binary(s) and byte_size(s) in 1..max and String.valid?(s) and
          not String.contains?(s, <<0>>)
  end
end
