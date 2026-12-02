defmodule RequestSeal.Replay do
  @moduledoc """
  Atomic single-claim replay port with caller-owned stores and commitments.

  Adapters implement `c:claim/3` and `c:sweep/3`. Claiming never evicts entries.
  A sweep atomically removes eligible entries and advances the store's cutoff.
  ETS and Postgrex refuse claims whose exclusive retention end is at or
  before their greatest successful cutoff. AshOnetime compares the proof's
  cleanup deadline with its persisted cleanup bound. The cutoff still applies
  after empty sweeps, older sweeps, and verification already in flight.
  A durable adapter reports success only after its transaction commits.
  Postgrex accepts a connection or pool process. AshOnetime refuses calls
  from a transaction already open in the calling process for its repo.
  Generic and Web Bot Auth verification reject a derived retention end above
  253,402,300,799 Unix seconds with `RequestSeal.Error` reason
  `:retention_exceeded` at `:replay` before commitment or storage. Such claims
  cannot be swept. Direct store callers still receive the existing invalid-claim
  failure; `RequestSeal.Replay.Claim.valid?/1` rejects them.
  Negative retention ends are already expired.
  A single monotonic deadline covers the commitment and store operation. Death
  of the immediate caller or original context owner, or expiry of the deadline,
  kills the operation worker. Cancellation cannot undo an already committed
  claim. No error permits automatic retry.
  Multi-node operators sweep at `now - max_internode_skew` to preserve claims
  while any verifier still accepts the authenticated input.
  One namespace should use one freshness bound because duplicates never extend retention.
  """
  alias RequestSeal.Custody
  alias RequestSeal.Custody.Context
  alias RequestSeal.Freshness
  alias RequestSeal.Replay.{Claim, Error, Pending, Receipt, Store}

  @typedoc "Bounded failures that a replay adapter can return from a claim."
  @type claim_failure ::
          :unavailable
          | :indeterminate
          | :timeout
          | :full
          | :failure
          | :late_replay
          | :maintenance_undeclared
          | :install_mismatch
          | :maintenance_unverified
          | :maintenance_overdue

  @doc """
  Atomically record `claim` in the store `ref`, unless its namespace and key are already stored.

  `RequestSeal.Replay.claim/3` validates the claim and builds `context` before
  calling the adapter. An adapter honors `context` as the operation deadline
  and never evicts or refreshes an existing entry while claiming.
  It checks the sweep cutoff atomically with the insert before admitting a new claim.

  ## Parameters

    * `ref` - the adapter's reference, taken from `RequestSeal.Replay.Store`'s `ref`.
    * `claim` - a `RequestSeal.Replay.Claim` with its namespace, key and exclusive
      retention end in Unix seconds.
    * `context` - a `RequestSeal.Custody.Context` carrying the absolute deadline.

  ## Returns

    * `:claimed` - the entry was stored by this call.
    * `:already_claimed` - an entry with the same namespace and key is stored.
    * `{:error, :unavailable}` - the claim was never sent or the local store
      refused it before insertion. This call stored nothing.
    * `{:error, :indeterminate}` - the claim was dispatched and its result was
      lost. The entry may have been stored.
    * `{:error, :timeout}` - the deadline expired; the claim may have been committed.
    * `{:error, :full}` - the store is at capacity.
    * `{:error, :failure}` - the claim's retention ends at or before the cutoff,
      the claim or reference is invalid, or another failure occurred.

  `RequestSeal.Replay.claim/3` maps these to `RequestSeal.Replay.Error` reasons
  `:store_unavailable`, `:store_indeterminate`, `:store_timeout`, `:store_full`, and `:store_failed`.
  It preserves `:late_replay` and the four install and maintenance reasons from
  `RequestSeal.Replay.AshOnetime`. Other results become `:store_failed`.
  """
  @callback claim(term(), Claim.t(), Context.t()) ::
              :claimed
              | :already_claimed
              | {:error, claim_failure()}

  @doc """
  Delete stored claims whose exclusive retention end is at or before `now`.
  On success, advance the admission cutoff to the greater of its previous
  value and `now` in the same atomic operation. A delegated cleanup must
  establish its cutoff in the same transaction as its deletes.

  ## Parameters

    * `ref` - the adapter's reference, taken from `RequestSeal.Replay.Store`'s `ref`.
    * `now` - Unix seconds from 0 through 253,402,300,799, from a clock the caller
      trusts and reconciles with verification clocks.
    * `context` - a `RequestSeal.Custody.Context` carrying the absolute deadline.

  ## Returns

    * `{:ok, removed}` - the number of entries deleted.
    * `{:error, reason}` - an adapter-specific atom; the bundled adapters return
      `:failure`, `:timeout`, `:unavailable` or `:indeterminate`, and
      `RequestSeal.Replay.AshOnetime` always returns `:externally_managed`.
  """
  @callback sweep(term(), 0..253_402_300_799, Context.t()) ::
              {:ok, non_neg_integer()} | {:error, atom()}

  @doc """
  Submit one atomic claim to a store under a bounded operation deadline.

  The claim runs in a monitored worker. Caller death or deadline expiry kills
  the worker; a store that already committed the claim keeps it.

  ## Parameters

    * `store` - a `RequestSeal.Replay.Store` whose adapter module is loaded and
      exports `claim/3` and `sweep/3`, for example from
      `RequestSeal.Replay.ETS.store/1`.
    * `claim` - a `RequestSeal.Replay.Claim` accepted by
      `RequestSeal.Replay.Claim.valid?/1`.
    * `opts` - keyword list; see Options.

  ## Options

    * `:timeout` - required, and the only accepted option: operation deadline in
      milliseconds, 1 through 300,000.

  ## Returns

    * `:claimed` - this call stored the claim.
    * `:already_claimed` - the store already holds the namespace and key.
    * `{:error, %RequestSeal.Replay.Error{}}` - reasons this function can return:
      `:invalid_options`, `:invalid_store`, `:invalid_claim`, `:store_unavailable`,
      `:store_indeterminate`, `:store_timeout`, `:store_full`, `:store_failed`, `:late_replay`,
      `:maintenance_undeclared`, `:install_mismatch`, `:maintenance_unverified`, and
      `:maintenance_overdue`. `retryable` is always false. See `RequestSeal.Replay.Error`.

  ## Examples

      iex> {:ok, pid} = RequestSeal.Replay.ETS.start_link(max_entries: 100)
      iex> store = RequestSeal.Replay.ETS.store(pid)
      iex> claim = %RequestSeal.Replay.Claim{
      ...>   namespace: "orders",
      ...>   key: "nonce-7f3a",
      ...>   retain_until: 1_900_000_000
      ...> }
      iex> RequestSeal.Replay.claim(store, claim, timeout: 1_000)
      :claimed
      iex> RequestSeal.Replay.claim(store, claim, timeout: 1_000)
      :already_claimed
      iex> RequestSeal.Replay.claim(store, %{claim | namespace: "telemetry"}, timeout: 1_000)
      :claimed
      iex> RequestSeal.Replay.claim(store, claim, timeout: 0)
      {:error, %RequestSeal.Replay.Error{reason: :invalid_options, retryable: false}}
      iex> RequestSeal.Replay.claim(store, %{claim | key: ""}, timeout: 1_000)
      {:error, %RequestSeal.Replay.Error{reason: :invalid_claim, retryable: false}}
      iex> GenServer.stop(pid)
      :ok
  """
  @spec claim(Store.t(), Claim.t(), keyword()) ::
          :claimed | :already_claimed | {:error, Error.t()}
  def claim(store, claim, opts) do
    safe(fn -> claim_in_context(store, claim, context!(opts)) end)
  end

  @doc false
  @spec claim_in_context(Store.t(), Claim.t(), Context.t()) ::
          :claimed | :already_claimed | {:error, Error.t()}
  def claim_in_context(store, claim, %Context{} = context) do
    safe(fn ->
      ensure(Store.valid?(store), :invalid_store)
      ensure(Claim.valid?(claim), :invalid_claim)

      run(context, fn ->
        ensure(Context.remaining(context) > 0, :store_timeout)
        invoke(store, claim, context)
      end)
    end)
  end

  @doc false
  def policy?(:not_required, _), do: true

  def policy?(
        %{identifier: :nonce, namespace: ns, commitment: fun, store: store, timeout: timeout} =
          replay,
        freshness
      ) do
    settings_size?(replay, 5) and Claim.bounded?(ns) and is_function(fun, 1) and
      Store.valid?(store) and is_integer(timeout) and timeout in 1..300_000 and
      is_map(freshness) and (freshness.require_expires or freshness.max_age != nil)
  end

  def policy?(_, _), do: false

  @doc false
  def settings_size?(replay, size) do
    case Map.fetch(replay, :spend) do
      :error -> map_size(replay) == size
      {:ok, spend} -> spend in [:verification, :caller] and map_size(replay) == size + 1
    end
  end

  @doc false
  def caller_spend?(replay), do: match?(%{spend: :caller}, replay)

  @doc """
  Atomically spend the pending claim returned by verification.

  The configured trusted clock is sampled once. Every signed freshness window
  must still accept that sample before the configured store is called. The
  original namespace, key, retention end, store, and timeout are used.

  Returns a replay receipt on success or a `RequestSeal.Error` for invalid
  input, stale freshness, a replay, or a store failure. A store error such as
  `:store_indeterminate` may mean the claim took effect.
  """
  @spec spend(Pending.t()) :: {:ok, Receipt.t()} | {:error, RequestSeal.Error.t()}
  def spend(
        %Pending{
          claim: claim,
          store: store,
          timeout: timeout,
          clock: clock,
          freshness: freshness
        } = pending
      ) do
    valid =
      map_size(pending) == 6 and Claim.valid?(claim) and Store.valid?(store) and
        is_integer(timeout) and timeout in 1..300_000 and match?([_ | _], freshness)

    if valid do
      context = context!(timeout: timeout)

      claim_event(fn ->
        run(context, fn ->
          with {:ok, interval} <- Freshness.read(clock),
               :ok <- recheck(freshness, interval) do
            submit(store, claim, context)
          else
            {:error, reason} -> {:error, RequestSeal.Error.new(reason, :freshness)}
          end
        end)
      end)
    else
      {:error, RequestSeal.Error.new(:invalid_options, :input)}
    end
  end

  def spend(_), do: {:error, RequestSeal.Error.new(:invalid_options, :input)}

  @doc false
  def commit(replay, facts, retain_until, {clock, freshness}, deadline \\ nil) do
    context = context!(timeout: replay.timeout)

    context =
      if deadline, do: %{context | deadline: min(context.deadline, deadline)}, else: context

    if caller_spend?(replay) do
      run(context, fn ->
        claim = derive(replay, facts, retain_until, context)

        {:ok,
         %Pending{
           claim: claim,
           store: replay.store,
           timeout: replay.timeout,
           clock: clock,
           freshness: Enum.map(freshness, &Map.take(&1, [:created, :expires, :max_age, :skew]))
         }}
      end)
      |> authentication_result()
    else
      claim_event(fn ->
        run(context, fn ->
          claim = derive(replay, facts, retain_until, context)
          submit(replay.store, claim, context)
        end)
      end)
    end
  end

  defp recheck(freshness, interval) do
    Enum.reduce_while(freshness, :ok, fn facts, :ok ->
      case Freshness.recheck(facts, interval) do
        {:ok, _} -> {:cont, :ok}
        {:error, _} = error -> {:halt, error}
      end
    end)
  end

  defp claim_event(operation) do
    start = System.monotonic_time()
    result = operation.() |> authentication_result()

    RequestSeal.Telemetry.emit(
      [:request_seal, :replay, :claim],
      System.monotonic_time() - start,
      claim_meta(result)
    )

    result
  end

  defp claim_meta({:ok, _}), do: %{outcome: :claimed, reason: nil}

  defp claim_meta({:error, %RequestSeal.Error{reason: :replayed} = error}),
    do: %{outcome: :already_claimed, reason: error.reason}

  defp claim_meta({:error, %RequestSeal.Error{} = error}),
    do: %{outcome: :error, reason: error.reason}

  defp derive(replay, facts, retain_until, context) do
    key =
      case commitment(replay.commitment, facts) do
        {:ok, key} -> key
        _ -> throw({:commitment_failed})
      end

    claim = %Claim{namespace: replay.namespace, key: key, retain_until: retain_until}
    ensure(Claim.valid?(claim), :invalid_claim)
    ensure(Context.remaining(context) > 0, :store_timeout)
    claim
  end

  defp submit(store, claim, context) do
    ensure(Context.remaining(context) > 0, :store_timeout)

    case invoke(store, claim, context) do
      :claimed -> {:ok, %Receipt{store: store.adapter, retain_until: claim.retain_until}}
      :already_claimed -> {:error, RequestSeal.Error.new(:replayed, :replay)}
      {:error, %Error{}} = error -> error
    end
  end

  defp authentication_result({:error, %Error{reason: reason}}),
    do: {:error, RequestSeal.Error.new(authentication_reason(reason), :replay)}

  defp authentication_result(other), do: other

  defp authentication_reason(reason)
       when reason in [
              :store_unavailable,
              :store_indeterminate,
              :store_timeout,
              :late_replay,
              :maintenance_undeclared,
              :install_mismatch,
              :maintenance_unverified,
              :maintenance_overdue
            ],
       do: reason

  defp authentication_reason(_), do: :store_failed

  defp commitment(fun, facts) do
    case fun.(facts) do
      {:ok, key} when is_binary(key) and byte_size(key) in 1..256 -> {:ok, key}
      _ -> :error
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp invoke(store, claim, context) do
    case store.adapter.claim(store.ref, claim, context) do
      :claimed -> :claimed
      :already_claimed -> :already_claimed
      {:error, :unavailable} -> {:error, Error.new(:store_unavailable)}
      {:error, :indeterminate} -> {:error, Error.new(:store_indeterminate)}
      {:error, :timeout} -> {:error, Error.new(:store_timeout)}
      {:error, :full} -> {:error, Error.new(:store_full)}
      {:error, :late_replay} -> {:error, Error.new(:late_replay)}
      {:error, :maintenance_undeclared} -> {:error, Error.new(:maintenance_undeclared)}
      {:error, :install_mismatch} -> {:error, Error.new(:install_mismatch)}
      {:error, :maintenance_unverified} -> {:error, Error.new(:maintenance_unverified)}
      {:error, :maintenance_overdue} -> {:error, Error.new(:maintenance_overdue)}
      _ -> {:error, Error.new(:store_failed)}
    end
  end

  defp context!([{:timeout, timeout}]) when is_integer(timeout) and timeout in 1..300_000,
    do: %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

  defp context!(_), do: throw({:replay_error, :invalid_options})
  defp ensure(true, _), do: :ok
  defp ensure(_, reason), do: throw({:replay_error, reason})

  defp safe(fun) do
    fun.()
  rescue
    _ -> {:error, Error.new(:store_failed)}
  catch
    {:replay_error, reason} -> {:error, Error.new(reason)}
    {:commitment_failed} -> {:error, RequestSeal.Error.new(:commitment_failed, :replay)}
    _, _ -> {:error, Error.new(:store_failed)}
  end

  @doc false
  def run(context, callback) do
    case Context.remaining(context) do
      0 -> {:error, Error.new(:store_timeout)}
      remaining when remaining <= 4_294_967_295 -> run_monitored(context, callback)
      _ -> {:error, Error.new(:invalid_options)}
    end
  end

  defp run_monitored(context, callback) do
    case Custody.run(context, fn -> {:ok, safe(callback)} end) do
      {:ok, result} -> result
      {:error, %{reason: :deadline_exceeded}} -> {:error, Error.new(:store_timeout)}
      {:error, _} -> {:error, Error.new(:store_failed)}
    end
  end
end
