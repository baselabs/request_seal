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
  alias RequestSeal.Replay.Operation
  alias RequestSeal.Custody.Context
  alias RequestSeal.Freshness
  alias RequestSeal.Replay.{Claim, Commitment, Error, Pending, Receipt, Store}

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
  Atomically record `claim` in the store `ref` unless its namespace and key are already stored.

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
    safe(fn -> claim_with_context(store, claim, context!(opts)) end)
  end

  @doc """
  Derive and atomically claim a replay key for an authenticated message.

  Authenticate the message and check freshness before calling this function.
  Supply its authenticated signer and nonce in `facts`. Derive the key from
  both so one signer cannot spend another signer's nonce.

  `replay` contains exactly `:namespace` (1 to 256 bytes), `:commitment` (a
  function of one argument), `:store` (a `RequestSeal.Replay.Store`), and
  `:timeout` (1 to 300,000 milliseconds). The callback receives `facts`
  unchanged and returns `{:ok, key}` with 1 to 256 bytes. One deadline covers
  the callback and the store.

  The exclusive `retain_until` follows `RequestSeal.Replay.Claim.valid?/1`.
  Negative ends and other past ends pass input validation. The store applies
  its sweep cutoff. See the [replay protection guide](replay-protection.html).

  Returns `{:ok, receipt}` on the first claim or `{:error, error}` with
  `:invalid_options` at `:input`, or a replay error such as
  `:commitment_failed`, `:store_timeout`, or `:replayed` at `:replay`.
  """
  @spec claim_derived(
          %{
            namespace: binary(),
            commitment: (term() -> {:ok, binary()} | {:error, term()}),
            store: Store.t(),
            timeout: pos_integer()
          },
          term(),
          integer()
        ) :: {:ok, Receipt.t()} | {:error, RequestSeal.Error.t()}
  def claim_derived(replay, facts, retain_until) do
    claim_event(fn ->
      with %{namespace: ns, commitment: fun, store: store, timeout: timeout} <- replay,
           true <- map_size(replay) == 4 and callback_settings?(ns, fun, store, timeout),
           true <- Claim.valid_retention?(retain_until) do
        derive_and_submit(replay, facts, retain_until, context!(timeout: timeout))
      else
        _ -> {:error, RequestSeal.Error.new(:invalid_options, :input)}
      end
    end)
  end

  @doc false
  @spec claim_with_context(Store.t(), Claim.t(), Context.t()) ::
          :claimed | :already_claimed | {:error, Error.t()}
  def claim_with_context(store, claim, %Context{} = context) do
    safe(fn ->
      ensure(Store.valid?(store), :invalid_store)
      ensure(Claim.valid?(claim), :invalid_claim)

      run(context, fn ->
        ensure(Context.remaining(context) > 0, :store_timeout)
        invoke(store, claim, context)
      end)
    end)
  end

  @max_retention 253_402_300_799

  @doc """
  Derive the exclusive replay retention end from evaluated freshness facts.

  Uses the smaller present bound: `expires + skew` or
  `created + max_age + skew + 1`. Expiry is exclusive; max-age includes its
  final second. This function neither claims a nonce nor reads a clock.

  ## Parameters

    * `freshness` - the bounded `now`, `created`, `expires`, `max_age` and
      `skew` map from one successful verification, with at least one bound.

  ## Returns

    * `{:ok, unix_seconds}` - the exclusive retention end.
    * `{:error, %RequestSeal.Error{}}` - `:invalid_options` at `:input` for
      malformed or unbounded facts (including `:not_evaluated`), or
      `:retention_exceeded` at `:replay` above 253,402,300,799.

  ## Examples

      iex> facts = %{now: 100, created: 90, expires: 120, max_age: 20, skew: 5}
      iex> RequestSeal.Replay.retain_until(facts)
      {:ok, 116}
  """
  @spec retain_until(map()) :: {:ok, non_neg_integer()} | {:error, RequestSeal.Error.t()}
  def retain_until(%{now: now, created: created, expires: expires, max_age: age, skew: skew} = f)
      when map_size(f) == 5 or (map_size(f) == 6 and :erlang.map_get(:checked?, f) == true) do
    if is_integer(now) and now in 0..@max_retention and
         timestamp?(created) and timestamp?(expires) and
         (age == nil or (is_integer(age) and age in 1..@max_retention)) and
         is_integer(skew) and skew in 0..86_400 and
         (expires != nil or (age != nil and created != nil)) and
         (age == nil or created != nil) do
      bounds = if expires == nil, do: [], else: [expires + skew]
      bounds = if age == nil, do: bounds, else: [created + age + skew + 1 | bounds]
      until = Enum.min(bounds)

      if until <= @max_retention,
        do: {:ok, until},
        else: {:error, RequestSeal.Error.new(:retention_exceeded, :replay)}
    else
      {:error, RequestSeal.Error.new(:invalid_options, :input)}
    end
  end

  def retain_until(_), do: {:error, RequestSeal.Error.new(:invalid_options, :input)}

  @doc false
  def retention(replay, windows, lifetime \\ nil) do
    bounds =
      Enum.map(windows, fn freshness ->
        case retain_until(freshness) do
          {:ok, end_at} -> end_at
          {:error, error} -> throw({:retention, error})
        end
      end)

    finish_retention(replay, Enum.max(bounds), windows, lifetime)
  catch
    {:retention, error} -> {:error, error}
  end

  defp finish_retention(%{retain_until: end_at}, minimum, _, _) when end_at >= minimum,
    do: {:ok, end_at}

  defp finish_retention(%{retain_until: _}, _, _, _),
    do: {:error, RequestSeal.Error.new(:retention_exceeded, :replay)}

  defp finish_retention(%{scope: _}, _, windows, lifetime) do
    end_at = windows |> Enum.map(&policy_end(&1, lifetime)) |> Enum.max()

    if end_at <= @max_retention,
      do: {:ok, end_at},
      else: {:error, RequestSeal.Error.new(:retention_exceeded, :replay)}
  end

  defp finish_retention(_, minimum, _, _), do: {:ok, minimum}

  defp policy_end(%{created: created, max_age: age, skew: skew}, lifetime)
       when is_integer(age) do
    max_age_end = created + age + skew + 1
    if lifetime, do: min(max_age_end, created + lifetime + skew), else: max_age_end
  end

  defp policy_end(%{created: created, skew: skew}, lifetime) when is_integer(lifetime),
    do: created + lifetime + skew

  defp policy_end(_, _), do: @max_retention

  @doc """
  Derive the same replay key as a required principal- or credential-scoped policy.

  This consumes no nonce and performs no verification. Supply the already
  verified message and its single-signature result. The selected profile and
  nonce come from the result; operation values come from the selected message
  signature's ordered component derivation.

  ## Parameters

    * `message` - the verified `RequestSeal.Message`.
    * `verification` - its successful `RequestSeal.Verification`.
    * `scope` - `{:principal, value}` or `{:credential, issued_for, credential_id}`,
      with caller-held immutable scope bytes. Key and namespace scopes are not
      offered; a key-scoped policy uses nonce first.
    * `identifier` - `:nonce` or `{:operation, mandatory_identifiers}` with
      1 to 64 unique covered identifier strings, in the policy's order.

  ## Returns

    * `{:ok, digest}` - the 32-byte key. Use the same namespace and freshness
      bounds as the corresponding required policy.
    * `{:error, %RequestSeal.Error{}}` - `:invalid_options` at `:input` for
      invalid arguments; the builder's `:ambiguous_replay_scope` or
      `:missing_replay_identifier` at `:replay` for missing scope or identity.

  A namespace uses one key form. Before changing forms, wait out the longest
  retention any policy in that namespace can produce. Caller commitments are
  evaluated by their caller over its verified facts; this function does not
  invoke a caller commitment or expose internal key-equivalence identities.
  """
  @spec key(
          RequestSeal.Message.t(),
          RequestSeal.Verification.t(),
          {:principal, binary()} | {:credential, atom() | nil, binary()},
          :nonce | {:operation, [binary()]}
        ) ::
          {:ok, <<_::256>>} | {:error, RequestSeal.Error.t()}
  def key(message, verification, scope, identifier),
    do: key(message, verification, scope, identifier, [])

  @doc """
  Derive a replay key with an explicit encoding.

  ## Parameters

    * `message`, `verification`, `scope`, and `identifier` - as in `key/4`.
      Framed keys also accept `:namespace` scope with a named namespace.
    * `opts` - `encoding: :digest` (default) gives the 32-byte key.
      `encoding: :framed` gives the exact typed frame, at most 1,536 bytes.
      With framed encoding, pass `namespace:` to match the required policy or
      to store an extended key. Omission encodes an empty namespace for
      standalone use. For structured fields in an operation identity, pass the
      same `field_schemas:` map used for verification. Web Bot Auth applies its
      standard schemas in addition to the caller's map.

  ## Returns

    * `{:ok, binary}` - the selected replay key.
    * `{:error, %RequestSeal.Error{}}` - the same errors as `key/4`, or
      `:limit` at `:replay` if the framed key exceeds its storage bound.

  See the replay-protection guide for storage and encoding transitions.
  """
  @spec key(
          RequestSeal.Message.t(),
          RequestSeal.Verification.t(),
          {:principal, binary()} | {:credential, atom() | nil, binary()} | :namespace,
          :nonce | {:operation, [binary()]},
          keyword()
        ) :: {:ok, binary()} | {:error, RequestSeal.Error.t()}
  def key(
        message,
        %RequestSeal.Verification{
          signature: %{crypto: :valid, parameters: params},
          authorization: :not_evaluated
        } = verification,
        scope,
        identifier,
        opts
      ) do
    with {:ok, encoding, namespace, schemas} <- key_options(opts),
         true <-
           manual_key_input?(message, verification, scope, identifier, encoding, namespace) do
      schemas =
        case verification.profile do
          %{name: :web_bot_auth} -> RequestSeal.WebBotAuth.field_schemas(schemas)
          _ -> schemas
        end

      identity = manual_identity(message, verification.label, params, identifier, schemas)

      case Commitment.key(verification.profile, scope, identity, encoding, namespace) do
        {:ok, key} -> {:ok, key}
        {:error, reason} -> {:error, RequestSeal.Error.new(reason, :replay)}
      end
    else
      _ -> {:error, RequestSeal.Error.new(:invalid_options, :input)}
    end
  rescue
    _ -> {:error, RequestSeal.Error.new(:invalid_options, :input)}
  end

  def key(_, _, _, _, _), do: {:error, RequestSeal.Error.new(:invalid_options, :input)}

  defp manual_key_input?(message, verification, scope, identifier, encoding, namespace) do
    valid_scope =
      match?({:principal, _}, scope) or match?({:credential, _, _}, scope) or
        (scope == :namespace and encoding == :framed and namespace != "")

    RequestSeal.Message.validate(message) == :ok and
      RequestSeal.SignatureFields.label?(verification.label) and
      manual_profile?(verification.profile) and is_map(verification.signature.parameters) and
      valid_scope and identifier?(identifier)
  end

  defp key_options(opts) do
    with true <- is_list(opts) and Keyword.keyword?(opts),
         keys = Keyword.keys(opts),
         true <-
           keys == Enum.uniq(keys) and
             Enum.all?(keys, &(&1 in [:encoding, :namespace, :field_schemas])),
         encoding when encoding in [:digest, :framed] <- Keyword.get(opts, :encoding, :digest),
         namespace = Keyword.get(opts, :namespace, ""),
         true <-
           not Keyword.has_key?(opts, :namespace) or
             (encoding == :framed and Claim.bounded?(namespace)),
         schemas = Keyword.get(opts, :field_schemas, %{}),
         true <- RequestSeal.Policy.schemas?(schemas) do
      {:ok, encoding, namespace, schemas}
    else
      _ -> :error
    end
  end

  defp timestamp?(nil), do: true
  defp timestamp?(value), do: is_integer(value) and value in 0..999_999_999_999_999
  defp manual_profile?(%{name: :rfc9421} = profile), do: map_size(profile) == 1

  defp manual_profile?(%{name: :web_bot_auth, revision: revision}),
    do: is_binary(revision) and byte_size(revision) in 1..256

  defp manual_profile?(profile), do: RequestSeal.Profile.stamp?(profile)
  defp manual_identity(_, _, params, :nonce, _schemas), do: {:nonce, Map.get(params, "nonce")}

  defp manual_identity(message, label, _, {:operation, ids}, schemas) do
    lines =
      with {:ok, {entries, _}} <- RequestSeal.Profile.dictionaries(message, 64),
           input when not is_nil(input) <- Map.new(entries)[label],
           {:ok, _} <- Commitment.operation_components(ids) do
        operation_lines(message, input, ids, schemas)
      else
        _ -> nil
      end

    {:operation, lines}
  end

  @doc false
  def operation_lines(message, input, mandatory, schemas) do
    with {:ok, %{components: pairs}} <-
           RequestSeal.SignatureBase.components(message, input, field_schemas: schemas),
         lines = Enum.map(mandatory, &List.keyfind(pairs, &1, 0)),
         true <- Enum.all?(lines, &(not is_nil(&1))) do
      lines
    else
      _ -> nil
    end
  end

  @doc false
  def policy?(:not_required, _), do: true

  def policy?(
        %{identifier: :nonce, namespace: ns, commitment: fun, store: store, timeout: timeout} =
          replay,
        freshness
      ) do
    settings_size?(replay, 5) and callback_settings?(ns, fun, store, timeout) and
      is_map(freshness) and (freshness.require_expires or freshness.max_age != nil)
  end

  def policy?(_, _), do: false

  defp callback_settings?(namespace, fun, store, timeout) do
    Claim.bounded?(namespace) and is_function(fun, 1) and Store.valid?(store) and
      is_integer(timeout) and timeout in 1..300_000
  end

  @doc false
  def policy_encoding?(replay) do
    size = 5

    optional = Enum.count([:encoding, :spend, :retain_until], &Map.has_key?(replay, &1))

    map_size(replay) == size + optional and
      Map.get(replay, :encoding, :digest) in [:digest, :framed] and
      Map.get(replay, :spend, :verification) in [:verification, :caller] and
      (not Map.has_key?(replay, :retain_until) or valid_retention?(replay.retain_until))
  end

  defp valid_retention?(value), do: is_integer(value) and value in 1..@max_retention

  defp settings_size?(replay, size) do
    case Map.fetch(replay, :spend) do
      :error -> map_size(replay) == size
      {:ok, spend} -> spend in [:verification, :caller] and map_size(replay) == size + 1
    end
  end

  defp identifier?(:nonce), do: true

  defp identifier?({:operation, ids}) when is_list(ids) and length(ids) in 1..64,
    do: match?({:ok, _}, Commitment.operation_components(ids))

  defp identifier?(_), do: false

  @doc false
  def caller_spend?(replay), do: match?(%{spend: :caller}, replay)

  @doc """
  Atomically spend the pending claim returned by verification.

  Each distinct trusted clock is sampled once. Every signed freshness window
  must still accept the greatest upper endpoint before the configured store is called. The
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
          clocks: clocks,
          freshness: freshness
        } = pending
      ) do
    valid =
      map_size(pending) == 6 and Claim.valid?(claim) and Store.valid?(store) and
        is_integer(timeout) and timeout in 1..300_000 and
        is_list(clocks) and length(clocks) in 1..16 and
        Enum.all?(clocks, fn pending_clock -> is_function(pending_clock, 0) end) and
        is_list(freshness) and length(freshness) in 1..128 and
        Enum.all?(freshness, &valid_window?/1)

    if valid do
      context = context!(timeout: timeout)

      claim_event(fn ->
        run(context, fn ->
          with {:ok, interval} <- clock_interval(clocks),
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
  def finish(replay, facts, retain_until, {clocks, freshness}, deadline \\ nil) do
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
           clocks: Enum.uniq(clocks),
           freshness: freshness
         }}
      end)
      |> authentication_result()
    else
      claim_event(fn -> derive_and_submit(replay, facts, retain_until, context) end)
    end
  end

  defp derive_and_submit(replay, facts, retain_until, context) do
    run(context, fn ->
      claim = derive(replay, facts, retain_until, context)
      submit(replay.store, claim, context)
    end)
  end

  @doc false
  def clock_interval(clocks) do
    Enum.reduce_while(Enum.uniq(clocks), {:ok, nil}, fn clock, {:ok, bounds} ->
      case Freshness.read(clock) do
        {:ok, {lower, upper}} when bounds != nil ->
          {first, last} = bounds
          {:cont, {:ok, {min(first, lower), max(last, upper)}}}

        {:ok, interval} ->
          {:cont, {:ok, interval}}

        {:error, _} = error ->
          {:halt, error}
      end
    end)
  end

  defp recheck(freshness, interval) do
    Enum.reduce_while(freshness, :ok, fn facts, :ok ->
      case Freshness.recheck(facts, interval) do
        {:ok, _} -> {:cont, :ok}
        {:error, _} = error -> {:halt, error}
      end
    end)
  end

  defp valid_window?(%{checked?: true} = facts), do: match?({:ok, _}, retain_until(facts))
  defp valid_window?(_), do: false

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
      case replay do
        %{commitment: fun} ->
          case commitment(fun, facts) do
            {:ok, key} -> key
            _ -> throw({:commitment_failed})
          end

        %{scope: scope} ->
          case Commitment.key(
                 facts.profile,
                 scope_term(scope, facts),
                 facts.identity,
                 Map.get(replay, :encoding, :digest),
                 replay.namespace
               ) do
            {:ok, key} -> key
            {:error, reason} -> throw({:replay_reason, reason})
          end
      end

    claim = %Claim{namespace: replay.namespace, key: key, retain_until: retain_until}
    ensure(Claim.valid?(claim), :invalid_claim)
    ensure(Context.remaining(context) > 0, :store_timeout)
    claim
  end

  defp scope_term(:namespace, _), do: :namespace
  defp scope_term(_, facts), do: facts.scope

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
    {:replay_reason, reason} -> {:error, RequestSeal.Error.new(reason, :replay)}
    _, _ -> {:error, Error.new(:store_failed)}
  end

  defp run(context, callback), do: Operation.run(context, fn -> safe(callback) end)
end
