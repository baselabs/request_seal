defmodule RequestSeal.Custody do
  @moduledoc """
  Caller-owned signing, secret verification, key wrapping/unwrapping, and public metadata.

  Each callback runs in a fresh runner, never linked to the caller. A monitored
  middle process traps exits, monitors the caller before linking the runner, and
  terminates the runner when the caller dies, even
  when a callback is blocked. Both processes set `Process.flag(:sensitive, true)`
  before any custody work, for every operation. Runner exceptions are reduced to
  `:custodian_failure` without logging exception text.
  Deadline expiry kills the runner and drains its
  uniquely tagged result. Loading the library starts no process, store, or
  background work. Local handle construction explicitly starts its key holder.

  Each operation validates its options, the handle, and its inputs before any
  custody work; the function documentation lists the bounds and the error
  reasons each one can return.
  Signing returns bytes; verification establishes mathematical validity only.
  Neither establishes identity attribution, authorization, or replay protection.

  Purpose-bound keys require a matching `:issued_for` and the corresponding
  `:operation` (`:http` or `:jws`) on signing and verification.
  Raw signing and verification are available for unbound keys. Purpose-bound
  operations require `c:binding/2` or `c:signing_assignment/2`. The facade
  prefers binding when both exist. Custodians must compare the context with
  retained state before using the key.

  Custodians are trusted code: they must return only public keys and nonsecret
  identities, never log secrets, and must propagate the context deadline and
  cancellation to any additional work they own. Killing the worker closes sockets
  it owns; it cannot revoke work already accepted by an external peer.
  A custodian signing with `RequestSeal.Crypto.sign/4` or verifying with
  `RequestSeal.Crypto.verify/5` must pass
  `max_bytes: RequestSeal.Crypto.max_bytes_ceiling()` because custody has already
  enforced the caller's bound, which `RequestSeal.Custody.Context` does not carry.
  """
  alias RequestSeal.{Fingerprint, KeyHandle, KeyIdentity, PublicKey}
  alias RequestSeal.Custody.{Cleanup, Context, Derivation, DeriveRequest, Error, Sink, Support}
  alias RequestSeal.Custody.Gate
  import Support, only: [fail: 1, ensure: 2]

  @capabilities [:sign, :verify, :wrap, :unwrap, :derive, :mac]
  @signing_holders [RequestSeal.Custody.Local, RequestSeal.Custody.SSHAgent, Gate]

  @type capability :: :sign | :verify | :wrap | :unwrap | :derive | :mac
  @type key_algorithm :: {:jwe, binary()}
  @type algorithm ::
          RequestSeal.Crypto.algorithm()
          | key_algorithm()
          | {:derive, binary()}
          | {atom(), term()}
  @type params ::
          %{}
          | %{iv: <<_::96>>, tag: <<_::128>>}
          | %{
              epk: PublicKey.t(),
              apu: binary(),
              apv: binary(),
              algorithm_id: binary(),
              key_bits: 128 | 256
            }
  @type item :: {non_neg_integer(), binary(), params(), 128 | 256}

  @callback sign(term(), algorithm(), binary(), Context.t()) ::
              {:ok, binary()} | {:error, Error.reason()}
  @callback verify(term(), algorithm(), binary(), binary(), Context.t()) ::
              :ok | {:error, Error.reason()}
  @callback public_key(term()) :: {:ok, PublicKey.t()} | {:error, Error.reason()}
  @callback identity(term()) :: KeyIdentity.t() | {:error, Error.reason()}
  @callback identity(term(), <<_::256>>, Context.t()) ::
              KeyIdentity.t() | {:error, Error.reason()}
  @callback unwrap(term(), key_algorithm(), [item()], Sink.t(), Context.t()) ::
              :ok | {:error, Error.reason()}
  @callback wrap(term(), key_algorithm(), binary(), Context.t()) ::
              {:ok, %{encrypted_key: binary(), params: params()}} | {:error, Error.reason()}
  @callback derive(term(), DeriveRequest.t(), Context.t()) ::
              {:ok, term()} | {:error, Error.reason()}
  @callback commit(term(), <<_::256>>, Context.t()) :: :ok | {:error, Error.reason()}
  @callback release(term(), Context.t()) :: :ok | {:error, Error.reason()}
  @callback mac(term(), binary(), [binary()], Context.t()) ::
              {:ok, <<_::256>>} | {:error, Error.reason()}

  @doc """
  Report the retained algorithm and signing purpose for this reference.

  Supply this callback for assignment-aware signing and in-custodian
  verification when `c:binding/2` is unavailable. If both exist, the facade
  uses binding. Each key operation must enforce the retained assignment,
  family, and input format at key use, including operations with nil purpose.

  Providers with either assignment interface must supply `c:verify/5` for
  assigned verification. Unassigned public-key fallback requires an atomic
  binding. Screening, capture and any other verification that needs the exact
  public key require a non-nil key from the same binding call as the assignment.
  Providers with neither interface supply the exact verification key through
  one call to the legacy public-key callback.
  """
  @callback signing_assignment(term(), Context.t()) ::
              {:ok, {algorithm(), atom() | nil}} | {:error, Error.reason()}

  @callback binding(term(), Context.t()) ::
              {:ok,
               %{
                 algorithm: algorithm(),
                 issued_for: atom() | nil,
                 public_key: PublicKey.t() | nil
               }}
              | {:error, Error.reason()}
  @optional_callbacks signing_assignment: 2,
                      identity: 3,
                      binding: 2,
                      verify: 5,
                      unwrap: 5,
                      wrap: 4,
                      derive: 3,
                      commit: 3,
                      release: 2,
                      mac: 4

  @doc """
  Derive and atomically commit a caller-owned child without exporting its key.

  The parent must bind `{:derive, "hkdf-sha256"}` and grant `:derive`.
  HKDF-SHA256 extracts with salt `"request-seal/derive/v1"` and expands with
  that prefix followed by the family and domain, each prefixed by its unsigned
  16-bit big-endian byte length. The domain is 1 to 255 bytes, including binary
  domains. Families: `x25519-dhkem`, `p256-dhkem`, `p384-dhkem`, `ed25519-seed`,
  `hmac-sha256-key`, `aes128-key`, `aes256-key`. DHKEM applies RFC 9180
  Section 7.1.3 after HKDF; P-384 uses its SHA-384 KEM.

  ## Parameters and options

    * `parent` - a derivation `RequestSeal.KeyHandle`.
    * `algorithm` - `"ed25519"`, `"hmac-sha256"`, `{:jwe, "A128KW"}`,
      `{:jwe, "A256KW"}`, or one of the three ECDH-ES algorithms.
    * `domain` - 1 to 255 bytes; no encoding or normalization is applied.
    * `opts` - exactly `:timeout` (required, 1 to 300,000 ms), `:capabilities`
      (optional nonempty unique subset of the family's defaults), and `:curve`
      (required for ECDH-ES: `"P-256"`, `"P-384"`, or `"X25519"`; refused otherwise).

  ## Returns

  `{:ok, handle}` is returned only after acknowledged atomic commitment under
  the same absolute deadline as derivation. Until commitment, the child refuses
  operations with `:unavailable` and destroys itself at its commit deadline or
  owner death. Releasing the parent leaves committed children alive.

  `{:error, Custody.Error.t()}` means no committed child can remain, or its
  destruction is confirmed. Failed derivation and explicit commit refusals use
  this shape. Reasons include `:invalid_options`, `:invalid_data` (domain),
  `:invalid_handle`, `:unsupported_algorithm`, `:unsupported_operation`,
  `:key_not_found`, `:unavailable`, `:deadline_exceeded`, and bounded custodian
  failures. Meanings: `RequestSeal.Custody.Error`.

  A lost commit result triggers exactly one release under a fresh 1,000 ms
  context. If destruction is unconfirmed, returns
  `{:cleanup_required, cleanup, error}` with the original error. The caller
  must retry `cleanup/2` until `:ok`; a timeout does not prove destruction.
  No key, domain, reference, identity, or commit token is emitted in telemetry.
  """
  @spec derive(KeyHandle.t(), algorithm(), binary(), keyword()) ::
          {:ok, KeyHandle.t()}
          | {:error, Error.t()}
          | {:cleanup_required, Cleanup.t(), Error.t()}
  def derive(parent, algorithm, domain, opts) do
    Support.safe(
      fn ->
        Support.options(opts, [:timeout, :capabilities, :curve])
        ensure(Keyword.has_key?(opts, :timeout), :invalid_options)
        timeout = Support.timeout(opts, [:timeout, :capabilities, :curve])
        {target, capabilities} = Derivation.target(algorithm, opts)
        ensure(is_binary(domain) and byte_size(domain) in 1..255, :invalid_data)
        handle!(parent)
        ensure(:derive in parent.capabilities, :unsupported_operation)

        context =
          bind_context(
            %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout},
            parent
          )

        request = %DeriveRequest{
          target: target,
          domain: domain,
          capabilities: capabilities,
          owner: self(),
          token: :crypto.strong_rand_bytes(32)
        }

        result =
          run(context, fn ->
            normalize_child(parent.custodian.derive(parent.ref, request, context))
          end)

        case result do
          {:ok, ref} -> commit_child(parent.custodian, ref, request, context)
          {:error, _} = error -> error
        end
      end,
      :custodian_failure
    )
  end

  @doc """
  Retry destruction using a caller-owned `RequestSeal.Custody.Cleanup` capability.

  Options are exactly `:timeout`, required, 1 to 300,000 ms. Returns `:ok` only
  when destruction or absence is confirmed; success is idempotent. An error
  leaves the obligation with the caller. Invalid capabilities return
  `:invalid_handle`; invalid options return `:invalid_options`. Other errors
  are bounded `RequestSeal.Custody.Error` reasons from release or the runner,
  including `:deadline_exceeded` and `:custodian_failure`. No telemetry carries
  the capability or the referenced key. This capability is not a key handle.
  """
  @spec cleanup(Cleanup.t(), keyword()) :: :ok | {:error, Error.t()}
  def cleanup(cleanup, opts) do
    Support.safe(
      fn ->
        Support.options(opts, [:timeout])
        ensure(Keyword.has_key?(opts, :timeout), :invalid_options)
        timeout = Support.timeout(opts)
        ensure(match?(%Cleanup{}, cleanup) and map_size(cleanup) == 3, :invalid_handle)

        ensure(
          is_atom(cleanup.custodian) and Code.ensure_loaded?(cleanup.custodian),
          :invalid_handle
        )

        ensure(function_exported?(cleanup.custodian, :release, 2), :invalid_handle)
        release_child(cleanup, timeout)
      end,
      :custodian_failure
    )
  end

  defp normalize_child({:ok, ref}) when is_function(ref, 0), do: {:ok, ref}
  defp normalize_child(result), do: normalize(:derive, result)

  defp commit_child(custodian, ref, request, context) do
    # Mark dispatch separately from the result. A failed runner before dispatch
    # cannot have committed; once dispatched, an untagged result is uncertain.
    dispatched = :erlang.alias()

    try do
      result =
        run(context, fn ->
          if Context.remaining(context) > 0 do
            send(dispatched, {dispatched, :commit_started})

            case custodian.commit(ref, request.token, context) do
              :ok -> {:ok, {:commit_reply, :ok}}
              {:error, _} = error -> {:ok, {:commit_reply, normalize(:commit, error)}}
              _ -> {:error, Error.new(:custodian_failure)}
            end
          else
            {:error, Error.new(:deadline_exceeded)}
          end
        end)

      sent? =
        receive do
          {^dispatched, :commit_started} -> true
        after
          0 -> false
        end

      case result do
        {:ok, {:commit_reply, :ok}} ->
          KeyHandle.new(custodian, request.target.algorithm, request.capabilities, ref)

        {:ok, {:commit_reply, {:error, _} = error}} ->
          error

        {:error, error} ->
          cleanup = %Cleanup{custodian: custodian, ref: ref}

          if not sent? or release_child(cleanup, 1_000) == :ok,
            do: {:error, error},
            else: {:cleanup_required, cleanup, error}
      end
    after
      :erlang.unalias(dispatched)
      flush(dispatched)
    end
  end

  defp release_child(cleanup, timeout) do
    context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

    result =
      run(context, fn -> normalize(:release, cleanup.custodian.release(cleanup.ref, context)) end)

    case result do
      {:ok, :ok} -> :ok
      {:error, _} = error -> error
    end
  end

  @doc """
  Unwrap a bounded list with the handle's exact key-management algorithm.

  `items` contains 1 to 10,000 `{encrypted_key, params, content_bits}` tuples in
  input order. Each encrypted key is a binary of 0 to 1,024 bytes, and content bits
  are 128 or 256. Params are exactly `%{}` for RSA-OAEP, AES-KW, and `dir`, or
  `%{iv: twelve_bytes, tag: sixteen_bytes}` for AES-GCMKW, or
  `%{epk: public_key, apu: bytes, apv: bytes, algorithm_id: id, key_bits: bits}`
  for ECDH-ES. Params are decoded before custody; no header is parsed here.
  The handle must grant
  `:unwrap`. Only `:timeout` is accepted: 1 to 300,000 ms, default 5,000; unknown,
  duplicate, and invalid options reject before the handle and items.

  The owner accepts each delivery strictly before one absolute monotonic
  deadline. A settled position never changes. Expiry revokes the alias, drains
  tagged envelopes, then times out undelivered positions. A call summary settles
  only positions still undelivered; an accepted prefix survives later failure.
  CEKs travel straight from the holder to the owner, bypassing the runner.
  Each unwrap call emits `[:request_seal, :custody, :unwrap]` with only
  `:duration` (native monotonic units) and `:items` (input count) measurements,
  empty metadata, and no per-item outcome.

  Returns `{:ok, results}` in input order, with each result `{:ok, cek}`,
  `{:error, :decryption_failed}`, or `{:error, :deadline_exceeded}`. Input and
  handle validation returns `{:error, Custody.Error.t()}` with
  `:invalid_options`, `:invalid_handle`, `:unsupported_algorithm`,
  `:unsupported_operation`, or `:invalid_data`. Callback failures settle
  undelivered items without exposing diagnostics. Direct callers own the
  returned CEKs; authenticate content before exposing plaintext.

      iex> {:ok, handle} = RequestSeal.Custody.Local.new({:jwe, "A256KW"}, {:aes, <<0::256>>})
      iex> {:ok, wrapped} = RequestSeal.Custody.wrap(handle, <<0::128>>)
      iex> RequestSeal.Custody.unwrap(handle, [{wrapped.encrypted_key, %{}, 128}])
      {:ok, [{:ok, <<0::128>>}]}
      iex> RequestSeal.Custody.release(handle)
      :ok
  """
  @spec unwrap(KeyHandle.t(), [{binary(), params(), 128 | 256}], keyword()) ::
          {:ok, [{:ok, binary()} | {:error, :decryption_failed | :deadline_exceeded}]}
          | {:error, Error.t()}
  def unwrap(handle, items, opts \\ []) do
    started = System.monotonic_time()

    try do
      Support.safe(
        fn ->
          timeout = Support.timeout(opts)

          context = %Context{
            owner: self(),
            deadline: System.monotonic_time(:millisecond) + timeout
          }

          handle!(handle)
          ensure(:unwrap in handle.capabilities, :unsupported_operation)
          indexed = items!(handle.algorithm, items)
          sink = Sink.new(indexed, context)
          results = Sink.collect(sink, fn -> unwrap_call(handle, indexed, sink, context) end)

          {:ok,
           Enum.map(results, fn
             {:ok, cek} -> {:ok, cek}
             :error -> {:error, :decryption_failed}
             :timeout -> {:error, :deadline_exceeded}
           end)}
        end,
        :custodian_failure
      )
    after
      unwrap_telemetry(started, items)
    end
  end

  # Internal delivery form: the caller supplies its own sink. JWE's sensitive
  # worker owns that sink and collects it; the runner returns only the summary.
  @doc false
  @spec unwrap(KeyHandle.t(), [item()], Sink.t(), Context.t()) :: {:ok, :ok} | {:error, term()}
  def unwrap(handle, items, sink, context) do
    # JWE invokes this directly in its sensitive, notice-owned custody child.
    # Its coordinator and guard own cancellation; no nested runner is created.
    # Public unwrap/3 retains Custody.run's independent caller-owned boundary.
    Support.safe(
      fn ->
        ensure(Context.remaining(context) > 0, :deadline_exceeded)
        ensure(not owner_dead?(context.owner), :custodian_failure)
        unwrap_callback(handle, items, sink, context) |> run_result()
      end,
      :custodian_failure
    )
  end

  @doc false
  def unwrap_telemetry(started, items) do
    count = if RequestSeal.JOSE.Support.proper_list?(items), do: length(items), else: 0

    :telemetry.execute(
      [:request_seal, :custody, :unwrap],
      %{duration: System.monotonic_time() - started, items: count},
      %{}
    )
  end

  defp unwrap_call(handle, items, sink, context) do
    run(context, fn -> unwrap_callback(handle, items, sink, context) end)
  end

  defp unwrap_callback(handle, items, sink, context) do
    handle!(handle)
    ensure(:unwrap in handle.capabilities, :unsupported_operation)

    context = bind_context(context, handle)

    normalize(
      :unwrap,
      handle.custodian.unwrap(handle.ref, handle.algorithm, items, sink, context)
    )
  end

  defp items!(algorithm, items) do
    ensure(is_list(items) and length(items) in 1..10_000, :invalid_data)
    {:jwe, alg} = algorithm

    Enum.with_index(items, fn
      {encrypted, params, bits}, index
      when is_binary(encrypted) and byte_size(encrypted) <= 1024 and bits in [128, 256] ->
        ensure(
          match?(
            :ok,
            RequestSeal.JOSE.Support.safe(fn ->
              RequestSeal.JOSE.KeyManagement.validate_params!(alg, params)
            end)
          ),
          :invalid_data
        )

        {index, encrypted, params, bits}

      _, _ ->
        fail(:invalid_data)
    end)
  end

  @doc """
  Wrap a 128- or 256-bit CEK with an AES-KW handle granting `:wrap`.

  The CEK is a binary of exactly 16 or 32 bytes. Options are exactly `:timeout`,
  1 to 300,000 ms (default 5,000). Returns
  `{:ok, %{encrypted_key: bytes, params: %{}}}`; validation, capability,
  deadline, or custodian failure returns a bounded `Custody.Error`. GCMKW and
  `dir` handles cannot wrap. Telemetry contains only `outcome: :ok | :failed`.
  """
  @spec wrap(KeyHandle.t(), binary(), keyword()) :: {:ok, map()} | {:error, Error.t()}
  def wrap(handle, cek, opts \\ []) do
    started = System.monotonic_time()

    result =
      operation(handle, :wrap, opts, fn _ ->
        ensure(is_binary(cek) and byte_size(cek) in [16, 32], :invalid_data)
        [cek]
      end)

    outcome = if match?({:ok, _}, result), do: :ok, else: :failed

    RequestSeal.Telemetry.emit(
      [:request_seal, :custody, :wrap],
      System.monotonic_time() - started,
      %{outcome: outcome}
    )

    result
  end

  @doc """
  Release a handle through its custodian under the default 5,000 ms deadline.

  Idempotent: `:ok` confirms the key is destroyed or never existed. A timeout
  or custodian error does not confirm destruction; the caller may retry.
  A custodian without `release/2` returns `:unsupported_operation`. Invalid
  handles and callback failures return bounded `Custody.Error` values.
  """
  @spec release(KeyHandle.t()) :: :ok | {:error, Error.t()}
  def release(handle), do: operation(handle, :release, [], fn _ -> [] end)

  @doc """
  Sign exact bounded bytes with the algorithm bound to a handle.

  The custodian's signing callback runs in a fresh sensitive runner under the
  operation deadline, as described in the module documentation.

  ## Parameters

    * `handle` - a `t:RequestSeal.KeyHandle.t/0` with the `:sign` capability.
    * `bytes` - the exact binary to sign, at most `:max_bytes` bytes.
    * `opts` - keyword list; see Options.

  ## Options

    * `:timeout` - operation deadline in milliseconds, integer 1 to 300,000
      (`:infinity` is refused). Default `5_000`.
    * `:max_bytes` - largest accepted `bytes` size, integer
      1 to 16,777,216 (`RequestSeal.Crypto.max_bytes_ceiling/0`). Default `1_048_576`.
    * `:issued_for` - matches the retained purpose. Omission and nil select
      unassigned custody.
    * `:operation` - `:http` for canonical HTTP bases, `:jws` for compact JWS
      signing input, or `:raw` (the default) for unassigned, ungated custody.
    * `:declared_digest` - the exact 32-byte SHA-256 of `bytes`. A different
      digest returns `:digest_mismatch` before key use or admission.

  Unknown, duplicate, out-of-range, or non-integer options return
  `:invalid_options` before the handle is checked.

  ## Returns

    * `{:ok, signature}` - signature bytes, 1 to 16,384 bytes long.
    * `{:error, %RequestSeal.Custody.Error{}}` - reasons this function can return:
      `:invalid_options`, `:invalid_handle`, `:unsupported_algorithm` (the handle
      names an unknown algorithm), `:unsupported_operation` (the handle lacks
      `:sign`, the provider lacks assignment support, or the operation does
      not fit the key's family), `:issued_for_mismatch` (the requested purpose
      differs from the handle), `:invalid_data` (malformed protocol input,
      nonbinary bytes, or bytes beyond `:max_bytes`),
      `:deadline_exceeded`, `:digest_mismatch`, `:key_not_found` (a stopped holder
      or removed agent key), `:invalid_signing_output` (the custodian returned a
      non-binary, empty, or over-16,384-byte signature), and `:custodian_failure`.
      Custodian reasons pass through: both built-in custodians return
      `:key_mismatch` when the handle's algorithm or purpose differs from
      the retained binding, and `RequestSeal.Custody.SSHAgent` also returns
      `:custodian_unavailable`, `:custodian_rejected`, and `:custodian_protocol`.
      Local signing admission can return `:gate_malformed_base`,
      `:gate_coverage`, `:gate_window`, `:gate_denied`, `:gate_unavailable`,
      `:gate_mismatch`, `:gate_spent`, `:gate_store_failed`, and
      `:gate_unrecorded`.
      A custodian reason outside the `RequestSeal.Custody.Error` list becomes
      `:custodian_failure`. Meanings: `RequestSeal.Custody.Error`.

  ## Examples

  Opt into a larger input bound on each signing and verification call. This
  local example uses actual Ed25519 cryptography under RFC 8032; it is not an
  external conformance vector.

      iex> {_public, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> bytes = :binary.copy(<<0>>, 1_235_403)
      iex> {:ok, signature} = RequestSeal.Custody.sign(handle, bytes, max_bytes: 2_097_152)
      iex> RequestSeal.Custody.verify(handle, bytes, signature, max_bytes: 2_097_152)
      :ok
      iex> RequestSeal.Custody.sign(handle, bytes)
      {:error, %RequestSeal.Custody.Error{reason: :invalid_data, retryable: false}}
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec sign(KeyHandle.t(), binary(), keyword()) :: {:ok, binary()} | {:error, Error.t()}
  def sign(handle, bytes, opts \\ []), do: sign_screened(handle, bytes, nil, opts)

  @doc false
  def sign_screened(handle, bytes, deny, opts),
    do: sign_screened(handle, bytes, deny, opts, nil)

  @doc false
  def sign_screened(handle, bytes, deny, opts, context) do
    operation(
      handle,
      :sign,
      opts,
      fn max ->
        data!(bytes, max)
        [bytes, deny]
      end,
      [:timeout, :max_bytes, :issued_for, :operation, :declared_digest],
      context
    )
  end

  @doc """
  Prove that a live signing handle holds the expected public key.

  Compares public-key thumbprints, then signs and verifies a fresh challenge
  under one deadline. The challenge is the ASCII string
  `request-seal custody confirmation v1`, a zero byte, and 32 random bytes.
  The proof uses public material alone. JWK restrictions still apply to
  ordinary signing and verification.

  Pass the expected `t:RequestSeal.PublicKey.t/0`, the handle's `:issued_for`
  purpose if assigned, and optionally `:timeout` (1 to 300,000 ms, default
  5,000). Returns `:ok` or a `RequestSeal.Custody.Error`, including
  `:key_mismatch` for a different key, `:issued_for_mismatch` for a different
  purpose, `:unsupported_operation` for a gated or nonsigning handle, and
  `:no_public_key` for a symmetric signing handle.
  An unassigned custodian without an assignment callback receives the
  challenge as ordinary raw signing input.

      iex> {:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
      iex> {:ok, key} = RequestSeal.Custody.public_key(handle)
      iex> RequestSeal.Custody.confirm(handle, key)
      :ok
      iex> RequestSeal.Custody.release(handle)
      :ok
  """
  @spec confirm(KeyHandle.t(), PublicKey.t(), keyword()) :: :ok | {:error, Error.t()}
  def confirm(handle, expected, opts \\ []) do
    operation(handle, :confirm, opts, fn _ -> [expected] end, [:timeout, :issued_for])
  end

  @doc """
  Verify exact bytes through secret custody or the custodian's public key.

  A custodian that implements the optional `c:verify/5` callback verifies inside
  its own boundary (HMAC custody uses this path). Assigned verification
  requires `c:verify/5` and one assignment interface. With no verifier, an
  unassigned key can use `RequestSeal.Crypto.verify/5` with the public key
  from `c:binding/2`. Legacy providers without either assignment interface
  use `c:public_key/1` for this fallback.
  `:ok` establishes mathematical validity only.

  ## Parameters

    * `handle` - a `t:RequestSeal.KeyHandle.t/0` with the `:verify` capability.
    * `bytes` - the exact signed binary, at most `:max_bytes` bytes.
    * `signature` - the signature binary, at most 16,384 bytes.
    * `opts` - keyword list; see Options.

  ## Options

    * `:timeout` - operation deadline in milliseconds, integer 1 to 300,000
      (`:infinity` is refused). Default `5_000`.
    * `:max_bytes` - largest accepted `bytes` size, integer
      1 to 16,777,216 (`RequestSeal.Crypto.max_bytes_ceiling/0`). Default `1_048_576`.
    * `:issued_for` - matches the retained purpose. Omission and nil select
      unassigned custody.
    * `:operation` - `:http` for canonical HTTP bases, `:jws` for compact JWS
      signing input, or `:raw` (the default) for unassigned, ungated custody.
    * `:deny` - a `RequestSeal.DenySet` or nil. An active set requires the
      custodian's public key and screens it under the verification deadline.
      A custodian verifier must also approve the signature when present.

  Unknown, duplicate, out-of-range, or non-integer options return
  `:invalid_options` before handle or capability validation.

  ## Returns

    * `:ok` - the signature is mathematically valid for `bytes`.
    * `{:error, %RequestSeal.Custody.Error{}}` - reasons this function can return:
      `:invalid_options`, `:invalid_handle`, `:unsupported_algorithm` (the handle
      names an unknown algorithm), `:unsupported_operation` (the handle lacks
      `:verify`, the provider cannot verify within its assignment contract, or
      the operation does not fit the key's family), `:issued_for_mismatch`
      (the requested purpose differs from the handle), `:invalid_data`
      (malformed protocol input, nonbinary bytes, or bytes beyond `:max_bytes`),
      `:invalid_signature` (`signature` is not a binary, or it does
      not verify), `:limit` (`signature` exceeds 16,384 bytes),
      `:deadline_exceeded`, `:key_not_found` (local holder released or stopped),
      `:key_denied`, `:key_fingerprint_unknown`, and `:custodian_failure`.
      Key-binding reasons pass through from the
      custodian or from `RequestSeal.Crypto.verify/5`: `:key_mismatch` (a
      retained algorithm, purpose, or key type differs from the supplied one),
      `:invalid_key`, and `:no_public_key` (a custodian without `c:verify/5` that
      has no public key). SSH can return `:custodian_unavailable`,
      `:custodian_rejected`, and `:custodian_protocol`. A custodian reason outside the
      `RequestSeal.Custody.Error` list becomes `:custodian_failure`. Meanings:
      `RequestSeal.Custody.Error`.

  ## Examples

  A telemetry batch signed with an HMAC handle verifies inside custody; a
  changed batch does not.

      iex> {:ok, handle} = RequestSeal.Custody.Local.new("hmac-sha256", {:hmac, :crypto.strong_rand_bytes(32)})
      iex> batch = ~s({"sensor":"line-4","readings":[21.4,21.6]})
      iex> {:ok, tag} = RequestSeal.Custody.sign(handle, batch)
      iex> RequestSeal.Custody.verify(handle, batch, tag)
      :ok
      iex> RequestSeal.Custody.verify(handle, batch <> " ", tag)
      {:error, %RequestSeal.Custody.Error{reason: :invalid_signature, retryable: false}}
      iex> RequestSeal.Custody.verify(handle, batch, tag, timeout: 0)
      {:error, %RequestSeal.Custody.Error{reason: :invalid_options, retryable: false}}
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec verify(KeyHandle.t(), binary(), binary(), keyword()) :: :ok | {:error, Error.t()}
  def verify(handle, bytes, signature, opts \\ []),
    do: verify_with_context(handle, bytes, signature, opts, nil)

  @doc false
  def verify_with_context(handle, bytes, signature, opts, context) do
    case verify_operation(handle, bytes, signature, :configured, opts, context) do
      {:ok, %PublicKey{}} -> :ok
      result -> result
    end
  end

  @doc false
  def verify_bound(handle, bytes, signature, deny, opts),
    do: verify_operation(handle, bytes, signature, {:public, deny}, opts)

  defp verify_operation(handle, bytes, signature, mode, opts, context \\ nil) do
    operation(
      handle,
      :verify,
      opts,
      fn max ->
        data!(bytes, max)
        ensure(is_binary(signature), :invalid_signature)
        ensure(byte_size(signature) <= 16_384, :limit)

        mode =
          case {mode, Keyword.get(opts, :deny)} do
            {:configured, nil} -> :custodian
            {:configured, deny} -> {:public, deny}
            {mode, _} -> mode
          end

        [bytes, signature, mode]
      end,
      [:timeout, :max_bytes, :issued_for, :operation, :deny],
      context
    )
  end

  @doc """
  Resolve validated public-only material; symmetric keys return `:no_public_key`.

  Resolution runs under the default 5,000 ms deadline and takes no options. The
  custodian's returned key is revalidated before it is returned.

  ## Parameters

    * `handle` - any valid `t:RequestSeal.KeyHandle.t/0`, including an unwrap-only
      handle.

  ## Returns

    * `{:ok, %RequestSeal.PublicKey{}}` - validated public material with any
      algorithm, use, and operation restrictions the key carries.
    * `{:error, %RequestSeal.Custody.Error{}}` - reasons this function can return:
      `:invalid_handle`, `:unsupported_algorithm` (the handle names an unknown
      algorithm), `:no_public_key` (symmetric custody), `:key_not_found` (local holder
      released or stopped), `:deadline_exceeded`, `:invalid_key` (the custodian
      returned public material that fails validation), and `:custodian_failure`.
      A custodian reason outside the `RequestSeal.Custody.Error` list becomes
      `:custodian_failure`. Meanings: `RequestSeal.Custody.Error`.

  ## Examples

      iex> {_public, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, %RequestSeal.PublicKey{material: {:ed25519, public}}} = RequestSeal.Custody.public_key(handle)
      iex> byte_size(public)
      32
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
      iex> RequestSeal.Custody.public_key(handle)
      {:error, %RequestSeal.Custody.Error{reason: :key_not_found, retryable: false}}

      iex> {:ok, handle} = RequestSeal.Custody.Local.new("hmac-sha256", {:hmac, :crypto.strong_rand_bytes(32)})
      iex> RequestSeal.Custody.public_key(handle)
      {:error, %RequestSeal.Custody.Error{reason: :no_public_key, retryable: false}}
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec public_key(KeyHandle.t()) :: {:ok, PublicKey.t()} | {:error, Error.t()}
  def public_key(handle), do: operation(handle, :public_key, [], fn _max -> [] end)

  @doc false
  def public_key_with_context(handle, context),
    do: operation(handle, :public_key, [], fn _max -> [] end, [], context)

  @doc """
  Resolve internal trusted equivalence; keep the value out of general results.

  Resolution runs under the default 5,000 ms deadline and takes no options. The
  result is a `RequestSeal.KeyIdentity`; compare identities only with
  `RequestSeal.KeyIdentity.same?/2`, and keep them out of general results, logs,
  and telemetry.

  ## Parameters

    * `handle` - any valid `t:RequestSeal.KeyHandle.t/0`.

  ## Returns

    * `{:ok, %RequestSeal.KeyIdentity{}}` - kind `:public` (validated public
      components, with `:rsa_pss` normalized to `:rsa`), `:symmetric` (an opaque
      custodian-supplied binary of 1 to 256 bytes), or `:unknown` (value `nil`).
    * `{:error, %RequestSeal.Custody.Error{}}` - reasons this function can return:
      `:invalid_handle`, `:unsupported_algorithm` (the handle names an unknown
      algorithm), `:key_not_found` (local holder released or stopped),
      `:deadline_exceeded`, `:invalid_key` (a public identity fails validation),
      and `:custodian_failure` (including any other identity shape). Meanings:
      `RequestSeal.Custody.Error`.

  ## Examples

  Two handles constructed from the same build-signing seed have the same public
  identity.

      iex> {_public, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, first} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, second} = RequestSeal.Custody.Local.new({:jws, "EdDSA"}, {:ed25519, seed})
      iex> {:ok, a} = RequestSeal.Custody.identity(first)
      iex> {:ok, b} = RequestSeal.Custody.identity(second)
      iex> RequestSeal.KeyIdentity.same?(a, b)
      true
      iex> RequestSeal.Custody.Local.release(first)
      :ok
      iex> RequestSeal.Custody.Local.release(second)
      :ok
      iex> RequestSeal.Custody.identity(first)
      {:error, %RequestSeal.Custody.Error{reason: :key_not_found, retryable: false}}
  """
  @spec identity(KeyHandle.t()) :: {:ok, KeyIdentity.t()} | {:error, Error.t()}
  def identity(handle), do: operation(handle, :identity, [], fn _max -> [] end)

  @doc """
  Compute the handle's symmetric identity tag under a policy's salt, inside custody.

  The custodian computes HMAC-SHA256 keyed by the secret over
  `"request-seal key-identity v1"` and the length-prefixed salt, in its own
  process; the secret never leaves custody. Two handles holding one secret
  return equal tags under one salt whatever their key identifiers; a different
  secret or a different salt returns an unrelated tag. The domain separates
  these tags from RFC 9421 signature bases and JWS signing inputs. Keep tags
  out of general results, logs, and telemetry.

  ## Parameters

    * `handle` - any valid `t:RequestSeal.KeyHandle.t/0`.
    * `opts` - keyword list: `salt:` (required, exactly 32 bytes) and
      `timeout:` (1 to 300,000 ms, default 5,000).

  ## Returns

    * `{:ok, %RequestSeal.KeyIdentity{kind: :symmetric, value: tag, salt: salt}}` -
      a 32-byte tag.
    * `{:ok, %RequestSeal.KeyIdentity{kind: :unknown}}` - the custodian does not
      implement `c:identity/3`.
    * `{:error, %RequestSeal.Custody.Error{}}` - `:invalid_options`,
      `:invalid_handle`, `:unsupported_algorithm`, `:unsupported_operation`
      (the handle has no identity operation), `:invalid_key` (local secret is
      shorter than 32 bytes), `:key_not_found`,
      `:deadline_exceeded`, and `:custodian_failure` (including any result
      other than a 32-byte tag under the requested salt). Meanings:
      `RequestSeal.Custody.Error`.

  ## Examples

      iex> secret = :crypto.strong_rand_bytes(32)
      iex> {:ok, first} = RequestSeal.Custody.Local.new("hmac-sha256", {:hmac, secret})
      iex> {:ok, alias_handle} = RequestSeal.Custody.Local.new({:jws, "HS256"}, {:hmac, secret})
      iex> salt = :binary.copy(<<7>>, 32)
      iex> {:ok, a} = RequestSeal.Custody.identity(first, salt: salt)
      iex> {:ok, b} = RequestSeal.Custody.identity(alias_handle, salt: salt)
      iex> {a.kind, byte_size(a.value), RequestSeal.KeyIdentity.same?(a, b)}
      {:symmetric, 32, true}
      iex> {:ok, c} = RequestSeal.Custody.identity(first, salt: :binary.copy(<<8>>, 32))
      iex> RequestSeal.KeyIdentity.same?(a, c)
      false
      iex> RequestSeal.Custody.identity(first, salt: "short")
      {:error, %RequestSeal.Custody.Error{reason: :invalid_options, retryable: false}}
      iex> RequestSeal.Custody.Local.release(first)
      :ok
      iex> RequestSeal.Custody.Local.release(alias_handle)
      :ok
  """
  @spec identity(KeyHandle.t(), keyword()) :: {:ok, KeyIdentity.t()} | {:error, Error.t()}
  def identity(handle, opts) do
    Support.safe(
      fn ->
        Support.options(opts, [:salt, :timeout])
        salt = Keyword.get(opts, :salt)
        ensure(is_binary(salt) and byte_size(salt) == 32, :invalid_options)
        operation(handle, :tag, Keyword.delete(opts, :salt), fn _max -> [salt] end)
      end,
      :custodian_failure
    )
  end

  @doc """
  Reads the algorithm, operation family, purpose and public-key thumbprint from
  custody under a bounded deadline. Symmetric keys have a nil thumbprint.
  A custodian without a binding callback returns `:unsupported_operation`.
  """
  @spec binding(KeyHandle.t(), keyword()) ::
          {:ok,
           %{
             algorithm: algorithm(),
             operation_family: KeyHandle.family(),
             issued_for: atom() | nil,
             thumbprint: binary() | nil
           }}
          | {:error, Error.t()}
  def binding(handle, opts \\ []) do
    operation(handle, :binding, opts, fn _ -> [] end)
  end

  @doc """
  Compute a framed HMAC-SHA256 through a handle that grants `:mac`.

  The label is 1 to 64 printable ASCII bytes, contains a space, and cannot begin
  with a quote or the reserved prefix `request-seal `. The list of 1 to 256 binary fields
  total at most 1 MiB. The input is the label followed by each field's
  four-byte big-endian byte count and exact bytes.

  The optional `:timeout` bounds custody work (1 to 300,000 ms, default 5,000).
  The requested `:issued_for` must match the retained purpose, including nil.
  A mismatch returns `:issued_for_mismatch`. Edited handle metadata returns
  `:key_mismatch` when it differs from the retained binding.
  Returns a 32-byte tag. Unsupported capability or a missing callback yields
  `:unsupported_operation`. Invalid labels or options yield `:invalid_options`.
  Invalid fields yield `:invalid_data`. The operation emits no telemetry.

      iex> {:ok, handle} = RequestSeal.Custody.Local.generate("hmac-sha256", capabilities: [:mac])
      iex> {:ok, tag} = RequestSeal.Custody.mac(handle, "example v1", ["abc", "def"])
      iex> byte_size(tag)
      32
      iex> RequestSeal.Custody.release(handle)
      :ok
  """
  @spec mac(KeyHandle.t(), binary(), [binary()], keyword()) ::
          {:ok, <<_::256>>} | {:error, Error.t()}
  def mac(handle, label, fields, opts \\ []) do
    operation(
      handle,
      :mac,
      opts,
      fn _ ->
        ensure(Fingerprint.mac_label?(label), :invalid_options)
        ensure(match?({:ok, _}, Fingerprint.frame(fields, 1_048_576)), :invalid_data)
        [label, fields]
      end,
      [:timeout, :issued_for]
    )
  end

  defp operation(handle, op, opts, args, allowed \\ [:timeout], parent \\ nil) do
    Support.safe(
      fn ->
        timeout = Support.timeout(opts, allowed)
        max = Support.max_bytes(Keyword.take(opts, [:max_bytes]))
        digest = Keyword.get(opts, :declared_digest)
        ensure(RequestSeal.DenySet.valid?(Keyword.get(opts, :deny)), :invalid_options)

        ensure(
          not Keyword.has_key?(opts, :declared_digest) or match?(<<_::256>>, digest),
          :invalid_options
        )

        handle!(handle)
        purpose = Keyword.get(opts, :issued_for)
        ensure(KeyHandle.purpose?(purpose), :invalid_options)
        protocol = Keyword.get(opts, :operation, :raw)
        ensure(protocol in [:raw, :http, :jws], :invalid_options)

        if op in [:sign, :verify, :confirm] do
          ensure(purpose == handle.issued_for, :issued_for_mismatch)

          if purpose != nil and op != :confirm do
            ensure(protocol == KeyHandle.family(handle.algorithm), :unsupported_operation)
          end
        end

        capability = if(op == :confirm, do: :sign, else: op)

        ensure(
          op not in [:sign, :verify, :wrap, :mac, :confirm] or capability in handle.capabilities,
          :unsupported_operation
        )

        ensure(
          op not in [:release, :binding] or function_exported?(handle.custodian, op, 2),
          :unsupported_operation
        )

        ensure(
          op != :mac or function_exported?(handle.custodian, :mac, 4),
          :unsupported_operation
        )

        args = args.(max)

        context =
          parent ||
            %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

        context = bind_context(context, handle)
        protocol = if(op in [:binding, :confirm], do: op, else: protocol)
        context = %{context | issued_for: purpose, operation: protocol, declared_digest: digest}

        case run(context, fn -> invoke(handle, op, args, context) end) do
          {:ok, :ok} when op in [:verify, :release, :confirm] -> :ok
          result -> result
        end
      end,
      :custodian_failure
    )
  end

  @doc false
  def valid_handle?(handle) do
    match?(
      {:ok, true},
      Support.safe(fn ->
        handle!(handle)
        {:ok, true}
      end)
    )
  end

  defp handle!(%KeyHandle{} = handle) do
    ensure(
      map_size(handle) == map_size(%KeyHandle{}) and is_atom(handle.custodian) and
        is_function(handle.ref, 0) and KeyHandle.purpose?(handle.issued_for),
      :invalid_handle
    )

    ensure(
      handle.operation_family == nil or
        handle.operation_family == KeyHandle.family(handle.algorithm),
      :invalid_handle
    )

    ensure(
      is_list(handle.capabilities) and handle.capabilities != [] and
        Enum.all?(handle.capabilities, &(&1 in @capabilities)) and
        Enum.uniq(handle.capabilities) == handle.capabilities,
      :invalid_handle
    )

    ensure(
      Code.ensure_loaded?(handle.custodian) and function_exported?(handle.custodian, :sign, 4) and
        function_exported?(handle.custodian, :public_key, 1) and
        function_exported?(handle.custodian, :identity, 1),
      :invalid_handle
    )

    if :mac in handle.capabilities do
      ensure(
        handle.capabilities == [:mac] and handle.algorithm in ["hmac-sha256", {:jws, "HS256"}],
        :invalid_handle
      )
    end

    if :derive in handle.capabilities do
      ensure(
        Enum.all?([derive: 3, commit: 3, release: 2], fn {name, arity} ->
          function_exported?(handle.custodian, name, arity)
        end),
        :invalid_handle
      )
    end

    case handle.algorithm do
      {:derive, "hkdf-sha256"} ->
        ensure(handle.capabilities == [:derive], :invalid_handle)

      {:jwe, alg}
      when alg in ~w(RSA-OAEP RSA-OAEP-256 A128GCMKW A256GCMKW dir A128KW A256KW ECDH-ES ECDH-ES+A128KW ECDH-ES+A256KW) ->
        allowed = if alg in ~w(A128KW A256KW), do: [:wrap, :unwrap], else: [:unwrap]
        ensure(Enum.all?(handle.capabilities, &(&1 in allowed)), :invalid_handle)

        for {capability, arity} <- [unwrap: 5, wrap: 4], capability in handle.capabilities do
          ensure(function_exported?(handle.custodian, capability, arity), :invalid_handle)
        end

      _ ->
        ensure(
          not Enum.any?(handle.capabilities, &(&1 in [:wrap, :unwrap, :derive])),
          :invalid_handle
        )

        RequestSeal.Crypto.Algorithm.resolve_jose(handle.algorithm)
    end
  end

  defp handle!(_), do: fail(:invalid_handle)

  defp bind_context(context, handle) do
    %{
      context
      | handle_purpose: handle.issued_for,
        operation_family: KeyHandle.family(handle.algorithm)
    }
  end

  defp data!(bytes, max), do: ensure(is_binary(bytes) and byte_size(bytes) <= max, :invalid_data)

  defp assignment_interface(custodian) do
    cond do
      function_exported?(custodian, :binding, 2) -> :binding
      function_exported?(custodian, :signing_assignment, 2) -> :assignment
      true -> :legacy
    end
  end

  # These holders check the retained assignment in the same call that uses the key.
  defp check_signing_assignment!(%KeyHandle{custodian: custodian}, _)
       when custodian in @signing_holders,
       do: :ok

  defp check_signing_assignment!(handle, context) do
    case assignment_interface(handle.custodian) do
      :binding -> read_binding!(handle, context)
      :assignment -> check_assignment!(handle, context)
      :legacy -> ensure(context.issued_for == nil, :unsupported_operation)
    end
  end

  defp check_assignment!(handle, context) do
    case handle.custodian.signing_assignment(handle.ref, context) do
      {:ok, {algorithm, retained}} ->
        check_retained!(handle, algorithm, retained)

      result ->
        Support.unwrap(normalize(:signing_assignment, result))
    end
  end

  defp check_retained!(handle, algorithm, purpose) do
    ensure(KeyHandle.purpose?(purpose), :custodian_failure)
    ensure(algorithm == handle.algorithm and purpose == handle.issued_for, :key_mismatch)
  end

  @doc false
  def gate_assignment!(handle, context) do
    handle!(handle)
    ensure(:sign in handle.capabilities, :unsupported_operation)
    context = %{bind_context(context, handle) | operation: :binding}

    case assignment_interface(handle.custodian) do
      :binding when handle.custodian != Gate ->
        binding_metadata!(handle, context)

      interface when interface in [:assignment, :binding] ->
        check_assignment!(handle, context)
        nil

      :legacy ->
        ensure(handle.issued_for == nil, :unsupported_operation)
        nil
    end
  end

  @doc false
  def gate_binding!(handle, context) do
    ensure(function_exported?(handle.custodian, :binding, 2), :unsupported_operation)
    binding_metadata!(handle, %{bind_context(context, handle) | operation: :binding})
  end

  @doc false
  def gate_sign(handle, bytes, context) do
    # The wrapper's worker is the immediate caller of the inner operation.
    # Its death cancels inner work while the original deadline still applies.
    inner = bind_context(%{context | owner: self()}, handle)
    invoke(handle, :sign, [bytes, nil], inner)
  end

  defp invoke(handle, :verify, [bytes, signature, :custodian], context) do
    result =
      if function_exported?(handle.custodian, :verify, 5) do
        check_signing_assignment!(handle, context)
        handle.custodian.verify(handle.ref, handle.algorithm, bytes, signature, context)
      else
        ensure(context.issued_for == nil, :unsupported_operation)
        public = verification_key!(handle, context, :custodian)
        verify_public(handle.algorithm, bytes, signature, public)
      end

    normalize(:verify, result)
  end

  defp invoke(handle, :verify, [bytes, signature, {:public, deny}], context) do
    callback? = function_exported?(handle.custodian, :verify, 5)
    ensure(callback? or context.issued_for == nil, :unsupported_operation)
    ensure(RequestSeal.DenySet.valid?(deny), :invalid_options)

    public =
      if deny == nil,
        do: verification_key!(handle, context, :public),
        else: screening_key!(handle, context)

    with :ok <- RequestSeal.DenySet.check(deny, public),
         :ok <- approve_verification(handle, bytes, signature, context, callback?),
         :ok <- verify_public(handle.algorithm, bytes, signature, public) do
      {:ok, public}
    else
      error -> normalize(:verify, error)
    end
  end

  defp invoke(handle, :sign, [bytes, deny], context) do
    unless handle.custodian in @signing_holders do
      Support.declared_digest!(bytes, context.declared_digest)
    end

    if deny == nil do
      check_signing_assignment!(handle, context)
    else
      ensure(RequestSeal.DenySet.valid?(deny), :invalid_options)
      public = screening_key!(handle, context)
      Support.unwrap(RequestSeal.DenySet.check(deny, public))
    end

    normalize(:sign, handle.custodian.sign(handle.ref, handle.algorithm, bytes, context))
  end

  defp invoke(%KeyHandle{custodian: Gate}, :confirm, [_], _), do: fail(:unsupported_operation)

  defp invoke(handle, :confirm, [expected], context) do
    expected_id = Support.unwrap(PublicKey.thumbprint(expected))

    public =
      cond do
        handle.custodian == RequestSeal.Custody.Local ->
          read_binding!(handle, context) || fail(:no_public_key)

        handle.algorithm in ["hmac-sha256", {:jws, "HS256"}] ->
          fail(:no_public_key)

        true ->
          Support.unwrap(invoke(handle, :public_key, [], context))
      end

    held_id = Support.unwrap(PublicKey.thumbprint(public))
    ensure(:crypto.hash_equals(expected_id, held_id), :key_mismatch)

    context =
      if assignment_interface(handle.custodian) == :legacy,
        do: %{context | operation: :raw},
        else: context

    bytes = Support.confirmation_challenge()
    signature = Support.unwrap(invoke(handle, :sign, [bytes, nil], context))
    verification_key = Support.unwrap(PublicKey.import(public.material, :raw))
    verify_public(handle.algorithm, bytes, signature, verification_key) |> Support.unwrap()
  end

  defp invoke(handle, :wrap, args, context),
    do:
      normalize(
        :wrap,
        apply(handle.custodian, :wrap, [handle.ref, handle.algorithm | args] ++ [context])
      )

  defp invoke(handle, :tag, [salt], context) do
    if function_exported?(handle.custodian, :identity, 3) do
      normalize({:tag, salt}, handle.custodian.identity(handle.ref, salt, context))
    else
      {:ok, %KeyIdentity{kind: :unknown}}
    end
  end

  defp invoke(handle, :binding, [], context) do
    public = read_binding!(handle, context)
    thumbprint = if public != nil, do: Support.unwrap(PublicKey.thumbprint(public))

    {:ok,
     %{
       algorithm: handle.algorithm,
       operation_family: KeyHandle.family(handle.algorithm),
       issued_for: handle.issued_for,
       thumbprint: thumbprint
     }}
  end

  defp invoke(handle, :mac, [label, fields], context) do
    if handle.custodian != RequestSeal.Custody.Local do
      ensure(context.issued_for == handle.issued_for, :issued_for_mismatch)
      check_signing_assignment!(handle, context)
    end

    normalize(:mac, handle.custodian.mac(handle.ref, label, fields, context))
  end

  defp invoke(handle, :release, [], context),
    do: normalize(:release, handle.custodian.release(handle.ref, context))

  defp invoke(handle, op, [], _), do: normalize(op, apply(handle.custodian, op, [handle.ref]))

  defp read_binding!(handle, context) do
    binding_metadata!(handle, context).public_key
  end

  defp binding_metadata!(handle, context) do
    case handle.custodian.binding(handle.ref, context) do
      {:ok, %{algorithm: algorithm, issued_for: issued_for, public_key: public} = binding}
      when map_size(binding) == 3 ->
        check_retained!(handle, algorithm, issued_for)

        if public != nil, do: PublicKey.validate!(public)
        binding

      result ->
        Support.unwrap(normalize(:binding, result))
    end
  end

  @doc false
  def screening_key!(handle, context), do: verification_key!(handle, context, :screened)

  defp verification_key!(%KeyHandle{custodian: Gate} = handle, context, :screened),
    do: Support.unwrap(Gate.screening_key(handle.ref, context))

  defp verification_key!(handle, context, mode) do
    case assignment_interface(handle.custodian) do
      :binding ->
        public = read_binding!(handle, context)
        if mode == :screened, do: public, else: public || fail(:unsupported_operation)

      :assignment ->
        fail(:unsupported_operation)

      :legacy when mode == :custodian ->
        Support.unwrap(handle.custodian.public_key(handle.ref))

      :legacy ->
        ensure(context.issued_for == nil, :unsupported_operation)

        result =
          Support.safe(fn -> normalize(:public_key, handle.custodian.public_key(handle.ref)) end)

        case result do
          {:ok, public} -> public
          _ -> fail(:key_fingerprint_unknown)
        end
    end
  end

  defp approve_verification(handle, bytes, signature, context, true),
    do: handle.custodian.verify(handle.ref, handle.algorithm, bytes, signature, context)

  defp approve_verification(_, _, _, _, false), do: :ok

  defp verify_public(algorithm, bytes, signature, public) do
    RequestSeal.Crypto.verify(algorithm, bytes, signature, public,
      max_bytes: RequestSeal.Crypto.max_bytes_ceiling()
    )
  end

  defp normalize(_, {:error, %{reason: reason}}), do: {:error, Error.new(reason)}
  defp normalize(_, {:error, reason}) when is_atom(reason), do: {:error, Error.new(reason)}
  defp normalize(:verify, :ok), do: :ok

  defp normalize(:sign, {:ok, bytes}) when is_binary(bytes) and byte_size(bytes) in 1..16_384,
    do: {:ok, bytes}

  defp normalize(:sign, {:ok, _}), do: {:error, Error.new(:invalid_signing_output)}

  defp normalize(:mac, {:ok, <<_::256>> = tag}), do: {:ok, tag}

  defp normalize(op, :ok) when op in [:unwrap, :release], do: :ok

  defp normalize(:wrap, {:ok, %{encrypted_key: bytes, params: params} = value})
       when map_size(value) == 2 and is_binary(bytes) and byte_size(bytes) in [24, 40] and
              params == %{},
       do: {:ok, value}

  defp normalize(:public_key, {:ok, %PublicKey{} = public}) do
    PublicKey.validate!(public)
    {:ok, public}
  end

  defp normalize({:tag, salt}, %KeyIdentity{kind: :symmetric, value: tag, salt: salt} = identity)
       when map_size(identity) == 4 and is_binary(tag) and byte_size(tag) == 32,
       do: {:ok, identity}

  defp normalize(:identity, %KeyIdentity{kind: :public, value: value, salt: nil} = identity)
       when map_size(identity) == 4 do
    Support.unwrap(PublicKey.import(value, :raw))
    {:ok, %{identity | value: KeyIdentity.normalize(value)}}
  end

  defp normalize(:identity, %KeyIdentity{kind: :symmetric, value: value, salt: nil} = identity)
       when map_size(identity) == 4 and is_binary(value) and byte_size(value) in 1..256,
       do: {:ok, identity}

  defp normalize(:identity, %KeyIdentity{kind: :unknown, value: nil, salt: nil} = identity)
       when map_size(identity) == 4, do: {:ok, identity}

  defp normalize(_, _), do: {:error, Error.new(:custodian_failure)}

  @doc """
  Run a zero-arity callback in a sensitive process under an absolute deadline.

  An expired deadline returns immediately without invoking the callback. The
  caller and `context.owner` are both monitored; either dying cancels the
  callback, including blocked callbacks that trap exits. Nested runs monitor
  their immediate caller as well as their context owner, so cancellation
  propagates through nested operations. An already-dead context owner prevents
  the callback from starting.

  The callback and its supervising middle process set sensitivity before work.
  Neither is linked to the caller. The runner is terminated and its exit awaited
  before the middle process sends a result; the caller awaits the middle process's
  exit before returning. Deadline expiry cancels the runner and awaits cleanup.
  Work inside a dirty NIF cannot be preempted: cancellation waits for the runner's
  exit, so a long native call can overshoot the deadline.
  Replies use a revocable process alias: queued replies are drained and later
  replies to that alias are discarded, without consuming unrelated caller messages.

  Callbacks are trusted code. They must propagate the deadline and cancellation
  to additional processes or external work they start. Cancellation cannot undo
  effects already accepted by a peer, prevent messages explicitly sent to a caller
  PID by callback code, or terminate arbitrary unlinked callback descendants.
  Use nested `run/2` calls for work requiring the same cancellation boundary.

  ## Parameters

    * `context` - a `RequestSeal.Custody.Context` with an integer `deadline` in
      monotonic milliseconds and an `owner` PID. Construct the deadline with
      `System.monotonic_time(:millisecond) + timeout`.
    * `callback` - a zero-arity function returning `:ok`, `{:ok, value}`, or
      `{:error, reason}`.

  ## Returns

    * `{:ok, value}` or `{:error, reason}` - the callback's own result, unchanged;
      `:ok` becomes `{:ok, :ok}`. Callback errors and successful values belong to
      the caller and are not redacted.
    * `{:error, %RequestSeal.Custody.Error{}}` - produced by `run/2` itself:
      * a custody or cryptographic validation failure thrown inside the callback
        keeps its bounded `RequestSeal.Custody.Error` reason;
      * `:custodian_failure` (`retryable: false`) for any other return,
        exception, unrecognized throw, exit, unexpected worker termination, or
        owner death, without retaining exception text;
      * `:deadline_exceeded` (`retryable: true`) when the deadline expires;
      * `:invalid_options` (`retryable: false`) for an invalid context or
        callback argument.

    Meanings: `RequestSeal.Custody.Error`.

  ## Examples

      iex> context = %RequestSeal.Custody.Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}
      iex> RequestSeal.Custody.run(context, fn -> {:ok, :completed} end)
      {:ok, :completed}
      iex> RequestSeal.Custody.run(context, fn -> :ok end)
      {:ok, :ok}
      iex> RequestSeal.Custody.run(context, fn -> raise "crawler fetch failed" end)
      {:error, %RequestSeal.Custody.Error{reason: :custodian_failure, retryable: false}}
      iex> expired = %RequestSeal.Custody.Context{owner: self(), deadline: System.monotonic_time(:millisecond) - 1}
      iex> RequestSeal.Custody.run(expired, fn -> {:ok, :never_runs} end)
      {:error, %RequestSeal.Custody.Error{reason: :deadline_exceeded, retryable: true}}
      iex> RequestSeal.Custody.run(context, fn _ -> :ok end)
      {:error, %RequestSeal.Custody.Error{reason: :invalid_options, retryable: false}}
  """
  @spec run(Context.t(), (-> :ok | {:ok, term()} | {:error, term()})) ::
          {:ok, term()} | {:error, term()}
  def run(
        %Context{deadline: deadline, owner: owner, key_owner: key_owner} = context,
        callback
      )
      when is_integer(deadline) and is_pid(owner) and (is_nil(key_owner) or is_pid(key_owner)) and
             is_function(callback, 0) do
    cond do
      Context.remaining(context) <= 0 ->
        {:error, Error.new(:deadline_exceeded)}

      owner_dead?(owner) or owner_dead?(key_owner) ->
        {:error, Error.new(:custodian_failure)}

      true ->
        run_worker(context, callback)
    end
  end

  def run(_, _), do: {:error, Error.new(:invalid_options)}

  defp run_worker(context, callback) do
    caller = self()
    reply = :erlang.alias()

    {worker, monitor} =
      spawn_monitor(fn ->
        Process.flag(:sensitive, true)

        watch_owner(caller, reply, context, callback)
      end)

    try do
      receive_result(context, worker, monitor, reply)
    after
      :erlang.unalias(reply)
      flush(reply)
    end
  end

  defp receive_result(context, worker, monitor, reply) do
    receive do
      {^reply, result} ->
        await_worker(worker, monitor)

        if Context.remaining(context) > 0,
          do: result,
          else: {:error, Error.new(:deadline_exceeded)}

      {:DOWN, ^monitor, :process, ^worker, _} ->
        {:error, Error.new(:custodian_failure)}
    after
      context |> Context.remaining() |> max(0) |> min(4_294_967_295) ->
        if Context.remaining(context) > 0 do
          receive_result(context, worker, monitor, reply)
        else
          :erlang.unalias(reply)
          send(worker, {:cancel, reply})
          await_worker(worker, monitor)
          {:error, Error.new(:deadline_exceeded)}
        end
    end
  end

  defp await_worker(worker, monitor) do
    receive do
      {:DOWN, ^monitor, :process, ^worker, _} -> :ok
    end
  end

  defp watch_owner(caller, reply, context, callback) do
    Process.flag(:trap_exit, true)
    caller_ref = Process.monitor(caller)
    owners = [context.owner, context.key_owner] -- [nil]

    owner_refs =
      owners
      |> Enum.uniq()
      |> Enum.reject(&(&1 == caller))
      |> Map.new(&{Process.monitor(&1), true})

    middle = self()

    cond do
      Context.remaining(context) <= 0 ->
        send(reply, {reply, {:error, Error.new(:deadline_exceeded)}})

      Enum.any?(owners, &owner_dead?/1) ->
        send(reply, {reply, {:error, Error.new(:custodian_failure)}})

      true ->
        receive do
          {:DOWN, ref, :process, _, _} when is_map_key(owner_refs, ref) ->
            send(reply, {reply, {:error, Error.new(:custodian_failure)}})

          {:DOWN, ^caller_ref, :process, ^caller, _} ->
            :ok
        after
          0 ->
            runner =
              spawn_link(fn ->
                Process.flag(:sensitive, true)
                result = Support.safe(callback, :custodian_failure) |> run_result()
                send(middle, {reply, result})
              end)

            watch_runner(caller, caller_ref, owner_refs, reply, context, runner)
        end
    end
  end

  defp owner_dead?(owner) when is_pid(owner) and node(owner) == node(),
    do: not Process.alive?(owner)

  defp owner_dead?(_), do: false

  defp watch_runner(caller, caller_ref, owner_refs, reply, context, runner) do
    receive do
      {^reply, result} ->
        stop_runner(runner)
        send(reply, {reply, result})

      {:DOWN, ^caller_ref, :process, ^caller, _} ->
        stop_runner(runner)

      {:DOWN, ref, :process, _, _} when is_map_key(owner_refs, ref) ->
        stop_runner(runner)
        send(reply, {reply, {:error, Error.new(:custodian_failure)}})

      {:cancel, ^reply} ->
        stop_runner(runner)

      {:EXIT, ^runner, _} ->
        :ok
    after
      context |> Context.remaining() |> max(0) |> min(4_294_967_295) ->
        if Context.remaining(context) > 0 do
          watch_runner(caller, caller_ref, owner_refs, reply, context, runner)
        else
          stop_runner(runner)
          send(reply, {reply, {:error, Error.new(:deadline_exceeded)}})
        end
    end
  end

  defp run_result(:ok), do: {:ok, :ok}
  defp run_result({tag, _} = result) when tag in [:ok, :error], do: result
  defp run_result(_), do: {:error, Error.new(:custodian_failure)}

  defp stop_runner(runner) do
    Process.exit(runner, :kill)

    receive do
      {:EXIT, ^runner, _} -> :ok
    end
  end

  defp flush(tag) do
    receive do
      {^tag, _} -> flush(tag)
    after
      0 -> :ok
    end
  end
end
