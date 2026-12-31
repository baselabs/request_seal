defmodule RequestSeal.Idempotency do
  @moduledoc """
  Recover a stored response for a freshly verified retry of the same operation.

  Use `prepare/4` with trusted namespace and principal, then `reserve/3`.
  A conflict or an in-progress reservation grants no permission to execute.
  Only a reservation can be completed, and completion never overwrites a stored
  response. The application owns authorization, effect uniqueness, retention,
  storage confidentiality and safe response delivery. A lease can expire after
  an effect commits and before response storage. Enforce the effect's unique
  operation key at the effect boundary, including across restarts.
  """
  alias RequestSeal.{Fingerprint, Message, Policy, Profile, SignatureBase, SignatureFields}
  alias RequestSeal.Custody.Context
  alias RequestSeal.Idempotency.{Error, Record, Reservation, Store}
  alias RequestSeal.Replay.{Claim, Operation}
  alias RequestSeal.Verification

  @type response :: %{status: 200..599, headers: [{binary(), binary()}], body: binary()}
  @type store_fault :: {:error, :unavailable | :indeterminate | :timeout | :full | :failure}

  @domain "request-seal idempotency v1"
  @max_body 1_048_576
  @excluded_headers ~w(authentication-info authorization connection content-digest
    content-length cookie date keep-alive proxy-authenticate proxy-authentication-info
    proxy-authorization proxy-connection repr-digest set-cookie set-cookie2 signature
    signature-input te trailer transfer-encoding upgrade www-authenticate)

  @doc """
  Atomically reserve the scoped key, renew a matching expired lease, or return
  the existing outcome. An active lease yields `:in_progress`. A different
  fingerprint yields `:conflict` while the row is retained. A reserved
  token must be unique across renewals and row lifetimes. Evaluate the record
  and any existing lease and retention ends against the store's trusted clock
  at the atomic transition. Return `:expired` when the prepared record is
  outside its admission window.
  """
  @callback reserve(term(), Record.t(), Context.t()) ::
              :reserved
              | {:reserved, <<_::128>>}
              | {:stored, binary()}
              | :in_progress
              | :conflict
              | :expired
              | store_fault()

  @doc """
  Complete the current matching reservation once, atomically. A missing,
  replaced, completed, expired, or different reservation returns `:not_reserved`.
  Compare both exclusive ends to the store's trusted clock at completion.
  """
  @callback store(term(), Record.t() | Reservation.t(), binary(), Context.t()) ::
              :stored | :not_reserved | store_fault()

  @doc "Remove records with an exclusive retention end at or before the trusted time."
  @callback sweep(term(), non_neg_integer(), Context.t()) ::
              {:ok, non_neg_integer()} | store_fault()

  @doc """
  Verify a request with required nonce replay and derive a response lookup record.

  The policy must require plain coverage of the method, target URI, Content-Digest
  and configured key field. Key and digest headers must have one occurrence each
  and no outer HTTP whitespace. These checks run before verification can spend
  a nonce. Options follow `facts/3`.
  """
  @spec prepare(Message.t(), Policy.t(), binary(), keyword()) ::
          {:ok, Record.t()} | {:error, Error.t() | RequestSeal.Error.t()}
  def prepare(message, policy, label, opts) do
    with {:ok, {_, _, now, _, _, field}} <- record_options(opts),
         :ok <- recovery_policy(policy, field),
         :ok <- request(message),
         {:ok, _} <- read_key(message, field),
         {:ok, _} <- read_digest(message),
         {:ok, verification} <- RequestSeal.verify(message, policy, label: label) do
      opts = Keyword.merge(opts, now: now, field_schemas: policy.field_schemas)
      facts(message, verification, opts)
    end
  end

  @doc """
  Derive a record from a successful verification of this same request.

  Pass a trusted `:namespace`, `:principal` and `:retention` in seconds.
  The `:lease` defaults to 30 seconds and must be between 1 and 300 seconds
  and at most retention. `:now` defaults to the system Unix clock.
  `:field` selects the covered key header and defaults to `"idempotency-key"`.
  For a policy using custom Structured Fields schemas, pass its `:field_schemas`.

  The key keeps its wire spelling. The fingerprint binds the covered method
  and target URI, exact Content-Digest header value and retained body bytes.
  Use the verification result for the exact message you pass here.
  """
  @spec facts(Message.t(), Verification.t(), keyword()) :: {:ok, Record.t()} | {:error, Error.t()}
  def facts(message, verification, opts) do
    with {:ok, {namespace, principal, now, lease, retention, field}} <- record_options(opts),
         :ok <- request(message),
         {:ok, pairs} <- request_components(message, verification, opts),
         {:ok, method} <- component(pairs, ~s["@method"], :method_not_covered),
         {:ok, target} <- component(pairs, ~s["@target-uri"], :target_not_covered),
         {:ok, _} <- component(pairs, ~s["content-digest"], :content_not_checked),
         true <- match?(%{content: %{kind: :content, checked: [_ | _]}}, verification),
         {:ok, digest} <- read_digest(message),
         {:ok, _} <- component(pairs, ~s["#{field}"], :missing_idempotency_key),
         {:ok, key} <- read_key(message, field),
         {:ok, fingerprint} <-
           Fingerprint.digest(@domain, [method, target, digest, message.body.bytes]) do
      {:ok,
       %Record{
         namespace: namespace,
         principal: principal,
         key: key,
         fingerprint: fingerprint,
         now: now,
         in_progress_until: now + lease,
         retain_until: now + retention
       }}
    else
      false -> error(:content_not_checked)
      {:error, :invalid_input} -> error(:body_unavailable)
      {:error, %Error{}} = failure -> failure
    end
  end

  defp request_components(
         message,
         %Verification{
           label: label,
           signature: %{crypto: :valid, covered: covered},
           authorization: :not_evaluated
         },
         opts
       )
       when is_binary(label) and is_list(covered) do
    with {:ok, {inputs, signatures}} <- Profile.dictionaries(message, 64),
         {^label, input} <- List.keyfind(inputs, label, 0),
         true <- Map.has_key?(signatures, label),
         {:ok, %{components: pairs}} <-
           SignatureBase.components(message, input, field_schemas: opts[:field_schemas] || %{}) do
      {:ok, Enum.filter(pairs, fn {id, _} -> id in covered end)}
    else
      _ -> error(:invalid_verification)
    end
  end

  defp request_components(_, _, _), do: error(:invalid_verification)

  defp component(pairs, id, reason) do
    case List.keyfind(pairs, id, 0) do
      {^id, value} -> {:ok, value}
      nil -> error(reason)
    end
  end

  defp read_key(message, field) do
    case occurrences(message, field) do
      [] ->
        error(:missing_idempotency_key)

      [value] ->
        if Claim.bounded?(value) and no_outer_ows?(value),
          do: {:ok, value},
          else: error(:invalid_idempotency_key)

      _ ->
        error(:ambiguous_idempotency_key)
    end
  end

  defp read_digest(message) do
    case occurrences(message, "content-digest") do
      [value] -> if no_outer_ows?(value), do: {:ok, value}, else: error(:content_not_checked)
      _ -> error(:content_not_checked)
    end
  end

  defp no_outer_ows?(<<>>), do: false

  defp no_outer_ows?(<<first, _::binary>> = value),
    do: first not in [32, 9] and :binary.last(value) not in [32, 9]

  @doc """
  Reserve a record, or return `{:stored, response}`, `:in_progress` or
  `:conflict`. The built-in stores return `{:reserved, reservation}` on
  admission and `:expired` when the requested lease can no longer begin.
  A custom adapter can admit with `:reserved` and accept the original record
  at completion. Pass `:timeout` in milliseconds (1 to 300,000).
  """
  @spec reserve(Store.t(), Record.t(), keyword()) ::
          :reserved
          | {:reserved, Reservation.t()}
          | {:stored, response()}
          | :in_progress
          | :conflict
          | :expired
          | {:error, Error.t()}
  def reserve(store, record, opts) do
    observed(:reserve, fn ->
      with true <- Record.valid?(record),
           result <- call(store, :reserve, [record], opts) do
        case result do
          {:reserved, <<_::128>> = token} ->
            {:reserved, %Reservation{record: record, token: token}}

          {:stored, bytes} ->
            case recorded_response(bytes) do
              {:ok, response} -> {:stored, response}
              {:error, _} = failure -> failure
            end

          state when state in [:reserved, :conflict, :in_progress, :expired] ->
            state

          {:error, _} = error ->
            error
        end
      else
        false -> error(:invalid_record)
      end
    end)
  end

  @doc """
  Store a completed application response with explicit `:timeout` and
  `:allow_headers`. Status must be final and the body at most 1 MiB.
  Hop-by-hop, credential, framing, digest and signature fields are removed
  even when listed. Only explicitly allowlisted end-to-end fields are kept.
  Use only for responses eligible to be repeated to the authenticated principal.
  """
  @spec store(Store.t(), Record.t() | Reservation.t(), response(), keyword()) ::
          :stored | :not_reserved | {:error, Error.t()}
  def store(store, reservation, response, opts) do
    observed(:store, fn ->
      with {:ok, allow, timeout} <- response_options(opts),
           true <- Reservation.valid?(reservation) or Record.valid?(reservation),
           {:ok, bytes} <- encode_response(response, allow) do
        case call(store, :store, [reservation, bytes], timeout: timeout) do
          state when state in [:stored, :not_reserved] -> state
          {:error, _} = error -> error
        end
      else
        false -> error(:invalid_record)
        :error -> error(:invalid_response)
        {:error, _} = failure -> failure
      end
    end)
  end

  @doc "Sweep expired records under the caller's trusted clock and bounded timeout."
  @spec sweep(Store.t(), non_neg_integer(), keyword()) ::
          {:ok, non_neg_integer()} | {:error, Error.t()}
  def sweep(store, now, opts) when is_integer(now) and now in 0..253_402_300_799 do
    case call(store, :sweep, [now], opts) do
      {:ok, count} when is_integer(count) and count >= 0 -> {:ok, count}
      {:error, _} = error -> error
    end
  end

  def sweep(_, _, _), do: error(:invalid_options)

  defp request(%Message{kind: :request} = message) do
    cond do
      Message.validate(message) != :ok -> error(:invalid_message)
      message.body.state != :retained -> error(:body_unavailable)
      byte_size(message.body.bytes) > @max_body -> error(:body_unavailable)
      true -> :ok
    end
  end

  defp request(_), do: error(:invalid_message)

  defp occurrences(message, name) do
    for field <- message.fields,
        field.section == :headers and String.downcase(field.name) == name,
        do: field.value
  end

  defp recovery_policy(
         %Policy{
           replay: %{identifier: :nonce},
           content: %{kind: :content, section: :headers, algorithms: algorithms},
           components: components
         } = policy,
         field
       ) do
    required = [~s["@method"], ~s["@target-uri"], ~s["content-digest"], ~s["#{field}"]]

    with true <- Policy.valid?(policy) and Enum.any?(algorithms, &(&1 in ["sha-256", "sha-512"])),
         {:ok, input} <- SignatureFields.inner(components),
         {:ok, ids} <- SignatureFields.identifiers(input.value),
         true <- Enum.all?(required, &(&1 in ids)) do
      if RequestSeal.Replay.caller_spend?(policy.replay),
        do: error(:invalid_options),
        else: :ok
    else
      _ -> error(:invalid_policy)
    end
  end

  defp recovery_policy(_, _), do: error(:invalid_policy)

  defp record_options(opts) do
    allowed = [:namespace, :principal, :now, :lease, :retention, :field, :field_schemas]

    with true <- valid_options?(opts, allowed),
         namespace when is_binary(namespace) <- opts[:namespace],
         principal when is_binary(principal) <- opts[:principal],
         now when is_integer(now) <-
           Keyword.get_lazy(opts, :now, fn -> System.system_time(:second) end),
         lease when is_integer(lease) <- Keyword.get(opts, :lease, 30),
         retention when is_integer(retention) <- opts[:retention],
         field = Keyword.get(opts, :field, "idempotency-key"),
         true <- SignatureFields.field_name?(field),
         true <- Policy.schemas?(Keyword.get(opts, :field_schemas, %{})),
         true <-
           Claim.bounded?(namespace) and Claim.bounded?(principal) and now >= 0 and
             lease in 1..300 and retention >= lease and now + retention <= 253_402_300_799 do
      {:ok, {namespace, principal, now, lease, retention, field}}
    else
      _ -> error(:invalid_options)
    end
  end

  defp response_options(opts) do
    with true <- valid_options?(opts, [:timeout, :allow_headers]),
         allow when is_list(allow) <- opts[:allow_headers],
         true <- length(allow) <= 64 and Enum.all?(allow, &header_name?/1),
         timeout when is_integer(timeout) and timeout in 1..300_000 <- opts[:timeout] do
      {:ok, allow, timeout}
    else
      _ -> error(:invalid_options)
    end
  rescue
    ArgumentError -> error(:invalid_options)
  end

  defp eligible(%{status: status, headers: headers, body: body} = response, allow)
       when map_size(response) == 3 and is_integer(status) and status in 200..599 and
              status not in [206, 304, 401, 407] and is_binary(body) and
              byte_size(body) <= @max_body and is_list(headers) do
    if length(headers) <= 64 and Enum.all?(headers, &header?/1) and
         (status not in [204, 205] or body == "") do
      connection =
        for {"connection", value} <- headers,
            name <- :binary.split(value, ",", [:global]),
            do: name |> RequestSeal.Discovery.HTTP1.trim_ows() |> String.downcase()

      {:ok,
       %{
         response
         | headers:
             Enum.filter(headers, fn {name, _} ->
               (allow == :all or name in allow) and name not in @excluded_headers and
                 name not in connection
             end)
       }}
    else
      error(:invalid_response)
    end
  rescue
    ArgumentError -> error(:invalid_response)
  end

  defp eligible(_, _), do: error(:invalid_response)

  @doc false
  def encode_response(response, allow) when allow == :all or is_list(allow) do
    case eligible(response, allow) do
      {:ok, %{status: status, headers: headers, body: body}} ->
        {:ok,
         IO.iodata_to_binary([
           decimal_field(status),
           decimal_field(length(headers)),
           Enum.map(headers, fn {name, value} ->
             [Fingerprint.prefixed(name), Fingerprint.prefixed(value)]
           end),
           Fingerprint.prefixed(body)
         ])}

      _ ->
        :error
    end
  end

  def encode_response(_, _), do: :error

  @doc false
  def decode_response(bytes) do
    case recorded_response(bytes) do
      {:ok, response} -> {:ok, response}
      {:error, _} -> :error
    end
  end

  defp recorded_response(bytes) do
    with {:ok, status_bytes, rest} <- Fingerprint.read_prefixed(bytes, 3),
         {status, ""} when status in 100..599 <- Integer.parse(status_bytes),
         {:ok, count_bytes, rest} <- Fingerprint.read_prefixed(rest, 2),
         {count, ""} when count in 0..64 <- Integer.parse(count_bytes),
         true <- count_bytes == Integer.to_string(count),
         {:ok, headers, rest} <- response_headers(rest, count, []),
         {:ok, body, ""} <- Fingerprint.read_prefixed(rest, @max_body) do
      response = %{status: status, headers: headers, body: body}

      case encode_response(response, :all) do
        {:ok, ^bytes} -> {:ok, response}
        _ -> error(:legacy_response)
      end
    else
      _ -> error(:invalid_response)
    end
  end

  defp response_headers(rest, 0, headers), do: {:ok, Enum.reverse(headers), rest}

  defp response_headers(bytes, count, headers) do
    with {:ok, name, rest} <- Fingerprint.read_prefixed(bytes, 256),
         true <- header_name?(name),
         {:ok, value, rest} <- Fingerprint.read_prefixed(rest, 4_096) do
      response_headers(rest, count - 1, [{name, value} | headers])
    end
  end

  defp decimal_field(number), do: number |> Integer.to_string() |> Fingerprint.prefixed()

  defp header?({name, value}) when is_binary(value) and byte_size(value) <= 4096,
    do: header_name?(name) and RequestSeal.Message.Validation.field_value?(value)

  defp header?(_), do: false

  defp header_name?(name), do: SignatureFields.field_name?(name)

  defp valid_options?(opts, keys) do
    Keyword.keyword?(opts) and length(opts) <= length(keys) and
      length(Keyword.keys(opts)) == length(Enum.uniq(Keyword.keys(opts))) and
      Enum.all?(Keyword.keys(opts), &(&1 in keys))
  end

  defp call(store, operation, args, timeout: timeout)
       when is_integer(timeout) and timeout in 1..300_000 do
    if Store.valid?(store) do
      context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}
      arguments = [store.ref | args] ++ [context]
      callback = fn -> invoke_adapter(store.adapter, operation, arguments) end

      case Operation.run(context, callback) do
        {:adapter_result, {:error, reason}} -> store_error(reason)
        {:adapter_result, result} -> result
        {:error, %RequestSeal.Replay.Error{reason: :store_timeout}} -> error(:store_timeout)
        _ -> error(:store_failed)
      end
    else
      error(:invalid_store)
    end
  end

  defp call(_, _, _, _), do: error(:invalid_options)

  defp invoke_adapter(adapter, operation, arguments) do
    {:adapter_result, normalize(operation, apply(adapter, operation, arguments))}
  rescue
    _ -> {:adapter_result, {:error, :failure}}
  catch
    _, _ -> {:adapter_result, {:error, :failure}}
  end

  defp normalize(:reserve, {:reserved, <<_::128>>} = result), do: result

  defp normalize(:reserve, {:stored, bytes} = result) when is_binary(bytes), do: result

  defp normalize(:reserve, result) when result in [:reserved, :in_progress, :conflict, :expired],
    do: result

  defp normalize(:store, result) when result in [:stored, :not_reserved], do: result

  defp normalize(:sweep, {:ok, count} = result) when is_integer(count) and count >= 0,
    do: result

  defp normalize(_, {:error, reason} = result)
       when reason in [:timeout, :unavailable, :indeterminate, :full],
       do: result

  defp normalize(_, _), do: {:error, :failure}

  defp observed(operation, fun) do
    start = System.monotonic_time()
    result = fun.()

    {outcome, reason} =
      case result do
        {:error, %{reason: reason}} -> {:error, reason}
        {outcome, _} -> {outcome, nil}
        outcome -> {outcome, nil}
      end

    RequestSeal.Telemetry.emit(
      [:request_seal, :idempotency, operation],
      System.monotonic_time() - start,
      %{outcome: outcome, reason: reason}
    )

    result
  end

  defp store_error(:timeout), do: error(:store_timeout)
  defp store_error(:unavailable), do: error(:store_unavailable)
  defp store_error(:indeterminate), do: error(:store_indeterminate)
  defp store_error(:full), do: error(:store_full)
  defp store_error(_), do: error(:store_failed)
  defp error(reason), do: {:error, %Error{reason: reason}}
end
