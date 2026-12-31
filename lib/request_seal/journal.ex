defmodule RequestSeal.Journal do
  @moduledoc """
  Record a request before sending it, retain attempts and explicitly reissue it.

  Build an entry with `entry/2` and record it in a caller-owned store. Before
  dispatch, append a signed attempt with `sent/4`. Classify the attempt with
  `outcome/5`. An answered attempt closes reissue and further sends.

  The journal sends nothing. The caller supplies signing and decides when an
  operation can be attempted again. Classify or abandon every attempt before
  an entry is swept or forgotten.
  """
  alias RequestSeal.{Digest, Fingerprint, Message, Policy, Profile, PublicKey, SignatureFields}
  alias RequestSeal.Custody.Context
  alias RequestSeal.Journal.{Entry, Error, Store}
  alias RequestSeal.Message.Validation
  alias RequestSeal.Replay.Operation

  @send_domain "request-seal send v1"
  @signatures ~w(signature-input signature)
  @credentials ~w(authorization cookie proxy-authorization)
  @required [~s["@method"], ~s["@target-uri"], ~s["content-digest"], ~s["idempotency-key"]]
  @outcomes [:answered, :refused, :unknown]

  @type key :: {binary(), binary()}
  @type entry_reference :: {binary(), binary(), <<_::256>>}
  @type outcome :: :answered | :refused | :unknown
  @type store_fault :: {:error, :unavailable | :indeterminate | :timeout | :full | :failure}
  @type signing :: %{
          required(:sign) => (Message.t() -> {:ok, Message.t()} | term()),
          required(:timeout) => 1..300_000,
          optional(:attach) => [{binary(), binary()}],
          optional(:credential_fields) => [binary()],
          optional(:signer_key) => %{
            algorithm: RequestSeal.Crypto.algorithm(),
            key: PublicKey.t()
          },
          optional(:rotation) => map(),
          optional(:field_schemas) => map()
        }

  @doc "Insert the entry, or compare its digest to the entry already at its key."
  @callback record(term(), Entry.t(), Context.t()) ::
              :recorded | :already_recorded | :conflict | store_fault()

  @doc "Load an entry and its attempts. Return `:corrupt` for undecodable contents."
  @callback load(term(), key(), Context.t()) ::
              {:ok, Entry.t() | :corrupt} | :not_found | store_fault()

  @doc """
  Append an attempt atomically. Return `:not_found` when the key or digest differs,
  `{:error, :already_answered}` after an answered attempt, and
  `{:error, :full}` at 64 attempts.
  """
  @callback sent(term(), entry_reference(), {<<_::256>>, non_neg_integer()}, Context.t()) ::
              {:ok, pos_integer()} | :not_found | store_fault() | {:error, :already_answered}

  @doc "Classify an attempt once, atomically with comparing the referenced entry digest."
  @callback outcome(term(), entry_reference(), pos_integer(), outcome(), Context.t()) ::
              :classified | :already_classified | :not_found | store_fault()

  @doc "Remove entries whose retention end is at or before the cutoff."
  @callback sweep(term(), non_neg_integer(), Context.t()) ::
              {:ok, non_neg_integer()} | store_fault()

  @doc "Remove one settled entry and its attempts by key."
  @callback forget(term(), key(), Context.t()) :: :ok | store_fault()
  @optional_callbacks forget: 3

  @doc """
  Capture a request's method, exact target URI, ordered fields and retained body.

  Supply `:namespace`, `:operation_key` and an exclusive `:retain_until` in
  Unix seconds. Optional `:now` defaults to the Unix clock. Exclude credentials
  from the request and list any additional credential names in `:credential_fields`.
  Signature fields are omitted. If Content-Digest, Content-Length or
  Idempotency-Key is present, it must agree with the body or operation key.
  Use `:signer` to pin a key ID, public-key thumbprint or both.
  """
  @spec entry(Message.t(), keyword()) :: {:ok, Entry.t()} | {:error, Error.t()}
  def entry(message, opts) do
    protect(fn ->
      allowed = [:namespace, :operation_key, :retain_until, :credential_fields, :now, :signer]
      options!(opts, allowed)
      namespace = opts[:namespace]
      operation_key = opts[:operation_key]
      now = Keyword.get_lazy(opts, :now, &system_clock/0)
      retain_until = opts[:retain_until]
      signer = opts[:signer]
      credentials = credential_names!(Keyword.get(opts, :credential_fields, []))

      ensure(Entry.bounded?(namespace) and Entry.bounded?(operation_key), :invalid_options)

      ensure(
        Entry.clock?(now) and Entry.clock?(retain_until) and retain_until > now,
        :invalid_options
      )

      ensure(Entry.signer?(signer), :invalid_options)
      ensure(request?(message), :invalid_message)

      fields = Enum.reject(pairs(message), &header_in?(&1, @signatures))
      ensure(not Enum.any?(fields, &header_in?(&1, credentials)), :credential_field)

      ensure(
        byte_size(message.method) <= 64 and length(fields) <= 256 and signing_space?(fields),
        :limit
      )

      ensure(content_length?(fields, message.body.bytes), :invalid_entry)
      ensure(content_digest?(message, fields, true), :digest_conflict)
      ensure(operation_key?(fields, operation_key, true), :operation_key_mismatch)

      target = target(message)
      method = message.method
      body = message.body.bytes
      ensure(rebuild(method, target, fields, body) != :error, :invalid_message)

      case Entry.compute(method, target, operation_key, fields, body, signer) do
        {:ok, digest} ->
          {:ok,
           %Entry{
             namespace: namespace,
             operation_key: operation_key,
             digest: digest,
             method: method,
             target: target,
             fields: fields,
             body: body,
             retain_until: retain_until,
             signer: signer
           }}

        _ ->
          fail(:limit)
      end
    end)
  end

  @doc "Record an entry under its scoped operation key. Pass a `:timeout` in milliseconds."
  @spec record(Store.t(), Entry.t(), keyword()) ::
          :recorded | :already_recorded | :conflict | {:error, Error.t()}
  def record(store, entry, opts) do
    protect(fn ->
      context = context!(opts)
      ensure(Entry.valid?(entry) and entry.attempts == [], :invalid_entry)
      validate_intent!(entry, :invalid_entry)

      store
      |> call(:record, [entry], context)
      |> expect([:recorded, :already_recorded, :conflict])
    end)
  end

  @doc "Load an entry and verify its retained intent. Pass a `:timeout` in milliseconds."
  @spec load(Store.t(), binary(), binary(), keyword()) ::
          {:ok, Entry.t()} | :not_found | {:error, Error.t()}
  def load(store, namespace, operation_key, opts) do
    protect(fn ->
      context = context!(opts)
      key!(namespace, operation_key)
      load_entry(store, {namespace, operation_key}, context)
    end)
  end

  @doc """
  Record a signed send attempt before dispatch, returning its attempt number.

  The stored method, target, body and values must match. A transport may
  reorder fields or change their name casing. The send digest covers the
  signed request's ordered fields except for credential fields. Pass
  `:timeout` and optionally `:now` or further `:credential_fields`.
  """
  @spec sent(Store.t(), Entry.t(), Message.t(), keyword()) ::
          {:ok, pos_integer()} | :not_found | {:error, Error.t()}
  def sent(store, entry, signed, opts) do
    protect(fn ->
      options!(opts, [:timeout, :now, :credential_fields])
      context = context!(Keyword.take(opts, [:timeout]))
      now = Keyword.get_lazy(opts, :now, &system_clock/0)
      credentials = credential_names!(Keyword.get(opts, :credential_fields, []))
      ensure(Entry.clock?(now), :invalid_options)
      ensure(Entry.valid?(entry), :invalid_entry)
      validate_intent!(entry, :invalid_entry)

      ensure(
        same_request?(signed, entry) and covers_fields?(signed, entry.fields),
        :invalid_message
      )

      fields = Enum.reject(pairs(signed), &header_in?(&1, credentials))

      with {:ok, {[_ | _], _}} <- Profile.dictionaries(signed, 64),
           {:ok, block} <- Entry.block(fields),
           {:ok, digest} <-
             Fingerprint.digest(@send_domain, [entry.method, entry.target, block, entry.body]) do
        case call(store, :sent, [Entry.reference(entry), {digest, now}], context) do
          {:ok, number} ->
            ensure(Entry.attempt_number?(number), :store_failed)
            {:ok, number}

          other ->
            expect(other, [:not_found])
        end
      else
        _ -> fail(:invalid_message)
      end
    end)
  end

  @doc """
  Classify an attempt as `:answered`, `:refused` or `:unknown`.
  An existing classification is retained. Pass a `:timeout` in milliseconds.
  """
  @spec outcome(Store.t(), Entry.t(), pos_integer(), outcome(), keyword()) ::
          :classified | :already_classified | :not_found | {:error, Error.t()}
  def outcome(store, entry, number, value, opts) do
    protect(fn ->
      context = context!(opts)
      ensure(Entry.valid?(entry), :invalid_entry)
      ensure(Entry.attempt_number?(number) and value in @outcomes, :invalid_outcome)

      store
      |> call(:outcome, [Entry.reference(entry), number, value], context)
      |> expect([:classified, :already_classified, :not_found])
    end)
  end

  @doc """
  Load a request and invoke the caller's signer for one new attempt.

  Supply `:sign`, a function taking the rebuilt message, and `:timeout` in
  milliseconds for the load. The signer draws a fresh nonce and supplies
  creation and expiration parameters. The result preserves the stored
  request and any `:attach` credentials. Its single signature covers the
  method, target URI, Content-Digest, Idempotency-Key and any fields the
  callback adds. Reissue refuses entries with an answered attempt.

  A material pin requires `:signer_key` with the signing algorithm and
  public key. To select a different pin for this attempt, pass `:rotation`
  with the same pin fields and different values. Use `:field_schemas` if the
  signing policy uses custom Structured Fields schemas.
  """
  @spec reissue(Store.t(), binary(), binary(), signing()) ::
          {:ok, Message.t()} | :not_found | {:error, Error.t()}
  def reissue(store, namespace, operation_key, signing) do
    protect(fn ->
      {sign, context, attach} = signing!(signing)
      key!(namespace, operation_key)

      with {:ok, entry} <- load_entry(store, {namespace, operation_key}, context) do
        ensure(not List.keymember?(entry.attempts, :answered, 3), :already_answered)
        pin = selected_pin!(entry.signer, signing)
        intended = entry.fields ++ attach
        ensure(signing_space?(intended), :limit)

        with {:ok, request} <- rebuild(entry.method, entry.target, intended, entry.body),
             {:ok, signed} <- sign_request(sign, request),
             {:ok, %{label: label, params: params}} <- valid_reissue(signed, entry, intended) do
          check_pin!(pin, signing, signed, label, params)
          {:ok, signed}
        else
          _ -> fail(:signing_failed)
        end
      end
    end)
  end

  @doc "Delete entries whose retention ends at or before a trusted Unix cutoff."
  @spec sweep(Store.t(), non_neg_integer(), keyword()) ::
          {:ok, non_neg_integer()} | {:error, Error.t()}
  def sweep(store, now, opts) do
    protect(fn ->
      context = context!(opts)
      ensure(Entry.clock?(now), :invalid_options)

      case call(store, :sweep, [now], context) do
        {:ok, count} when is_integer(count) and count >= 0 -> {:ok, count}
        result -> expect(result, [])
      end
    end)
  end

  @doc "Forget a settled entry and its attempts, freeing its storage."
  @spec forget(Store.t(), binary(), binary(), keyword()) :: :ok | {:error, Error.t()}
  def forget(store, namespace, operation_key, opts) do
    protect(fn ->
      context = context!(opts)
      key!(namespace, operation_key)

      ensure(
        Store.valid?(store) and function_exported?(store.adapter, :forget, 3),
        :invalid_store
      )

      store
      |> call(:forget, [{namespace, operation_key}], context)
      |> expect([:ok])
    end)
  end

  defp load_entry(store, key, context) do
    case call(store, :load, [key], context) do
      {:ok, entry} ->
        ensure(Entry.valid?(entry) and Entry.key(entry) == key, :journal_corrupt)
        validate_intent!(entry, :journal_corrupt)
        {:ok, entry}

      other ->
        expect(other, [:not_found])
    end
  end

  defp validate_intent!(entry, reason) do
    ensure(signing_space?(entry.fields), reason)
    ensure(not Enum.any?(entry.fields, &header_in?(&1, @signatures ++ @credentials)), reason)
    ensure(operation_key?(entry.fields, entry.operation_key, true), reason)
    ensure(content_length?(entry.fields, entry.body), reason)

    with {:ok, message} <- rebuild(entry.method, entry.target, entry.fields, entry.body),
         true <- content_digest?(message, entry.fields, true),
         {:ok, digest} <-
           Entry.compute(
             entry.method,
             entry.target,
             entry.operation_key,
             entry.fields,
             entry.body,
             entry.signer
           ),
         true <- Fingerprint.equal?(digest, entry.digest) do
      :ok
    else
      _ -> fail(reason)
    end
  end

  defp valid_reissue(signed, entry, intended) do
    with true <- same_request?(signed, entry),
         fields = pairs(signed),
         {^intended, appended_fields} <- Enum.split(fields, length(intended)),
         appended = Enum.reject(appended_fields, &header_in?(&1, @signatures)),
         {:ok, %{ids: ids, params: params} = facts} <- signature(signed),
         true <- fresh_parameters?(params),
         true <- Enum.all?(@required, &(&1 in ids)),
         true <- Enum.all?(appended, fn {name, _} -> ~s["#{String.downcase(name)}"] in ids end),
         true <- operation_key?(fields, entry.operation_key, false),
         true <- content_digest?(signed, fields, false),
         true <- content_length?(fields, entry.body) do
      {:ok, facts}
    else
      _ -> :error
    end
  end

  defp signature(message) do
    with {:ok, {[{label, input}], signatures}} when map_size(signatures) == 1 <-
           Profile.dictionaries(message, 16),
         true <- Map.has_key?(signatures, label),
         {:ok, ids} <- SignatureFields.identifiers(input.value) do
      {:ok, %{label: label, ids: ids, params: SignatureFields.parameters(input)}}
    else
      _ -> :error
    end
  end

  defp fresh_parameters?(%{"created" => created, "expires" => expires, "nonce" => nonce}) do
    is_integer(created) and is_integer(expires) and created < expires and is_binary(nonce) and
      byte_size(nonce) > 0 and SignatureFields.nonce_valid?(nonce)
  end

  defp fresh_parameters?(_), do: false

  defp sign_request(sign, message) do
    sign.(message)
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp signing!(%{sign: sign, timeout: timeout} = signing) do
    keys = [:sign, :timeout, :attach, :credential_fields, :signer_key, :rotation, :field_schemas]
    ensure(Map.keys(signing) -- keys == [] and is_function(sign, 1), :invalid_options)
    context = context!(timeout: timeout)
    ensure(Policy.schemas?(Map.get(signing, :field_schemas, %{})), :invalid_options)

    ensure(
      not Map.has_key?(signing, :rotation) or valid_rotation?(signing.rotation),
      :invalid_options
    )

    ensure(
      not Map.has_key?(signing, :signer_key) or signer_key?(signing.signer_key),
      :invalid_options
    )

    credentials = credential_names!(Map.get(signing, :credential_fields, []))
    attach = Map.get(signing, :attach, [])

    ensure(
      is_list(attach) and length(attach) <= 64 and
        Enum.all?(attach, fn
          {name, value} when is_binary(name) ->
            header_in?({name, value}, credentials) and Validation.field_value?(value)

          _ ->
            false
        end),
      :invalid_options
    )

    {sign, context, attach}
  end

  defp signing!(_), do: fail(:invalid_options)

  defp valid_rotation?(rotation), do: rotation != nil and Entry.signer?(rotation)

  defp signer_key?(%{algorithm: alg, key: key} = signer) when map_size(signer) == 2,
    do: SignatureFields.algorithm?(alg) and match?({:ok, _}, PublicKey.thumbprint(key))

  defp signer_key?(_), do: false

  defp selected_pin!(nil, signing) do
    ensure(not Map.has_key?(signing, :rotation), :invalid_options)
    nil
  end

  defp selected_pin!(pin, signing) do
    selected = Map.get(signing, :rotation, pin)

    if Map.has_key?(signing, :rotation) do
      ensure(
        selected != pin and Enum.sort(Map.keys(selected)) == Enum.sort(Map.keys(pin)),
        :invalid_options
      )
    end

    ensure(
      not Map.has_key?(selected, :thumbprint) or Map.has_key?(signing, :signer_key),
      :invalid_options
    )

    selected
  end

  defp check_pin!(nil, _, _, _, _), do: :ok

  defp check_pin!(pin, signing, signed, label, params) do
    ensure(not Map.has_key?(pin, :keyid) or params["keyid"] == pin.keyid, :signer_mismatch)

    if Map.has_key?(pin, :thumbprint) do
      key = signing.signer_key
      ensure(PublicKey.thumbprint(key.key) == {:ok, pin.thumbprint}, :signer_mismatch)

      with {:ok, policy} <-
             Policy.new(%{
               algorithms: [key.algorithm],
               components: "()",
               key_resolver: fn _ -> {:ok, key} end,
               freshness: :not_evaluated,
               content: :not_required,
               replay: :not_required,
               field_schemas: Map.get(signing, :field_schemas, %{})
             }),
           {:ok, _} <- RequestSeal.verify(signed, policy, label: label) do
        :ok
      else
        _ -> fail(:signer_mismatch)
      end
    end
  end

  defp request?(%Message{kind: :request, target_form: :origin} = message) do
    Message.validate(message) == :ok and message.trailers in [[], :unavailable] and
      match?(%{state: :retained}, message.body) and byte_size(message.body.bytes) <= 1_048_576 and
      is_binary(message.scheme) and is_binary(message.authority)
  end

  defp request?(_), do: false

  defp rebuild(method, target, fields, body) do
    with {:ok, message} <- Message.request(method, target, fields, body),
         true <- message.method == method and target(message) == target do
      {:ok, message}
    else
      _ -> :error
    end
  end

  defp same_request?(message, entry) do
    request?(message) and message.method == entry.method and target(message) == entry.target and
      message.body.bytes == entry.body
  end

  defp target(message), do: message.scheme <> "://" <> message.authority <> message.raw_target

  defp pairs(message), do: Enum.map(message.fields, &{&1.name, &1.value})

  defp covers_fields?(message, fields) do
    expected = Enum.map(fields, &lowercase_header/1)
    actual = Enum.map(pairs(message), &lowercase_header/1)
    expected -- actual == []
  end

  defp lowercase_header({name, value}), do: {String.downcase(name), value}
  defp header_in?({name, _}, names), do: String.downcase(name) in names

  defp occurrences(fields, name) do
    for {field, value} <- fields, String.downcase(field) == name, do: value
  end

  defp content_length?(fields, body),
    do: occurrences(fields, "content-length") in [[], [Integer.to_string(byte_size(body))]]

  defp operation_key?(fields, key, optional?) do
    case occurrences(fields, "idempotency-key") do
      [] -> optional?
      [^key] -> true
      _ -> false
    end
  end

  defp content_digest?(message, fields, optional?) do
    case occurrences(fields, "content-digest") do
      [] -> optional?
      [_] -> match?({:ok, _}, Digest.check(message, :content, section: :headers))
      _ -> false
    end
  end

  defp signing_space?(fields) do
    signature =
      SignatureFields.max_label_bytes() + 3 +
        4 * div(RequestSeal.Signing.max_signature_bytes() + 2, 3)

    overhead =
      byte_size("signature-input") + byte_size("signature") +
        Validation.max_field_value_bytes() + signature

    length(fields) <= 1022 and
      Enum.reduce(fields, overhead, fn {name, value}, sum ->
        sum + byte_size(name) + byte_size(value)
      end) <= 1_048_576
  end

  defp credential_names!(names) do
    ensure(is_list(names) and length(names) <= 64, :invalid_options)
    ensure(Enum.all?(names, &SignatureFields.field_name?/1), :invalid_options)
    ensure(Enum.all?(names, &(&1 not in @signatures)), :invalid_options)
    Enum.uniq(@credentials ++ names)
  end

  defp key!(namespace, operation_key),
    do: ensure(Entry.bounded?(namespace) and Entry.bounded?(operation_key), :invalid_options)

  defp options!(opts, allowed) do
    ensure(Keyword.keyword?(opts), :invalid_options)
    keys = Keyword.keys(opts)
    ensure(keys == Enum.uniq(keys) and keys -- allowed == [], :invalid_options)
  end

  defp context!([timeout: timeout]) when is_integer(timeout) and timeout in 1..300_000,
    do: %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

  defp context!(_), do: fail(:invalid_options)

  defp call(store, operation, args, context) do
    ensure(Store.valid?(store), :invalid_store)

    case Operation.run(context, fn ->
           {:journal_result, apply(store.adapter, operation, [store.ref | args] ++ [context])}
         end) do
      {:journal_result, result} -> result
      {:error, %RequestSeal.Replay.Error{reason: :store_timeout}} -> fail(:store_timeout)
      _ -> fail(:store_failed)
    end
  end

  defp expect({:error, :unavailable}, _), do: fail(:store_unavailable)
  defp expect({:error, :indeterminate}, _), do: fail(:store_indeterminate)
  defp expect({:error, :timeout}, _), do: fail(:store_timeout)
  defp expect({:error, :full}, _), do: fail(:store_full)
  defp expect({:error, :already_answered}, _), do: fail(:already_answered)
  defp expect(result, states), do: if(result in states, do: result, else: fail(:store_failed))

  defp system_clock, do: System.system_time(:second)
  defp ensure(true, _reason), do: :ok
  defp ensure(_, reason), do: fail(reason)
  defp fail(reason), do: throw({:journal_error, reason})

  defp protect(fun) do
    fun.()
  rescue
    _ -> {:error, %Error{reason: :invalid_options}}
  catch
    {:journal_error, reason} -> {:error, %Error{reason: reason}}
  end
end
