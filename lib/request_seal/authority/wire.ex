# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Authority.Wire do
  @moduledoc false

  alias RequestSeal.{
    DenySet,
    Digest,
    Error,
    FieldOccurrence,
    KeyHandle,
    Message,
    Profile,
    PublicKey,
    Replay,
    SignatureFields,
    StructuredFields
  }

  alias RequestSeal.Replay.Commitment
  alias RequestSeal.StructuredFields.Value

  @algorithm "ed25519"
  @max_window 300
  @max_clock 253_402_300_799
  @max_wire_time 9_999_999_999
  @uuid "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

  def uuid_pattern, do: @uuid

  def exact_keys?(policy, template),
    do: Enum.sort(Map.keys(policy)) == Enum.sort(Map.keys(template))

  def replay_policy?(replay, read_components) do
    freshness = %{max_age: @max_window, require_expires: true}

    Replay.policy?(replay, freshness) or
      Commitment.policy?(replay, read_components, freshness)
  end

  def signing_options?(spec),
    do: KeyHandle.purpose?(Map.get(spec, :issued_for)) and DenySet.valid?(Map.get(spec, :deny))

  def at_origin?(message, origin) do
    message.scheme == "https" and message.target_form == :origin and
      is_binary(message.raw_target) and String.starts_with?(message.raw_target, "/") and
      "https://" <> message.authority == origin
  end

  def token?(value),
    do: is_binary(value) and Regex.match?(~r/\A[A-Za-z0-9._~-]{1,128}\z/, value)

  def fresh_nonce, do: Base.url_encode64(:crypto.strong_rand_bytes(18), padding: false)

  def options!(opts, allowed) do
    ensure(
      is_list(opts) and Keyword.keyword?(opts) and
        Keyword.keys(opts) == Enum.uniq(Keyword.keys(opts)) and
        Enum.all?(Keyword.keys(opts), &(&1 in allowed)),
      :invalid_options,
      :input
    )

    clock = Keyword.get(opts, :clock, fn -> System.system_time(:second) end)
    lifetime = Keyword.get(opts, :lifetime, 60)
    timeout = Keyword.get(opts, :signing_timeout, 5_000)

    ensure(
      is_function(clock, 0) and is_integer(lifetime) and lifetime in 1..@max_window and
        is_integer(timeout) and timeout in 1..300_000,
      :invalid_options,
      :input
    )

    {clock, lifetime, timeout}
  end

  def signing_times!(clock, lifetime) do
    case callback(clock) do
      {:ok, now} when is_integer(now) and now >= 0 and now + lifetime <= @max_wire_time ->
        {now, now + lifetime}

      _ ->
        fail(:invalid_clock, :freshness)
    end
  end

  def window!(created, expires) do
    created = String.to_integer(created)
    expires = String.to_integer(expires)
    ensure(expires > created and expires - created <= @max_window, :window_exceeded, :profile)
    {created, expires}
  end

  def freshness?(%{clock: clock, skew: skew} = freshness),
    do:
      map_size(freshness) == 2 and is_function(clock, 0) and
        is_integer(skew) and skew in 0..86_400

  def freshness?(_), do: false

  def freshness!(%{clock: clock, skew: skew}, created, expires) do
    {_lower, upper} =
      case callback(clock) do
        {:ok, now} when is_integer(now) and now in 0..@max_clock ->
          {now, now}

        {:ok, {lower, upper}}
        when is_integer(lower) and is_integer(upper) and lower in 0..@max_clock and
               upper in 0..@max_clock and lower <= upper ->
          {lower, upper}

        _ ->
          fail(:invalid_clock, :freshness)
      end

    # True time lies somewhere in the interval. `created` is in the future only beyond
    # its latest instant, and expiry and age must hold even there: every check binds at upper.
    ensure(created <= upper + skew, :created_in_future, :freshness)
    ensure(upper < expires + skew, :expired, :freshness)
    ensure(upper - skew <= created + @max_window, :too_old, :freshness)

    %{clock: fn -> upper end, max_age: @max_window, skew: skew, require_expires: true}
  end

  def keyid!(keyid),
    do:
      ensure(
        is_binary(keyid) and Regex.match?(~r/\A[A-Za-z0-9._:@\/-]{1,128}\z/, keyid),
        :invalid_keyid,
        :profile
      )

  def signature_input!(input, label, components, params) do
    prefix = label <> "=" <> components <> ";"
    ensure(String.starts_with?(input, prefix), :invalid_signature_params, :profile)
    suffix = binary_part(input, byte_size(prefix), byte_size(input) - byte_size(prefix))
    captures = Regex.run(params, suffix, capture: :all_but_first)
    ensure(is_list(captures), :invalid_signature_params, :profile)
    captures
  end

  def signature!(message, label) do
    raw_input = one!(message, :signature_input)
    signature = one!(message, :signature)
    {input, signature} = signature!(message, label, signature)
    {raw_input, input, signature}
  end

  def signature!(message, label, signature) do
    {entries, signatures} = unwrap(Profile.dictionaries(message, 1))
    ensure(match?([{^label, _}], entries), :unexpected_label, :profile)
    [{_, input}] = entries
    ensure(Profile.valid_signature_input?(input), :invalid_signature_params, :profile)

    ensure(
      canonical_signature?(signatures[label], signature, label),
      :invalid_header,
      :profile,
      :signature
    )

    {input, signatures[label]}
  end

  def canonical_signature?(
        %RequestSeal.StructuredFields.Value{type: :item, value: {:bytes, bytes}, parameters: []},
        wire,
        label
      )
      when byte_size(bytes) == 64,
      do: wire == label <> "=:" <> Base.encode64(bytes) <> ":"

  def canonical_signature?(_, _, _), do: false

  def digest!(message) do
    value = one!(message, :content_digest)

    with [_, encoded] <- Regex.run(~r/\Asha-256=:([A-Za-z0-9+\/]{43}=):\z/, value),
         {:ok, bytes} <- Base.decode64(encoded),
         true <- Base.encode64(bytes) == encoded do
      value
    else
      _ -> fail(:invalid_header, :profile, :content_digest)
    end
  end

  def with_digest!(message) do
    append!(message, :content_digest, body_digest!(message))
  end

  def with_existing_digest!(message) do
    if occurrences(message, :content_digest) == [] do
      with_digest!(message)
    else
      ensure(digest!(message) == body_digest!(message), :digest_mismatch, :content)
      message
    end
  end

  def body_digest!(message) do
    digest = unwrap(Digest.compute(message.body, ["sha-256"]))
    unwrap(Digest.serialize(digest))
  end

  def unsigned!(message, label) do
    fields = Enum.filter([:signature_input, :signature], &(occurrences(message, &1) != []))

    if fields != [] do
      members = Enum.flat_map(fields, &signature_members!(message, &1))
      ensure(not List.keymember?(members, label, 0), :label_in_use, :fields)
      fail(:unexpected_label, :profile)
    end
  end

  defp signature_members!(message, field) do
    schema =
      case field do
        :signature_input -> SignatureFields.schema(:dictionary)
        :signature -> SignatureFields.schema(:dictionary, [:bytes], false)
      end

    case StructuredFields.parse_field(message, field_name(field), schema, :headers) do
      {:ok, %Value{value: members}} -> members
      _ -> fail(:invalid_header, :profile, field)
    end
  end

  def version!(version) do
    valid? =
      with true <- is_binary(version) and byte_size(version) <= 65_536,
           [_, date] <- Regex.run(~r/\A(\d{4}-\d{2}-\d{2})(?:\.[1-9]\d*)?\z/, version),
           {:ok, _date} <- Date.from_iso8601(date) do
        true
      else
        _ -> false
      end

    ensure(valid?, :invalid_header, :profile, :bounded_authority_version)
  end

  def one!(message, field, max \\ 4096) do
    case occurrences(message, field) do
      [value] when byte_size(value) >= 1 and byte_size(value) <= max -> value
      _ -> fail(:invalid_header, :profile, field)
    end
  end

  def optional!(message, field, max) do
    case occurrences(message, field) do
      [] -> nil
      [value] when byte_size(value) >= 1 and byte_size(value) <= max -> value
      _ -> fail(:invalid_header, :profile, field)
    end
  end

  def occurrences(message, field) do
    name = field_name(field)

    for %FieldOccurrence{section: :headers} = f <- message.fields,
        String.downcase(f.name) == name,
        do: f.value
  end

  def absent!(message, fields) do
    Enum.each(fields, fn field ->
      ensure(occurrences(message, field) == [], :invalid_header, :profile, field)
    end)
  end

  def no_trailers!(%Message{trailers: trailers}, fields) when is_list(trailers) do
    Enum.each(fields, fn field ->
      name = field_name(field)

      ensure(
        not Enum.any?(trailers, &(String.downcase(&1.name) == name)),
        :invalid_header,
        :profile,
        field
      )
    end)
  end

  def no_trailers!(_message, _fields), do: :ok

  def append!(message, field, value) do
    occurrence =
      unwrap(FieldOccurrence.new(%{name: field_name(field), value: value, section: :headers}))

    appended = %{message | fields: message.fields ++ [occurrence]}
    ensure(Message.validate(appended) == :ok, :invalid_message, :input)
    appended
  end

  defp field_name(field), do: field |> Atom.to_string() |> String.replace("_", "-")

  def resolve!(%{key_resolver: resolver, test_keys: test_keys}, keyid, screening \\ {nil, nil}) do
    {required, deny} = screening

    case callback(fn -> resolver.(%{keyid: keyid}) end) do
      {:ok, :error} ->
        fail(:unknown_key, :key)

      {:ok,
       {:ok, %{key: %PublicKey{material: {:ed25519, _}} = key, principal: principal} = result}}
      when map_size(result) in 2..4 and is_binary(principal) and byte_size(principal) in 1..256 ->
        ensure(
          Enum.all?(Map.keys(result), &(&1 in [:key, :principal, :issued_for, :credential_id])) and
            (not Map.has_key?(result, :issued_for) or
               (result.issued_for != nil and KeyHandle.purpose?(result.issued_for))) and
            (not Map.has_key?(result, :credential_id) or
               (is_binary(result.credential_id) and byte_size(result.credential_id) in 1..256)),
          :key_resolver_failed,
          :key
        )

        ensure(Map.get(result, :issued_for) == required, :key_issued_for_mismatch, :key)

        case DenySet.check(deny, key) do
          :ok -> :ok
          {:error, reason} -> fail(reason, :key)
        end

        ensure(test_keys == :allow or not published_test_key?(key), :test_key_rejected, :profile)

        credential =
          if Map.has_key?(result, :credential_id),
            do: %{credential_id: result.credential_id, issued_for: Map.get(result, :issued_for)},
            else: %{}

        {{key, required}, principal, credential}

      _ ->
        fail(:key_resolver_failed, :key)
    end
  end

  defp published_test_key?(key) do
    case PublicKey.thumbprint(key) do
      {:ok, thumbprint} -> thumbprint in RequestSeal.WebBotAuth.published_test_key_thumbprints()
      _ -> true
    end
  end

  def verify!(
        message,
        {label, input, signature},
        components,
        freshness,
        {key, purpose},
        stamp,
        schemas
      ) do
    unwrap(Profile.preflight(input, components, :reject, freshness))
    ensure(Profile.stamp?(stamp), :invalid_profile, :input)

    resolved = %{algorithm: @algorithm, key: key}
    resolved = if purpose == nil, do: resolved, else: Map.put(resolved, :issued_for, purpose)

    generic =
      unwrap(
        RequestSeal.Policy.new(%{
          algorithms: [@algorithm],
          components: components,
          key_resolver: fn _ -> {:ok, resolved} end,
          require_issued_for: purpose,
          freshness: freshness,
          content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
          replay: :not_required,
          extra_components: :reject,
          max_signatures: 1,
          field_schemas: schemas
        })
      )

    unwrap(Profile.verify_label(message, generic, label, input, signature, stamp))
  end

  def sign(message, label, params, signer, timeout, schemas, spec) do
    explicit =
      Map.merge(Map.take(spec, [:issued_for, :deny]), %{
        label: label,
        signature_input: params,
        algorithm: @algorithm
      })

    signed =
      unwrap(
        RequestSeal.sign(
          message,
          explicit,
          signer,
          signing_timeout: timeout,
          field_schemas: schemas
        )
      )

    {_, signatures} = unwrap(Profile.dictionaries(signed, 1))

    ensure(
      canonical_signature?(signatures[label], one!(signed, :signature), label),
      :signer_failed,
      :crypto
    )

    {:ok, signed}
  end

  def replay!(%{replay: :not_required}, _, _, _, _, _, _), do: :not_required

  def replay!(policy, message, input, key, verification, facts, credential) do
    replay = policy.replay

    claim_facts =
      case replay do
        %{scope: scope} ->
          %{
            profile: facts.profile,
            scope: replay_scope!(scope, key, facts.principal, credential),
            identity: replay_identity!(replay.identifier, facts.identifier, message, input)
          }

        %{commitment: _} ->
          Map.merge(facts, credential)
      end

    freshness = [verification.freshness]
    retain_until = unwrap(Replay.retention(replay, freshness, @max_window))
    clocks = [policy.freshness.clock]
    unwrap(Replay.finish(replay, claim_facts, retain_until, {clocks, freshness}))
  end

  defp replay_scope!(:principal, _, principal, _), do: {:principal, principal}
  defp replay_scope!(:key, key, _, _), do: {:key, unwrap(Commitment.key_identity(key))}

  defp replay_scope!(:credential, _, _, %{credential_id: id, issued_for: purpose}),
    do: {:credential, purpose, id}

  defp replay_scope!(:credential, _, _, _), do: fail(:ambiguous_replay_scope, :replay)

  defp replay_identity!(:nonce, nonce, _, _), do: {:nonce, nonce}

  defp replay_identity!({:operation, mandatory}, _, message, input) do
    lines = Replay.operation_lines(message, input, mandatory, %{})
    ensure(is_list(lines), :missing_replay_identifier, :replay)
    {:operation, lines}
  end

  defp callback(fun) do
    {:ok, fun.()}
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  def unwrap({:ok, value}), do: value
  def unwrap({:error, %Error{} = error}), do: throw({:authority_error, error})
  def unwrap({:error, %{reason: reason}}), do: fail(reason, :input)
  def unwrap({:error, :ambiguous_replay_scope}), do: fail(:ambiguous_replay_scope, :replay)

  def ensure(value, reason, layer, detail \\ nil)
  def ensure(true, _, _, _), do: :ok
  def ensure(_, reason, layer, detail), do: fail(reason, layer, detail)

  @spec fail(atom(), atom()) :: no_return()
  @spec fail(atom(), atom(), atom() | nil) :: no_return()
  def fail(reason, layer, detail \\ nil),
    do: throw({:authority_error, Error.new(reason, layer, detail)})

  def protect(fun) do
    fun.()
  rescue
    exception -> {:error, Error.new(:internal, :internal, exception.__struct__)}
  catch
    {:authority_error, error} -> {:error, error}
    :exit, _ -> {:error, Error.new(:internal, :internal, :exit)}
    _, _ -> {:error, Error.new(:internal, :internal, :throw)}
  end
end
