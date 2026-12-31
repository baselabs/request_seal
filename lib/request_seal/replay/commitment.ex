defmodule RequestSeal.Replay.Commitment do
  @moduledoc false
  alias RequestSeal.{Custody, Fingerprint, KeyHandle, KeyIdentity, PublicKey, SignatureFields}
  alias RequestSeal.Replay
  alias RequestSeal.Replay.{Claim, Store}

  @domain "request-seal replay v1"
  @framed_domain "request-seal replay framed v1"
  @framed_ceiling 1_536

  @type scope ::
          {:key, KeyIdentity.t() | nil}
          | {:principal, term()}
          | {:credential, atom() | nil, binary()}
          | {:principals, [term()]}
          | :namespace
  @type identity :: {:nonce, term()} | {:operation, [{binary(), binary()}] | nil}

  @doc false
  def digest(domain, parts), do: :crypto.hash(:sha256, [domain, frame(parts)])

  @doc false
  def frame(parts), do: Enum.map(parts, &[<<byte_size(&1)::unsigned-big-32>>, &1])

  @doc false
  def policy?(replay, components, freshness) do
    settings?(replay) and replay.scope in [:credential, :principal, :key] and
      (replay.identifier == :nonce or operation?(replay.identifier, components)) and
      is_map(freshness) and (freshness.require_expires or freshness.max_age != nil)
  end

  @doc false
  def settings?(
        %{identifier: _, scope: _, namespace: namespace, store: store, timeout: timeout} = replay
      ) do
    Replay.policy_encoding?(replay) and
      Claim.bounded?(namespace) and Store.valid?(store) and
      is_integer(timeout) and timeout in 1..300_000
  end

  def settings?(_), do: false

  @doc false
  def operation?({:operation, ids}, components) when is_list(ids) do
    with true <- length(ids) in 1..64 and length(ids) == length(Enum.uniq(ids)),
         {:ok, _} <- operation_components(ids),
         {:ok, input} <- SignatureFields.inner(components),
         {:ok, covered} <- SignatureFields.identifiers(input.value) do
      Enum.all?(ids, &(&1 in covered))
    else
      _ -> false
    end
  rescue
    ArgumentError -> false
  end

  def operation?(_, _), do: false

  @doc false
  def select({:operation, ids}, _params, components),
    do: {:operation, Enum.map(ids, &List.keyfind(components, &1, 0))}

  def select(:nonce, params, _components), do: {:nonce, params["nonce"]}

  @doc false
  def key_identity(%PublicKey{material: material}),
    do: {:ok, %KeyIdentity{kind: :public, value: KeyIdentity.normalize(material)}}

  def key_identity(%KeyHandle{} = key), do: Custody.identity(key)

  def key_identity(_), do: {:error, :ambiguous_replay_scope}

  defp stable_component?(id) do
    not Enum.any?([~s["signature"], ~s["signature-input"]], fn name ->
      id == name or String.starts_with?(id, name <> ";")
    end)
  end

  @spec key(map(), scope(), identity()) ::
          {:ok, <<_::256>>} | {:error, :ambiguous_replay_scope | :missing_replay_identifier}
  def key(profile, scope, identity), do: key(profile, scope, identity, :digest, "")

  @spec key(map(), scope(), identity(), :digest | :framed, binary()) ::
          {:ok, binary()}
          | {:error, :ambiguous_replay_scope | :missing_replay_identifier | :limit}
  def key(profile, scope, identity, :digest, _namespace) do
    with {:ok, scope_bytes} <- scope_bytes(scope),
         {:ok, identity_bytes} <- identity_bytes(identity),
         {:ok, digest} <-
           Fingerprint.digest(@domain, [profile_bytes(profile), scope_bytes, identity_bytes]) do
      {:ok, digest}
    else
      {:error, :invalid_input} -> {:error, :ambiguous_replay_scope}
      error -> error
    end
  end

  def key(profile, scope, identity, :framed, namespace) do
    with {:ok, scope} <- framed_scope(scope),
         {:ok, identity} <- framed_identity(identity) do
      fields = [namespace, framed_profile(profile), scope, identity]
      count = Enum.reduce(fields, byte_size(@framed_domain), &(byte_size(&1) + 4 + &2))

      if count <= @framed_ceiling do
        {:ok, @framed_domain <> Enum.map_join(fields, "", &Fingerprint.prefixed/1)}
      else
        {:error, :limit}
      end
    end
  end

  def framed_key?(<<@framed_domain, rest::binary>> = bytes, namespace)
      when byte_size(bytes) <= @framed_ceiling do
    with {:ok, ^namespace, rest} <- Fingerprint.read_prefixed(rest, 256),
         {:ok, profile, rest} <- Fingerprint.read_prefixed(rest, @framed_ceiling),
         true <- valid_profile_frame?(profile),
         {:ok, scope, rest} <- Fingerprint.read_prefixed(rest, @framed_ceiling),
         true <- valid_scope_frame?(scope),
         {:ok, identity, ""} <- Fingerprint.read_prefixed(rest, @framed_ceiling),
         true <- valid_identity_frame?(identity) do
      true
    else
      _ -> false
    end
  end

  def framed_key?(_, _), do: false

  defp valid_profile_frame?("rfc9421"), do: true

  defp valid_profile_frame?(<<"web_bot_auth", bytes::binary>>) do
    match?({:ok, rev, ""} when rev != "", Fingerprint.read_prefixed(bytes, 256))
  end

  defp valid_profile_frame?(<<"extension", bytes::binary>>) do
    case frames(bytes, 4) do
      [package, kind, profile_kind, protocol_revision] ->
        atom_bytes?(package) and atom_bytes?(kind) and
          package not in ~w(request_seal request-seal rfc9421 web_bot_auth web-bot-auth) and
          valid_profile_member?(profile_kind) and valid_profile_member?(protocol_revision)

      _ ->
        false
    end
  end

  defp valid_profile_frame?(_), do: false

  defp valid_profile_member?(<<0>>), do: true
  defp valid_profile_member?(<<1, value::binary>>), do: value != "nil" and atom_bytes?(value)
  defp valid_profile_member?(<<2, value::binary>>), do: byte_size(value) <= 256

  defp valid_profile_member?(<<3, value::binary>>) when byte_size(value) <= 16 do
    case Integer.parse(value) do
      {integer, ""} when abs(integer) <= 999_999_999_999_999 ->
        Integer.to_string(integer) == value

      _ ->
        false
    end
  end

  defp valid_profile_member?(_), do: false

  defp valid_scope_frame?("namespace"), do: true

  defp valid_scope_frame?(<<"principals", bytes::binary>>) do
    case frames(bytes, 16) do
      [_ | _] = principals ->
        Enum.all?(principals, &scope_value?/1) and Enum.sort(principals) == principals

      _ ->
        false
    end
  end

  defp valid_scope_frame?(<<"principal", bytes::binary>>) do
    match?([value] when byte_size(value) in 1..256, frames(bytes, 1))
  end

  defp valid_scope_frame?(<<"credential", bytes::binary>>) do
    case frames(bytes, 2) do
      [<<0>>, value] ->
        scope_value?(value)

      [<<1, purpose::binary>>, value] ->
        purpose not in ["nil", "true", "false"] and atom_bytes?(purpose) and scope_value?(value)

      _ ->
        false
    end
  end

  defp valid_scope_frame?(<<"key", bytes::binary>>) do
    case frames(bytes, 3) do
      ["public", der] ->
        with {:ok, key} <- PublicKey.import(der, :der),
             {:ok, ^der} <- PublicKey.export(key, :der) do
          match?({type, _, _} when type in [:rsa, :ec], key.material) or
            match?({:ed25519, _}, key.material)
        else
          _ -> false
        end

      ["symmetric", value] ->
        scope_value?(value)

      ["symmetric", <<_::256>>, <<_::256>>] ->
        true

      _ ->
        false
    end
  end

  defp valid_scope_frame?(_), do: false
  defp scope_value?(value), do: byte_size(value) in 1..256
  defp atom_bytes?(value), do: String.valid?(value) and length(String.codepoints(value)) <= 255

  defp valid_identity_frame?(<<"nonce", bytes::binary>>) do
    match?({:ok, nonce, ""} when nonce != "", Fingerprint.read_prefixed(bytes, 1024))
  end

  defp valid_identity_frame?(<<"operation", bytes::binary>>) do
    case frames(bytes, 128) do
      [_ | _] = parts when rem(length(parts), 2) == 0 ->
        ids = for [id, _value] <- Enum.chunk_every(parts, 2), do: id
        match?({:ok, _}, operation_components(ids))

      _ ->
        false
    end
  end

  defp valid_identity_frame?(_), do: false

  defp frames(bytes, max_fields), do: frames(bytes, max_fields, [])
  defp frames("", _, fields), do: Enum.reverse(fields)
  defp frames(_, 0, _), do: :error

  defp frames(bytes, max_fields, fields) do
    case Fingerprint.read_prefixed(bytes, @framed_ceiling) do
      {:ok, value, rest} -> frames(rest, max_fields - 1, [value | fields])
      :error -> :error
    end
  end

  defp framed_profile(%{name: :rfc9421}), do: "rfc9421"

  defp framed_profile(%{name: :web_bot_auth, revision: revision}),
    do: "web_bot_auth" <> Fingerprint.prefixed(revision)

  defp framed_profile(%{name: {package, kind}} = stamp) do
    parts = [
      Atom.to_string(package),
      Atom.to_string(kind),
      profile_member(stamp[:kind]),
      profile_member(stamp[:revision])
    ]

    "extension" <> Enum.map_join(parts, "", &Fingerprint.prefixed/1)
  end

  defp profile_member(nil), do: <<0>>
  defp profile_member(value) when is_atom(value), do: <<1>> <> Atom.to_string(value)
  defp profile_member(value) when is_binary(value), do: <<2>> <> value
  defp profile_member(value) when is_integer(value), do: <<3>> <> Integer.to_string(value)

  defp framed_scope({:key, %KeyIdentity{kind: :public, value: material, salt: nil}}) do
    with {:ok, key} <- PublicKey.import(KeyIdentity.normalize(material), :raw),
         {:ok, der} <- PublicKey.export(key, :der) do
      {:ok, "key" <> Fingerprint.prefixed("public") <> Fingerprint.prefixed(der)}
    else
      _ -> {:error, :ambiguous_replay_scope}
    end
  end

  defp framed_scope(scope), do: scope_bytes(scope)

  defp framed_identity({:operation, lines}) do
    with :ok <- operation_lines(lines) do
      size =
        Enum.reduce(lines, byte_size("operation"), fn {id, value}, total ->
          total + byte_size(id) + byte_size(value) + 8
        end)

      if size <= @framed_ceiling do
        fields = Enum.map(lines, fn {id, value} -> frame([id, value]) end)
        {:ok, IO.iodata_to_binary(["operation" | fields])}
      else
        {:error, :limit}
      end
    end
  end

  defp framed_identity(identity), do: identity_bytes(identity)

  defp profile_bytes(%{name: :rfc9421}), do: "rfc9421"
  defp profile_bytes(%{name: :web_bot_auth, revision: revision}), do: "web_bot_auth/" <> revision

  defp profile_bytes(%{name: {package, kind}} = stamp) do
    base = Atom.to_string(package) <> "/" <> Atom.to_string(kind)

    case Map.get(stamp, :revision) do
      revision when is_binary(revision) and byte_size(revision) <= 256 -> base <> "/" <> revision
      _ -> base
    end
  end

  defp scope_bytes({:key, %KeyIdentity{kind: :public, value: material, salt: nil}}) do
    with {:ok, key} <- PublicKey.import(material, :raw),
         {:ok, thumbprint} <- PublicKey.thumbprint(key) do
      {:ok, "key" <> Fingerprint.prefixed("public") <> Fingerprint.prefixed(thumbprint)}
    else
      _ -> {:error, :ambiguous_replay_scope}
    end
  end

  # An identity tag carries its salt into the scope, so verifiers share a scope
  # only when they share the salt; an opaque custodian value has none.
  defp scope_bytes({:key, %KeyIdentity{kind: :symmetric, value: value, salt: nil}})
       when is_binary(value) and byte_size(value) in 1..256,
       do: {:ok, "key" <> Fingerprint.prefixed("symmetric") <> Fingerprint.prefixed(value)}

  defp scope_bytes({:key, %KeyIdentity{kind: :symmetric, value: tag, salt: salt}})
       when is_binary(salt) and byte_size(salt) == 32 and is_binary(tag) and byte_size(tag) == 32,
       do:
         {:ok,
          "key" <>
            Fingerprint.prefixed("symmetric") <>
            Fingerprint.prefixed(salt) <>
            Fingerprint.prefixed(tag)}

  defp scope_bytes({:principal, value}) when is_binary(value) and byte_size(value) in 1..256,
    do: {:ok, "principal" <> Fingerprint.prefixed(value)}

  defp scope_bytes({:principals, values}) when is_list(values) and length(values) in 1..16 do
    if Enum.all?(values, &(is_binary(&1) and byte_size(&1) in 1..256)),
      do: {:ok, "principals" <> Enum.map_join(Enum.sort(values), "", &Fingerprint.prefixed/1)},
      else: {:error, :ambiguous_replay_scope}
  end

  defp scope_bytes({:credential, binding, credential})
       when is_binary(credential) and byte_size(credential) in 1..256 do
    if KeyHandle.purpose?(binding) do
      binding = if binding == nil, do: <<0>>, else: <<1>> <> Atom.to_string(binding)
      {:ok, "credential" <> Fingerprint.prefixed(binding) <> Fingerprint.prefixed(credential)}
    else
      {:error, :ambiguous_replay_scope}
    end
  end

  defp scope_bytes(:namespace), do: {:ok, "namespace"}
  defp scope_bytes(_), do: {:error, :ambiguous_replay_scope}

  defp identity_bytes({:nonce, nonce}) when is_binary(nonce) and byte_size(nonce) in 1..1024,
    do: {:ok, "nonce" <> Fingerprint.prefixed(nonce)}

  defp identity_bytes({:operation, lines}) do
    with :ok <- operation_lines(lines) do
      fields = Enum.map(lines, fn {id, value} -> id <> ": " <> value end)
      {:ok, IO.iodata_to_binary(["operation", frame(fields)])}
    end
  end

  defp identity_bytes(_), do: {:error, :missing_replay_identifier}

  defp operation_lines(lines) when is_list(lines) and length(lines) in 1..64 do
    size =
      Enum.reduce_while(lines, 0, fn
        {id, value}, total when is_binary(id) and is_binary(value) ->
          {:cont, total + byte_size(id) + byte_size(value) + 6}

        _, _ ->
          {:halt, :error}
      end)

    with true <- is_integer(size) and size + byte_size("operation") <= 1_048_576,
         {:ok, _} <- operation_components(Enum.map(lines, &elem(&1, 0))) do
      :ok
    else
      _ -> {:error, :missing_replay_identifier}
    end
  end

  defp operation_lines(_), do: {:error, :missing_replay_identifier}

  @doc false
  def operation_components(ids) do
    with true <- Enum.all?(ids, &(is_binary(&1) and byte_size(&1) in 3..1024)),
         wire = IO.iodata_to_binary(["(", Enum.intersperse(ids, " "), ")"]),
         {:ok, input} <- SignatureFields.inner(wire),
         true <- input.parameters == [],
         {:ok, ^ids} <- SignatureFields.identifiers(input.value),
         true <- Enum.all?(ids, &stable_component?/1) do
      {:ok, input.value}
    else
      _ -> :error
    end
  end
end
