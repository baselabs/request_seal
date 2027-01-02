defmodule RequestSeal.JOSE.JWS.JSON do
  @moduledoc false
  alias RequestSeal.{Custody, DenySet, KeyHandle, PublicKey}
  alias RequestSeal.JOSE.{Envelope, Header, JWS}
  alias RequestSeal.JOSE.JWS.JsonResult
  import RequestSeal.JOSE.Support

  @members ~w(protected header signature)
  @reserved ~w(alg enc iv tag epk apu apv jwk)
  @rsa ~w(RS256 PS256 PS384 PS512)
  @payload_bytes 786_432

  def sign(payload, input, opts) do
    started = System.monotonic_time(:millisecond)

    safe(fn ->
      timeout = timeout(opts, [:serialization, :detached, :timeout, :deny])
      serialization = serialization(opts)
      detached = Keyword.get(opts, :detached, false)
      deny = Keyword.get(opts, :deny)
      ensure(is_boolean(detached) and DenySet.valid?(deny), :invalid_options)
      context = deadline(timeout, started)
      bounded_list(input, :invalid_options, :limit)
      ensure(serialization == :general or length(input) == 1, :invalid_options)
      payload_wire = payload_segment(payload)
      rows = Enum.map(input, &signer(&1, byte_size(payload_wire)))
      output_bound!(rows, payload_wire, serialization)

      worker_until(
        context,
        fn -> sign_rows(rows, payload_wire, serialization, detached, deny, context) end,
        :signer_failed,
        :crypto
      )
    end)
  end

  defp output_bound!(rows, payload_wire, serialization) do
    blank = Enum.map(rows, fn {entry, _, _, _} -> Map.put(entry, "signature", "") end)
    size = byte_size(json_encode(envelope(serialization, "", blank)))
    extra = Enum.sum(Enum.map(rows, fn {_, alg, _, _} -> encoded_size(width(alg) || 1_024) end))
    limit_bytes(size + byte_size(payload_wire) + extra)
  end

  defp sign_rows(rows, payload_wire, serialization, detached, deny, context) do
    signed =
      Enum.map(rows, fn {%{"protected" => protected} = entry, alg, key, purpose} ->
        base = JWS.signing_input(protected, payload_wire)
        public = rsa_public_key(key, alg, context)
        signature = sign(key, alg, base, context, purpose, deny)
        ensure(byte_size(signature) <= 1_024, :limit)
        check_signature_width(alg, signature, public)
        Map.put(entry, "signature", b64(signature))
      end)

    payload = if detached, do: nil, else: payload_wire
    output = json_encode(envelope(serialization, payload, signed))
    {:ok, bytes(output)}
  end

  defp signer(%{protected: input, key: %KeyHandle{} = key} = descriptor, payload_size)
       when map_size(descriptor) <= 4 do
    ensure(
      Enum.all?(Map.keys(descriptor), &(&1 in [:protected, :key, :header, :issued_for])),
      :invalid_options
    )

    purpose = Map.get(descriptor, :issued_for)
    ensure(Custody.valid_handle?(key), :invalid_options)
    ensure(KeyHandle.purpose?(purpose), :invalid_options)
    ensure(key.issued_for == purpose, :issued_for_mismatch, :key)
    {protected, h} = protected_input(input)
    limit_bytes(byte_size(protected) + 1 + payload_size)

    header =
      if Map.has_key?(descriptor, :header) do
        {_, header} = Header.bounded_pairs(descriptor.header, :unprotected)
        header
      else
        %{}
      end

    disjoint!(h, header)
    placement!(h, header, :refuse)
    alg = selected(h, :jws, algorithms(:jws))
    ensure(key.algorithm == {:jws, alg}, :algorithm_mismatch, :key)
    ensure(:sign in key.capabilities, :signer_failed, :crypto)

    row = %{"protected" => protected}
    row = if map_size(header) == 0, do: row, else: Map.put(row, "header", header)
    {row, alg, key, purpose}
  end

  defp signer(_, _), do: fail(:invalid_options)

  defp protected_input({:pairs, pairs}) do
    {raw, h} = Header.bounded_pairs(pairs, :protected)
    {b64(raw), h}
  end

  defp protected_input({:json, raw}) do
    h = Header.json(raw)
    {b64(raw), h}
  end

  defp protected_input(_), do: fail(:invalid_options)

  defp envelope(:flattened, payload, [row]), do: put_payload(row, payload)
  defp envelope(:general, payload, rows), do: put_payload(%{"signatures" => rows}, payload)
  defp put_payload(map, nil), do: map
  defp put_payload(map, payload), do: Map.put(map, "payload", payload)

  def verify(input, config, opts) do
    started = System.monotonic_time(:millisecond)

    safe(fn ->
      options(opts, [:serialization, :detached_payload])
      serialization = serialization(opts)
      source = Keyword.fetch(opts, :detached_payload)
      ensure(source == :error or is_binary(elem(source, 1)), :invalid_options)
      {timeout, policies} = policies(serialization, config)
      context = deadline(timeout, started)
      bytes(input)

      worker_until(
        context,
        fn -> verify_rows(input, policies, serialization, source, context) end,
        :invalid_signature,
        :crypto
      )
    end)
  end

  defp verify_rows(input, policies, serialization, source, context) do
    object = Envelope.read(input)
    rows = rows(serialization, object)
    ensure(length(rows) == length(policies), :quorum_not_met, :crypto)
    {payload, payload_wire} = read_payload(object, source, byte_size(input))

    admitted =
      Enum.zip_with(rows, policies, fn row, p ->
        {row, p, admit_row(row, p, byte_size(payload_wire))}
      end)

    signatures =
      Enum.map(admitted, fn {%{"protected" => protected}, p, {admission, signature}} ->
        JWS.verify_signature(admission, protected, payload_wire, signature, p, {:json, context})
        {algorithm, header, _} = admission
        %{algorithm: algorithm, header: header, protected: protected}
      end)

    {:ok, %JsonResult{serialization: serialization, payload: payload, signatures: signatures}}
  end

  defp rows(:flattened, object) do
    ensure(not is_map_key(object, "signatures"), :invalid_serialization)
    Envelope.extensions(object, ["payload" | @members])
    [row(object)]
  end

  defp rows(:general, object) do
    ensure(not Enum.any?(@members, &is_map_key(object, &1)), :invalid_serialization)
    Envelope.extensions(object, ~w(payload signatures))
    rows = Map.get(object, "signatures")
    ensure(is_list(rows), :invalid_serialization)
    ensure(length(rows) <= 32, :limit)

    Enum.map(rows, fn value ->
      ensure(is_map(value), :invalid_serialization)

      ensure(
        not is_map_key(value, "payload") and not is_map_key(value, "signatures"),
        :invalid_serialization
      )

      Envelope.extensions(value, @members)
      row(value)
    end)
  end

  defp row(%{"protected" => protected, "signature" => signature} = object)
       when is_binary(protected) and is_binary(signature),
       do: object

  defp row(_), do: fail(:invalid_serialization)

  defp read_payload(object, :error, _) do
    ensure(is_map_key(object, "payload"), :detached_payload)
    wire = object["payload"]
    ensure(is_binary(wire), :invalid_serialization)
    limit_bytes(byte_size(wire))
    {decode(wire), wire}
  end

  defp read_payload(object, {:ok, payload}, size) do
    ensure(not is_map_key(object, "payload"), :unexpected_payload)
    ensure(byte_size(payload) <= @payload_bytes, :limit)
    # One comma plus the canonical key, colon and surrounding value quotes.
    limit_bytes(size + 13 + encoded_size(byte_size(payload)))
    {payload, b64(payload)}
  end

  defp payload_segment(payload) do
    ensure(is_binary(payload), :invalid_serialization)
    ensure(byte_size(payload) <= @payload_bytes, :limit)
    b64(payload)
  end

  defp admit_row(%{"protected" => protected, "signature" => wire} = row, p, payload_size) do
    limit_bytes(byte_size(protected) + 1 + payload_size)
    ensure(byte_size(wire) <= 1_366, :limit)
    h = Header.parse(protected, p.protected.embedded_key)

    unprotected =
      if Map.has_key?(row, "header") do
        header = Envelope.header(row["header"])
        Header.admit(header, :refuse, :unprotected)
        header
      else
        %{}
      end

    disjoint!(h, unprotected)
    placement!(h, unprotected, p.protected.embedded_key)
    {alg, _, embedded} = admission = JWS.admit_verification(h, p, nil)
    signature = decode(wire)
    check_signature_width(alg, signature, embedded)
    {admission, signature}
  end

  defp disjoint!(h, unprotected) do
    ensure(not Enum.any?(Map.keys(unprotected), &is_map_key(h, &1)), :duplicate_member)
  end

  defp placement!(h, unprotected, embedded) do
    read = if embedded == :require, do: ~w(alg jwk), else: ~w(alg)

    ensure(
      not Enum.any?(@reserved -- read, &is_map_key(h, &1)) and
        not Enum.any?(@reserved, &is_map_key(unprotected, &1)),
      :unsupported_header
    )
  end

  def check_signature_width(alg, signature, public) do
    width =
      case public do
        %PublicKey{material: {type, n, _}} when type in [:rsa, :rsa_pss] and alg in @rsa ->
          byte_size(:binary.encode_unsigned(n))

        _ ->
          width(alg)
      end

    ensure(
      signature != "" and (is_nil(width) or byte_size(signature) == width),
      :invalid_signature,
      :crypto
    )
  end

  def rsa_public_key(handle, alg, context) when alg in @rsa do
    case Custody.public_key_with_context(handle, context) do
      {:ok, %PublicKey{} = key} -> key
      {:error, %{reason: :deadline_exceeded}} -> fail(:deadline_exceeded, :crypto)
      _ -> nil
    end
  end

  def rsa_public_key(_, _, _), do: nil

  defp width(alg) do
    case RequestSeal.Crypto.Algorithm.resolve_jose({:jws, alg}) do
      {_, {:rsa, _, _, _}} -> nil
      {_, {:ec, _, _, width}} -> 2 * width
      {_, {_, _, _, width}} -> width
    end
  end

  defp encoded_size(size), do: div(size * 4 + 2, 3)

  defp policies(:flattened, p) do
    p = slot_policy(p)
    {p.timeout, [p]}
  end

  defp policies(:general, %{timeout: timeout, signatures: slots} = p) when map_size(p) == 2 do
    ensure(is_integer(timeout) and timeout in 1..300_000, :invalid_policy)
    bounded_list(slots, :invalid_policy, :invalid_policy)

    policies =
      Enum.map(slots, fn slot ->
        ensure(
          is_map(slot) and map_size(slot) <= 5 and not is_map_key(slot, :timeout),
          :invalid_policy
        )

        slot_policy(Map.put(slot, :timeout, timeout))
      end)

    {timeout, policies}
  end

  defp policies(:general, _), do: fail(:invalid_policy)

  defp slot_policy(p) do
    ensure(is_map(p) and not is_struct(p) and map_size(p) <= 6, :invalid_policy)
    protected = Map.get(p, :protected)

    ensure(
      is_map(protected) and not is_struct(protected) and map_size(protected) == 3,
      :invalid_policy
    )

    ensure(
      match?({:ok, _}, safe(fn -> {:ok, Header.encoded_size(protected[:expected], 0)} end)),
      :invalid_policy
    )

    p = policy(p, :jws)

    ensure(
      Enum.reduce(p.protected.permitted, 0, &(byte_size(&1) + &2)) <= 16_384,
      :invalid_policy
    )

    p
  end

  defp bounded_list(input, shape_error, limit_error) do
    ensure(match?([_ | _], input), shape_error)
    count_slots(input, 32, shape_error, limit_error)
  end

  defp count_slots([], _, _, _), do: :ok
  defp count_slots([_ | _], 0, _, limit_error), do: fail(limit_error)

  defp count_slots([_ | rest], remaining, shape_error, limit_error),
    do: count_slots(rest, remaining - 1, shape_error, limit_error)

  defp count_slots(_, _, shape_error, _), do: fail(shape_error)

  defp serialization(opts) do
    serialization = Keyword.get(opts, :serialization)
    ensure(serialization in [:flattened, :general], :invalid_options)
    serialization
  end
end
