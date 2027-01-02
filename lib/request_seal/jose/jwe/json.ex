defmodule RequestSeal.JOSE.JWE.JSON do
  @moduledoc false
  import :erlang, only: [map_get: 2]
  import RequestSeal.JOSE.JWE.Codec, only: [ensure: 2, fail: 2, decode: 1]
  alias RequestSeal.JOSE.Envelope
  alias RequestSeal.JOSE.JWE.Codec

  @root ~w(protected unprotected aad iv ciphertext tag)
  @row ~w(header encrypted_key)
  @flattened @root ++ @row
  @parameters ~w(iv tag epk apu apv)
  @ecdh ~w(ECDH-ES ECDH-ES+A128KW ECDH-ES+A256KW)

  def admit(wire, expected, p, opts) do
    try do
      root = Envelope.read(wire)
      form = map_get(:serialization, opts)
      mode = map_get(:key_management, opts)
      rows = rows(root, form)
      protected = segment(:maps.get("protected", root, nil), 21_846)

      h =
        case Codec.header(protected) do
          {:ok, h} -> h
          {:error, error} -> fail(map_get(:reason, error), map_get(:layer, error))
        end

      Codec.forbidden_headers(h)
      enc = :maps.get("enc", h, nil)

      if is_binary(enc),
        do: ensure(:lists.member(enc, map_get(:encryption, p)), :algorithm_not_permitted)

      shared = optional_header(root, "unprotected")
      check_shared(h, shared, mode)
      selected = recipient(rows, h, shared, mode, length(rows), map_get(:recipient, opts), nil)
      ensure(is_binary(enc), :invalid_header)

      iv = decode(segment(:maps.get("iv", root, nil), 1_048_576))
      ensure(byte_size(iv) == 12, :invalid_iv)
      tag = decode(segment(:maps.get("tag", root, nil), 1_048_576))
      ensure(byte_size(tag) == 16, :invalid_tag)
      max = map_get(:max_plaintext, p)
      ct = decode(segment(:maps.get("ciphertext", root, nil), div(max * 4 + 2, 3)))
      ensure(byte_size(ct) <= max, :limit)
      {aad_segment, aad} = aad(root)
      Codec.protected_members(h, expected, p, ["alg", "enc" | @parameters])
      {alg, ek, params, valid} = key_inputs(selected, h, shared, enc, p, opts)

      {:ok,
       %{
         protected: protected,
         h: h,
         alg: alg,
         enc: enc,
         ek: ek,
         iv: iv,
         ct: ct,
         tag: tag,
         params: params,
         width_valid: valid,
         json: {form, aad, map_get(:aad, opts)},
         additional_data: associated_data(protected, aad_segment)
       }}
    catch
      :throw, {:jose_error, reason, layer} -> Codec.error(reason, layer)
    end
  end

  defp rows(root, :flattened) do
    ensure(not is_map_key(root, "recipients"), :invalid_serialization)
    Envelope.extensions(root, @flattened)
    [root]
  end

  defp rows(root, :general) do
    ensure(not has_any?(root, @row), :invalid_serialization)
    rows = :maps.get("recipients", root, nil)
    ensure(is_list(rows) and rows != [], :invalid_serialization)
    ensure(length(rows) <= 32, :limit)
    Envelope.extensions(root, ["recipients" | @root])
    extensions(rows)
    rows
  end

  defp extensions([]), do: :ok

  defp extensions([entry | rest]) do
    ensure(is_map(entry), :invalid_serialization)
    Envelope.extensions(entry, @row)
    extensions(rest)
  end

  defp recipient([], _, _, _, _, _, selected), do: selected

  defp recipient([row | rest], h, shared, mode, count, index, selected) do
    header = optional_header(row, "header")
    alg = recipient_algorithm(h, shared, header, mode, count)

    key =
      if is_map_key(row, "encrypted_key") do
        encoded = segment(map_get("encrypted_key", row), 1_366)
        ensure(encoded != "", :invalid_serialization)
        decode(encoded)
      else
        ""
      end

    selected = if index == 0, do: {alg, header, key}, else: selected
    recipient(rest, h, shared, mode, count, index - 1, selected)
  end

  def check_shared(h, shared, mode) do
    ensure(disjoint?(shared, h), :duplicate_member)
    ensure(not has_any?(shared, ["enc" | @parameters]), :unsupported_header)

    if mode == :protected,
      do: ensure(not is_map_key(shared, "alg"), :unsupported_header)
  end

  def recipient_algorithm(h, shared, row, mode, count) do
    ensure(disjoint?(row, h) and disjoint?(row, shared), :duplicate_member)
    ensure(not is_map_key(row, "enc"), :unsupported_header)

    if mode == :protected,
      do: ensure(not has_any?(row, ["alg" | @parameters]), :unsupported_header)

    alg = :maps.get("alg", h, :maps.get("alg", shared, :maps.get("alg", row, nil)))
    ensure(is_binary(alg), :invalid_header)
    ensure(count == 1 or alg not in ["dir", "ECDH-ES"], :algorithm_not_permitted)

    forbidden =
      case alg do
        alg when alg in @ecdh -> ~w(iv tag)
        alg when alg in ~w(A128GCMKW A256GCMKW) -> ~w(epk apu apv)
        _ -> @parameters
      end

    ensure(not has_any?(h, forbidden) and not has_any?(row, forbidden), :unsupported_header)
    alg
  end

  defp disjoint?(a, b), do: not has_any?(b, :maps.keys(a))
  defp has_any?(header, names), do: :lists.any(fn name -> is_map_key(header, name) end, names)

  defp optional_header(root, key) do
    case :maps.find(key, root) do
      {:ok, value} ->
        ensure(value != %{}, :invalid_serialization)
        h = Envelope.header(value)
        Codec.forbidden_headers(h)
        h

      :error ->
        %{}
    end
  end

  defp key_inputs(nil, _, _, _, _, _), do: {nil, "", %{}, false}

  defp key_inputs({alg, row, ek}, h, shared, enc, p, opts) do
    pin = map_get(:recipient_algorithm, opts)

    if (pin == nil or pin == alg) and :lists.member(alg, map_get(:algorithms, p)) do
      try do
        {params, _} = Codec.params(alg, :maps.merge(h, :maps.merge(shared, row)))
        {alg, ek, params, Codec.width_valid?(alg, ek, enc)}
      catch
        :throw, {:jose_error, _, _} -> {alg, ek, %{}, false}
      end
    else
      {alg, ek, %{}, false}
    end
  end

  defp segment(value, max) do
    ensure(is_binary(value), :invalid_serialization)
    ensure(byte_size(value) <= max, :limit)
    value
  end

  defp aad(root) do
    case :maps.find("aad", root) do
      {:ok, value} ->
        encoded = segment(value, 21_846)
        ensure(encoded != "", :invalid_serialization)
        {encoded, decode(encoded)}

      :error ->
        {nil, nil}
    end
  end

  def associated_data(protected, nil), do: protected
  def associated_data(protected, aad), do: protected <> "." <> aad

  def aad_matches?(nil, :absent), do: true
  def aad_matches?(aad, :present), do: is_binary(aad)
  def aad_matches?(aad, {:exact, expected}), do: aad == expected
  def aad_matches?(_, _), do: false
end
