defmodule RequestSeal.Crypto.CoseKey do
  @moduledoc false
  alias RequestSeal.Crypto.{Algorithm, Curve}
  import RequestSeal.Crypto.Support, only: [bounded_binary?: 3, ensure: 2, fail: 1]

  # RFC 9052 §7, RFC 9053 §§7.1–7.2, RFC 8230 §4, and RFC 9864.
  # The first identifier in each row is the one used on export.
  @algorithms [
    {[-9, -7], "ES256", "P-256", "verify"},
    {[-51, -35], "ES384", "P-384", "verify"},
    {[-8], "EdDSA", :ed25519, "verify"},
    {[-19], "Ed25519", :ed25519, "verify"},
    {[-257], "RS256", :rsa, "verify"},
    {[-37], "PS256", :rsa, "verify"},
    {[-38], "PS384", :rsa, "verify"},
    {[-39], "PS512", :rsa, "verify"},
    {[-40], "RSA-OAEP", :rsa, "encrypt"},
    {[-41], "RSA-OAEP-256", :rsa, "encrypt"}
  ]

  def decode!(bytes) do
    ensure(bounded_binary?(bytes, 1, 2048), :invalid_key)

    case bytes do
      <<5::3, count::5, rest::binary>> when count in 1..7 ->
        fields = fields!(count, rest, -1, %{})
        {kind, material} = material!(fields)
        {alg, operation} = decoded_algorithm!(kind, fields[3])
        ops = decode_operations!(fields[4])
        ensure(operations_fit?(kind, operation, ops), :invalid_key)
        {material, alg, ops}

      _ ->
        fail(:invalid_key)
    end
  end

  # The admitted labels have one-byte encodings. RFC 8949 §4.2.1 orders those bytes.
  defp fields!(0, <<>>, _, fields), do: fields

  defp fields!(count, <<head, rest::binary>>, last, fields)
       when count > 0 and head > last and head in [1, 2, 3, 4, 0x20, 0x21, 0x22] do
    label = if head < 0x20, do: head, else: 31 - head
    {value, tail} = value!(label, rest)
    fields!(count - 1, tail, head, Map.put(fields, label, value))
  end

  defp fields!(_, _, _, _), do: fail(:invalid_key)

  defp value!(label, bytes) when label in [1, 3], do: integer!(bytes)

  defp value!(4, <<4::3, count::5, rest::binary>>) when count in 1..3,
    do: operation_items!(rest, count, [])

  defp value!(-1, <<0::3, _::5, _::binary>> = bytes), do: integer!(bytes)
  defp value!(-3, <<0xF4, rest::binary>>), do: {false, rest}
  defp value!(-3, <<0xF5, rest::binary>>), do: {true, rest}

  defp value!(label, <<2::3, info::5, rest::binary>>) when label in [2, -1, -2, -3] do
    {length, tail} = argument!(info, rest)
    ensure((label != 2 or length <= 64) and length <= byte_size(tail), :invalid_key)
    <<value::binary-size(^length), tail::binary>> = tail
    {value, tail}
  end

  defp value!(_, _), do: fail(:invalid_key)

  defp integer!(<<major::3, info::5, rest::binary>>) when major in [0, 1] do
    {n, rest} = argument!(info, rest)
    {if(major == 0, do: n, else: -1 - n), rest}
  end

  defp integer!(_), do: fail(:invalid_key)

  # Every admitted argument fits in two additional bytes.
  defp argument!(n, rest) when n < 24, do: {n, rest}
  defp argument!(24, <<n, rest::binary>>) when n >= 24, do: {n, rest}
  defp argument!(25, <<n::16, rest::binary>>) when n >= 256, do: {n, rest}
  defp argument!(_, _), do: fail(:invalid_key)

  defp operation_items!(rest, 0, ops), do: {Enum.reverse(ops), rest}

  defp operation_items!(bytes, count, ops) do
    {op, rest} = integer!(bytes)
    operation_items!(rest, count - 1, [op | ops])
  end

  defp material!(%{1 => 2, -1 => id, -2 => x, -3 => y}) when id in [1, 2] do
    curve = if id == 1, do: "P-256", else: "P-384"
    {_, width, _} = Algorithm.curve(curve)
    ensure(bounded_binary?(x, width, width), :invalid_key)

    point =
      if is_boolean(y) do
        prefix = if y, do: 3, else: 2
        Curve.expand!(curve, <<prefix, x::binary>>)
      else
        ensure(bounded_binary?(y, width, width), :invalid_key)
        <<4, x::binary, y::binary>>
      end

    {curve, {:ec, curve, point}}
  end

  defp material!(%{1 => 1, -1 => id, -2 => x} = fields) when id in [4, 6] do
    ensure(not Map.has_key?(fields, -3) and bounded_binary?(x, 32, 32), :invalid_key)
    kind = if id == 4, do: :x25519, else: :ed25519
    {kind, {kind, :binary.copy(x)}}
  end

  defp material!(%{1 => 3, -1 => n, -2 => e} = fields) do
    ensure(not Map.has_key?(fields, -3), :invalid_key)
    ensure(bounded_binary?(n, 256, 1024) and bounded_binary?(e, 1, 4), :invalid_key)
    ensure(:binary.first(n) != 0 and :binary.first(e) != 0, :invalid_key)
    {:rsa, {:rsa, :binary.decode_unsigned(n), :binary.decode_unsigned(e)}}
  end

  defp material!(_), do: fail(:invalid_key)

  defp decoded_algorithm!(_, nil), do: {nil, nil}

  defp decoded_algorithm!(kind, id) do
    row = Enum.find(@algorithms, fn {ids, _, type, _} -> type == kind and id in ids end)
    ensure(row != nil, :invalid_key)
    {_, alg, _, op} = row
    {alg, op}
  end

  defp decode_operations!(nil), do: nil

  defp decode_operations!(ops) do
    ensure(Enum.uniq(ops) == ops, :invalid_key)

    Enum.map(ops, fn
      2 -> "verify"
      3 -> "encrypt"
      _ -> fail(:invalid_key)
    end)
  end

  defp operations_fit?(_, _, nil), do: true

  defp operations_fit?(kind, required, [_ | _] = ops) do
    Enum.all?(ops, fn op ->
      (required == nil or required == op) and operation_fits?(kind, op)
    end)
  end

  defp operations_fit?(_, _, _), do: false

  defp operation_fits?(kind, "verify"), do: kind in [:rsa, :ed25519, "P-256", "P-384"]
  defp operation_fits?(kind, "encrypt"), do: kind == :rsa
  defp operation_fits?(_, _), do: false

  def export!(material, alg, use, ops) do
    {kind, kty, coordinates} = export_material!(material)
    {id, required} = encoded_algorithm!(kind, alg)
    ensure(operations_fit?(kind, required, ops), :unsupported_format)

    ensure(
      use == nil or {use, ops} in [{"sig", ["verify"]}, {"enc", ["encrypt"]}],
      :unsupported_format
    )

    fields =
      [{1, kty}] ++
        if(id == nil, do: [], else: [{3, id}]) ++
        if(ops == nil, do: [], else: [{4, Enum.map(ops, &op_id/1)}]) ++ coordinates

    IO.iodata_to_binary([head(5, length(fields)) | Enum.map(fields, &encode_field/1)])
  end

  defp export_material!({:ec, curve, <<4, rest::binary>>}) do
    {_, width, _} = Algorithm.curve(curve)
    <<x::binary-size(^width), y::binary>> = rest
    id = if curve == "P-256", do: 1, else: 2
    {curve, 2, [{-1, id}, {-2, x}, {-3, y}]}
  end

  defp export_material!({kind, x}) when kind in [:ed25519, :x25519] do
    id = if kind == :ed25519, do: 6, else: 4
    {kind, 1, [{-1, id}, {-2, x}]}
  end

  defp export_material!({:rsa, n, e}),
    do: {:rsa, 3, [{-1, :binary.encode_unsigned(n)}, {-2, :binary.encode_unsigned(e)}]}

  defp export_material!(_), do: fail(:unsupported_format)

  defp encoded_algorithm!(_, nil), do: {nil, nil}

  defp encoded_algorithm!(kind, alg) do
    row = Enum.find(@algorithms, fn {_, jose, type, _} -> type == kind and jose == alg end)
    ensure(row != nil, :unsupported_format)
    {[id | _], _, _, op} = row
    {id, op}
  end

  defp op_id("verify"), do: 2
  defp op_id("encrypt"), do: 3

  defp encode_field({label, value}), do: [encode_integer(label), encode_value(value)]

  defp encode_value(value) when is_binary(value), do: [head(2, byte_size(value)), value]

  defp encode_value(value) when is_list(value),
    do: [head(4, length(value)) | Enum.map(value, &encode_integer/1)]

  defp encode_value(value), do: encode_integer(value)

  defp encode_integer(n) when n < 0, do: head(1, -1 - n)
  defp encode_integer(n), do: head(0, n)

  defp head(major, n) when n < 24, do: <<major::3, n::5>>
  defp head(major, n) when n < 256, do: <<major::3, 24::5, n>>
  defp head(major, n), do: <<major::3, 25::5, n::16>>
end
