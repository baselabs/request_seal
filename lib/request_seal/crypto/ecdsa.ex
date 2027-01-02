defmodule RequestSeal.Crypto.ECDSA do
  @moduledoc false
  alias RequestSeal.Crypto.{Algorithm, Support}
  import Support, only: [bounded_binary?: 3, ensure: 2, fail: 1]

  def der_to_p1363!(curve, signature) do
    {_, size, order} = Algorithm.curve(curve)
    ensure(bounded_binary?(signature, 8, 2 * size + 8), :invalid_signature)

    case signature do
      <<0x30, length, body::binary-size(length)>> ->
        {r, rest} = integer!(body, size)
        {s, rest} = integer!(rest, size)
        ensure(rest == <<>>, :invalid_signature)
        scalars!(r, s, order)
        bits = size * 8
        <<r::unsigned-big-size(bits), s::unsigned-big-size(bits)>>

      _ ->
        fail(:invalid_signature)
    end
  end

  def p1363_to_der!(curve, signature) do
    {_, size, order} = Algorithm.curve(curve)
    bits = size * 8

    case signature do
      <<r::unsigned-big-size(^bits), s::unsigned-big-size(^bits)>> ->
        scalars!(r, s, order)
        :public_key.der_encode(:"ECDSA-Sig-Value", {:"ECDSA-Sig-Value", r, s})

      _ ->
        fail(:invalid_signature)
    end
  end

  defp integer!(<<0x02, length, value::binary-size(length), rest::binary>>, size)
       when length > 0 and length <= size + 1 do
    <<first, _::binary>> = value
    ensure(first < 0x80, :invalid_signature)

    case value do
      <<0, second, _::binary>> -> ensure(second >= 0x80, :invalid_signature)
      _ -> :ok
    end

    {:binary.decode_unsigned(value), rest}
  end

  defp integer!(_, _), do: fail(:invalid_signature)

  defp scalars!(r, s, order),
    do: ensure(r > 0 and r < order and s > 0 and s < order, :invalid_signature)
end
