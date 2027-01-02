defmodule RequestSeal.Crypto.Curve do
  @moduledoc false
  alias RequestSeal.Crypto.Algorithm
  import RequestSeal.Crypto.Support, only: [ensure: 2, fail: 1]

  # SEC 2 §§2.4.2 and 2.5.1. Both primes are 3 mod 4 and both cofactors are one.
  @p256 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
  @b256 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
  @p384 Bitwise.bsl(1, 384) - Bitwise.bsl(1, 128) - Bitwise.bsl(1, 96) + Bitwise.bsl(1, 32) - 1
  @b384 Bitwise.bor(
          Bitwise.bsl(0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE814112, 192),
          0x0314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
        )

  defp field("P-256"), do: {@p256, @b256}
  defp field("P-384"), do: {@p384, @b384}

  defp rhs(x, p, b), do: Integer.mod(x * x * x - 3 * x + b, p)
  defp root?(y, square, p), do: y < p and rem(y * y, p) == square

  def on_curve?(curve, point) do
    {_, width, _} = Algorithm.curve(curve)

    case point do
      <<4, x::unsigned-size(^width * 8), y::unsigned-size(^width * 8)>> ->
        {p, b} = field(curve)
        x < p and root?(y, rhs(x, p, b), p)

      _ ->
        false
    end
  end

  # SEC 1 §2.3.4. Recover the requested y from the bounded public x coordinate.
  def expand!(curve, point) do
    {_, width, _} = Algorithm.curve(curve)

    case point do
      <<prefix, x::unsigned-size(^width * 8)>> when prefix in [2, 3] ->
        {p, b} = field(curve)
        ensure(x < p, :invalid_key)
        square = rhs(x, p, b)
        root = :binary.decode_unsigned(:crypto.mod_pow(square, div(p + 1, 4), p))
        y = if rem(root, 2) == prefix - 2, do: root, else: p - root
        ensure(root?(y, square, p), :invalid_key)
        <<4, x::unsigned-size(width * 8), y::unsigned-size(width * 8)>>

      _ ->
        fail(:invalid_key)
    end
  end

  def compress(curve, <<4, point::binary>>) do
    {_, width, _} = Algorithm.curve(curve)
    <<x::binary-size(^width), y::binary-size(^width)>> = point
    prefix = 2 + rem(:binary.last(y), 2)
    <<prefix, x::binary>>
  end
end
