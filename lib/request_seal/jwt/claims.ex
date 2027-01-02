defmodule RequestSeal.JWT.Claims do
  @moduledoc false

  alias RequestSeal.JOSE.{Error, Support}
  alias RequestSeal.JOSE.JWE.Codec
  alias RequestSeal.JWT.IDJAG
  alias RequestSeal.Message.Validation
  import Support, only: [ensure: 2, fail: 1]

  @max_bytes 32_768
  @max_string 16_384
  @max_array 256
  @max_members 64
  @max_integer 999_999_999_999_999

  def decode(bytes) do
    Support.safe(
      fn ->
        case Codec.object(bytes, @max_bytes, @max_array) do
          {:error, %Error{reason: :invalid_header}} -> fail(:invalid_claims)
          result -> result
        end
      end,
      :invalid_claims
    )
  end

  def encode(claims, profile) do
    ensure(is_map(claims) and not is_struct(claims), :invalid_claims)
    ensure(profile == :jwt or not is_list(Map.get(claims, "aud")), :audience_mismatch)
    {iodata, _} = encode(claims, 0, @max_bytes)
    IO.iodata_to_binary(iodata)
  end

  def identifier?(value) do
    text?(value, 1024) and
      (not String.contains?(value, ":") or Validation.absolute_uri?(value))
  end

  def validate!(claims, policy) do
    ensure(not Map.has_key?(claims, "cnf"), :unsupported_claim)
    issuer = checked!(claims, "iss", :required, &identifier?/1)
    ensure(issuer == policy.issuer, :issuer_mismatch)
    audience!(claims, policy.audience)

    case policy.subject do
      {:exact, expected} ->
        subject = checked!(claims, "sub", :required, &identifier?/1)
        ensure(subject == expected, :subject_mismatch)

      mode ->
        checked!(claims, "sub", mode, &identifier?/1)
    end

    jti = if match?({:claim, _, _}, policy.jti), do: :required, else: policy.jti
    checked!(claims, "jti", jti, &text?(&1, 256))
    if policy.profile == :oauth_id_jag_06, do: IDJAG.claims!(claims, policy)
    RequestSeal.JWT.Time.window!(claims, policy.time)
  end

  defp audience!(claims, :absent) do
    ensure(not is_map_key(claims, "aud"), :audience_mismatch)
  end

  defp audience!(claims, {mode, expected}) do
    value = checked!(claims, "aud", :required, &audience?/1)
    values = List.wrap(value)

    ensure(
      expected in values and (mode == :member or length(values) == 1),
      :audience_mismatch
    )
  end

  defp audience?(value) when is_list(value) do
    length(value) in 1..16 and Enum.all?(value, &identifier?/1) and
      Enum.uniq(value) == value
  end

  defp audience?(value), do: identifier?(value)

  def checked!(claims, name, mode, check) do
    case Map.fetch(claims, name) do
      {:ok, value} ->
        ensure(check.(value), :invalid_claims)
        value

      :error when mode == :required ->
        fail(:missing_claim)

      :error ->
        nil
    end
  end

  def text?(value, max),
    do: is_binary(value) and byte_size(value) in 1..max//1 and String.valid?(value)

  defp encode(v, depth, left) when is_map(v) and not is_struct(v) do
    ensure(depth < 4 and map_size(v) <= @max_members, :limit)

    {members, left} =
      Enum.reduce(v, {[], charge(left, 2)}, fn {k, value}, {acc, remaining} ->
        ensure(is_binary(k), :invalid_claims)
        remaining = charge(remaining, if(acc == [], do: 1, else: 2))
        {key, remaining} = encode_string(k, remaining)
        {encoded, remaining} = encode(value, depth + 1, remaining)
        {[[key, ":", encoded] | acc], remaining}
      end)

    {["{", Enum.intersperse(Enum.reverse(members), ","), "}"], left}
  end

  defp encode(v, depth, left) when is_list(v) do
    ensure(depth < 4, :limit)
    {members, left} = array(v, depth + 1, charge(left, 2), [], 0)
    {["[", Enum.intersperse(members, ","), "]"], left}
  end

  defp encode(v, _, left) when is_binary(v), do: encode_string(v, left)

  defp encode(v, _, left) when is_integer(v) do
    ensure(v in -@max_integer..@max_integer, :limit)
    scalar(Integer.to_string(v), left)
  end

  defp encode(nil, _, left), do: scalar("null", left)
  defp encode(true, _, left), do: scalar("true", left)
  defp encode(false, _, left), do: scalar("false", left)
  defp encode(_, _, _), do: fail(:invalid_claims)

  defp array([], _, left, acc, _count), do: {Enum.reverse(acc), left}
  defp array([_ | _], _, _, _, @max_array), do: fail(:limit)

  defp array([v | rest], depth, left, acc, count) do
    left = charge(left, if(count == 0, do: 0, else: 1))
    {encoded, left} = encode(v, depth, left)
    array(rest, depth, left, [encoded | acc], count + 1)
  end

  defp array(_, _, _, _, _), do: fail(:invalid_claims)

  defp encode_string(value, left) do
    ensure(byte_size(value) <= @max_string, :limit)
    ensure(String.valid?(value), :invalid_claims)
    left = string_size(value, charge(left, 2))
    {:json.encode(value), left}
  end

  defp string_size(<<>>, left), do: left

  defp string_size(<<c, rest::binary>>, left) when c in [?", ?\\, 8, 9, 10, 12, 13],
    do: string_size(rest, charge(left, 2))

  defp string_size(<<c, rest::binary>>, left) when c < 32,
    do: string_size(rest, charge(left, 6))

  defp string_size(<<_, rest::binary>>, left), do: string_size(rest, charge(left, 1))

  defp scalar(value, left), do: {value, charge(left, byte_size(value))}

  defp charge(left, size) do
    ensure(left >= size, :limit)
    left - size
  end
end
