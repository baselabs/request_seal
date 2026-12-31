defmodule RequestSeal.JOSE.Header do
  @moduledoc false
  import RequestSeal.JOSE.Support

  def parse(segment, embedded \\ :refuse) do
    ensure(byte_size(segment) <= 21_846, :limit)
    bytes = decode(segment)
    json(bytes, embedded)
  end

  def json(bytes, embedded \\ :refuse) do
    h = json_object(bytes)
    reject(h, embedded)
    h
  end

  def from_pairs(pairs) do
    ensure(proper_list?(pairs), :invalid_header)
    ensure(length(pairs) <= 64, :limit)

    h =
      Enum.reduce(pairs, %{}, fn
        {k, v}, acc when is_binary(k) ->
          ensure(not Map.has_key?(acc, k), :duplicate_member)
          Map.put(acc, k, v)

        _, _ ->
          fail(:invalid_header)
      end)

    structural_depth(h, 0)
    tree(h)
    reject(h)
    h
  end

  defp structural_depth(v, d) when is_map(v) or is_list(v) do
    ensure(d < 4, :limit)
    values = if is_map(v), do: Map.values(v), else: v
    Enum.each(values, &structural_depth(&1, d + 1))
  end

  defp structural_depth(_, _), do: :ok

  def serialize(pairs) do
    h = from_pairs(pairs)
    parts = Enum.map(pairs, fn {k, v} -> [json_value(k), ":", json_value(v)] end)
    # Compact JSON keeps top-level caller order; nested JSON objects use map order.
    # For exact JWS protected bytes, callers use JWS.sign_protected/4.
    bytes = IO.iodata_to_binary(["{", Enum.intersperse(parts, ","), "}"])
    ensure(byte_size(bytes) <= 16_384, :limit)
    {b64(bytes), h}
  end

  defp json_value(v), do: :json.encode(json_null(v))
  defp json_null(nil), do: :null
  defp json_null(v) when is_map(v), do: Map.new(v, fn {k, x} -> {k, json_null(x)} end)
  defp json_null(v) when is_list(v), do: Enum.map(v, &json_null/1)
  defp json_null(v), do: v

  defp reject(h, embedded \\ :refuse) do
    ensure(not Map.has_key?(h, "zip"), :compression_unsupported)
    ensure(not Map.has_key?(h, "crit"), :unsupported_critical_header)
    refused = if embedded in [:require, :inspect], do: ~w(jku x5u b64), else: ~w(jku x5u jwk b64)
    ensure(not Enum.any?(refused, &Map.has_key?(h, &1)), :unsupported_header)
    ensure(is_binary(h["alg"]), :invalid_header)
  end
end
