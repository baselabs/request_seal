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
    admit(h, embedded)
    h
  end

  def from_pairs(pairs, placement \\ :protected) do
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

    depth(h, 0)
    tree(h)
    admit(h, :refuse, placement)
    h
  end

  def depth(v, d) when is_map(v) or is_list(v) do
    ensure(d < 4, :limit)
    values = if is_map(v), do: Map.values(v), else: v
    Enum.each(values, &depth(&1, d + 1))
  end

  def depth(_, _), do: :ok

  def serialize(pairs) do
    {bytes, h} = serialize_pairs(pairs, :protected)
    {b64(bytes), h}
  end

  def serialize_pairs(pairs, placement) do
    h = from_pairs(pairs, placement)
    parts = Enum.map(pairs, fn {k, v} -> [json_value(k), ":", json_value(v)] end)
    # Compact JSON keeps top-level caller order; nested JSON objects use map order.
    # For exact JWS protected bytes, callers use JWS.sign_protected/4.
    bytes = IO.iodata_to_binary(["{", Enum.intersperse(parts, ","), "}"])
    ensure(byte_size(bytes) <= 16_384, :limit)
    {bytes, h}
  end

  def bounded_pairs(pairs, placement) do
    ensure(is_list(pairs), :invalid_header)
    ensure(length(Enum.take(pairs, 65)) <= 64, :limit)
    pairs |> Map.new() |> encoded_size(0)
    serialize_pairs(pairs, placement)
  end

  def encoded_size(value, depth) when is_map(value) do
    ensure(depth < 4 and map_size(value) <= 64, :limit)
    ensure(not is_struct(value), :invalid_header)

    Enum.reduce(value, 1, fn {name, member}, size ->
      ensure(is_binary(name), :invalid_header)
      size_bound(size + encoded_size(name, depth + 1) + encoded_size(member, depth + 1) + 2)
    end)
    |> max(2)
  end

  def encoded_size(value, depth) when is_list(value) do
    ensure(depth < 4, :limit)
    ensure(length(Enum.take(value, 65)) <= 64, :limit)

    Enum.reduce(value, 1, fn member, size ->
      size_bound(size + encoded_size(member, depth + 1) + 1)
    end)
    |> max(2)
  end

  def encoded_size(value, _) do
    tree(value)
    size_bound(IO.iodata_length(json_value(value)))
  end

  defp size_bound(size) do
    ensure(size <= 16_384, :limit)
    size
  end

  defp json_value(v), do: :json.encode(json_null(v))
  defp json_null(nil), do: :null
  defp json_null(v) when is_map(v), do: Map.new(v, fn {k, x} -> {k, json_null(x)} end)
  defp json_null(v) when is_list(v), do: Enum.map(v, &json_null/1)
  defp json_null(v), do: v

  def admit(h, embedded, placement \\ :protected) do
    ensure(not Map.has_key?(h, "zip"), :compression_unsupported)
    ensure(not Map.has_key?(h, "crit"), :unsupported_critical_header)
    refused = if embedded in [:require, :inspect], do: ~w(jku x5u b64), else: ~w(jku x5u jwk b64)
    ensure(not Enum.any?(refused, &Map.has_key?(h, &1)), :unsupported_header)

    case placement do
      :protected -> ensure(is_binary(h["alg"]), :invalid_header)
      :unprotected -> :ok
    end
  end
end
