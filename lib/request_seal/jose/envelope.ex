defmodule RequestSeal.JOSE.Envelope do
  @moduledoc false
  alias RequestSeal.JOSE.JWE.Codec
  import RequestSeal.JOSE.Support

  # Envelope framing allows large known base64url fields. Individual consumers
  # bound those fields and call ignored/1 for extensions they do not read.
  def read(input) do
    bytes(input)
    ensure(Codec.utf8?(input), :invalid_serialization)

    {value, _, rest} =
      :json.decode(input, {0, 0, nil}, %{
        null: nil,
        integer: &number(:integer, &1),
        float: &number(:float, &1),
        object_start: &start(&1, %{}),
        array_start: &start(&1, []),
        object_push: &member/3,
        array_push: &item/2,
        object_finish: fn {_, _, members}, parent -> {members, parent} end,
        array_finish: fn {_, _, items}, parent -> {Enum.reverse(items), parent} end
      })

    ensure(is_map(value) and Codec.whitespace?(rest), :invalid_serialization)
    value
  rescue
    _ -> fail(:invalid_serialization)
  end

  defp start({depth, _, _}, values) do
    ensure(depth < 7, :limit)
    {depth + 1, 0, values}
  end

  defp member(name, value, {depth, count, members}) do
    ensure(count < 64 and byte_size(name) <= 16_384, :limit)
    ensure(not is_map_key(members, name), :duplicate_member)
    {depth, count + 1, Map.put(members, name, value)}
  end

  defp item(value, {depth, count, items}) do
    ensure(count < 64, :limit)
    {depth, count + 1, [value | items]}
  end

  defp number(kind, lexeme) do
    ensure(byte_size(lexeme) <= 16_384, :limit)
    {kind, lexeme}
  end

  def extensions(object, known) do
    Enum.each(object, fn {name, value} ->
      if name not in known, do: ignored(value)
    end)
  end

  defp ignored(value) when is_binary(value), do: ensure(byte_size(value) <= 16_384, :limit)
  defp ignored(value) when is_map(value), do: Enum.each(value, fn {_, x} -> ignored(x) end)
  defp ignored(value) when is_list(value), do: Enum.each(value, &ignored/1)
  defp ignored(_value), do: :ok

  def header(value) do
    ensure(is_map(value), :invalid_header)
    header = header_value(value, 0)
    ensure(byte_size(json_encode(header)) <= 16_384, :limit)
    header
  end

  defp header_value(value, depth) when is_map(value) do
    ensure(depth < 4, :limit)
    Map.new(value, fn {name, member} -> {name, header_value(member, depth + 1)} end)
  end

  defp header_value(value, depth) when is_list(value) do
    ensure(depth < 4, :limit)
    Enum.map(value, &header_value(&1, depth + 1))
  end

  defp header_value({:integer, lexeme}, _) do
    ensure(byte_size(lexeme) <= 16, :limit)
    value = String.to_integer(lexeme)
    ensure(value in -999_999_999_999_999..999_999_999_999_999, :limit)
    value
  end

  defp header_value({:float, _}, _), do: fail(:invalid_header)

  defp header_value(value, _) when is_binary(value) do
    ensure(byte_size(value) <= 16_384, :limit)
    value
  end

  defp header_value(value, _), do: value
end
