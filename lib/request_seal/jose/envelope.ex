defmodule RequestSeal.JOSE.Envelope do
  @moduledoc false
  alias RequestSeal.JOSE.JWE.Codec
  import RequestSeal.JOSE.JWE.Codec, only: [ensure: 2, fail: 1]

  # Envelope framing allows large known base64url fields. Individual consumers
  # bound those fields and call ignored/1 for extensions they do not read.
  def read(input) do
    ensure(is_binary(input), :invalid_serialization)
    ensure(byte_size(input) <= 1_048_576, :limit)
    ensure(Codec.utf8?(input), :invalid_serialization)

    {value, _, rest} =
      :json.decode(input, {0, 0, nil}, %{
        null: nil,
        integer: fn lexeme -> number(:integer, lexeme) end,
        float: fn lexeme -> number(:float, lexeme) end,
        object_start: fn parent -> start(parent, %{}) end,
        array_start: fn parent -> start(parent, []) end,
        object_push: fn name, value, acc -> member(name, value, acc) end,
        array_push: fn value, acc -> item(value, acc) end,
        object_finish: fn {_, _, members}, parent -> {members, parent} end,
        array_finish: fn {_, _, items}, parent -> {:lists.reverse(items), parent} end
      })

    ensure(is_map(value) and Codec.whitespace?(rest), :invalid_serialization)
    value
  catch
    :error, _ -> fail(:invalid_serialization)
  end

  defp start({depth, _, _}, values) do
    ensure(depth < 7, :limit)
    {depth + 1, 0, values}
  end

  defp member(name, value, {depth, count, members}) do
    ensure(count < 64 and byte_size(name) <= 16_384, :limit)
    ensure(not is_map_key(members, name), :duplicate_member)
    {depth, count + 1, :maps.put(name, value, members)}
  end

  defp item(value, {depth, count, items}) do
    ensure(count < 64, :limit)
    {depth, count + 1, [value | items]}
  end

  defp number(kind, lexeme) do
    ensure(byte_size(lexeme) <= 16_384, :limit)
    {kind, lexeme}
  end

  def extensions(object, known), do: extensions_rows(:maps.to_list(object), known)

  defp extensions_rows([], _), do: :ok

  defp extensions_rows([{name, value} | rest], known) do
    if not :lists.member(name, known), do: ignored(value)
    extensions_rows(rest, known)
  end

  defp ignored(value) when is_binary(value), do: ensure(byte_size(value) <= 16_384, :limit)
  defp ignored(value) when is_map(value), do: extensions_rows(:maps.to_list(value), [])
  defp ignored([head | tail]), do: ignored_list(head, tail)
  defp ignored(_value), do: :ok

  defp ignored_list(head, tail) do
    ignored(head)
    ignored(tail)
  end

  def header(value) do
    ensure(is_map(value), :invalid_header)
    {header, _} = header_value(value, 0, 16_384)
    header
  end

  defp header_value(value, depth, bytes) when is_map(value) do
    ensure(depth < 4, :limit)
    header_pairs(:maps.to_list(value), depth + 1, spend(bytes, 2), %{})
  end

  defp header_value(value, depth, bytes) when is_list(value) do
    ensure(depth < 4, :limit)
    header_items(value, depth + 1, spend(bytes, 2), [])
  end

  defp header_value({:integer, lexeme}, _, bytes) do
    ensure(byte_size(lexeme) <= 16, :limit)
    value = :erlang.binary_to_integer(lexeme)
    ensure(value in -999_999_999_999_999..999_999_999_999_999, :limit)
    {value, spend(bytes, :erlang.iolist_size(:json.encode(value)))}
  end

  defp header_value({:float, _}, _, _), do: fail(:invalid_header)

  defp header_value(value, _, bytes) when is_binary(value) do
    ensure(byte_size(value) <= 16_384, :limit)
    {value, spend(bytes, :erlang.iolist_size(:json.encode(value)))}
  end

  defp header_value(nil, _, bytes), do: {nil, spend(bytes, 4)}
  defp header_value(true, _, bytes), do: {true, spend(bytes, 4)}
  defp header_value(false, _, bytes), do: {false, spend(bytes, 5)}

  defp header_pairs([], _, bytes, acc), do: {acc, bytes}

  defp header_pairs([{name, member} | rest], depth, bytes, acc) do
    punctuation = if rest == [], do: 1, else: 2
    {_, bytes} = header_value(name, depth, spend(bytes, punctuation))
    {value, bytes} = header_value(member, depth, bytes)
    header_pairs(rest, depth, bytes, :maps.put(name, value, acc))
  end

  defp header_items([], _, bytes, acc), do: {:lists.reverse(acc), bytes}

  defp header_items([member | rest], depth, bytes, acc) do
    {value, bytes} = header_value(member, depth, spend(bytes, if(rest == [], do: 0, else: 1)))
    header_items(rest, depth, bytes, [value | acc])
  end

  defp spend(bytes, used) do
    ensure(used <= bytes, :limit)
    bytes - used
  end
end
