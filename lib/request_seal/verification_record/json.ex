defmodule RequestSeal.VerificationRecord.JSON do
  @moduledoc false

  @safe_integer 9_007_199_254_740_991

  def encode(data), do: data |> json(0) |> IO.iodata_to_binary()

  defp json(_, depth) when depth > 32, do: raise(ArgumentError)
  defp json(nil, _), do: "null"
  defp json(true, _), do: "true"
  defp json(false, _), do: "false"

  defp json(n, _) when is_integer(n) and abs(n) <= @safe_integer,
    do: Integer.to_string(n)

  defp json(s, _) when is_binary(s) do
    unless String.valid?(s), do: raise(ArgumentError)
    [?", Regex.replace(~r/[\x00-\x1f"\\]/, s, &escape/1), ?"]
  end

  defp json(values, depth) when is_list(values),
    do: ["[", Enum.intersperse(Enum.map(values, &json(&1, depth + 1)), ","), "]"]

  defp json(object, depth) when is_map(object) and not is_struct(object) do
    members =
      object
      |> Enum.sort_by(fn {name, _} ->
        unless is_binary(name) and String.valid?(name), do: raise(ArgumentError)
        :unicode.characters_to_binary(name, :utf8, {:utf16, :big})
      end)
      |> Enum.map(fn {name, value} -> [json(name, depth + 1), ":", json(value, depth + 1)] end)

    ["{", Enum.intersperse(members, ","), "}"]
  end

  defp json(_, _), do: raise(ArgumentError)

  defp escape(<<8>>), do: "\\b"
  defp escape(<<9>>), do: "\\t"
  defp escape(<<10>>), do: "\\n"
  defp escape(<<12>>), do: "\\f"
  defp escape(<<13>>), do: "\\r"
  defp escape(<<34>>), do: "\\\""
  defp escape(<<92>>), do: "\\\\"
  defp escape(byte), do: "\\u00" <> Base.encode16(byte, case: :lower)

  defp decimal(bytes) when byte_size(bytes) <= 17 do
    value = String.to_integer(bytes)
    if abs(value) <= @safe_integer, do: value, else: throw(:invalid_json)
  end

  defp decimal(_), do: throw(:invalid_json)

  def decode(bytes, {depth, containers, members, items}) do
    :ok = json_bound(bytes, 0, false, 0, depth, containers)

    {decoded, _, <<>>} =
      :json.decode(bytes, nil, %{
        null: nil,
        integer: &decimal/1,
        float: fn _ -> throw(:invalid_json) end,
        object_push: &object_member(&1, &2, &3, members),
        array_push: &array_item(&1, &2, items)
      })

    decoded
  end

  defp object_member(name, value, acc, max) do
    if length(acc) >= max or List.keymember?(acc, name, 0), do: throw(:invalid_json)
    [{name, value} | acc]
  end

  defp array_item(value, acc, max) do
    if length(acc) >= max, do: throw(:invalid_json)
    [value | acc]
  end

  defp json_bound(<<>>, 0, false, _, _, _), do: :ok

  defp json_bound(<<?\\, _, rest::binary>>, depth, true, nodes, max_depth, max_nodes),
    do: json_bound(rest, depth, true, nodes, max_depth, max_nodes)

  defp json_bound(<<?", rest::binary>>, depth, quoted, nodes, max_depth, max_nodes),
    do: json_bound(rest, depth, not quoted, nodes, max_depth, max_nodes)

  defp json_bound(<<byte, rest::binary>>, depth, false, nodes, max_depth, max_nodes)
       when byte in [123, 91] do
    if depth >= max_depth or nodes >= max_nodes, do: throw(:invalid_json)
    json_bound(rest, depth + 1, false, nodes + 1, max_depth, max_nodes)
  end

  defp json_bound(<<byte, rest::binary>>, depth, false, nodes, max_depth, max_nodes)
       when byte in [125, 93] do
    if depth <= 0, do: throw(:invalid_json)
    json_bound(rest, depth - 1, false, nodes, max_depth, max_nodes)
  end

  defp json_bound(<<_, rest::binary>>, depth, quoted, nodes, max_depth, max_nodes),
    do: json_bound(rest, depth, quoted, nodes, max_depth, max_nodes)
end
