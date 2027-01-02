defmodule RequestSeal.Message.Validation do
  @moduledoc false
  alias RequestSeal.Message.Error

  def error(reason), do: {:error, %Error{reason: reason}}

  def construct(attrs, module, required, reason) when is_map(attrs) do
    keys = Map.keys(module.__struct__()) -- [:__struct__]

    if not is_struct(attrs) and map_size(attrs) <= length(keys) and
         Enum.all?(Map.keys(attrs), &(&1 in keys)) and
         Enum.all?(required, &Map.has_key?(attrs, &1)) do
      value = struct(module, attrs)

      case module.validate(value) do
        :ok -> {:ok, value}
        error -> error
      end
    else
      error(reason)
    end
  end

  def construct(_, _, _, reason), do: error(reason)

  def exact_struct?(value, module), do: Map.keys(value) == Map.keys(module.__struct__())

  def token?(value, max) when is_binary(value) and byte_size(value) in 1..max//1,
    do: token_bytes?(value)

  def token?(_, _), do: false
  defp token_bytes?(<<>>), do: true

  defp token_bytes?(<<c, rest::binary>>)
       when c in ?a..?z or c in ?A..?Z or c in ?0..?9 or c in ~c"!#$%&'*+-.^_`|~",
       do: token_bytes?(rest)

  defp token_bytes?(_), do: false

  @max_field_value_bytes 65_536
  def max_field_value_bytes, do: @max_field_value_bytes

  def field_value?(value) when is_binary(value) and byte_size(value) <= @max_field_value_bytes,
    do: field_bytes?(value)

  def field_value?(_), do: false
  defp field_bytes?(<<>>), do: true

  defp field_bytes?(<<c, rest::binary>>) when c == 9 or c in 32..126 or c in 128..255,
    do: field_bytes?(rest)

  defp field_bytes?(_), do: false

  # RFC 3986 URI characters and pct-encoded octets, checked without decoding.
  def uri_bytes?(<<>>), do: true

  def uri_bytes?(<<?%, a, b, rest::binary>>) when a in ?0..?9 or a in ?a..?f or a in ?A..?F do
    (b in ?0..?9 or b in ?a..?f or b in ?A..?F) and uri_bytes?(rest)
  end

  def uri_bytes?(<<c, rest::binary>>)
      when c in ?a..?z or c in ?A..?Z or c in ?0..?9 or c in ~c"-._~:/?[]@!$&'()*+,;=",
      do: uri_bytes?(rest)

  def uri_bytes?(_), do: false

  def status?(status), do: is_integer(status) and status in 100..599

  def path_query?(raw), do: :binary.match(raw, ["[", "]"]) == :nomatch

  # RFC 3986 section 3, including URNs, userinfo and empty authorities.
  def absolute_uri?(raw) do
    case :binary.split(raw, "#") do
      [main] -> absolute_uri_main?(main)
      [main, fragment] -> uri_tail?(fragment) and absolute_uri_main?(main)
    end
  end

  defp absolute_uri_main?(raw) do
    case Regex.run(~r/\A[A-Za-z][A-Za-z0-9+.-]*:(.*)\z/s, raw) do
      [_, "//" <> rest] ->
        case Regex.run(~r/\A([^\/?]*)(.*)\z/s, rest) do
          [_, authority, tail] -> uri_authority?(authority) and uri_tail?(tail)
        end

      [_, tail] ->
        uri_tail?(tail)

      nil ->
        false
    end
  end

  defp uri_tail?(tail), do: uri_bytes?(tail) and path_query?(tail)

  defp uri_authority?(raw) do
    case Regex.run(~r/\A(?:(?<user>[^@]*)@)?(?<host>\[[^\]]+\]|[^:@]*)(?::[0-9]*)?\z/, raw,
           capture: ["user", "host"]
         ) do
      [userinfo, host] ->
        uri_bytes?(userinfo) and not String.contains?(userinfo, ["[", "]"]) and
          (host == "" or host?(host))

      nil ->
        false
    end
  end

  def absolute_form?(raw) do
    case Regex.run(~r/\A([A-Za-z][A-Za-z0-9+.-]*):\/\/([^\/?]+)((?:[\/?].*)?)\z/, raw) do
      [_, scheme, authority, tail] ->
        scheme?(scheme) and authority?(authority) and path_query?(tail)

      _ ->
        false
    end
  end

  def scheme?(scheme) when is_binary(scheme) and byte_size(scheme) in 1..64,
    do: Regex.match?(~r/\A[A-Za-z][A-Za-z0-9+.-]*\z/, scheme)

  def scheme?(_), do: false

  def authority?(value, require_port \\ false)

  def authority?(value, require_port) when is_binary(value) and byte_size(value) in 1..1024 do
    case Regex.run(~r/\A(\[[^\]]+\]|[^:]+)(?::([0-9]+))?\z/, value) do
      [_, host, port] ->
        host?(host) and byte_size(port) <= 5 and String.to_integer(port) <= 65_535

      [_, host] ->
        not require_port and host?(host)

      _ ->
        false
    end
  end

  def authority?(_, _), do: false

  defp host?("[" <> rest) when byte_size(rest) >= 2 do
    if :binary.last(rest) == ?] do
      address = binary_part(rest, 0, byte_size(rest) - 1)

      not String.contains?(address, "%") and
        (strict_ipv6?(address) or
           Regex.match?(~r/\A[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+\z/, address))
    else
      false
    end
  end

  defp host?("[" <> _), do: false

  defp host?(host),
    do: Regex.match?(~r/\A(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+\z/, host)

  defp strict_ipv6?(address) do
    case :inet.parse_strict_address(:binary.bin_to_list(address)) do
      {:ok, tuple} when tuple_size(tuple) == 8 -> true
      _ -> false
    end
  end
end
