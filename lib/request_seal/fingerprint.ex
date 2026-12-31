defmodule RequestSeal.Fingerprint do
  @moduledoc """
  Domain-separated, length-prefixed SHA-256 over an ordered list of binaries.

  `digest/2` hashes `domain || LP(field_1) || LP(field_2) || …`, where `LP(x)`
  is the four-byte big-endian byte count of `x` followed by `x`. The length
  prefix makes the field boundaries part of the input, so `["ab", "c"]` and
  `["a", "bc"]` differ, and the domain separates every use of this digest from
  every other. The result is 32 bytes.

  Inputs are bounded: a domain of 1..64 bytes of printable ASCII, 1..256
  fields, each a binary of at most 1,048,576 bytes. For a larger ordered
  projection, use `init/2`, `update/3`, and `finish/1`.
  """

  @max_fields 256
  @max_field_bytes 1_048_576
  @max_length32 0xFFFF_FFFF
  @max_stream_length32 0xFF_FFFF
  @stream_bytes 1_073_741_824
  @stream_fields 65_536
  @stream_byte_ceiling 1_099_511_627_776
  @stream_field_ceiling 1_048_576

  defmodule State do
    @moduledoc false
    @derive {Inspect, only: []}
    @enforce_keys [:context, :length, :bytes_left, :fields_left]
    defstruct [:context, :length, :bytes_left, :fields_left, has_field: false]
  end

  @typedoc "Immutable VM-local state for incremental framed SHA-256."
  @opaque state :: %State{
            context: term(),
            length: 4 | 8,
            bytes_left: non_neg_integer(),
            fields_left: non_neg_integer(),
            has_field: boolean()
          }

  @doc """
  Hash an ordered list of binaries under a domain separator.

  ## Parameters

    * `domain` - 1..64 bytes of printable ASCII (0x20 to 0x7E), chosen by the caller
      for one purpose and never reused for another.
    * `fields` - a list of 1..256 binaries, each at most 1,048,576 bytes, in the
      order the caller defines.

  ## Returns

    * `{:ok, digest}` - 32 bytes.
    * `{:error, :invalid_input}` - a domain or field outside the bounds, a
      non-binary field, or an empty list.

  ## Examples

      iex> {:ok, a} = RequestSeal.Fingerprint.digest("example v1", ["ab", "c"])
      iex> {:ok, b} = RequestSeal.Fingerprint.digest("example v1", ["a", "bc"])
      iex> byte_size(a) == 32 and a != b
      true
      iex> RequestSeal.Fingerprint.digest("example v1", ["ab", "c"]) ==
      ...>   {:ok, :crypto.hash(:sha256, "example v1" <> <<2::32, "ab", 1::32, "c">>)}
      true
      iex> RequestSeal.Fingerprint.digest("", ["a"])
      {:error, :invalid_input}
      iex> RequestSeal.Fingerprint.digest("example v1", [])
      {:error, :invalid_input}
  """
  @spec digest(binary(), [binary()]) :: {:ok, <<_::256>>} | {:error, :invalid_input}
  def digest(domain, fields) when is_binary(domain) and is_list(fields) do
    with true <- domain?(domain),
         {:ok, data} <- frame(fields, @max_fields * @max_field_bytes) do
      {:ok, :crypto.hash(:sha256, [domain | data])}
    else
      _ -> {:error, :invalid_input}
    end
  end

  def digest(_, _), do: {:error, :invalid_input}

  @doc false
  def equal?(<<_::256>> = left, <<_::256>> = right), do: :crypto.hash_equals(left, right)
  def equal?(_, _), do: false

  @doc """
  Start an incremental framed SHA-256 fingerprint.

  ## Parameters

    * `domain` - 1 to 64 printable ASCII bytes.
    * `opts` - `length:` fixes the big-endian field length width, 4 or 8
      bytes (default 4). `max_bytes:` is the total field payload budget
      (0 to 1,099,511,627,776, default 1,073,741,824). `max_fields:` is the field
      count budget (1 to 1,048,576, default 65,536).

  ## Returns

    * `{:ok, state}` - a VM-local immutable hash state.
    * `{:error, :invalid_input}` - invalid domain or options.

  ## Examples

      iex> {:ok, state} = RequestSeal.Fingerprint.init("projection v1", length: 8)
      iex> {:ok, state} = RequestSeal.Fingerprint.update(state, "path", [])
      iex> {:ok, state} = RequestSeal.Fingerprint.update(state, {4, ["da", "ta"]}, [])
      iex> {:ok, digest} = RequestSeal.Fingerprint.finish(state)
      iex> digest == :crypto.hash(:sha256,
      ...>   <<0, "request-seal fingerprint 64 v1", 0, 13, "projection v1",
      ...>     4::64, "path", 4::64, "data">>)
      true
  """
  @spec init(binary(), keyword()) :: {:ok, state()} | {:error, :invalid_input}
  def init(domain, opts) when is_binary(domain) do
    with true <- domain?(domain) and options?(opts, [:length, :max_bytes, :max_fields]),
         width when width in [4, 8] <- Keyword.get(opts, :length, 4),
         bytes when is_integer(bytes) and bytes in 0..@stream_byte_ceiling <-
           Keyword.get(opts, :max_bytes, @stream_bytes),
         fields when is_integer(fields) and fields in 1..@stream_field_ceiling <-
           Keyword.get(opts, :max_fields, @stream_fields) do
      prefix =
        if width == 4,
          do: domain,
          else: <<0, "request-seal fingerprint 64 v1", 0, byte_size(domain), domain::binary>>

      context = :crypto.hash_update(:crypto.hash_init(:sha256), prefix)
      {:ok, %State{context: context, length: width, bytes_left: bytes, fields_left: fields}}
    else
      _ -> {:error, :invalid_input}
    end
  end

  def init(_, _), do: {:error, :invalid_input}

  @doc """
  Append one framed field to an incremental fingerprint.

  ## Parameters

    * `state` - an incremental state from this module.
    * `field` - a binary or `{byte_count, enumerable}`. Each enumerated chunk
      must be a nonempty binary, and their byte sizes must sum to the count.
      Use an empty enumerable for a zero-byte field. The count must fit the
      prefix width and remaining payload budget before enumeration begins.
      Four-byte streams additionally limit each field to 16,777,215 bytes
      so its count starts with a zero byte. Use eight-byte streams for larger fields.
    * `opts` - an empty list. Every field uses the width selected at initialization.

  ## Returns

    * `{:ok, state}` - the updated state. The original can be reused.
    * `{:error, :invalid_input}` - malformed input, options, excess budget, or a
      chunk sequence that disagrees with its count.

  The caller selects the field order.
  See `init/2` for an example.
  """
  @spec update(state(), binary() | {non_neg_integer(), Enumerable.t()}, keyword()) ::
          {:ok, state()} | {:error, :invalid_input}
  def update(%State{fields_left: fields, length: width} = state, field, [])
      when fields > 0 and width in [4, 8] do
    with {count, chunks} <- field_chunks(field),
         true <- is_integer(count) and count >= 0 and count <= state.bytes_left,
         true <- width == 8 or count <= @max_stream_length32,
         context = :crypto.hash_update(state.context, <<count::size(width * 8)>>),
         {context, 0} <- Enum.reduce_while(chunks, {context, count}, &hash_chunk/2) do
      {:ok,
       %{
         state
         | context: context,
           bytes_left: state.bytes_left - count,
           fields_left: fields - 1,
           has_field: true
       }}
    else
      _ -> {:error, :invalid_input}
    end
  rescue
    _ -> {:error, :invalid_input}
  end

  def update(_, _, _), do: {:error, :invalid_input}

  @doc """
  Return the 32-byte SHA-256 for an incremental state containing at least one field.

  ## Parameters

    * `state` - the state after appending the last field.

  ## Returns

    * `{:ok, digest}` - the exact digest bytes.
    * `{:error, :invalid_input}` - an empty or invalid state.

  See `init/2` for an example.
  """
  @spec finish(state()) :: {:ok, <<_::256>>} | {:error, :invalid_input}
  def finish(%State{has_field: true, context: context}) do
    {:ok, :crypto.hash_final(context)}
  rescue
    _ -> {:error, :invalid_input}
  end

  def finish(_), do: {:error, :invalid_input}

  defp field_chunks(""), do: {0, []}
  defp field_chunks(bytes) when is_binary(bytes), do: {byte_size(bytes), [bytes]}
  defp field_chunks({count, chunks}), do: {count, chunks}
  defp field_chunks(_), do: :error

  defp hash_chunk(bytes, {context, left})
       when is_binary(bytes) and byte_size(bytes) > 0 and byte_size(bytes) <= left,
       do: {:cont, {:crypto.hash_update(context, bytes), left - byte_size(bytes)}}

  defp hash_chunk(_, _), do: {:halt, :error}

  defp options?(opts, allowed) do
    is_list(opts) and Keyword.keyword?(opts) and
      length(opts) == length(Enum.uniq(Keyword.keys(opts))) and
      Enum.all?(Keyword.keys(opts), &(&1 in allowed))
  end

  @doc """
  Length-prefix one binary: its four-byte big-endian byte count, then its bytes.

  ## Parameters

    * `bytes` - a binary of at most 4,294,967,295 bytes.

  ## Returns

    * The prefixed binary.

  ## Examples

      iex> RequestSeal.Fingerprint.prefixed("abc")
      <<0, 0, 0, 3, "abc">>
  """
  @spec prefixed(binary()) :: binary()
  def prefixed(bytes) when is_binary(bytes) and byte_size(bytes) <= @max_length32,
    do: <<byte_size(bytes)::32, bytes::binary>>

  @doc """
  Prefix bytes with their canonical decimal byte count and one separator byte.

  ## Parameters

    * `bytes` - a binary of at most 4,294,967,295 bytes.
    * `opts` - `format: :decimal` and `separator:` with a byte integer outside
      ASCII 0 to 9. The separator may also appear inside the payload.

  ## Returns

    * the framed binary, or `:error` for invalid input or options.

  ## Examples

      iex> RequestSeal.Fingerprint.prefixed("é:x", format: :decimal, separator: ?:)
      "4:é:x"
  """
  @spec prefixed(binary(), keyword()) :: binary() | :error
  def prefixed(bytes, opts) when is_binary(bytes) and byte_size(bytes) <= @max_length32 do
    case decimal_separator(opts) do
      {:ok, separator} -> Integer.to_string(byte_size(bytes)) <> <<separator, bytes::binary>>
      :error -> :error
    end
  end

  def prefixed(_, _), do: :error

  @doc """
  Read one length-prefixed binary from the front of `bytes`.

  ## Parameters

    * `bytes` - a binary beginning with a four-byte big-endian count.
    * `max` - the largest count accepted (default 1,048,576).

  ## Returns

    * `{:ok, value, rest}` - the value and the remaining bytes.
    * `:error` - fewer than four bytes, a count above `max`, or fewer bytes
      than the count announces.

  ## Examples

      iex> RequestSeal.Fingerprint.read_prefixed(<<0, 0, 0, 3, "abc", "rest">>)
      {:ok, "abc", "rest"}
      iex> RequestSeal.Fingerprint.read_prefixed(<<0, 0, 0, 9, "abc">>)
      :error
      iex> RequestSeal.Fingerprint.read_prefixed(<<0, 0, 0, 3, "abc">>, 2)
      :error
  """
  @spec read_prefixed(binary(), non_neg_integer()) :: {:ok, binary(), binary()} | :error
  def read_prefixed(bytes, max \\ @max_field_bytes)

  def read_prefixed(<<count::32, rest::binary>>, max)
      when is_integer(max) and count <= max and byte_size(rest) >= count do
    <<value::binary-size(^count), tail::binary>> = rest
    {:ok, value, tail}
  end

  def read_prefixed(_, _), do: :error

  @doc """
  Read one canonical decimal-length frame from the front of a binary.

  ## Parameters

    * `bytes` - decimal length, separator, field bytes, and optional trailing bytes.
    * `max` - nonnegative byte count limit, up to the codec's 32-bit ceiling.
    * `opts` - the decimal format and separator used by `prefixed/2`.

  ## Returns

    * `{:ok, value, rest}` - the field bytes and untouched remainder.
    * `:error` - invalid options, a noncanonical, excessive or missing count,
      missing separator, or a truncated field.

  ## Examples

      iex> RequestSeal.Fingerprint.read_prefixed("4:é:x0:", 4, format: :decimal, separator: ?:)
      {:ok, "é:x", "0:"}
      iex> RequestSeal.Fingerprint.read_prefixed("00:", 4, format: :decimal, separator: ?:)
      :error
  """
  @spec read_prefixed(binary(), non_neg_integer(), keyword()) ::
          {:ok, binary(), binary()} | :error
  def read_prefixed(bytes, max, opts)
      when is_binary(bytes) and is_integer(max) and max in 0..@max_length32 do
    case decimal_separator(opts) do
      {:ok, separator} -> read_decimal(bytes, separator, max, 0)
      :error -> :error
    end
  end

  def read_prefixed(_, _, _), do: :error

  defp decimal_separator(opts) do
    with true <- options?(opts, [:format, :separator]),
         :decimal <- opts[:format],
         separator
         when is_integer(separator) and separator in 0..255 and
                separator not in ?0..?9 <- opts[:separator] do
      {:ok, separator}
    else
      _ -> :error
    end
  end

  defp read_decimal(<<?0, byte, rest::binary>>, separator, _, 0) when byte == separator,
    do: {:ok, "", rest}

  defp read_decimal(<<byte, rest::binary>>, separator, _, count)
       when byte == separator and count > 0 and byte_size(rest) >= count do
    <<value::binary-size(^count), tail::binary>> = rest
    {:ok, value, tail}
  end

  defp read_decimal(<<digit, rest::binary>>, separator, max, count)
       when digit in ?0..?9 and (count > 0 or digit != ?0) do
    count = count * 10 + digit - ?0
    if count <= max, do: read_decimal(rest, separator, max, count), else: :error
  end

  defp read_decimal(_, _, _, _), do: :error

  @doc false
  def domain?(domain) when is_binary(domain) and byte_size(domain) in 1..64,
    do: Enum.all?(:binary.bin_to_list(domain), &(&1 in 32..126))

  def domain?(_), do: false

  @doc false
  def mac_label?(label) do
    domain?(label) and :binary.match(label, " ") != :nomatch and
      not String.starts_with?(label, [~s["], "request-seal "])
  end

  @doc false
  def frame(fields, max_total), do: frame(fields, max_total, @max_fields, [])

  defp frame([], _, _, [_ | _] = framed), do: {:ok, Enum.reverse(framed)}

  defp frame([field | rest], remaining, count, framed)
       when count > 0 and is_binary(field) and byte_size(field) <= @max_field_bytes and
              byte_size(field) <= remaining do
    size = byte_size(field)
    frame(rest, remaining - size, count - 1, [[<<size::32>>, field] | framed])
  end

  defp frame(_, _, _, _), do: :error
end
