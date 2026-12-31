defmodule RequestSeal.Journal.Entry do
  @moduledoc """
  A scoped journal snapshot with ordered fields, retained body and send attempts.

  Build an entry with `RequestSeal.Journal.entry/2`. Inspection hides request
  fields, body, signer pins and attempt digests.
  """
  alias RequestSeal.{DenySet, Fingerprint}
  alias RequestSeal.Message.Validation

  @derive {Inspect, only: [:retain_until]}
  @enforce_keys [
    :namespace,
    :operation_key,
    :digest,
    :method,
    :target,
    :fields,
    :body,
    :retain_until
  ]
  defstruct @enforce_keys ++ [signer: nil, attempts: []]

  @type outcome :: :answered | :refused | :unknown
  @type attempt :: {pos_integer(), <<_::256>>, non_neg_integer(), outcome() | nil}
  @type t :: %__MODULE__{
          namespace: binary(),
          operation_key: binary(),
          digest: <<_::256>>,
          method: binary(),
          target: binary(),
          fields: [{binary(), binary()}],
          body: binary(),
          retain_until: non_neg_integer(),
          signer: nil | %{optional(:keyid) => binary(), optional(:thumbprint) => binary()},
          attempts: [attempt()]
        }

  @domain "request-seal journal v1"
  @max_clock 253_402_300_799
  @max_fields 256
  @max_blob 1_048_576
  @max_target 17_480
  @max_attempts 64
  @outcomes [:answered, :refused, :unknown]

  @doc "Check the entry's shape and bounds. The journal verifies its digest on load."
  @spec valid?(term()) :: boolean()
  def valid?(%__MODULE__{} = entry) do
    Validation.exact_struct?(entry, __MODULE__) and bounded?(entry.namespace) and
      bounded?(entry.operation_key) and match?(<<_::256>>, entry.digest) and
      Validation.token?(entry.method, 64) and is_binary(entry.target) and
      byte_size(entry.target) in 1..@max_target and fields?(entry.fields) and
      is_binary(entry.body) and byte_size(entry.body) <= @max_blob and
      clock?(entry.retain_until) and signer?(entry.signer) and attempts?(entry.attempts)
  end

  def valid?(_), do: false

  @doc false
  def bounded?(bytes), do: is_binary(bytes) and byte_size(bytes) in 1..256

  @doc false
  def clock?(value), do: is_integer(value) and value in 0..@max_clock

  @doc false
  def attempt_number?(value), do: is_integer(value) and value in 1..@max_attempts

  @doc false
  def key(entry), do: {entry.namespace, entry.operation_key}

  @doc false
  def reference(entry), do: {entry.namespace, entry.operation_key, entry.digest}

  @doc false
  def compute(method, target, operation_key, fields, body, signer) do
    with {:ok, bytes} <- block(fields) do
      parts = [method, target, operation_key, bytes, body]
      parts = if signer == nil, do: parts, else: parts ++ [signer_block(signer)]
      Fingerprint.digest(@domain, parts)
    end
  end

  @doc false
  def block(fields) do
    parts = framed_fields(fields)

    if IO.iodata_length(parts) <= @max_blob,
      do: {:ok, IO.iodata_to_binary(parts)},
      else: :error
  end

  @doc false
  def encode_contents(%__MODULE__{} = entry) do
    IO.iodata_to_binary([
      Fingerprint.prefixed(entry.method),
      Fingerprint.prefixed(entry.target),
      decimal_field(length(entry.fields)),
      framed_fields(entry.fields),
      Fingerprint.prefixed(entry.body),
      if(entry.signer == nil, do: [], else: Fingerprint.prefixed(signer_block(entry.signer)))
    ])
  end

  @doc false
  def decode_contents(bytes) do
    with {:ok, method, rest} <- Fingerprint.read_prefixed(bytes, 64),
         {:ok, target, rest} <- Fingerprint.read_prefixed(rest, @max_target),
         {:ok, count, rest} when count <= @max_fields <- read_decimal(rest, 3),
         {:ok, fields, rest} <- read_fields(rest, count, @max_blob, []),
         {:ok, body, rest} <- Fingerprint.read_prefixed(rest, @max_blob),
         {:ok, signer} <- read_signer(rest) do
      {:ok, %{method: method, target: target, fields: fields, body: body, signer: signer}}
    else
      _ -> :error
    end
  end

  @doc false
  def encode_attempts(attempts) do
    IO.iodata_to_binary([
      decimal_field(length(attempts)),
      Enum.map(attempts, fn {number, digest, sent_at, outcome} ->
        [
          decimal_field(number),
          Fingerprint.prefixed(digest),
          decimal_field(sent_at),
          Fingerprint.prefixed(if(outcome == nil, do: "", else: Atom.to_string(outcome)))
        ]
      end)
    ])
  end

  @doc false
  def decode_attempts(bytes) do
    with {:ok, count, rest} when count <= @max_attempts <- read_decimal(bytes, 2),
         {:ok, attempts} <- read_attempts(rest, count, 1, []) do
      {:ok, attempts}
    else
      _ -> :error
    end
  end

  @doc false
  def append_attempt(attempts, {digest, sent_at}) do
    number = length(attempts) + 1

    cond do
      List.keymember?(attempts, :answered, 3) -> {:error, :already_answered}
      number > @max_attempts -> {:error, :full}
      true -> {{:ok, number}, attempts ++ [{number, digest, sent_at, nil}]}
    end
  end

  @doc false
  def classify_attempt(attempts, number, outcome) do
    case Enum.at(attempts, number - 1) do
      {^number, digest, sent_at, nil} ->
        {:classified, List.replace_at(attempts, number - 1, {number, digest, sent_at, outcome})}

      {^number, _, _, _} ->
        :already_classified

      nil ->
        :not_found
    end
  end

  @doc false
  def signer?(nil), do: true

  def signer?(signer) when is_map(signer) and not is_struct(signer) do
    map_size(signer) in 1..2 and
      Enum.all?(signer, fn
        {:keyid, value} -> is_binary(value) and byte_size(value) in 1..1024
        {:thumbprint, value} -> DenySet.thumbprint?(value)
        _ -> false
      end)
  end

  def signer?(_), do: false

  defp fields?(fields) when is_list(fields) and length(fields) <= @max_fields do
    Enum.all?(fields, fn
      {name, value} -> Validation.token?(name, 256) and Validation.field_value?(value)
      _ -> false
    end) and match?({:ok, _}, block(fields))
  end

  defp fields?(_), do: false

  defp attempts?(attempts) when is_list(attempts) and length(attempts) <= @max_attempts do
    attempts
    |> Enum.with_index(1)
    |> Enum.all?(fn
      {{number, <<_::256>>, sent_at, outcome}, number} ->
        clock?(sent_at) and (outcome == nil or outcome in @outcomes)

      _ ->
        false
    end)
  end

  defp attempts?(_), do: false

  defp framed_fields(fields) do
    Enum.map(fields, fn {name, value} ->
      [Fingerprint.prefixed(name), Fingerprint.prefixed(value)]
    end)
  end

  defp signer_block(signer) do
    Fingerprint.prefixed(Map.get(signer, :keyid, "")) <>
      Fingerprint.prefixed(Map.get(signer, :thumbprint, ""))
  end

  defp read_signer(""), do: {:ok, nil}

  defp read_signer(bytes) do
    with {:ok, block, ""} <- Fingerprint.read_prefixed(bytes, 1_075),
         {:ok, keyid, rest} <- Fingerprint.read_prefixed(block, 1_024),
         {:ok, thumbprint, ""} <- Fingerprint.read_prefixed(rest, 43),
         signer =
           Map.new(Enum.reject([keyid: keyid, thumbprint: thumbprint], &(elem(&1, 1) == ""))),
         true <- signer?(signer) do
      {:ok, signer}
    else
      _ -> :error
    end
  end

  defp read_fields(rest, 0, _budget, fields), do: {:ok, Enum.reverse(fields), rest}
  defp read_fields(_, _, budget, _) when budget < 8, do: :error

  defp read_fields(bytes, count, budget, fields) do
    with {:ok, name, rest} <- Fingerprint.read_prefixed(bytes, min(budget - 8, 256)),
         true <- Validation.token?(name, 256),
         left = budget - 8 - byte_size(name),
         {:ok, value, rest} <- Fingerprint.read_prefixed(rest, min(left, 65_536)),
         true <- Validation.field_value?(value) do
      read_fields(rest, count - 1, left - byte_size(value), [{name, value} | fields])
    else
      _ -> :error
    end
  end

  defp read_attempts("", 0, _number, attempts), do: {:ok, Enum.reverse(attempts)}
  defp read_attempts(_, 0, _, _), do: :error

  defp read_attempts(bytes, count, number, attempts) do
    with {:ok, ^number, rest} <- read_decimal(bytes, 2),
         {:ok, <<_::256>> = digest, rest} <- Fingerprint.read_prefixed(rest, 32),
         {:ok, sent_at, rest} when sent_at <= @max_clock <- read_decimal(rest, 12),
         {:ok, value, rest} <- Fingerprint.read_prefixed(rest, 8),
         {:ok, outcome} <- read_outcome(value) do
      read_attempts(rest, count - 1, number + 1, [{number, digest, sent_at, outcome} | attempts])
    else
      _ -> :error
    end
  end

  defp read_outcome(""), do: {:ok, nil}
  defp read_outcome("answered"), do: {:ok, :answered}
  defp read_outcome("refused"), do: {:ok, :refused}
  defp read_outcome("unknown"), do: {:ok, :unknown}
  defp read_outcome(_), do: :error

  defp decimal_field(value), do: value |> Integer.to_string() |> Fingerprint.prefixed()

  defp read_decimal(bytes, max) do
    with {:ok, digits, rest} <- Fingerprint.read_prefixed(bytes, max),
         {value, ""} when value >= 0 <- Integer.parse(digits),
         true <- digits == Integer.to_string(value) do
      {:ok, value, rest}
    else
      _ -> :error
    end
  end
end
