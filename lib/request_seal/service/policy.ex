# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Service.Policy do
  @moduledoc """
  Configures origin, key trust, freshness and replay for `RequestSeal.Service`.

  Inspection shows only `origin` and `test_keys`.
  """
  alias RequestSeal.Error
  alias RequestSeal.Authority.Wire

  @derive {Inspect, only: [:origin, :test_keys]}
  defstruct [
    :origin,
    :key_resolver,
    :freshness,
    :replay,
    :test_keys,
    require_issued_for: nil,
    deny: nil
  ]

  @type t :: %__MODULE__{
          origin: binary(),
          key_resolver: (map() -> {:ok, map()} | :error),
          freshness: %{clock: (-> term()), skew: 0..86_400},
          replay: :not_required | map(),
          test_keys: :reject | :allow,
          require_issued_for: atom() | nil,
          deny: RequestSeal.DenySet.t() | nil
        }

  @required [:freshness, :key_resolver, :origin, :replay, :test_keys]
  @max_origin_bytes 512
  @read_components ~s[("@method" "@target-uri" "content-digest")]

  @doc """
  Construct a policy or return a bounded invalid-policy error.

  ## Parameters

    * `attrs` - map with exactly these keys:
      * `:origin` - the canonical HTTPS origin: `https://`, a lowercase host
        (or a canonical bracketed IPv6 address), the port only when it is not
        443, no userinfo, path, query, or fragment, at most 512 bytes.
      * `:key_resolver` - arity-one function receiving `%{keyid: keyid}` and
        returning `{:ok, %{key: public_key, principal: principal}}` or
        `:error`. `key` is an Ed25519 `RequestSeal.PublicKey`; `principal`
        is the caller's stable identity for that credential, a 1..256-byte
        binary that survives credential rotation. The result may also carry
        `:issued_for` (a purpose atom) and `:credential_id` (1..256 bytes).
      * `:require_issued_for` - optional purpose atom. The resolved purpose must
        equal this value. The default `nil` requires a resolver result without
        `:issued_for`.
      * `:deny` - optional `RequestSeal.DenySet` checked before cryptography.
      * `:freshness` - map of exactly `:clock` (arity zero, returning Unix
        seconds as an integer, or a `{lower, upper}` pair of integers when the
        caller trusts an interval; the window is checked at its upper end) and
        `:skew` (0..86,400 seconds).
      * `:replay` - `:not_required` or a `RequestSeal.Policy` replay map in
        either form. With a caller `commitment`, the claim runs once after every
        profile check with facts `profile`, `identifier` (the nonce), `keyid`,
        `principal`, `created` and `expires`. If the resolver supplied a
        credential identifier, facts include `credential_id` and `issued_for`.
        With `scope:` the library builds the key. Use `:principal` for the
        resolved principal, `:key` for the resolved public key, or
        `:credential` for the credential identifier and purpose. The
        identity is `:nonce` or `{:operation, mandatory}` over the read shape's
        identifiers (`"@method"`, `"@target-uri"`, `"content-digest"`).
      * `:test_keys` - `:reject` (published test keys are refused) or `:allow`.

  ## Returns

    * `{:ok, %RequestSeal.Service.Policy{}}`.
    * `{:error, %RequestSeal.Error{}}` - always reason `:invalid_policy`,
      layer `:input`, for a missing, unknown, or invalid key, or a non-map
      argument. Meanings: `RequestSeal.Error`.

  ## Examples

      iex> {public, _secret} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, key} = RequestSeal.PublicKey.import({:ed25519, public}, :raw)
      iex> attrs = %{
      ...>   origin: "https://management.example.test",
      ...>   key_resolver: fn
      ...>     %{keyid: "operator-key"} -> {:ok, %{key: key, principal: "operator"}}
      ...>     _ -> :error
      ...>   end,
      ...>   freshness: %{clock: fn -> System.system_time(:second) end, skew: 5},
      ...>   replay: :not_required,
      ...>   test_keys: :reject
      ...> }
      iex> {:ok, policy} = RequestSeal.Service.Policy.new(attrs)
      iex> {policy.origin, policy.test_keys}
      {"https://management.example.test", :reject}
      iex> {:error, error} = RequestSeal.Service.Policy.new(%{attrs | origin: "https://Management.example.test:443"})
      iex> {error.reason, error.layer}
      {:invalid_policy, :input}
  """
  @spec new(map()) :: {:ok, t()} | {:error, Error.t()}
  def new(attrs) when is_map(attrs) and not is_struct(attrs) do
    if Enum.sort(Map.keys(Map.drop(attrs, [:require_issued_for, :deny]))) == @required do
      policy = struct(__MODULE__, attrs)
      if valid?(policy), do: {:ok, policy}, else: invalid()
    else
      invalid()
    end
  end

  def new(_), do: invalid()

  @doc false
  def valid?(%__MODULE__{} = p) do
    Wire.exact_keys?(p, %__MODULE__{}) and origin?(p.origin) and
      is_function(p.key_resolver, 1) and
      Wire.freshness?(p.freshness) and Wire.replay_policy?(p.replay, @read_components) and
      p.test_keys in [:reject, :allow] and
      RequestSeal.KeyHandle.purpose?(p.require_issued_for) and
      RequestSeal.DenySet.valid?(p.deny)
  end

  def valid?(_), do: false

  @doc false
  # The admitted origin: canonical by construction, so the signed target is a
  # byte comparison against `origin <> raw_target`.
  def origin?(origin) when is_binary(origin) and byte_size(origin) <= @max_origin_bytes do
    uri = URI.parse(origin)

    with false <- String.contains?(origin, "%"),
         false <- Regex.match?(~r/[\s\p{C}]/u, origin),
         "https" <- uri.scheme,
         nil <- uri.userinfo,
         true <- uri.path in [nil, ""],
         nil <- uri.query,
         nil <- uri.fragment,
         {:ok, host} <- canonical_host(uri.host),
         true <- is_integer(uri.port) and uri.port in 1..65_535 do
      authority = if uri.port == 443, do: host, else: host <> ":" <> Integer.to_string(uri.port)
      origin == "https://" <> authority
    else
      _ -> false
    end
  rescue
    _ -> false
  end

  def origin?(_), do: false

  defp canonical_host(host) when is_binary(host) and host != "" do
    if String.contains?(host, ":") do
      with {:ok, address} <- :inet.parse_address(String.to_charlist(host)),
           8 <- tuple_size(address),
           ^host <- address |> :inet.ntoa() |> List.to_string() do
        {:ok, "[" <> host <> "]"}
      else
        _ -> :error
      end
    else
      if host == String.downcase(host), do: {:ok, host}, else: :error
    end
  end

  defp canonical_host(_), do: :error

  defp invalid, do: {:error, Error.new(:invalid_policy, :input)}
end
