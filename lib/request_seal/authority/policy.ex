# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Authority.Policy do
  @moduledoc """
  Configure origin, key trust, freshness and replay for `RequestSeal.Authority`.
  Inspection shows only the origin and test-key choice.
  """

  alias RequestSeal.{DenySet, Error, KeyHandle, Service}
  alias RequestSeal.Authority.Wire

  @derive {Inspect, only: [:origin, :test_keys]}
  defstruct [:origin, :key_resolver, :freshness, :replay, :test_keys, :require_issued_for, :deny]

  @type t :: %__MODULE__{
          origin: binary(),
          key_resolver: (map() -> {:ok, map()} | :error),
          freshness: %{clock: (-> term()), skew: 0..86_400},
          replay: :not_required | map(),
          test_keys: :reject | :allow,
          require_issued_for: atom() | nil,
          deny: DenySet.t() | nil
        }

  @required [:freshness, :key_resolver, :origin, :replay, :test_keys]
  @read_components ~s[("@method" "@target-uri" "bounded-authority-version" ] <>
                     ~s["bounded-authority-installation" "content-digest")]

  @doc """
  Construct an explicit request policy with the choices in
  `RequestSeal.Service.Policy.new/1`.

  ## Parameters

    * `attrs` - requires `:origin`, `:key_resolver`, `:freshness`, `:replay`,
      and `:test_keys`. Accepts optional `:require_issued_for` and `:deny`.
      An operation replay identity may name any of the five read components.

  ## Returns

    * `{:ok, %RequestSeal.Authority.Policy{}}`.
    * `{:error, %RequestSeal.Error{}}` with `:invalid_policy` at `:input`.

  ## Examples

      iex> attrs = %{origin: "https://authority.example.test", key_resolver: fn _ -> :error end, freshness: %{clock: fn -> 1_700_000_000 end, skew: 0}, replay: :not_required, test_keys: :reject}
      iex> {:ok, policy} = RequestSeal.Authority.Policy.new(attrs)
      iex> policy.origin
      "https://authority.example.test"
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
    Wire.exact_keys?(p, %__MODULE__{}) and Service.Policy.origin?(p.origin) and
      is_function(p.key_resolver, 1) and
      Wire.freshness?(p.freshness) and Wire.replay_policy?(p.replay, @read_components) and
      p.test_keys in [:reject, :allow] and
      KeyHandle.purpose?(p.require_issued_for) and DenySet.valid?(p.deny)
  end

  def valid?(_), do: false

  defp invalid, do: {:error, Error.new(:invalid_policy, :input)}
end
