# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Authority.Response.Policy do
  @moduledoc """
  Configure key trust and freshness for `RequestSeal.Authority.Response`.
  Inspection shows only the test-key choice.
  """

  alias RequestSeal.Error
  alias RequestSeal.Authority.Wire

  @derive {Inspect, only: [:test_keys]}
  defstruct [:key_resolver, :freshness, :test_keys]

  @type t :: %__MODULE__{
          key_resolver: (map() -> {:ok, map()} | :error),
          freshness: %{clock: (-> term()), skew: 0..86_400},
          test_keys: :reject | :allow
        }

  @doc """
  Construct a policy for verifying a response.

  ## Parameters

    * `attrs` - exactly `:key_resolver`, `:freshness` and `:test_keys`.
      Each has the form described in `RequestSeal.Service.Policy.new/1`.
      The resolver returns a key without an `:issued_for` entry.

  ## Returns

    * `{:ok, %RequestSeal.Authority.Response.Policy{}}`.
    * `{:error, %RequestSeal.Error{}}` with `:invalid_policy` at `:input`.

  ## Examples

      iex> attrs = %{key_resolver: fn _ -> :error end, freshness: %{clock: fn -> 1_700_000_000 end, skew: 0}, test_keys: :reject}
      iex> {:ok, policy} = RequestSeal.Authority.Response.Policy.new(attrs)
      iex> policy.test_keys
      :reject
  """
  @spec new(map()) :: {:ok, t()} | {:error, Error.t()}
  def new(%{key_resolver: _, freshness: _, test_keys: _} = attrs)
      when map_size(attrs) == 3 and not is_struct(attrs) do
    policy = struct(__MODULE__, attrs)
    if valid?(policy), do: {:ok, policy}, else: invalid()
  end

  def new(_), do: invalid()

  @doc false
  def valid?(%__MODULE__{} = p),
    do:
      Wire.exact_keys?(p, %__MODULE__{}) and is_function(p.key_resolver, 1) and
        Wire.freshness?(p.freshness) and
        p.test_keys in [:reject, :allow]

  def valid?(_), do: false

  defp invalid, do: {:error, Error.new(:invalid_policy, :input)}
end
