defmodule RequestSeal.Idempotency.Store do
  @moduledoc """
  Reference to a caller-owned store implementing `RequestSeal.Idempotency`.
  Build one with `RequestSeal.Idempotency.ETS.store/1` or
  `RequestSeal.Idempotency.Postgres.store/2`.
  """
  @derive {Inspect, only: [:adapter]}
  defstruct [:adapter, :ref]

  @type t :: %__MODULE__{adapter: module(), ref: term()}

  @doc false
  def valid?(%__MODULE__{adapter: adapter} = store) do
    map_size(store) == 3 and is_atom(adapter) and Code.ensure_loaded?(adapter) and
      function_exported?(adapter, :reserve, 3) and
      function_exported?(adapter, :store, 4) and
      function_exported?(adapter, :sweep, 3)
  end

  def valid?(_), do: false
end
