defmodule RequestSeal.Journal.Store do
  @moduledoc """
  Reference to a caller-owned `RequestSeal.Journal` adapter. Build one with
  `RequestSeal.Journal.ETS.store/1` or `RequestSeal.Journal.Postgres.store/2`.
  """
  @derive {Inspect, only: [:adapter]}
  defstruct [:adapter, :ref]

  @type t :: %__MODULE__{adapter: module(), ref: term()}

  @doc false
  def valid?(%__MODULE__{adapter: adapter} = store) do
    map_size(store) == 3 and is_atom(adapter) and Code.ensure_loaded?(adapter) and
      function_exported?(adapter, :record, 3) and
      function_exported?(adapter, :load, 3) and
      function_exported?(adapter, :sent, 4) and
      function_exported?(adapter, :outcome, 5) and
      function_exported?(adapter, :sweep, 3)
  end

  def valid?(_), do: false
end
