defmodule RequestSeal.Idempotency.Reservation do
  @moduledoc """
  The current reservation to pass to `RequestSeal.Idempotency.store/4`.
  Adapters fence completion with the token so a replaced lease cannot write.
  """
  alias RequestSeal.Idempotency.Record

  @derive {Inspect, only: []}
  @enforce_keys [:record, :token]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{record: Record.t(), token: <<_::128>>}

  @doc false
  def valid?(%__MODULE__{record: record, token: <<_::128>>} = reservation),
    do: map_size(reservation) == 3 and Record.valid?(record)

  def valid?(_), do: false
end
