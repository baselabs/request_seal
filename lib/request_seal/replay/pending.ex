defmodule RequestSeal.Replay.Pending do
  @moduledoc """
  A derived replay claim awaiting a caller's spend.

  `claim` holds the namespace, encoded key, and exclusive retention end.
  The pending value also retains the selected store, timeout, and the signed
  freshness facts and policy clocks that `RequestSeal.Replay.spend/1` uses.
  Keep the value in trusted application code and pass it through unchanged.
  Inspection omits the claim, store reference, and clocks.
  """
  alias RequestSeal.Replay.{Claim, Store}

  @derive {Inspect, only: []}
  @enforce_keys [:claim, :store, :timeout, :clocks, :freshness]
  defstruct @enforce_keys

  @type freshness :: %{
          now: non_neg_integer(),
          checked?: true,
          created: non_neg_integer() | nil,
          expires: non_neg_integer() | nil,
          max_age: pos_integer() | nil,
          skew: 0..86_400
        }

  @type t :: %__MODULE__{
          claim: Claim.t(),
          store: Store.t(),
          timeout: 1..300_000,
          clocks: [(-> non_neg_integer() | {non_neg_integer(), non_neg_integer()})],
          freshness: [freshness()]
        }
end
