defmodule RequestSeal.Replay.Pending do
  @moduledoc """
  An unspent replay claim derived from authenticated input.

  Pass the value returned by verification to `RequestSeal.Replay.spend/1`.
  It carries the derived `claim`, the configured store and timeout, and the
  trusted clock and signed freshness facts used to recheck the claim. Keep it
  in trusted caller code and treat it as read-only. Inspection omits its fields.
  """
  @derive {Inspect, only: []}
  @enforce_keys [:claim, :store, :timeout, :clock, :freshness]
  defstruct @enforce_keys

  @type window :: %{
          created: integer() | nil,
          expires: integer() | nil,
          max_age: pos_integer() | nil,
          skew: non_neg_integer()
        }

  @type t :: %__MODULE__{
          claim: RequestSeal.Replay.Claim.t(),
          store: RequestSeal.Replay.Store.t(),
          timeout: 1..300_000,
          clock: (-> integer() | {integer(), integer()}),
          freshness: [window()]
        }
end
