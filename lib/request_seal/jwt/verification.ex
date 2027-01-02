defmodule RequestSeal.JWT.Verification do
  @moduledoc """
  A signed JWT that satisfied the enrolled issuer's policy.

  Read authenticated claims explicitly from `:claims`. Inspection omits their
  values. `:checked_at` is the latest second in the accepted clock reading.
  The application decides subject attribution and authorization.
  """
  @derive {Inspect, only: [:profile, :algorithm, :crypto, :checked_at, :replay, :authorization]}
  @enforce_keys [:profile, :algorithm, :checked_at, :claims]
  defstruct @enforce_keys ++
              [crypto: :valid, replay: :not_required, authorization: :not_evaluated]

  @type t :: %__MODULE__{
          profile: :jwt,
          algorithm: binary(),
          crypto: :valid,
          checked_at: non_neg_integer(),
          replay: :not_required | :claimed,
          authorization: :not_evaluated,
          claims: %{binary() => term()}
        }
end
