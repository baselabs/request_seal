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

  @typedoc "Whether verification atomically claimed the token ID."
  @type replay :: :not_required | :claimed

  @typedoc "The verified claims profile, including the full draft identifier for ID-JAG."
  @type profile :: :jwt | :rfc7523_client_authentication | :rfc7523_authorization_grant | binary()

  @type t :: %__MODULE__{
          profile: profile(),
          algorithm: binary(),
          crypto: :valid,
          checked_at: non_neg_integer(),
          replay: replay(),
          authorization: :not_evaluated,
          claims: %{binary() => term()}
        }
end
