defmodule RequestSeal.JOSE.JWS.JsonResult do
  @moduledoc "Verified JWS JSON payload and ordered evidence for every configured signature."
  @derive {Inspect, only: [:crypto, :principal, :authorization]}
  defstruct [
    :serialization,
    :payload,
    :signatures,
    crypto: :valid,
    principal: :unattributed,
    authorization: :not_evaluated
  ]

  @type signature :: %{algorithm: binary(), header: map(), protected: binary()}
  @type t :: %__MODULE__{
          serialization: :flattened | :general,
          payload: binary(),
          signatures: nonempty_list(signature()),
          crypto: :valid,
          principal: :unattributed,
          authorization: :not_evaluated
        }
end
