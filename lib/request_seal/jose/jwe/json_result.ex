defmodule RequestSeal.JOSE.JWE.JsonResult do
  @moduledoc "Authenticated content and protected metadata from the configured JWE JSON recipient."
  @derive {Inspect, only: [:recipient_integrity, :origin, :principal, :authorization]}
  defstruct [
    :serialization,
    :algorithm,
    :encryption,
    :header,
    :protected,
    :plaintext,
    :object,
    :aad,
    recipient_integrity: :valid,
    origin: :unbound,
    principal: :unattributed,
    authorization: :not_evaluated
  ]

  @type t :: %__MODULE__{
          serialization: :flattened | :general,
          algorithm: binary(),
          encryption: binary(),
          header: map(),
          protected: binary(),
          plaintext: binary(),
          object: map() | nil,
          aad: binary() | nil,
          recipient_integrity: :valid,
          origin: :unbound,
          principal: :unattributed,
          authorization: :not_evaluated
        }
end
