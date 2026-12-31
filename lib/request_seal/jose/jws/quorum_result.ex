defmodule RequestSeal.JOSE.JWS.QuorumResult do
  @moduledoc """
  Verified compact JWS signatures over one payload.

  `signer_thumbprints` contains the sorted RFC 7638 identities of the distinct
  verified keys. Access these identities and the authenticated payload explicitly.
  """
  @derive {Inspect, only: [:crypto, :principal, :authorization]}
  defstruct [
    :payload,
    :signer_thumbprints,
    crypto: :valid,
    principal: :unattributed,
    authorization: :not_evaluated
  ]

  @type t :: %__MODULE__{
          payload: binary(),
          signer_thumbprints: nonempty_list(binary()),
          crypto: :valid,
          principal: :unattributed,
          authorization: :not_evaluated
        }
end
