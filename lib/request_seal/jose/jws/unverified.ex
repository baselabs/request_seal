defmodule RequestSeal.JOSE.JWS.Unverified do
  @moduledoc """
  Unverified compact JWS data returned by `RequestSeal.JOSE.JWS.peek/1`.

  Access the header and payload explicitly. Verify the original compact token
  to authenticate its contents.
  """
  @derive {Inspect, only: [:trust]}
  @enforce_keys [:header, :untrusted_payload]
  defstruct [:header, :untrusted_payload, trust: :unverified]

  @type t :: %__MODULE__{header: map(), untrusted_payload: binary(), trust: :unverified}
end
