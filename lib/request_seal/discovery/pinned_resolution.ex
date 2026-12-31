defmodule RequestSeal.Discovery.PinnedResolution do
  @moduledoc """
  A pinned public key resolved at the caller's evaluation time.

  The validity window includes `valid_from` and excludes `valid_before`.
  Default inspection omits the directory ID, thumbprint and key.
  """
  @derive {Inspect, only: [:algorithm, :valid_from, :valid_before]}
  defstruct [:key, :key_id, :thumbprint, :algorithm, :valid_from, :valid_before]

  @type t :: %__MODULE__{
          key: RequestSeal.PublicKey.t(),
          key_id: binary(),
          thumbprint: binary(),
          algorithm: RequestSeal.Crypto.algorithm() | nil,
          valid_from: non_neg_integer(),
          valid_before: non_neg_integer() | :unbounded
        }
end
