defmodule RequestSeal.JWT.SigningPolicy do
  @moduledoc """
  A closed issuance policy with the claim choices of `RequestSeal.JWT.Policy`.

  Give `:signer` in place of `:key_source`. It contains a signing `:handle`,
  its exact `:algorithm`, a `:kid` or `:absent`, and `:purpose` as
  `{:exact, value}` or `:unassigned`. The signer remains in the caller's custody.
  Set `:jti` to `:required` or `:not_required` when issuing a token.
  """
  alias RequestSeal.DenySet
  alias RequestSeal.JOSE.{Error, Support}
  alias RequestSeal.JWT.Policy
  import Support, only: [ensure: 2]

  @enforce_keys ~w(profile issuer audience typ algorithms time subject jti timeout deny signer)a
  @derive {Inspect, only: [:profile]}
  defstruct @enforce_keys ++ ~w(issuance audience_kind client_id issuer_tenant recipient_tenant)a

  @type t :: %__MODULE__{
          profile: Policy.profile(),
          issuer: binary(),
          audience: {:member | :sole, binary()} | :absent,
          typ: {:exact, binary()} | :absent,
          algorithms: [binary(), ...],
          time: map(),
          subject: {:exact, binary()} | :required | :not_required,
          jti: :required | :not_required,
          timeout: 1..300_000,
          deny: DenySet.t() | :none,
          signer: map(),
          issuance: :trusted_issuer | {:self_issued, binary()} | nil,
          audience_kind: :as_issuer | :token_endpoint | nil,
          client_id: binary() | nil,
          issuer_tenant: :absent | {:exact, binary()} | nil,
          recipient_tenant: :absent | {:exact | :optional_match, binary()} | nil
        }

  @doc "Validate an issuance policy without using the signing key."
  @spec new(map()) :: {:ok, t()} | {:error, Error.t()}
  def new(attrs) do
    Support.safe(
      fn ->
        Policy.exact!(attrs, @enforce_keys ++ Policy.fields(attrs))
        Policy.common!(attrs)
        ensure(attrs.jti in [:required, :not_required], :invalid_policy)
        signer = attrs.signer
        Policy.exact!(signer, [:algorithm, :handle, :kid, :purpose])

        ensure(
          attrs.algorithms == [signer.algorithm] and
            (signer.kid == :absent or Policy.kid?(signer.kid)),
          :invalid_policy
        )

        Policy.custody!(signer.handle, signer.algorithm, signer.purpose, :sign)
        {:ok, struct!(__MODULE__, attrs)}
      end,
      :invalid_policy
    )
  end

  @doc false
  def validate(%__MODULE__{} = policy), do: new(Policy.revalidate_attrs(policy))
  def validate(_), do: {:error, Error.new(:invalid_policy, :input)}
end
