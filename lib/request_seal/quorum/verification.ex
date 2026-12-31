defmodule RequestSeal.Quorum.Verification do
  @moduledoc """
  A successful quorum verdict with the selected signatures and slot outcomes.

  `profile` is `%{name: :rfc9421}`. `mode` and `unit` are the configured
  policy. `required` and `satisfied` list slot IDs in configured order.
  `count` measures distinct units. Each `qualifying` entry names the
  selected label, slot, and the slot's configured principal and role.
  `signatures` maps those labels to their single-signature verdicts.

  `nonqualifying` records each failed slot check as a label, slot, reason,
  and layer. An ignored label that matches no selector has a nil slot.
  A verified candidate may fulfill negotiation without being selected.
  `negotiation` is `:not_requested` or `:fulfilled`. `bindings` lists
  `{binding, :satisfied}` pairs in policy order or is `:not_required`.

  `replay` is `:not_required`, a receipt, or a pending claim.
  Application attribution and authorization are `:unattributed` and
  `:not_evaluated`. The result contains no key material or key identity.
  Default inspection omits labels, configured principals and roles,
  individual signature verdicts, and binding and negotiation details.
  """
  alias RequestSeal.Replay.{Pending, Receipt}

  @derive {Inspect,
           only: [
             :profile,
             :mode,
             :unit,
             :required,
             :satisfied,
             :count,
             :replay,
             :principal,
             :authorization
           ]}
  defstruct [
    :profile,
    :mode,
    :unit,
    :required,
    :satisfied,
    :count,
    :qualifying,
    :signatures,
    :nonqualifying,
    :bindings,
    :negotiation,
    replay: :not_required,
    principal: :unattributed,
    authorization: :not_evaluated
  ]

  @type t :: %__MODULE__{
          profile: %{name: :rfc9421},
          mode: :all | :any | {:threshold, 1..16},
          unit: :key | :principal | {:role, [{:shared_principal, boolean()}]},
          required: [atom()],
          satisfied: [atom()],
          count: 1..16,
          qualifying: [
            %{label: binary(), slot: atom(), principal: binary() | nil, role: atom() | nil}
          ],
          signatures: %{binary() => RequestSeal.Verification.t()},
          nonqualifying: [
            %{label: binary(), slot: atom() | nil, reason: atom(), layer: atom()}
          ],
          bindings: :not_required | [{term(), :satisfied}],
          negotiation: :not_requested | :fulfilled,
          replay: :not_required | Receipt.t() | Pending.t(),
          principal: :unattributed,
          authorization: :not_evaluated
        }
end
