defmodule RequestSeal.JOSE.Error do
  @moduledoc """
  Closed, redacted JOSE errors. Only `:deadline_exceeded` is retryable.

  Input errors: `:invalid_options`, `:invalid_policy`, `:limit`,
  `:unexpected_member`, `:protected_mismatch` (both `:input`),
  `:invalid_serialization`, `:invalid_base64`, `:invalid_header`,
  `:duplicate_member`, `:unsupported_header`, `:unsupported_serialization`,
  `:compression_unsupported`, `:detached_payload`, `:unexpected_payload`,
  `:payload_mismatch`, `:invalid_iv`, `:invalid_tag`.
  JWT claim errors: `:invalid_claims`, `:missing_claim`, `:issuer_mismatch`,
  `:audience_mismatch`, `:subject_mismatch`, `:client_mismatch`, `:tenant_mismatch`,
  `:issued_in_future`, `:not_yet_valid`,
  `:expiration_too_far`, and `:unsupported_claim`.
  Selection errors: `:algorithm_not_permitted`, `:algorithm_mismatch`, `:issued_for_mismatch`,
  `:unsupported_critical_header`, `:unknown_key`, `:key_resolver_failed`.
  Operation errors: `:invalid_signature`, `:quorum_not_met`, `:signer_failed`, `:decryption_failed`,
  `:entropy_failure`, `:internal_failure` (library lifecycle failure), `:deadline_exceeded`, `:nesting_depth`, `:content_type_mismatch`.
  Unwrap and authentication failures share `:decryption_failed`; no bytes, key
  identifiers, callback reason, or exception text is retained. Correlation is nil.
  Layers identify `:input`, `:key`, `:crypto`, or `:nesting`.
  """
  @reasons ~w(invalid_options invalid_policy limit invalid_serialization invalid_base64
    invalid_header duplicate_member unsupported_header unsupported_serialization
    compression_unsupported detached_payload algorithm_not_permitted algorithm_mismatch
    unsupported_critical_header unknown_key key_resolver_failed key_denied key_fingerprint_unknown
    invalid_signature signer_failed
    issued_for_mismatch invalid_iv invalid_tag decryption_failed entropy_failure deadline_exceeded nesting_depth
    content_type_mismatch unexpected_member protected_mismatch internal_failure
    unexpected_payload payload_mismatch quorum_not_met
    invalid_claims missing_claim issuer_mismatch audience_mismatch subject_mismatch
    client_mismatch tenant_mismatch
    issued_in_future not_yet_valid expiration_too_far unsupported_claim)a
  defstruct [:reason, :layer, :correlation, retryable: false]
  @type reason :: unquote(Enum.reduce(@reasons, &{:|, [], [&1, &2]}))
  @type t :: %__MODULE__{reason: reason(), layer: atom(), retryable: boolean(), correlation: nil}
  @doc false
  def new(reason, layer) when reason in @reasons,
    do: %__MODULE__{reason: reason, layer: layer, retryable: reason == :deadline_exceeded}
end
