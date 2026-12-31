defmodule RequestSeal.Error do
  @moduledoc """
  Bounded failures from `RequestSeal.verify/3`, `RequestSeal.sign/4`, `RequestSeal.Policy.new/1`, `RequestSeal.Ash.scope/2`, `RequestSeal.Profile`, Web Bot Auth, and signature negotiation.

  Every error has `retryable: false`, a library-generated random 16-character
  lowercase hex `correlation`, and `detail: nil` except the Web Bot Auth reasons listed below and `:signature_base_failed`,
  whose detail is one of these bounded signature-base reason atoms:

  * `:limit`. The signature base or Structured Fields exceeds a bound.
  * `:wrong_message_kind`, `:missing_request_context`, `:unavailable_origin`,
    `:unavailable_trailers`, `:missing_field`. A required context or field is unavailable.
  * `:non_ascii`, `:unknown_field_schema`, `:invalid_field_schema`,
    `:invalid_structured_field`, `:missing_dictionary_key`. Derivation rejects the field.
  * `:noncanonical_query_name`, `:invalid_query_encoding`, `:missing_query_parameter`,
    `:ambiguous_query_parameter`. Derivation rejects the query.

  No caller bytes, key identifiers, exception text, or partial verification value
  are kept. `source` is nil except for custody signing failures, which retain a
  bounded `RequestSeal.Custody.Error`. `message` is nil except for
  `:signer_algorithm_mismatch`, whose exact message is
  `"signer algorithm does not match signature specification"`.

  Closed reasons by layer:

  * `:input`: `:invalid_message` (message validation), `:invalid_policy` (missing
    choices or invalid policy), `:invalid_quorum` (invalid composite policy),
    `:invalid_options` (invalid, duplicate, unknown, or missing options/specification),
    `:algorithm_mismatch` (signing `alg` differs
    from the explicit algorithm or accompanies JWS), `:limit` (wire/member/component
    bounds, including a decoded `Signature` member or nonce exceeding 1,024 bytes).
    `:signer_algorithm_mismatch` means a KeyHandle's algorithm differs from the
    specification's algorithm, in either signing form, before custody is
    invoked. A required signing purpose mismatch gives `:issued_for_mismatch`.
  * `:input` additionally includes `:invalid_profile` (invalid extension profile namespace, keys, values or size,
    or a generic verification `:profile` or `:principal` option).
  * `:fields`: `:duplicate_parameter` (repeated parameter names on signature or request members/components), `:duplicate_label` (repeated labels within or across occurrences), `:missing_signature_input`, `:missing_signature` (absent field),
    `:invalid_signature_input` (invalid dictionary, components or parameter types),
    `:invalid_signature_field` (invalid byte-sequence dictionary), `:unknown_label`
    (selected label absent from both), `:label_mismatch` (unpaired dictionary
    labels), `:label_in_use` (signing would reuse an existing label).
  * Web Bot Auth `:fields`: `:invalid_signature_agent` (detail `:legacy_string`,
    `:invalid_dictionary`, `:duplicate_member`, or `:invalid_member`),
    `:no_web_bot_auth_signature` (no selected tag).
  * Web Bot Auth `:policy`: `:invalid_keyid` (not a canonical SHA-256 thumbprint),
    `:nested_coverage_incomplete` (inner input or components absent),
    `:test_key_rejected` (published test key forbidden), `:unexpected_signature`
    (untagged label with rejection selected, or more than one selected signature
    under required replay).
  * Web Bot Auth `:freshness`: `:lifetime_exceeded` (nonpositive or excessive window).
  * Web Bot Auth `:key`: `:agent_unresolved` with detail `:missing_member`,
    `:unsupported_type`, `:not_an_origin`, `:untrusted_agent`, `:source_mismatch`,
    `:unknown_key`, `:revoked_key`, `:source_unavailable`, or `:timeout`.
    These details never carry an agent URL, key ID, or nonce.
  * `:policy`: `:algorithm_not_permitted` (sender `alg` or authoritative algorithm
    outside allowlist), `:algorithm_mismatch` (verification HTTP alg differs from
    the authoritative algorithm or accompanies JWS),
    `:missing_required_component` (exact identifier absent), `:unexpected_component`
    (extra identifier with rejection selected).
  * Bounded Authority `:profile`: `:method_not_permitted` (method outside the
    profile), `:target_mismatch` (request form or origin differs),
    `:origin_mismatch` (Plug capture origin differs), `:unexpected_label`
    (a different signature label), `:invalid_signature_params` (component or
    parameter syntax, value or order), `:window_exceeded` (nonpositive or
    excessive lifetime), `:body_not_empty` (read carries a body),
    `:body_required` (empty response), `:idempotency_key_required` (mutation
    needs a key), `:unexpected_idempotency_key` (read carries a key),
    `:invalid_idempotency_key` (key fails the profile grammar),
    `:unexpected_grant` (read carries a grant or proof), `:incomplete_grant`
    (missing grant or proof), `:invalid_header` (a field is missing, repeated,
    malformed, out of bounds or supplied as a trailer), `:invalid_nonce` and
    `:invalid_keyid` (invalid signing values), `:invalid_related_request`
    (response lacks a retained request with an authority signature), and
    `:test_key_rejected` (published test key forbidden). `:invalid_header`
    carries the field's atom as detail.
  * `:key`: `:key_issued_for_mismatch` (the trusted key's purpose differs),
    `:algorithm_mismatch` (the handle and resolver algorithms differ, or an
    assigned key does not use an HTTP algorithm during HTTP verification),
    `:unknown_key` (resolver returned `:error`), `:key_resolver_failed`
    (callback fault or malformed algorithm/key result).
    `:key_denied` (selected public key matched the deny set) and
    `:key_fingerprint_unknown` (an active deny set requires a public key).
    Signing returns these same reasons at `:input`.
  * `:crypto`: `:invalid_signature` (cryptography rejects), `:signature_base_failed`
    (base construction rejects), `:verifier_failed` (custody verification failure
    or invalid key), `:signer_failed` (signature serialization failure).
    `:signing_failed` retains a bounded custody `source` when a KeyHandle
    signer fails in either `RequestSeal.sign/4` form. Key closures reject with
    `:invalid_options` before invocation.
  * Spec signing `:input`: `:unsupported_component` (unavailable covered component),
    `:invalid_request` (covered Content-Length conflicts with retained bytes).
  * `:content`: `:digest_not_covered` (exact complete selected digest not signed),
    `:digest_unsupported` (no usable selected digest or invalid digest field),
    `:digest_mismatch` (checksum disagrees; in spec signing, an existing
    Content-Digest disagrees with the retained bytes or the requested
    algorithms), `:body_unavailable` (required body or representation
    unavailable).
  * `:internal`: `:internal` (an unexpected internal fault, not named by the
    input. `detail` is the raised exception's module,
    `:exit` or `:throw`). Report the correlation token.
  * `:negotiation`: `:invalid_accept_signature` (malformed request or unsupported
    parameter), `:inapplicable_component` (wrong target context),
    `:negotiation_unfulfilled` (the quorum failed a supplied signature request),
    `:negotiation_unfulfillable` (unavailable component, incompatible chooser,
    unfulfillable parameter, callback fault, or signing failure).
  * `:freshness`: `:invalid_clock` (fault or invalid clock second or interval),
    `:missing_created` (max-age requires created), `:missing_expires` (required
    expiration absent), `:created_in_future`, `:expired`, `:too_old` (time checks).
  * `:binding`: `:invalid_verification` (not a successful Verification with valid
    crypto, unevaluated authorization, and bounded current-profile facts),
    `:invalid_binding` (missing, unknown, or invalid explicit mapping choices),
    `:unattributed` (caller rejects anonymous identity), `:actor_unbound` (actor
    callback faults, returns :error, malformed data, or a nil actor),
    `:tenant_unbound` (tenant callback faults, returns :error, or malformed data),
    or `:scope_unbound` (the connection has no accepted signed-path scope).
  * `:quorum`: `:deadline` (evaluation deadline elapsed), `:quorum_not_met`
    (required slots or counting threshold unsatisfied), `:binding_unsatisfied`
    (required slots can be filled but bindings cannot), `:nonqualifying_signature`
    (label fails all eligible slots, with a slot failure reason in `detail`),
    `:unexpected_signature` (no slot selects the label), and `:ambiguous_key_identity`
    (every verified candidate for a required slot is excluded by the identity rules).
  * `:replay`: `:replay_identity_mismatch` (qualifying candidates lack one shared identity),
    `:ambiguous_replay_scope` (missing or invalid trusted scope),
    `:missing_replay_identifier` (absent or unusable authenticated nonce or operation),
    `:limit` (a framed replay key exceeds its byte ceiling),
    `:retention_exceeded` (derived claim retention end above 253,402,300,799;
    rejected before commitment or storage),
    `:commitment_failed` (callback fault, error, malformed or oversized key),
    `:replayed`, `:store_unavailable` (the claim was never sent),
    `:store_indeterminate` (the claim result was lost), `:store_timeout`,
    `:store_failed` (capacity, adapter fault, or contract violation).
    The nonce may be spent after an indeterminate result or timeout.
  * AshOnetime `:replay` refusals include `:late_replay` (the nonce window has ended
    or its cleanup deadline is at or before the bound), `:maintenance_undeclared` (no live
    install registration), `:install_mismatch` (wrong install or a required
    database object is absent), `:maintenance_unverified` (maintenance lacks
    a current verified verdict), and `:maintenance_overdue` (maintenance passed
    its refusal deadline or partition coverage is below the admission floor).
  """
  defstruct [:reason, :layer, :correlation, :message, :source, retryable: false, detail: nil]

  @type reason ::
          :actor_unbound
          | :agent_unresolved
          | :algorithm_mismatch
          | :algorithm_not_permitted
          | :ambiguous_key_identity
          | :ambiguous_replay_scope
          | :binding_unsatisfied
          | :body_not_empty
          | :body_required
          | :body_unavailable
          | :commitment_failed
          | :created_in_future
          | :deadline
          | :digest_mismatch
          | :digest_not_covered
          | :digest_unsupported
          | :duplicate_label
          | :duplicate_parameter
          | :expired
          | :idempotency_key_required
          | :inapplicable_component
          | :incomplete_grant
          | :install_mismatch
          | :internal
          | :invalid_accept_signature
          | :invalid_binding
          | :invalid_clock
          | :invalid_header
          | :invalid_idempotency_key
          | :invalid_keyid
          | :invalid_message
          | :invalid_nonce
          | :invalid_options
          | :invalid_policy
          | :invalid_profile
          | :invalid_quorum
          | :invalid_related_request
          | :invalid_request
          | :invalid_signature
          | :invalid_signature_agent
          | :invalid_signature_field
          | :invalid_signature_input
          | :invalid_signature_params
          | :invalid_verification
          | :key_resolver_failed
          | :key_denied
          | :key_fingerprint_unknown
          | :key_identity_changed
          | :label_in_use
          | :label_mismatch
          | :late_replay
          | :lifetime_exceeded
          | :limit
          | :maintenance_overdue
          | :maintenance_undeclared
          | :maintenance_unverified
          | :method_not_permitted
          | :missing_created
          | :missing_expires
          | :missing_replay_identifier
          | :missing_required_component
          | :missing_signature
          | :missing_signature_input
          | :negotiation_unfulfilled
          | :negotiation_unfulfillable
          | :nested_coverage_incomplete
          | :no_web_bot_auth_signature
          | :nonqualifying_signature
          | :origin_mismatch
          | :quorum_not_met
          | :replay_identity_mismatch
          | :replayed
          | :retention_exceeded
          | :signature_base_failed
          | :signer_algorithm_mismatch
          | :issued_for_mismatch
          | :key_issued_for_mismatch
          | :signer_failed
          | :signing_failed
          | :store_failed
          | :store_indeterminate
          | :store_timeout
          | :store_unavailable
          | :target_mismatch
          | :tenant_unbound
          | :scope_unbound
          | :test_key_rejected
          | :too_old
          | :unattributed
          | :unexpected_component
          | :unexpected_grant
          | :unexpected_idempotency_key
          | :unexpected_label
          | :unexpected_signature
          | :unknown_key
          | :unknown_label
          | :unsupported_component
          | :verifier_failed
          | :window_exceeded
  @type t :: %__MODULE__{
          reason: reason(),
          layer:
            :input
            | :fields
            | :profile
            | :policy
            | :key
            | :crypto
            | :content
            | :freshness
            | :binding
            | :replay
            | :quorum
            | :negotiation
            | :internal,
          retryable: boolean(),
          detail: atom() | nil,
          message: binary() | nil,
          source: RequestSeal.Custody.Error.t() | nil,
          correlation: binary()
        }
  @doc false
  def new(reason, layer, detail \\ nil, source \\ nil, retryable \\ false) do
    %__MODULE__{
      reason: reason,
      layer: layer,
      detail: detail,
      source: source,
      retryable: retryable,
      message: message(reason),
      correlation: Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
    }
  end

  defp message(:signer_algorithm_mismatch),
    do: "signer algorithm does not match signature specification"

  defp message(_), do: nil
end
