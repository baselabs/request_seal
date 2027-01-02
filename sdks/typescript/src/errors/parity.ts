// Derived from the pinned Elixir vocabulary and the TypeScript supplement. Regenerate with scripts/generate-parity.ts or scripts/render-parity.ts --update-table.
/** The immutable reference release used for the baseline error vocabulary. */
export const ELIXIR_ERROR_PIN = '77ba2b1f9affd7d58eeb95856279fc0396afc2c3';
const entries = [
  {
    "kind": "core",
    "layer": "binding",
    "reason": "actor_unbound",
    "rule_id": "core/binding.actor_unbound"
  },
  {
    "kind": "core",
    "layer": "binding",
    "reason": "invalid_binding",
    "rule_id": "core/binding.invalid_binding"
  },
  {
    "kind": "core",
    "layer": "binding",
    "reason": "invalid_verification",
    "rule_id": "core/binding.invalid_verification"
  },
  {
    "kind": "core",
    "layer": "binding",
    "reason": "scope_unbound",
    "rule_id": "core/binding.scope_unbound"
  },
  {
    "kind": "core",
    "layer": "binding",
    "reason": "tenant_unbound",
    "rule_id": "core/binding.tenant_unbound"
  },
  {
    "kind": "core",
    "layer": "binding",
    "reason": "unattributed",
    "rule_id": "core/binding.unattributed"
  },
  {
    "kind": "core",
    "layer": "content",
    "reason": "body_unavailable",
    "rule_id": "core/content.body_unavailable"
  },
  {
    "kind": "core",
    "layer": "content",
    "reason": "digest_mismatch",
    "rule_id": "core/content.digest_mismatch"
  },
  {
    "kind": "core",
    "layer": "content",
    "reason": "digest_not_covered",
    "rule_id": "core/content.digest_not_covered"
  },
  {
    "kind": "core",
    "layer": "content",
    "reason": "digest_unsupported",
    "rule_id": "core/content.digest_unsupported"
  },
  {
    "kind": "core",
    "layer": "crypto",
    "reason": "invalid_signature",
    "rule_id": "core/crypto.invalid_signature"
  },
  {
    "kind": "core",
    "layer": "crypto",
    "reason": "signature_base_failed",
    "rule_id": "core/crypto.signature_base_failed"
  },
  {
    "kind": "core",
    "layer": "crypto",
    "reason": "signer_failed",
    "rule_id": "core/crypto.signer_failed"
  },
  {
    "kind": "core",
    "layer": "crypto",
    "reason": "signing_failed",
    "rule_id": "core/crypto.signing_failed"
  },
  {
    "kind": "core",
    "layer": "crypto",
    "reason": "verifier_failed",
    "rule_id": "core/crypto.verifier_failed"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "duplicate_label",
    "rule_id": "core/fields.duplicate_label"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "duplicate_parameter",
    "rule_id": "core/fields.duplicate_parameter"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "invalid_signature_agent",
    "rule_id": "core/fields.invalid_signature_agent"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "invalid_signature_field",
    "rule_id": "core/fields.invalid_signature_field"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "invalid_signature_input",
    "rule_id": "core/fields.invalid_signature_input"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "label_in_use",
    "rule_id": "core/fields.label_in_use"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "label_mismatch",
    "rule_id": "core/fields.label_mismatch"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "missing_signature",
    "rule_id": "core/fields.missing_signature"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "missing_signature_input",
    "rule_id": "core/fields.missing_signature_input"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "no_web_bot_auth_signature",
    "rule_id": "core/fields.no_web_bot_auth_signature"
  },
  {
    "kind": "core",
    "layer": "fields",
    "reason": "unknown_label",
    "rule_id": "core/fields.unknown_label"
  },
  {
    "kind": "core",
    "layer": "freshness",
    "reason": "created_in_future",
    "rule_id": "core/freshness.created_in_future"
  },
  {
    "kind": "core",
    "layer": "freshness",
    "reason": "expired",
    "rule_id": "core/freshness.expired"
  },
  {
    "kind": "core",
    "layer": "freshness",
    "reason": "invalid_clock",
    "rule_id": "core/freshness.invalid_clock"
  },
  {
    "kind": "core",
    "layer": "freshness",
    "reason": "lifetime_exceeded",
    "rule_id": "core/freshness.lifetime_exceeded"
  },
  {
    "kind": "core",
    "layer": "freshness",
    "reason": "missing_created",
    "rule_id": "core/freshness.missing_created"
  },
  {
    "kind": "core",
    "layer": "freshness",
    "reason": "missing_expires",
    "rule_id": "core/freshness.missing_expires"
  },
  {
    "kind": "core",
    "layer": "freshness",
    "reason": "too_old",
    "rule_id": "core/freshness.too_old"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "algorithm_mismatch",
    "rule_id": "core/input.algorithm_mismatch"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "invalid_message",
    "rule_id": "core/input.invalid_message"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "invalid_options",
    "rule_id": "core/input.invalid_options"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "invalid_policy",
    "rule_id": "core/input.invalid_policy"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "invalid_profile",
    "rule_id": "core/input.invalid_profile"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "invalid_quorum",
    "rule_id": "core/input.invalid_quorum"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "invalid_request",
    "rule_id": "core/input.invalid_request"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "issued_for_mismatch",
    "rule_id": "core/input.issued_for_mismatch"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "key_denied",
    "rule_id": "core/input.key_denied"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "key_fingerprint_unknown",
    "rule_id": "core/input.key_fingerprint_unknown"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "limit",
    "rule_id": "core/input.limit"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "signer_algorithm_mismatch",
    "rule_id": "core/input.signer_algorithm_mismatch"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "unsupported_component",
    "rule_id": "core/input.unsupported_component"
  },
  {
    "kind": "core",
    "layer": "internal",
    "reason": "internal",
    "rule_id": "core/internal.internal"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "agent_unresolved",
    "rule_id": "core/key.agent_unresolved"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "algorithm_mismatch",
    "rule_id": "core/key.algorithm_mismatch"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "key_denied",
    "rule_id": "core/key.key_denied"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "key_fingerprint_unknown",
    "rule_id": "core/key.key_fingerprint_unknown"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "key_identity_changed",
    "rule_id": "core/key.key_identity_changed"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "key_issued_for_mismatch",
    "rule_id": "core/key.key_issued_for_mismatch"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "key_resolver_failed",
    "rule_id": "core/key.key_resolver_failed"
  },
  {
    "kind": "core",
    "layer": "key",
    "reason": "unknown_key",
    "rule_id": "core/key.unknown_key"
  },
  {
    "kind": "core",
    "layer": "negotiation",
    "reason": "inapplicable_component",
    "rule_id": "core/negotiation.inapplicable_component"
  },
  {
    "kind": "core",
    "layer": "negotiation",
    "reason": "invalid_accept_signature",
    "rule_id": "core/negotiation.invalid_accept_signature"
  },
  {
    "kind": "core",
    "layer": "negotiation",
    "reason": "negotiation_unfulfillable",
    "rule_id": "core/negotiation.negotiation_unfulfillable"
  },
  {
    "kind": "core",
    "layer": "negotiation",
    "reason": "negotiation_unfulfilled",
    "rule_id": "core/negotiation.negotiation_unfulfilled"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "algorithm_mismatch",
    "rule_id": "core/policy.algorithm_mismatch"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "algorithm_not_permitted",
    "rule_id": "core/policy.algorithm_not_permitted"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "invalid_keyid",
    "rule_id": "core/policy.invalid_keyid"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "missing_required_component",
    "rule_id": "core/policy.missing_required_component"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "nested_coverage_incomplete",
    "rule_id": "core/policy.nested_coverage_incomplete"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "test_key_rejected",
    "rule_id": "core/policy.test_key_rejected"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "unexpected_component",
    "rule_id": "core/policy.unexpected_component"
  },
  {
    "kind": "core",
    "layer": "policy",
    "reason": "unexpected_signature",
    "rule_id": "core/policy.unexpected_signature"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "body_not_empty",
    "rule_id": "core/profile.body_not_empty"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "body_required",
    "rule_id": "core/profile.body_required"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "idempotency_key_required",
    "rule_id": "core/profile.idempotency_key_required"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "incomplete_grant",
    "rule_id": "core/profile.incomplete_grant"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "invalid_header",
    "rule_id": "core/profile.invalid_header"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "invalid_idempotency_key",
    "rule_id": "core/profile.invalid_idempotency_key"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "invalid_keyid",
    "rule_id": "core/profile.invalid_keyid"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "invalid_nonce",
    "rule_id": "core/profile.invalid_nonce"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "invalid_related_request",
    "rule_id": "core/profile.invalid_related_request"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "invalid_signature_params",
    "rule_id": "core/profile.invalid_signature_params"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "method_not_permitted",
    "rule_id": "core/profile.method_not_permitted"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "origin_mismatch",
    "rule_id": "core/profile.origin_mismatch"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "target_mismatch",
    "rule_id": "core/profile.target_mismatch"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "test_key_rejected",
    "rule_id": "core/profile.test_key_rejected"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "unexpected_grant",
    "rule_id": "core/profile.unexpected_grant"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "unexpected_idempotency_key",
    "rule_id": "core/profile.unexpected_idempotency_key"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "unexpected_label",
    "rule_id": "core/profile.unexpected_label"
  },
  {
    "kind": "core",
    "layer": "profile",
    "reason": "window_exceeded",
    "rule_id": "core/profile.window_exceeded"
  },
  {
    "kind": "core",
    "layer": "quorum",
    "reason": "ambiguous_key_identity",
    "rule_id": "core/quorum.ambiguous_key_identity"
  },
  {
    "kind": "core",
    "layer": "quorum",
    "reason": "binding_unsatisfied",
    "rule_id": "core/quorum.binding_unsatisfied"
  },
  {
    "kind": "core",
    "layer": "quorum",
    "reason": "deadline",
    "rule_id": "core/quorum.deadline"
  },
  {
    "kind": "core",
    "layer": "quorum",
    "reason": "nonqualifying_signature",
    "rule_id": "core/quorum.nonqualifying_signature"
  },
  {
    "kind": "core",
    "layer": "quorum",
    "reason": "quorum_not_met",
    "rule_id": "core/quorum.quorum_not_met"
  },
  {
    "kind": "core",
    "layer": "quorum",
    "reason": "unexpected_signature",
    "rule_id": "core/quorum.unexpected_signature"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "ambiguous_replay_scope",
    "rule_id": "core/replay.ambiguous_replay_scope"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "commitment_failed",
    "rule_id": "core/replay.commitment_failed"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "install_mismatch",
    "rule_id": "core/replay.install_mismatch"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "late_replay",
    "rule_id": "core/replay.late_replay"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "maintenance_overdue",
    "rule_id": "core/replay.maintenance_overdue"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "maintenance_undeclared",
    "rule_id": "core/replay.maintenance_undeclared"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "maintenance_unverified",
    "rule_id": "core/replay.maintenance_unverified"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "missing_replay_identifier",
    "rule_id": "core/replay.missing_replay_identifier"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "replay_identity_mismatch",
    "rule_id": "core/replay.replay_identity_mismatch"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "replayed",
    "rule_id": "core/replay.replayed"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "retention_exceeded",
    "rule_id": "core/replay.retention_exceeded"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "store_failed",
    "rule_id": "core/replay.store_failed"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "store_indeterminate",
    "rule_id": "core/replay.store_indeterminate"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "store_timeout",
    "rule_id": "core/replay.store_timeout"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "store_unavailable",
    "rule_id": "core/replay.store_unavailable"
  },
  {
    "kind": "message",
    "reason": "invalid_body",
    "rule_id": "message/invalid_body"
  },
  {
    "kind": "message",
    "reason": "invalid_field",
    "rule_id": "message/invalid_field"
  },
  {
    "kind": "message",
    "reason": "invalid_message",
    "rule_id": "message/invalid_message"
  },
  {
    "kind": "message",
    "reason": "invalid_transport",
    "rule_id": "message/invalid_transport"
  },
  {
    "kind": "structured_fields",
    "reason": "duplicate_key",
    "rule_id": "structured_fields/duplicate_key"
  },
  {
    "kind": "structured_fields",
    "reason": "duplicate_parameter",
    "rule_id": "structured_fields/duplicate_parameter"
  },
  {
    "kind": "structured_fields",
    "reason": "invalid_field",
    "rule_id": "structured_fields/invalid_field"
  },
  {
    "kind": "structured_fields",
    "reason": "invalid_limits",
    "rule_id": "structured_fields/invalid_limits"
  },
  {
    "kind": "structured_fields",
    "reason": "invalid_message",
    "rule_id": "structured_fields/invalid_message"
  },
  {
    "kind": "structured_fields",
    "reason": "invalid_schema",
    "rule_id": "structured_fields/invalid_schema"
  },
  {
    "kind": "structured_fields",
    "reason": "invalid_value",
    "rule_id": "structured_fields/invalid_value"
  },
  {
    "kind": "structured_fields",
    "reason": "limit",
    "rule_id": "structured_fields/limit"
  },
  {
    "kind": "structured_fields",
    "reason": "missing_field",
    "rule_id": "structured_fields/missing_field"
  },
  {
    "kind": "structured_fields",
    "reason": "revision_type",
    "rule_id": "structured_fields/revision_type"
  },
  {
    "kind": "structured_fields",
    "reason": "schema_type",
    "rule_id": "structured_fields/schema_type"
  },
  {
    "kind": "structured_fields",
    "reason": "syntax",
    "rule_id": "structured_fields/syntax"
  },
  {
    "kind": "structured_fields",
    "reason": "unavailable_section",
    "rule_id": "structured_fields/unavailable_section"
  },
  {
    "kind": "signature_base",
    "reason": "ambiguous_query_parameter",
    "rule_id": "signature_base/ambiguous_query_parameter"
  },
  {
    "kind": "signature_base",
    "reason": "duplicate_component",
    "rule_id": "signature_base/duplicate_component"
  },
  {
    "kind": "signature_base",
    "reason": "incompatible_parameters",
    "rule_id": "signature_base/incompatible_parameters"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_component",
    "rule_id": "signature_base/invalid_component"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_component_parameters",
    "rule_id": "signature_base/invalid_component_parameters"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_field_schema",
    "rule_id": "signature_base/invalid_field_schema"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_message",
    "rule_id": "signature_base/invalid_message"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_options",
    "rule_id": "signature_base/invalid_options"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_query_encoding",
    "rule_id": "signature_base/invalid_query_encoding"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_signature_parameters",
    "rule_id": "signature_base/invalid_signature_parameters"
  },
  {
    "kind": "signature_base",
    "reason": "invalid_structured_field",
    "rule_id": "signature_base/invalid_structured_field"
  },
  {
    "kind": "signature_base",
    "reason": "limit",
    "rule_id": "signature_base/limit"
  },
  {
    "kind": "signature_base",
    "reason": "malformed",
    "rule_id": "signature_base/malformed"
  },
  {
    "kind": "signature_base",
    "reason": "missing_dictionary_key",
    "rule_id": "signature_base/missing_dictionary_key"
  },
  {
    "kind": "signature_base",
    "reason": "missing_field",
    "rule_id": "signature_base/missing_field"
  },
  {
    "kind": "signature_base",
    "reason": "missing_query_parameter",
    "rule_id": "signature_base/missing_query_parameter"
  },
  {
    "kind": "signature_base",
    "reason": "missing_request_context",
    "rule_id": "signature_base/missing_request_context"
  },
  {
    "kind": "signature_base",
    "reason": "non_ascii",
    "rule_id": "signature_base/non_ascii"
  },
  {
    "kind": "signature_base",
    "reason": "noncanonical_query_name",
    "rule_id": "signature_base/noncanonical_query_name"
  },
  {
    "kind": "signature_base",
    "reason": "unavailable_origin",
    "rule_id": "signature_base/unavailable_origin"
  },
  {
    "kind": "signature_base",
    "reason": "unavailable_trailers",
    "rule_id": "signature_base/unavailable_trailers"
  },
  {
    "kind": "signature_base",
    "reason": "unknown_component",
    "rule_id": "signature_base/unknown_component"
  },
  {
    "kind": "signature_base",
    "reason": "unknown_field_schema",
    "rule_id": "signature_base/unknown_field_schema"
  },
  {
    "kind": "signature_base",
    "reason": "wrong_message_kind",
    "rule_id": "signature_base/wrong_message_kind"
  },
  {
    "kind": "digest",
    "reason": "body_unavailable",
    "rule_id": "digest/body_unavailable"
  },
  {
    "kind": "digest",
    "reason": "conflicting_digest",
    "rule_id": "digest/conflicting_digest"
  },
  {
    "kind": "digest",
    "reason": "invalid_body",
    "rule_id": "digest/invalid_body"
  },
  {
    "kind": "digest",
    "reason": "invalid_chunk",
    "rule_id": "digest/invalid_chunk"
  },
  {
    "kind": "digest",
    "reason": "invalid_digest_length",
    "rule_id": "digest/invalid_digest_length"
  },
  {
    "kind": "digest",
    "reason": "invalid_field",
    "rule_id": "digest/invalid_field"
  },
  {
    "kind": "digest",
    "reason": "invalid_kind",
    "rule_id": "digest/invalid_kind"
  },
  {
    "kind": "digest",
    "reason": "invalid_message",
    "rule_id": "digest/invalid_message"
  },
  {
    "kind": "digest",
    "reason": "invalid_options",
    "rule_id": "digest/invalid_options"
  },
  {
    "kind": "digest",
    "reason": "invalid_preference",
    "rule_id": "digest/invalid_preference"
  },
  {
    "kind": "digest",
    "reason": "invalid_state",
    "rule_id": "digest/invalid_state"
  },
  {
    "kind": "digest",
    "reason": "limit",
    "rule_id": "digest/limit"
  },
  {
    "kind": "digest",
    "reason": "mismatch",
    "rule_id": "digest/mismatch"
  },
  {
    "kind": "digest",
    "reason": "representation_required",
    "rule_id": "digest/representation_required"
  },
  {
    "kind": "digest",
    "reason": "uncomputed_algorithm",
    "rule_id": "digest/uncomputed_algorithm"
  },
  {
    "kind": "digest",
    "reason": "unsupported_algorithm",
    "rule_id": "digest/unsupported_algorithm"
  },
  {
    "kind": "crypto",
    "reason": "invalid_data",
    "rule_id": "crypto/invalid_data"
  },
  {
    "kind": "crypto",
    "reason": "invalid_key",
    "rule_id": "crypto/invalid_key"
  },
  {
    "kind": "crypto",
    "reason": "invalid_options",
    "rule_id": "crypto/invalid_options"
  },
  {
    "kind": "crypto",
    "reason": "invalid_signature",
    "rule_id": "crypto/invalid_signature"
  },
  {
    "kind": "crypto",
    "reason": "key_denied",
    "rule_id": "crypto/key_denied"
  },
  {
    "kind": "crypto",
    "reason": "key_fingerprint_unknown",
    "rule_id": "crypto/key_fingerprint_unknown"
  },
  {
    "kind": "crypto",
    "reason": "key_mismatch",
    "rule_id": "crypto/key_mismatch"
  },
  {
    "kind": "crypto",
    "reason": "unsupported_algorithm",
    "rule_id": "crypto/unsupported_algorithm"
  },
  {
    "kind": "crypto",
    "reason": "unsupported_format",
    "rule_id": "crypto/unsupported_format"
  },
  {
    "kind": "custody",
    "reason": "custodian_failure",
    "rule_id": "custody/custodian_failure"
  },
  {
    "kind": "custody",
    "reason": "custodian_protocol",
    "rule_id": "custody/custodian_protocol"
  },
  {
    "kind": "custody",
    "reason": "custodian_rejected",
    "rule_id": "custody/custodian_rejected"
  },
  {
    "kind": "custody",
    "reason": "custodian_unavailable",
    "rule_id": "custody/custodian_unavailable"
  },
  {
    "kind": "custody",
    "reason": "deadline_exceeded",
    "rule_id": "custody/deadline_exceeded"
  },
  {
    "kind": "custody",
    "reason": "decryption_failed",
    "rule_id": "custody/decryption_failed"
  },
  {
    "kind": "custody",
    "reason": "digest_mismatch",
    "rule_id": "custody/digest_mismatch"
  },
  {
    "kind": "custody",
    "reason": "gate_coverage",
    "rule_id": "custody/gate_coverage"
  },
  {
    "kind": "custody",
    "reason": "gate_denied",
    "rule_id": "custody/gate_denied"
  },
  {
    "kind": "custody",
    "reason": "gate_malformed_base",
    "rule_id": "custody/gate_malformed_base"
  },
  {
    "kind": "custody",
    "reason": "gate_mismatch",
    "rule_id": "custody/gate_mismatch"
  },
  {
    "kind": "custody",
    "reason": "gate_spent",
    "rule_id": "custody/gate_spent"
  },
  {
    "kind": "custody",
    "reason": "gate_store_failed",
    "rule_id": "custody/gate_store_failed"
  },
  {
    "kind": "custody",
    "reason": "gate_unavailable",
    "rule_id": "custody/gate_unavailable"
  },
  {
    "kind": "custody",
    "reason": "gate_unrecorded",
    "rule_id": "custody/gate_unrecorded"
  },
  {
    "kind": "custody",
    "reason": "gate_window",
    "rule_id": "custody/gate_window"
  },
  {
    "kind": "custody",
    "reason": "invalid_data",
    "rule_id": "custody/invalid_data"
  },
  {
    "kind": "custody",
    "reason": "invalid_handle",
    "rule_id": "custody/invalid_handle"
  },
  {
    "kind": "custody",
    "reason": "invalid_key",
    "rule_id": "custody/invalid_key"
  },
  {
    "kind": "custody",
    "reason": "invalid_options",
    "rule_id": "custody/invalid_options"
  },
  {
    "kind": "custody",
    "reason": "invalid_signature",
    "rule_id": "custody/invalid_signature"
  },
  {
    "kind": "custody",
    "reason": "invalid_signing_output",
    "rule_id": "custody/invalid_signing_output"
  },
  {
    "kind": "custody",
    "reason": "issued_for_mismatch",
    "rule_id": "custody/issued_for_mismatch"
  },
  {
    "kind": "custody",
    "reason": "key_denied",
    "rule_id": "custody/key_denied"
  },
  {
    "kind": "custody",
    "reason": "key_fingerprint_unknown",
    "rule_id": "custody/key_fingerprint_unknown"
  },
  {
    "kind": "custody",
    "reason": "key_mismatch",
    "rule_id": "custody/key_mismatch"
  },
  {
    "kind": "custody",
    "reason": "key_not_found",
    "rule_id": "custody/key_not_found"
  },
  {
    "kind": "custody",
    "reason": "limit",
    "rule_id": "custody/limit"
  },
  {
    "kind": "custody",
    "reason": "no_public_key",
    "rule_id": "custody/no_public_key"
  },
  {
    "kind": "custody",
    "reason": "unavailable",
    "rule_id": "custody/unavailable"
  },
  {
    "kind": "custody",
    "reason": "unsupported_algorithm",
    "rule_id": "custody/unsupported_algorithm"
  },
  {
    "kind": "custody",
    "reason": "unsupported_format",
    "rule_id": "custody/unsupported_format"
  },
  {
    "kind": "custody",
    "reason": "unsupported_operation",
    "rule_id": "custody/unsupported_operation"
  },
  {
    "kind": "discovery",
    "reason": "address_denied",
    "rule_id": "discovery/address_denied"
  },
  {
    "kind": "discovery",
    "reason": "ambiguous_key_source",
    "rule_id": "discovery/ambiguous_key_source"
  },
  {
    "kind": "discovery",
    "reason": "cache_overloaded",
    "rule_id": "discovery/cache_overloaded"
  },
  {
    "kind": "discovery",
    "reason": "client_id_mismatch",
    "rule_id": "discovery/client_id_mismatch"
  },
  {
    "kind": "discovery",
    "reason": "connect_failed",
    "rule_id": "discovery/connect_failed"
  },
  {
    "kind": "discovery",
    "reason": "deadline_exceeded",
    "rule_id": "discovery/deadline_exceeded"
  },
  {
    "kind": "discovery",
    "reason": "directory_signature_invalid",
    "rule_id": "discovery/directory_signature_invalid"
  },
  {
    "kind": "discovery",
    "reason": "directory_unsigned",
    "rule_id": "discovery/directory_unsigned"
  },
  {
    "kind": "discovery",
    "reason": "domain_not_found",
    "rule_id": "discovery/domain_not_found"
  },
  {
    "kind": "discovery",
    "reason": "embedded_key_mismatch",
    "rule_id": "discovery/embedded_key_mismatch"
  },
  {
    "kind": "discovery",
    "reason": "invalid_key_set",
    "rule_id": "discovery/invalid_key_set"
  },
  {
    "kind": "discovery",
    "reason": "invalid_options",
    "rule_id": "discovery/invalid_options"
  },
  {
    "kind": "discovery",
    "reason": "invalid_response",
    "rule_id": "discovery/invalid_response"
  },
  {
    "kind": "discovery",
    "reason": "invalid_source",
    "rule_id": "discovery/invalid_source"
  },
  {
    "kind": "discovery",
    "reason": "key_not_valid_at",
    "rule_id": "discovery/key_not_valid_at"
  },
  {
    "kind": "discovery",
    "reason": "limit",
    "rule_id": "discovery/limit"
  },
  {
    "kind": "discovery",
    "reason": "not_cached",
    "rule_id": "discovery/not_cached"
  },
  {
    "kind": "discovery",
    "reason": "redirect_denied",
    "rule_id": "discovery/redirect_denied"
  },
  {
    "kind": "discovery",
    "reason": "redirect_limit",
    "rule_id": "discovery/redirect_limit"
  },
  {
    "kind": "discovery",
    "reason": "resolution_failed",
    "rule_id": "discovery/resolution_failed"
  },
  {
    "kind": "discovery",
    "reason": "revoked_key",
    "rule_id": "discovery/revoked_key"
  },
  {
    "kind": "discovery",
    "reason": "source_unavailable",
    "rule_id": "discovery/source_unavailable"
  },
  {
    "kind": "discovery",
    "reason": "tls_failed",
    "rule_id": "discovery/tls_failed"
  },
  {
    "kind": "discovery",
    "reason": "transport_unavailable",
    "rule_id": "discovery/transport_unavailable"
  },
  {
    "kind": "discovery",
    "reason": "unexpected_media_type",
    "rule_id": "discovery/unexpected_media_type"
  },
  {
    "kind": "discovery",
    "reason": "unexpected_status",
    "rule_id": "discovery/unexpected_status"
  },
  {
    "kind": "discovery",
    "reason": "unknown_key",
    "rule_id": "discovery/unknown_key"
  },
  {
    "kind": "jose",
    "layer": "crypto",
    "reason": "deadline_exceeded",
    "rule_id": "jose/crypto.deadline_exceeded"
  },
  {
    "kind": "jose",
    "layer": "crypto",
    "reason": "decryption_failed",
    "rule_id": "jose/crypto.decryption_failed"
  },
  {
    "kind": "jose",
    "layer": "crypto",
    "reason": "entropy_failure",
    "rule_id": "jose/crypto.entropy_failure"
  },
  {
    "kind": "jose",
    "layer": "crypto",
    "reason": "invalid_signature",
    "rule_id": "jose/crypto.invalid_signature"
  },
  {
    "kind": "jose",
    "layer": "crypto",
    "reason": "quorum_not_met",
    "rule_id": "jose/crypto.quorum_not_met"
  },
  {
    "kind": "jose",
    "layer": "crypto",
    "reason": "signer_failed",
    "rule_id": "jose/crypto.signer_failed"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "algorithm_not_permitted",
    "rule_id": "jose/input.algorithm_not_permitted"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "compression_unsupported",
    "rule_id": "jose/input.compression_unsupported"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "deadline_exceeded",
    "rule_id": "jose/input.deadline_exceeded"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "detached_payload",
    "rule_id": "jose/input.detached_payload"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "duplicate_member",
    "rule_id": "jose/input.duplicate_member"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_base64",
    "rule_id": "jose/input.invalid_base64"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_header",
    "rule_id": "jose/input.invalid_header"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_iv",
    "rule_id": "jose/input.invalid_iv"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_options",
    "rule_id": "jose/input.invalid_options"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_policy",
    "rule_id": "jose/input.invalid_policy"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_serialization",
    "rule_id": "jose/input.invalid_serialization"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_tag",
    "rule_id": "jose/input.invalid_tag"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "key_denied",
    "rule_id": "jose/input.key_denied"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "key_fingerprint_unknown",
    "rule_id": "jose/input.key_fingerprint_unknown"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "limit",
    "rule_id": "jose/input.limit"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "payload_mismatch",
    "rule_id": "jose/input.payload_mismatch"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "protected_mismatch",
    "rule_id": "jose/input.protected_mismatch"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "unexpected_member",
    "rule_id": "jose/input.unexpected_member"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "unexpected_payload",
    "rule_id": "jose/input.unexpected_payload"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "unsupported_critical_header",
    "rule_id": "jose/input.unsupported_critical_header"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "unsupported_header",
    "rule_id": "jose/input.unsupported_header"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "unsupported_serialization",
    "rule_id": "jose/input.unsupported_serialization"
  },
  {
    "kind": "jose",
    "layer": "key",
    "reason": "algorithm_mismatch",
    "rule_id": "jose/key.algorithm_mismatch"
  },
  {
    "kind": "jose",
    "layer": "key",
    "reason": "issued_for_mismatch",
    "rule_id": "jose/key.issued_for_mismatch"
  },
  {
    "kind": "jose",
    "layer": "key",
    "reason": "key_denied",
    "rule_id": "jose/key.key_denied"
  },
  {
    "kind": "jose",
    "layer": "key",
    "reason": "key_fingerprint_unknown",
    "rule_id": "jose/key.key_fingerprint_unknown"
  },
  {
    "kind": "jose",
    "layer": "key",
    "reason": "key_resolver_failed",
    "rule_id": "jose/key.key_resolver_failed"
  },
  {
    "kind": "jose",
    "layer": "key",
    "reason": "unknown_key",
    "rule_id": "jose/key.unknown_key"
  },
  {
    "kind": "jose",
    "layer": "nesting",
    "reason": "content_type_mismatch",
    "rule_id": "jose/nesting.content_type_mismatch"
  },
  {
    "kind": "jose",
    "layer": "nesting",
    "reason": "nesting_depth",
    "rule_id": "jose/nesting.nesting_depth"
  },
  {
    "kind": "replay",
    "reason": "install_mismatch",
    "rule_id": "replay/install_mismatch"
  },
  {
    "kind": "replay",
    "reason": "invalid_claim",
    "rule_id": "replay/invalid_claim"
  },
  {
    "kind": "replay",
    "reason": "invalid_options",
    "rule_id": "replay/invalid_options"
  },
  {
    "kind": "replay",
    "reason": "invalid_store",
    "rule_id": "replay/invalid_store"
  },
  {
    "kind": "replay",
    "reason": "late_replay",
    "rule_id": "replay/late_replay"
  },
  {
    "kind": "replay",
    "reason": "maintenance_overdue",
    "rule_id": "replay/maintenance_overdue"
  },
  {
    "kind": "replay",
    "reason": "maintenance_undeclared",
    "rule_id": "replay/maintenance_undeclared"
  },
  {
    "kind": "replay",
    "reason": "maintenance_unverified",
    "rule_id": "replay/maintenance_unverified"
  },
  {
    "kind": "replay",
    "reason": "store_failed",
    "rule_id": "replay/store_failed"
  },
  {
    "kind": "replay",
    "reason": "store_full",
    "rule_id": "replay/store_full"
  },
  {
    "kind": "replay",
    "reason": "store_indeterminate",
    "rule_id": "replay/store_indeterminate"
  },
  {
    "kind": "replay",
    "reason": "store_timeout",
    "rule_id": "replay/store_timeout"
  },
  {
    "kind": "replay",
    "reason": "store_unavailable",
    "rule_id": "replay/store_unavailable"
  },
  {
    "kind": "adapter",
    "reason": "already_scoped",
    "rule_id": "adapter/already_scoped"
  },
  {
    "kind": "adapter",
    "reason": "already_verified",
    "rule_id": "adapter/already_verified"
  },
  {
    "kind": "adapter",
    "reason": "ambiguous_path",
    "rule_id": "adapter/ambiguous_path"
  },
  {
    "kind": "adapter",
    "reason": "body_unavailable",
    "rule_id": "adapter/body_unavailable"
  },
  {
    "kind": "adapter",
    "reason": "body_uninspected",
    "rule_id": "adapter/body_uninspected"
  },
  {
    "kind": "adapter",
    "reason": "cross_origin_redirect",
    "rule_id": "adapter/cross_origin_redirect"
  },
  {
    "kind": "adapter",
    "reason": "digest_conflict",
    "rule_id": "adapter/digest_conflict"
  },
  {
    "kind": "adapter",
    "reason": "invalid_options",
    "rule_id": "adapter/invalid_options"
  },
  {
    "kind": "adapter",
    "reason": "invalid_query",
    "rule_id": "adapter/invalid_query"
  },
  {
    "kind": "adapter",
    "reason": "invalid_request",
    "rule_id": "adapter/invalid_request"
  },
  {
    "kind": "adapter",
    "reason": "invalid_scope",
    "rule_id": "adapter/invalid_scope"
  },
  {
    "kind": "adapter",
    "reason": "limit",
    "rule_id": "adapter/limit"
  },
  {
    "kind": "adapter",
    "reason": "not_captured",
    "rule_id": "adapter/not_captured"
  },
  {
    "kind": "adapter",
    "reason": "not_final_step",
    "rule_id": "adapter/not_final_step"
  },
  {
    "kind": "adapter",
    "reason": "parser_order",
    "rule_id": "adapter/parser_order"
  },
  {
    "kind": "adapter",
    "reason": "path_not_covered",
    "rule_id": "adapter/path_not_covered"
  },
  {
    "kind": "adapter",
    "reason": "path_rewritten",
    "rule_id": "adapter/path_rewritten"
  },
  {
    "kind": "adapter",
    "reason": "request_not_sent",
    "rule_id": "adapter/request_not_sent"
  },
  {
    "kind": "adapter",
    "reason": "request_rejected",
    "rule_id": "adapter/request_rejected"
  },
  {
    "kind": "adapter",
    "reason": "response_rejected",
    "rule_id": "adapter/response_rejected"
  },
  {
    "kind": "adapter",
    "reason": "scope_in_body",
    "rule_id": "adapter/scope_in_body"
  },
  {
    "kind": "adapter",
    "reason": "scope_in_header",
    "rule_id": "adapter/scope_in_header"
  },
  {
    "kind": "adapter",
    "reason": "scope_in_query",
    "rule_id": "adapter/scope_in_query"
  },
  {
    "kind": "adapter",
    "reason": "signing_failed",
    "rule_id": "adapter/signing_failed"
  },
  {
    "kind": "adapter",
    "reason": "single_attempt_required",
    "rule_id": "adapter/single_attempt_required"
  },
  {
    "kind": "adapter",
    "reason": "template_mismatch",
    "rule_id": "adapter/template_mismatch"
  },
  {
    "kind": "adapter",
    "reason": "tenant_lookup_timeout",
    "rule_id": "adapter/tenant_lookup_timeout"
  },
  {
    "kind": "adapter",
    "reason": "tenant_mismatch",
    "rule_id": "adapter/tenant_mismatch"
  },
  {
    "kind": "adapter",
    "reason": "unsupported_component",
    "rule_id": "adapter/unsupported_component"
  },
  {
    "kind": "adapter",
    "reason": "unsupported_delivery",
    "rule_id": "adapter/unsupported_delivery"
  },
  {
    "kind": "adapter",
    "reason": "untrusted_proxy",
    "rule_id": "adapter/untrusted_proxy"
  },
  {
    "kind": "adapter",
    "reason": "unverified",
    "rule_id": "adapter/unverified"
  },
  {
    "kind": "fingerprint",
    "reason": "invalid_input",
    "rule_id": "fingerprint/invalid_input"
  },
  {
    "kind": "idempotency",
    "reason": "ambiguous_idempotency_key",
    "rule_id": "idempotency/ambiguous_idempotency_key"
  },
  {
    "kind": "idempotency",
    "reason": "body_unavailable",
    "rule_id": "idempotency/body_unavailable"
  },
  {
    "kind": "idempotency",
    "reason": "content_not_checked",
    "rule_id": "idempotency/content_not_checked"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_idempotency_key",
    "rule_id": "idempotency/invalid_idempotency_key"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_message",
    "rule_id": "idempotency/invalid_message"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_options",
    "rule_id": "idempotency/invalid_options"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_policy",
    "rule_id": "idempotency/invalid_policy"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_record",
    "rule_id": "idempotency/invalid_record"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_response",
    "rule_id": "idempotency/invalid_response"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_store",
    "rule_id": "idempotency/invalid_store"
  },
  {
    "kind": "idempotency",
    "reason": "invalid_verification",
    "rule_id": "idempotency/invalid_verification"
  },
  {
    "kind": "idempotency",
    "reason": "legacy_response",
    "rule_id": "idempotency/legacy_response"
  },
  {
    "kind": "idempotency",
    "reason": "method_not_covered",
    "rule_id": "idempotency/method_not_covered"
  },
  {
    "kind": "idempotency",
    "reason": "missing_idempotency_key",
    "rule_id": "idempotency/missing_idempotency_key"
  },
  {
    "kind": "idempotency",
    "reason": "store_failed",
    "rule_id": "idempotency/store_failed"
  },
  {
    "kind": "idempotency",
    "reason": "store_full",
    "rule_id": "idempotency/store_full"
  },
  {
    "kind": "idempotency",
    "reason": "store_indeterminate",
    "rule_id": "idempotency/store_indeterminate"
  },
  {
    "kind": "idempotency",
    "reason": "store_timeout",
    "rule_id": "idempotency/store_timeout"
  },
  {
    "kind": "idempotency",
    "reason": "store_unavailable",
    "rule_id": "idempotency/store_unavailable"
  },
  {
    "kind": "idempotency",
    "reason": "target_not_covered",
    "rule_id": "idempotency/target_not_covered"
  },
  {
    "kind": "journal",
    "reason": "already_answered",
    "rule_id": "journal/already_answered"
  },
  {
    "kind": "journal",
    "reason": "credential_field",
    "rule_id": "journal/credential_field"
  },
  {
    "kind": "journal",
    "reason": "digest_conflict",
    "rule_id": "journal/digest_conflict"
  },
  {
    "kind": "journal",
    "reason": "invalid_entry",
    "rule_id": "journal/invalid_entry"
  },
  {
    "kind": "journal",
    "reason": "invalid_message",
    "rule_id": "journal/invalid_message"
  },
  {
    "kind": "journal",
    "reason": "invalid_options",
    "rule_id": "journal/invalid_options"
  },
  {
    "kind": "journal",
    "reason": "invalid_outcome",
    "rule_id": "journal/invalid_outcome"
  },
  {
    "kind": "journal",
    "reason": "invalid_store",
    "rule_id": "journal/invalid_store"
  },
  {
    "kind": "journal",
    "reason": "journal_corrupt",
    "rule_id": "journal/journal_corrupt"
  },
  {
    "kind": "journal",
    "reason": "limit",
    "rule_id": "journal/limit"
  },
  {
    "kind": "journal",
    "reason": "operation_key_mismatch",
    "rule_id": "journal/operation_key_mismatch"
  },
  {
    "kind": "journal",
    "reason": "signer_mismatch",
    "rule_id": "journal/signer_mismatch"
  },
  {
    "kind": "journal",
    "reason": "signing_failed",
    "rule_id": "journal/signing_failed"
  },
  {
    "kind": "journal",
    "reason": "store_failed",
    "rule_id": "journal/store_failed"
  },
  {
    "kind": "journal",
    "reason": "store_full",
    "rule_id": "journal/store_full"
  },
  {
    "kind": "journal",
    "reason": "store_indeterminate",
    "rule_id": "journal/store_indeterminate"
  },
  {
    "kind": "journal",
    "reason": "store_timeout",
    "rule_id": "journal/store_timeout"
  },
  {
    "kind": "journal",
    "reason": "store_unavailable",
    "rule_id": "journal/store_unavailable"
  },
  {
    "kind": "verification_record",
    "reason": "invalid_record",
    "rule_id": "verification_record/invalid_record"
  },
  {
    "kind": "verification_record",
    "reason": "not_accepted",
    "rule_id": "verification_record/not_accepted"
  },
  {
    "kind": "core",
    "layer": "input",
    "reason": "body_unavailable",
    "rule_id": "core/input.body_unavailable"
  },
  {
    "kind": "core",
    "layer": "replay",
    "reason": "limit",
    "rule_id": "core/replay.limit"
  },
  {
    "kind": "replay",
    "reason": "externally_managed",
    "rule_id": "replay/externally_managed"
  },
  {
    "kind": "decision_evidence",
    "reason": "invalid_evidence",
    "rule_id": "decision_evidence/invalid_evidence"
  },
  {
    "kind": "decision_evidence",
    "reason": "not_captured",
    "rule_id": "decision_evidence/not_captured"
  },
  {
    "kind": "decision_evidence",
    "reason": "unsupported_kind",
    "rule_id": "decision_evidence/unsupported_kind"
  },
  {
    "kind": "decision_evidence",
    "reason": "untrusted_operator",
    "rule_id": "decision_evidence/untrusted_operator"
  },
  {
    "kind": "decision_evidence",
    "reason": "untrusted_partner",
    "rule_id": "decision_evidence/untrusted_partner"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "audience_mismatch",
    "rule_id": "jose/input.audience_mismatch"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "client_mismatch",
    "rule_id": "jose/input.client_mismatch"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "expiration_too_far",
    "rule_id": "jose/input.expiration_too_far"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "invalid_claims",
    "rule_id": "jose/input.invalid_claims"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "issued_in_future",
    "rule_id": "jose/input.issued_in_future"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "issuer_mismatch",
    "rule_id": "jose/input.issuer_mismatch"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "missing_claim",
    "rule_id": "jose/input.missing_claim"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "not_yet_valid",
    "rule_id": "jose/input.not_yet_valid"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "subject_mismatch",
    "rule_id": "jose/input.subject_mismatch"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "tenant_mismatch",
    "rule_id": "jose/input.tenant_mismatch"
  },
  {
    "kind": "jose",
    "layer": "input",
    "reason": "unsupported_claim",
    "rule_id": "jose/input.unsupported_claim"
  }
] as const;

const retryableRules = {
  "core": {
    "actor_unbound": {
      "kind": "constant",
      "value": false
    },
    "agent_unresolved": {
      "kind": "constant",
      "value": false
    },
    "algorithm_mismatch": {
      "kind": "constant",
      "value": false
    },
    "algorithm_not_permitted": {
      "kind": "constant",
      "value": false
    },
    "ambiguous_key_identity": {
      "kind": "constant",
      "value": false
    },
    "ambiguous_replay_scope": {
      "kind": "constant",
      "value": false
    },
    "binding_unsatisfied": {
      "kind": "constant",
      "value": false
    },
    "body_not_empty": {
      "kind": "constant",
      "value": false
    },
    "body_required": {
      "kind": "constant",
      "value": false
    },
    "body_unavailable": {
      "kind": "constant",
      "value": false
    },
    "commitment_failed": {
      "kind": "constant",
      "value": false
    },
    "created_in_future": {
      "kind": "constant",
      "value": false
    },
    "deadline": {
      "kind": "constant",
      "value": false
    },
    "digest_mismatch": {
      "kind": "constant",
      "value": false
    },
    "digest_not_covered": {
      "kind": "constant",
      "value": false
    },
    "digest_unsupported": {
      "kind": "constant",
      "value": false
    },
    "duplicate_label": {
      "kind": "constant",
      "value": false
    },
    "duplicate_parameter": {
      "kind": "constant",
      "value": false
    },
    "expired": {
      "kind": "constant",
      "value": false
    },
    "idempotency_key_required": {
      "kind": "constant",
      "value": false
    },
    "inapplicable_component": {
      "kind": "constant",
      "value": false
    },
    "incomplete_grant": {
      "kind": "constant",
      "value": false
    },
    "install_mismatch": {
      "kind": "constant",
      "value": false
    },
    "internal": {
      "kind": "constant",
      "value": false
    },
    "invalid_accept_signature": {
      "kind": "constant",
      "value": false
    },
    "invalid_binding": {
      "kind": "constant",
      "value": false
    },
    "invalid_clock": {
      "kind": "constant",
      "value": false
    },
    "invalid_header": {
      "kind": "constant",
      "value": false
    },
    "invalid_idempotency_key": {
      "kind": "constant",
      "value": false
    },
    "invalid_keyid": {
      "kind": "constant",
      "value": false
    },
    "invalid_message": {
      "kind": "constant",
      "value": false
    },
    "invalid_nonce": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_policy": {
      "kind": "constant",
      "value": false
    },
    "invalid_profile": {
      "kind": "constant",
      "value": false
    },
    "invalid_quorum": {
      "kind": "constant",
      "value": false
    },
    "invalid_related_request": {
      "kind": "constant",
      "value": false
    },
    "invalid_request": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature_agent": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature_field": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature_input": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature_params": {
      "kind": "constant",
      "value": false
    },
    "invalid_verification": {
      "kind": "constant",
      "value": false
    },
    "issued_for_mismatch": {
      "kind": "constant",
      "value": false
    },
    "key_denied": {
      "kind": "constant",
      "value": false
    },
    "key_fingerprint_unknown": {
      "kind": "constant",
      "value": false
    },
    "key_identity_changed": {
      "kind": "constant",
      "value": false
    },
    "key_issued_for_mismatch": {
      "kind": "constant",
      "value": false
    },
    "key_resolver_failed": {
      "kind": "constant",
      "value": false
    },
    "label_in_use": {
      "kind": "constant",
      "value": false
    },
    "label_mismatch": {
      "kind": "constant",
      "value": false
    },
    "late_replay": {
      "kind": "constant",
      "value": false
    },
    "lifetime_exceeded": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "maintenance_overdue": {
      "kind": "constant",
      "value": false
    },
    "maintenance_undeclared": {
      "kind": "constant",
      "value": false
    },
    "maintenance_unverified": {
      "kind": "constant",
      "value": false
    },
    "method_not_permitted": {
      "kind": "constant",
      "value": false
    },
    "missing_created": {
      "kind": "constant",
      "value": false
    },
    "missing_expires": {
      "kind": "constant",
      "value": false
    },
    "missing_replay_identifier": {
      "kind": "constant",
      "value": false
    },
    "missing_required_component": {
      "kind": "constant",
      "value": false
    },
    "missing_signature": {
      "kind": "constant",
      "value": false
    },
    "missing_signature_input": {
      "kind": "constant",
      "value": false
    },
    "negotiation_unfulfillable": {
      "kind": "constant",
      "value": false
    },
    "negotiation_unfulfilled": {
      "kind": "constant",
      "value": false
    },
    "nested_coverage_incomplete": {
      "kind": "constant",
      "value": false
    },
    "no_web_bot_auth_signature": {
      "kind": "constant",
      "value": false
    },
    "nonqualifying_signature": {
      "kind": "constant",
      "value": false
    },
    "origin_mismatch": {
      "kind": "constant",
      "value": false
    },
    "quorum_not_met": {
      "kind": "constant",
      "value": false
    },
    "replay_identity_mismatch": {
      "kind": "constant",
      "value": false
    },
    "replayed": {
      "kind": "constant",
      "value": false
    },
    "retention_exceeded": {
      "kind": "constant",
      "value": false
    },
    "scope_unbound": {
      "kind": "constant",
      "value": false
    },
    "signature_base_failed": {
      "kind": "constant",
      "value": false
    },
    "signer_algorithm_mismatch": {
      "kind": "constant",
      "value": false
    },
    "signer_failed": {
      "kind": "constant",
      "value": false
    },
    "signing_failed": {
      "kind": "constant",
      "value": false
    },
    "store_failed": {
      "kind": "constant",
      "value": false
    },
    "store_indeterminate": {
      "kind": "constant",
      "value": false
    },
    "store_timeout": {
      "kind": "constant",
      "value": false
    },
    "store_unavailable": {
      "kind": "constant",
      "value": false
    },
    "target_mismatch": {
      "kind": "constant",
      "value": false
    },
    "tenant_unbound": {
      "kind": "constant",
      "value": false
    },
    "test_key_rejected": {
      "kind": "constant",
      "value": false
    },
    "too_old": {
      "kind": "constant",
      "value": false
    },
    "unattributed": {
      "kind": "constant",
      "value": false
    },
    "unexpected_component": {
      "kind": "constant",
      "value": false
    },
    "unexpected_grant": {
      "kind": "constant",
      "value": false
    },
    "unexpected_idempotency_key": {
      "kind": "constant",
      "value": false
    },
    "unexpected_label": {
      "kind": "constant",
      "value": false
    },
    "unexpected_signature": {
      "kind": "constant",
      "value": false
    },
    "unknown_key": {
      "kind": "constant",
      "value": false
    },
    "unknown_label": {
      "kind": "constant",
      "value": false
    },
    "unsupported_component": {
      "kind": "constant",
      "value": false
    },
    "verifier_failed": {
      "kind": "constant",
      "value": false
    },
    "window_exceeded": {
      "kind": "constant",
      "value": false
    }
  },
  "message": {
    "invalid_body": {
      "kind": "constant",
      "value": false
    },
    "invalid_field": {
      "kind": "constant",
      "value": false
    },
    "invalid_message": {
      "kind": "constant",
      "value": false
    },
    "invalid_transport": {
      "kind": "constant",
      "value": false
    }
  },
  "structured_fields": {
    "duplicate_key": {
      "kind": "constant",
      "value": false
    },
    "duplicate_parameter": {
      "kind": "constant",
      "value": false
    },
    "invalid_field": {
      "kind": "constant",
      "value": false
    },
    "invalid_limits": {
      "kind": "constant",
      "value": false
    },
    "invalid_message": {
      "kind": "constant",
      "value": false
    },
    "invalid_schema": {
      "kind": "constant",
      "value": false
    },
    "invalid_value": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "missing_field": {
      "kind": "constant",
      "value": false
    },
    "revision_type": {
      "kind": "constant",
      "value": false
    },
    "schema_type": {
      "kind": "constant",
      "value": false
    },
    "syntax": {
      "kind": "constant",
      "value": false
    },
    "unavailable_section": {
      "kind": "constant",
      "value": false
    }
  },
  "signature_base": {
    "ambiguous_query_parameter": {
      "kind": "constant",
      "value": false
    },
    "duplicate_component": {
      "kind": "constant",
      "value": false
    },
    "incompatible_parameters": {
      "kind": "constant",
      "value": false
    },
    "invalid_component": {
      "kind": "constant",
      "value": false
    },
    "invalid_component_parameters": {
      "kind": "constant",
      "value": false
    },
    "invalid_field_schema": {
      "kind": "constant",
      "value": false
    },
    "invalid_message": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_query_encoding": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature_parameters": {
      "kind": "constant",
      "value": false
    },
    "invalid_structured_field": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "malformed": {
      "kind": "constant",
      "value": false
    },
    "missing_dictionary_key": {
      "kind": "constant",
      "value": false
    },
    "missing_field": {
      "kind": "constant",
      "value": false
    },
    "missing_query_parameter": {
      "kind": "constant",
      "value": false
    },
    "missing_request_context": {
      "kind": "constant",
      "value": false
    },
    "non_ascii": {
      "kind": "constant",
      "value": false
    },
    "noncanonical_query_name": {
      "kind": "constant",
      "value": false
    },
    "unavailable_origin": {
      "kind": "constant",
      "value": false
    },
    "unavailable_trailers": {
      "kind": "constant",
      "value": false
    },
    "unknown_component": {
      "kind": "constant",
      "value": false
    },
    "unknown_field_schema": {
      "kind": "constant",
      "value": false
    },
    "wrong_message_kind": {
      "kind": "constant",
      "value": false
    }
  },
  "digest": {
    "body_unavailable": {
      "kind": "constant",
      "value": false
    },
    "conflicting_digest": {
      "kind": "constant",
      "value": false
    },
    "invalid_body": {
      "kind": "constant",
      "value": false
    },
    "invalid_chunk": {
      "kind": "constant",
      "value": false
    },
    "invalid_digest_length": {
      "kind": "constant",
      "value": false
    },
    "invalid_field": {
      "kind": "constant",
      "value": false
    },
    "invalid_kind": {
      "kind": "constant",
      "value": false
    },
    "invalid_message": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_preference": {
      "kind": "constant",
      "value": false
    },
    "invalid_state": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "mismatch": {
      "kind": "constant",
      "value": false
    },
    "representation_required": {
      "kind": "constant",
      "value": false
    },
    "uncomputed_algorithm": {
      "kind": "constant",
      "value": false
    },
    "unsupported_algorithm": {
      "kind": "constant",
      "value": false
    }
  },
  "crypto": {
    "invalid_data": {
      "kind": "constant",
      "value": false
    },
    "invalid_key": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature": {
      "kind": "constant",
      "value": false
    },
    "key_denied": {
      "kind": "constant",
      "value": false
    },
    "key_fingerprint_unknown": {
      "kind": "constant",
      "value": false
    },
    "key_mismatch": {
      "kind": "constant",
      "value": false
    },
    "unsupported_algorithm": {
      "kind": "constant",
      "value": false
    },
    "unsupported_format": {
      "kind": "constant",
      "value": false
    }
  },
  "custody": {
    "custodian_failure": {
      "kind": "constant",
      "value": false
    },
    "custodian_protocol": {
      "kind": "constant",
      "value": false
    },
    "custodian_rejected": {
      "kind": "constant",
      "value": false
    },
    "custodian_unavailable": {
      "kind": "constant",
      "value": true
    },
    "deadline_exceeded": {
      "kind": "constant",
      "value": true
    },
    "decryption_failed": {
      "kind": "constant",
      "value": false
    },
    "digest_mismatch": {
      "kind": "constant",
      "value": false
    },
    "gate_coverage": {
      "kind": "constant",
      "value": false
    },
    "gate_denied": {
      "kind": "constant",
      "value": false
    },
    "gate_malformed_base": {
      "kind": "constant",
      "value": false
    },
    "gate_mismatch": {
      "kind": "constant",
      "value": false
    },
    "gate_spent": {
      "kind": "constant",
      "value": false
    },
    "gate_store_failed": {
      "kind": "constant",
      "value": false
    },
    "gate_unavailable": {
      "kind": "constant",
      "value": true
    },
    "gate_unrecorded": {
      "kind": "constant",
      "value": false
    },
    "gate_window": {
      "kind": "constant",
      "value": false
    },
    "invalid_data": {
      "kind": "constant",
      "value": false
    },
    "invalid_handle": {
      "kind": "constant",
      "value": false
    },
    "invalid_key": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature": {
      "kind": "constant",
      "value": false
    },
    "invalid_signing_output": {
      "kind": "constant",
      "value": false
    },
    "issued_for_mismatch": {
      "kind": "constant",
      "value": false
    },
    "key_denied": {
      "kind": "constant",
      "value": false
    },
    "key_fingerprint_unknown": {
      "kind": "constant",
      "value": false
    },
    "key_mismatch": {
      "kind": "constant",
      "value": false
    },
    "key_not_found": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "no_public_key": {
      "kind": "constant",
      "value": false
    },
    "unavailable": {
      "kind": "constant",
      "value": false
    },
    "unsupported_algorithm": {
      "kind": "constant",
      "value": false
    },
    "unsupported_format": {
      "kind": "constant",
      "value": false
    },
    "unsupported_operation": {
      "kind": "constant",
      "value": false
    }
  },
  "discovery": {
    "address_denied": {
      "kind": "constant",
      "value": false
    },
    "ambiguous_key_source": {
      "kind": "constant",
      "value": false
    },
    "cache_overloaded": {
      "kind": "constant",
      "value": true
    },
    "client_id_mismatch": {
      "kind": "constant",
      "value": false
    },
    "connect_failed": {
      "kind": "constant",
      "value": true
    },
    "deadline_exceeded": {
      "kind": "constant",
      "value": true
    },
    "directory_signature_invalid": {
      "kind": "constant",
      "value": false
    },
    "directory_unsigned": {
      "kind": "constant",
      "value": false
    },
    "domain_not_found": {
      "kind": "constant",
      "value": false
    },
    "embedded_key_mismatch": {
      "kind": "constant",
      "value": false
    },
    "invalid_key_set": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_response": {
      "kind": "constant",
      "value": false
    },
    "invalid_source": {
      "kind": "constant",
      "value": false
    },
    "key_not_valid_at": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "not_cached": {
      "kind": "constant",
      "value": false
    },
    "redirect_denied": {
      "kind": "constant",
      "value": false
    },
    "redirect_limit": {
      "kind": "constant",
      "value": false
    },
    "resolution_failed": {
      "kind": "constant",
      "value": true
    },
    "revoked_key": {
      "kind": "constant",
      "value": false
    },
    "source_unavailable": {
      "kind": "constant",
      "value": true
    },
    "tls_failed": {
      "kind": "constant",
      "value": false
    },
    "transport_unavailable": {
      "kind": "constant",
      "value": false
    },
    "unexpected_media_type": {
      "kind": "constant",
      "value": false
    },
    "unexpected_status": {
      "kind": "status-derived (5xx)",
      "minimum": 500,
      "maximum": 599,
      "path": "lib/request_seal/discovery.ex",
      "line": 672
    },
    "unknown_key": {
      "kind": "constant",
      "value": false
    }
  },
  "jose": {
    "algorithm_mismatch": {
      "kind": "constant",
      "value": false
    },
    "algorithm_not_permitted": {
      "kind": "constant",
      "value": false
    },
    "compression_unsupported": {
      "kind": "constant",
      "value": false
    },
    "content_type_mismatch": {
      "kind": "constant",
      "value": false
    },
    "deadline_exceeded": {
      "kind": "constant",
      "value": true
    },
    "decryption_failed": {
      "kind": "constant",
      "value": false
    },
    "detached_payload": {
      "kind": "constant",
      "value": false
    },
    "duplicate_member": {
      "kind": "constant",
      "value": false
    },
    "entropy_failure": {
      "kind": "constant",
      "value": false
    },
    "invalid_base64": {
      "kind": "constant",
      "value": false
    },
    "invalid_header": {
      "kind": "constant",
      "value": false
    },
    "invalid_iv": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_policy": {
      "kind": "constant",
      "value": false
    },
    "invalid_serialization": {
      "kind": "constant",
      "value": false
    },
    "invalid_signature": {
      "kind": "constant",
      "value": false
    },
    "invalid_tag": {
      "kind": "constant",
      "value": false
    },
    "issued_for_mismatch": {
      "kind": "constant",
      "value": false
    },
    "key_denied": {
      "kind": "constant",
      "value": false
    },
    "key_fingerprint_unknown": {
      "kind": "constant",
      "value": false
    },
    "key_resolver_failed": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "nesting_depth": {
      "kind": "constant",
      "value": false
    },
    "payload_mismatch": {
      "kind": "constant",
      "value": false
    },
    "protected_mismatch": {
      "kind": "constant",
      "value": false
    },
    "quorum_not_met": {
      "kind": "constant",
      "value": false
    },
    "signer_failed": {
      "kind": "constant",
      "value": false
    },
    "unexpected_member": {
      "kind": "constant",
      "value": false
    },
    "unexpected_payload": {
      "kind": "constant",
      "value": false
    },
    "unknown_key": {
      "kind": "constant",
      "value": false
    },
    "unsupported_critical_header": {
      "kind": "constant",
      "value": false
    },
    "unsupported_header": {
      "kind": "constant",
      "value": false
    },
    "unsupported_serialization": {
      "kind": "constant",
      "value": false
    },
    "audience_mismatch": {
      "kind": "constant",
      "value": false
    },
    "client_mismatch": {
      "kind": "constant",
      "value": false
    },
    "expiration_too_far": {
      "kind": "constant",
      "value": false
    },
    "invalid_claims": {
      "kind": "constant",
      "value": false
    },
    "issued_in_future": {
      "kind": "constant",
      "value": false
    },
    "issuer_mismatch": {
      "kind": "constant",
      "value": false
    },
    "missing_claim": {
      "kind": "constant",
      "value": false
    },
    "not_yet_valid": {
      "kind": "constant",
      "value": false
    },
    "subject_mismatch": {
      "kind": "constant",
      "value": false
    },
    "tenant_mismatch": {
      "kind": "constant",
      "value": false
    },
    "unsupported_claim": {
      "kind": "constant",
      "value": false
    }
  },
  "replay": {
    "install_mismatch": {
      "kind": "constant",
      "value": false
    },
    "invalid_claim": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_store": {
      "kind": "constant",
      "value": false
    },
    "late_replay": {
      "kind": "constant",
      "value": false
    },
    "maintenance_overdue": {
      "kind": "constant",
      "value": false
    },
    "maintenance_undeclared": {
      "kind": "constant",
      "value": false
    },
    "maintenance_unverified": {
      "kind": "constant",
      "value": false
    },
    "store_failed": {
      "kind": "constant",
      "value": false
    },
    "store_full": {
      "kind": "constant",
      "value": false
    },
    "store_indeterminate": {
      "kind": "constant",
      "value": false
    },
    "store_timeout": {
      "kind": "constant",
      "value": false
    },
    "store_unavailable": {
      "kind": "constant",
      "value": false
    },
    "externally_managed": {
      "kind": "constant",
      "value": false
    }
  },
  "adapter": {
    "already_scoped": {
      "kind": "constant",
      "value": false
    },
    "already_verified": {
      "kind": "constant",
      "value": false
    },
    "ambiguous_path": {
      "kind": "constant",
      "value": false
    },
    "body_unavailable": {
      "kind": "constant",
      "value": false
    },
    "body_uninspected": {
      "kind": "constant",
      "value": false
    },
    "cross_origin_redirect": {
      "kind": "constant",
      "value": false
    },
    "digest_conflict": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_query": {
      "kind": "constant",
      "value": false
    },
    "invalid_request": {
      "kind": "constant",
      "value": false
    },
    "invalid_scope": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "not_captured": {
      "kind": "constant",
      "value": false
    },
    "not_final_step": {
      "kind": "constant",
      "value": false
    },
    "parser_order": {
      "kind": "constant",
      "value": false
    },
    "path_not_covered": {
      "kind": "constant",
      "value": false
    },
    "path_rewritten": {
      "kind": "constant",
      "value": false
    },
    "request_not_sent": {
      "kind": "constant",
      "value": false
    },
    "request_rejected": {
      "kind": "constant",
      "value": false
    },
    "response_rejected": {
      "kind": "constant",
      "value": false
    },
    "scope_in_body": {
      "kind": "constant",
      "value": false
    },
    "scope_in_header": {
      "kind": "constant",
      "value": false
    },
    "scope_in_query": {
      "kind": "constant",
      "value": false
    },
    "signing_failed": {
      "kind": "constant",
      "value": false
    },
    "single_attempt_required": {
      "kind": "constant",
      "value": false
    },
    "template_mismatch": {
      "kind": "constant",
      "value": false
    },
    "tenant_lookup_timeout": {
      "kind": "constant",
      "value": false
    },
    "tenant_mismatch": {
      "kind": "constant",
      "value": false
    },
    "unsupported_component": {
      "kind": "constant",
      "value": false
    },
    "unsupported_delivery": {
      "kind": "constant",
      "value": false
    },
    "untrusted_proxy": {
      "kind": "constant",
      "value": false
    },
    "unverified": {
      "kind": "constant",
      "value": false
    }
  },
  "fingerprint": {
    "invalid_input": {
      "kind": "constant",
      "value": false
    }
  },
  "idempotency": {
    "ambiguous_idempotency_key": {
      "kind": "constant",
      "value": false
    },
    "body_unavailable": {
      "kind": "constant",
      "value": false
    },
    "content_not_checked": {
      "kind": "constant",
      "value": false
    },
    "invalid_idempotency_key": {
      "kind": "constant",
      "value": false
    },
    "invalid_message": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_policy": {
      "kind": "constant",
      "value": false
    },
    "invalid_record": {
      "kind": "constant",
      "value": false
    },
    "invalid_response": {
      "kind": "constant",
      "value": false
    },
    "invalid_store": {
      "kind": "constant",
      "value": false
    },
    "invalid_verification": {
      "kind": "constant",
      "value": false
    },
    "legacy_response": {
      "kind": "constant",
      "value": false
    },
    "method_not_covered": {
      "kind": "constant",
      "value": false
    },
    "missing_idempotency_key": {
      "kind": "constant",
      "value": false
    },
    "store_failed": {
      "kind": "constant",
      "value": false
    },
    "store_full": {
      "kind": "constant",
      "value": false
    },
    "store_indeterminate": {
      "kind": "constant",
      "value": false
    },
    "store_timeout": {
      "kind": "constant",
      "value": false
    },
    "store_unavailable": {
      "kind": "constant",
      "value": false
    },
    "target_not_covered": {
      "kind": "constant",
      "value": false
    }
  },
  "journal": {
    "already_answered": {
      "kind": "constant",
      "value": false
    },
    "credential_field": {
      "kind": "constant",
      "value": false
    },
    "digest_conflict": {
      "kind": "constant",
      "value": false
    },
    "invalid_entry": {
      "kind": "constant",
      "value": false
    },
    "invalid_message": {
      "kind": "constant",
      "value": false
    },
    "invalid_options": {
      "kind": "constant",
      "value": false
    },
    "invalid_outcome": {
      "kind": "constant",
      "value": false
    },
    "invalid_store": {
      "kind": "constant",
      "value": false
    },
    "journal_corrupt": {
      "kind": "constant",
      "value": false
    },
    "limit": {
      "kind": "constant",
      "value": false
    },
    "operation_key_mismatch": {
      "kind": "constant",
      "value": false
    },
    "signer_mismatch": {
      "kind": "constant",
      "value": false
    },
    "signing_failed": {
      "kind": "constant",
      "value": false
    },
    "store_failed": {
      "kind": "constant",
      "value": false
    },
    "store_full": {
      "kind": "constant",
      "value": false
    },
    "store_indeterminate": {
      "kind": "constant",
      "value": false
    },
    "store_timeout": {
      "kind": "constant",
      "value": false
    },
    "store_unavailable": {
      "kind": "constant",
      "value": false
    }
  },
  "verification_record": {
    "invalid_record": {
      "kind": "constant",
      "value": false
    },
    "not_accepted": {
      "kind": "constant",
      "value": false
    }
  },
  "decision_evidence": {
    "invalid_evidence": {
      "kind": "constant",
      "value": false
    },
    "not_captured": {
      "kind": "constant",
      "value": false
    },
    "unsupported_kind": {
      "kind": "constant",
      "value": false
    },
    "untrusted_operator": {
      "kind": "constant",
      "value": false
    },
    "untrusted_partner": {
      "kind": "constant",
      "value": false
    }
  }
} as const;
export const ERROR_RETRYABLE = Object.freeze(Object.fromEntries(Object.entries(retryableRules).map(([kind, rules]) => [kind, Object.freeze(Object.fromEntries(Object.entries(rules).map(([reason, rule]) => [reason, Object.freeze(rule)])))]))) as typeof retryableRules;

/** The reason, layer, and retryability table. */
export const ERROR_PARITY = Object.freeze(entries.map(entry => Object.freeze(entry)));
/** A pinned error reason and its layers and retryability metadata. */
export type ParityEntry = typeof ERROR_PARITY[number];
/** An error family present in the pinned parity table. */
export type ErrorKind = ParityEntry["kind"];
/** The allowed reason vocabulary for an error family. */
export type Reason<K extends ErrorKind> = Extract<ParityEntry, { kind: K }>["reason"];
/** The allowed layer vocabulary for an error family. */
export type Layer<K extends "core" | "jose"> = Extract<ParityEntry, { kind: K }>["layer"];
const rules = new Set(ERROR_PARITY.map(e => e.rule_id as string));
// A frozen Set still exposes mutation methods; the facade keeps the backing Set private.
/** The complete set of rule IDs derived from the parity table. */
export const RULE_IDS: ReadonlySet<string> = Object.freeze({
  get size() { return rules.size; },
  has: (value: string) => rules.has(value),
  keys: () => rules.keys(), values: () => rules.values(), entries: () => rules.entries(),
  [Symbol.iterator]: () => rules[Symbol.iterator](),
  forEach(callback: (value: string, key: string, set: ReadonlySet<string>) => void, thisArg?: unknown) {
    rules.forEach(value => callback.call(thisArg, value, value, RULE_IDS));
  }
});
