# Error parity

Use this reference to compare the TypeScript error vocabulary with the pinned
Elixir `v2.0.0` vocabulary (commit 77ba2b1f9affd7d58eeb95856279fc0396afc2c3). The corpus has its own
pin to the same release. The [live reciprocal peers](reciprocity.md#pins-and-ci)
run Hex 2.0.1. See [ADR 0005](../adr/0005-shared-corpus-and-separate-pins.md).

Signature-base parsing returns `signature_base/limit` above 1,048,576 bytes.
Other parse refusals return `signature_base/malformed`.
The sweep port also reports `replay/externally_managed`.

The `profile` layer includes the built-in Bounded Authority profile refusals.
Elixir-only rules:

- `crypto/certificate_not_valid_at`. Elixir checks the evaluation time against a certificate path.
- `crypto/invalid_certificate_chain`. Elixir validates the certificate path before importing its public key.
- `jose/internal.internal_failure`. Elixir reports a broken Erlang process lifecycle while a JWE opens.

Errors are frozen plain objects, branded by a private WeakSet for their type. Fields mirror the corresponding Elixir struct, with `kind` as the discriminant. Core and Adapter generate a 16-character lowercase hex correlation; JOSE correlation is null. Other kinds carry no correlation. Core `message` is null except for `signer_algorithm_mismatch`, which uses "signer algorithm does not match signature specification". Core `source` is null except for handle `signing_failed`, where it carries a branded, bounded custody error; the outer retryable value remains false. Constructors are internal. Every constructor takes a per-kind reason literal union. An unknown runtime reason or an invalid core or JOSE (layer, reason) pair throws `TypeError`, a programmer error equivalent to Elixir's `FunctionClauseError`; it never silently substitutes another reason. Layered rules come from the pinned call sites and the documented supplement.

Retryable rules: custody: `custody/custodian_unavailable`, `custody/deadline_exceeded`, `custody/gate_unavailable`. · discovery: `discovery/cache_overloaded`, `discovery/connect_failed`, `discovery/deadline_exceeded`, `discovery/resolution_failed`, `discovery/source_unavailable`. · discovery/unexpected_status: 500 to 599 (status-derived) · jose: `jose/deadline_exceeded`. All other retryable fields are false; reason-only structs have no retryable field.

Results are frozen on construction. `deepFreeze` returns a Result containing a snapshot of plain data structures. It freezes only the owned snapshot and never the caller's graph. Uint8Array children are copied and remain mutable because JavaScript cannot freeze nonempty typed arrays; accessors and other object types reject.

| Kind | Layer | Reason | Rule ID |
| --- | --- | --- | --- |
| core | binding | actor_unbound | core/binding.actor_unbound |
| core | binding | invalid_binding | core/binding.invalid_binding |
| core | binding | invalid_verification | core/binding.invalid_verification |
| core | binding | scope_unbound | core/binding.scope_unbound |
| core | binding | tenant_unbound | core/binding.tenant_unbound |
| core | binding | unattributed | core/binding.unattributed |
| core | content | body_unavailable | core/content.body_unavailable |
| core | content | digest_mismatch | core/content.digest_mismatch |
| core | content | digest_not_covered | core/content.digest_not_covered |
| core | content | digest_unsupported | core/content.digest_unsupported |
| core | crypto | invalid_signature | core/crypto.invalid_signature |
| core | crypto | signature_base_failed | core/crypto.signature_base_failed |
| core | crypto | signer_failed | core/crypto.signer_failed |
| core | crypto | signing_failed | core/crypto.signing_failed |
| core | crypto | verifier_failed | core/crypto.verifier_failed |
| core | fields | duplicate_label | core/fields.duplicate_label |
| core | fields | duplicate_parameter | core/fields.duplicate_parameter |
| core | fields | invalid_signature_agent | core/fields.invalid_signature_agent |
| core | fields | invalid_signature_field | core/fields.invalid_signature_field |
| core | fields | invalid_signature_input | core/fields.invalid_signature_input |
| core | fields | label_in_use | core/fields.label_in_use |
| core | fields | label_mismatch | core/fields.label_mismatch |
| core | fields | missing_signature | core/fields.missing_signature |
| core | fields | missing_signature_input | core/fields.missing_signature_input |
| core | fields | no_web_bot_auth_signature | core/fields.no_web_bot_auth_signature |
| core | fields | unknown_label | core/fields.unknown_label |
| core | freshness | created_in_future | core/freshness.created_in_future |
| core | freshness | expired | core/freshness.expired |
| core | freshness | invalid_clock | core/freshness.invalid_clock |
| core | freshness | lifetime_exceeded | core/freshness.lifetime_exceeded |
| core | freshness | missing_created | core/freshness.missing_created |
| core | freshness | missing_expires | core/freshness.missing_expires |
| core | freshness | too_old | core/freshness.too_old |
| core | input | algorithm_mismatch | core/input.algorithm_mismatch |
| core | input | invalid_message | core/input.invalid_message |
| core | input | invalid_options | core/input.invalid_options |
| core | input | invalid_policy | core/input.invalid_policy |
| core | input | invalid_profile | core/input.invalid_profile |
| core | input | invalid_quorum | core/input.invalid_quorum |
| core | input | invalid_request | core/input.invalid_request |
| core | input | issued_for_mismatch | core/input.issued_for_mismatch |
| core | input | key_denied | core/input.key_denied |
| core | input | key_fingerprint_unknown | core/input.key_fingerprint_unknown |
| core | input | limit | core/input.limit |
| core | input | signer_algorithm_mismatch | core/input.signer_algorithm_mismatch |
| core | input | unsupported_component | core/input.unsupported_component |
| core | internal | internal | core/internal.internal |
| core | key | agent_unresolved | core/key.agent_unresolved |
| core | key | algorithm_mismatch | core/key.algorithm_mismatch |
| core | key | key_denied | core/key.key_denied |
| core | key | key_fingerprint_unknown | core/key.key_fingerprint_unknown |
| core | key | key_identity_changed | core/key.key_identity_changed |
| core | key | key_issued_for_mismatch | core/key.key_issued_for_mismatch |
| core | key | key_resolver_failed | core/key.key_resolver_failed |
| core | key | unknown_key | core/key.unknown_key |
| core | negotiation | inapplicable_component | core/negotiation.inapplicable_component |
| core | negotiation | invalid_accept_signature | core/negotiation.invalid_accept_signature |
| core | negotiation | negotiation_unfulfillable | core/negotiation.negotiation_unfulfillable |
| core | negotiation | negotiation_unfulfilled | core/negotiation.negotiation_unfulfilled |
| core | policy | algorithm_mismatch | core/policy.algorithm_mismatch |
| core | policy | algorithm_not_permitted | core/policy.algorithm_not_permitted |
| core | policy | invalid_keyid | core/policy.invalid_keyid |
| core | policy | missing_required_component | core/policy.missing_required_component |
| core | policy | nested_coverage_incomplete | core/policy.nested_coverage_incomplete |
| core | policy | test_key_rejected | core/policy.test_key_rejected |
| core | policy | unexpected_component | core/policy.unexpected_component |
| core | policy | unexpected_signature | core/policy.unexpected_signature |
| core | profile | body_not_empty | core/profile.body_not_empty |
| core | profile | body_required | core/profile.body_required |
| core | profile | idempotency_key_required | core/profile.idempotency_key_required |
| core | profile | incomplete_grant | core/profile.incomplete_grant |
| core | profile | invalid_header | core/profile.invalid_header |
| core | profile | invalid_idempotency_key | core/profile.invalid_idempotency_key |
| core | profile | invalid_keyid | core/profile.invalid_keyid |
| core | profile | invalid_nonce | core/profile.invalid_nonce |
| core | profile | invalid_related_request | core/profile.invalid_related_request |
| core | profile | invalid_signature_params | core/profile.invalid_signature_params |
| core | profile | method_not_permitted | core/profile.method_not_permitted |
| core | profile | origin_mismatch | core/profile.origin_mismatch |
| core | profile | target_mismatch | core/profile.target_mismatch |
| core | profile | test_key_rejected | core/profile.test_key_rejected |
| core | profile | unexpected_grant | core/profile.unexpected_grant |
| core | profile | unexpected_idempotency_key | core/profile.unexpected_idempotency_key |
| core | profile | unexpected_label | core/profile.unexpected_label |
| core | profile | window_exceeded | core/profile.window_exceeded |
| core | quorum | ambiguous_key_identity | core/quorum.ambiguous_key_identity |
| core | quorum | binding_unsatisfied | core/quorum.binding_unsatisfied |
| core | quorum | deadline | core/quorum.deadline |
| core | quorum | nonqualifying_signature | core/quorum.nonqualifying_signature |
| core | quorum | quorum_not_met | core/quorum.quorum_not_met |
| core | quorum | unexpected_signature | core/quorum.unexpected_signature |
| core | replay | ambiguous_replay_scope | core/replay.ambiguous_replay_scope |
| core | replay | commitment_failed | core/replay.commitment_failed |
| core | replay | install_mismatch | core/replay.install_mismatch |
| core | replay | late_replay | core/replay.late_replay |
| core | replay | maintenance_overdue | core/replay.maintenance_overdue |
| core | replay | maintenance_undeclared | core/replay.maintenance_undeclared |
| core | replay | maintenance_unverified | core/replay.maintenance_unverified |
| core | replay | missing_replay_identifier | core/replay.missing_replay_identifier |
| core | replay | replay_identity_mismatch | core/replay.replay_identity_mismatch |
| core | replay | replayed | core/replay.replayed |
| core | replay | retention_exceeded | core/replay.retention_exceeded |
| core | replay | store_failed | core/replay.store_failed |
| core | replay | store_indeterminate | core/replay.store_indeterminate |
| core | replay | store_timeout | core/replay.store_timeout |
| core | replay | store_unavailable | core/replay.store_unavailable |
| message |  | invalid_body | message/invalid_body |
| message |  | invalid_field | message/invalid_field |
| message |  | invalid_message | message/invalid_message |
| message |  | invalid_transport | message/invalid_transport |
| structured_fields |  | duplicate_key | structured_fields/duplicate_key |
| structured_fields |  | duplicate_parameter | structured_fields/duplicate_parameter |
| structured_fields |  | invalid_field | structured_fields/invalid_field |
| structured_fields |  | invalid_limits | structured_fields/invalid_limits |
| structured_fields |  | invalid_message | structured_fields/invalid_message |
| structured_fields |  | invalid_schema | structured_fields/invalid_schema |
| structured_fields |  | invalid_value | structured_fields/invalid_value |
| structured_fields |  | limit | structured_fields/limit |
| structured_fields |  | missing_field | structured_fields/missing_field |
| structured_fields |  | revision_type | structured_fields/revision_type |
| structured_fields |  | schema_type | structured_fields/schema_type |
| structured_fields |  | syntax | structured_fields/syntax |
| structured_fields |  | unavailable_section | structured_fields/unavailable_section |
| signature_base |  | ambiguous_query_parameter | signature_base/ambiguous_query_parameter |
| signature_base |  | duplicate_component | signature_base/duplicate_component |
| signature_base |  | incompatible_parameters | signature_base/incompatible_parameters |
| signature_base |  | invalid_component | signature_base/invalid_component |
| signature_base |  | invalid_component_parameters | signature_base/invalid_component_parameters |
| signature_base |  | invalid_field_schema | signature_base/invalid_field_schema |
| signature_base |  | invalid_message | signature_base/invalid_message |
| signature_base |  | invalid_options | signature_base/invalid_options |
| signature_base |  | invalid_query_encoding | signature_base/invalid_query_encoding |
| signature_base |  | invalid_signature_parameters | signature_base/invalid_signature_parameters |
| signature_base |  | invalid_structured_field | signature_base/invalid_structured_field |
| signature_base |  | limit | signature_base/limit |
| signature_base |  | malformed | signature_base/malformed |
| signature_base |  | missing_dictionary_key | signature_base/missing_dictionary_key |
| signature_base |  | missing_field | signature_base/missing_field |
| signature_base |  | missing_query_parameter | signature_base/missing_query_parameter |
| signature_base |  | missing_request_context | signature_base/missing_request_context |
| signature_base |  | non_ascii | signature_base/non_ascii |
| signature_base |  | noncanonical_query_name | signature_base/noncanonical_query_name |
| signature_base |  | unavailable_origin | signature_base/unavailable_origin |
| signature_base |  | unavailable_trailers | signature_base/unavailable_trailers |
| signature_base |  | unknown_component | signature_base/unknown_component |
| signature_base |  | unknown_field_schema | signature_base/unknown_field_schema |
| signature_base |  | wrong_message_kind | signature_base/wrong_message_kind |
| digest |  | body_unavailable | digest/body_unavailable |
| digest |  | conflicting_digest | digest/conflicting_digest |
| digest |  | invalid_body | digest/invalid_body |
| digest |  | invalid_chunk | digest/invalid_chunk |
| digest |  | invalid_digest_length | digest/invalid_digest_length |
| digest |  | invalid_field | digest/invalid_field |
| digest |  | invalid_kind | digest/invalid_kind |
| digest |  | invalid_message | digest/invalid_message |
| digest |  | invalid_options | digest/invalid_options |
| digest |  | invalid_preference | digest/invalid_preference |
| digest |  | invalid_state | digest/invalid_state |
| digest |  | limit | digest/limit |
| digest |  | mismatch | digest/mismatch |
| digest |  | representation_required | digest/representation_required |
| digest |  | uncomputed_algorithm | digest/uncomputed_algorithm |
| digest |  | unsupported_algorithm | digest/unsupported_algorithm |
| crypto |  | invalid_data | crypto/invalid_data |
| crypto |  | invalid_key | crypto/invalid_key |
| crypto |  | invalid_options | crypto/invalid_options |
| crypto |  | invalid_signature | crypto/invalid_signature |
| crypto |  | key_denied | crypto/key_denied |
| crypto |  | key_fingerprint_unknown | crypto/key_fingerprint_unknown |
| crypto |  | key_mismatch | crypto/key_mismatch |
| crypto |  | unsupported_algorithm | crypto/unsupported_algorithm |
| crypto |  | unsupported_format | crypto/unsupported_format |
| custody |  | custodian_failure | custody/custodian_failure |
| custody |  | custodian_protocol | custody/custodian_protocol |
| custody |  | custodian_rejected | custody/custodian_rejected |
| custody |  | custodian_unavailable | custody/custodian_unavailable |
| custody |  | deadline_exceeded | custody/deadline_exceeded |
| custody |  | decryption_failed | custody/decryption_failed |
| custody |  | digest_mismatch | custody/digest_mismatch |
| custody |  | gate_coverage | custody/gate_coverage |
| custody |  | gate_denied | custody/gate_denied |
| custody |  | gate_malformed_base | custody/gate_malformed_base |
| custody |  | gate_mismatch | custody/gate_mismatch |
| custody |  | gate_spent | custody/gate_spent |
| custody |  | gate_store_failed | custody/gate_store_failed |
| custody |  | gate_unavailable | custody/gate_unavailable |
| custody |  | gate_unrecorded | custody/gate_unrecorded |
| custody |  | gate_window | custody/gate_window |
| custody |  | invalid_data | custody/invalid_data |
| custody |  | invalid_handle | custody/invalid_handle |
| custody |  | invalid_key | custody/invalid_key |
| custody |  | invalid_options | custody/invalid_options |
| custody |  | invalid_signature | custody/invalid_signature |
| custody |  | invalid_signing_output | custody/invalid_signing_output |
| custody |  | issued_for_mismatch | custody/issued_for_mismatch |
| custody |  | key_denied | custody/key_denied |
| custody |  | key_fingerprint_unknown | custody/key_fingerprint_unknown |
| custody |  | key_mismatch | custody/key_mismatch |
| custody |  | key_not_found | custody/key_not_found |
| custody |  | limit | custody/limit |
| custody |  | no_public_key | custody/no_public_key |
| custody |  | unavailable | custody/unavailable |
| custody |  | unsupported_algorithm | custody/unsupported_algorithm |
| custody |  | unsupported_format | custody/unsupported_format |
| custody |  | unsupported_operation | custody/unsupported_operation |
| discovery |  | address_denied | discovery/address_denied |
| discovery |  | ambiguous_key_source | discovery/ambiguous_key_source |
| discovery |  | cache_overloaded | discovery/cache_overloaded |
| discovery |  | client_id_mismatch | discovery/client_id_mismatch |
| discovery |  | connect_failed | discovery/connect_failed |
| discovery |  | deadline_exceeded | discovery/deadline_exceeded |
| discovery |  | directory_signature_invalid | discovery/directory_signature_invalid |
| discovery |  | directory_unsigned | discovery/directory_unsigned |
| discovery |  | domain_not_found | discovery/domain_not_found |
| discovery |  | embedded_key_mismatch | discovery/embedded_key_mismatch |
| discovery |  | invalid_key_set | discovery/invalid_key_set |
| discovery |  | invalid_options | discovery/invalid_options |
| discovery |  | invalid_response | discovery/invalid_response |
| discovery |  | invalid_source | discovery/invalid_source |
| discovery |  | key_not_valid_at | discovery/key_not_valid_at |
| discovery |  | limit | discovery/limit |
| discovery |  | not_cached | discovery/not_cached |
| discovery |  | redirect_denied | discovery/redirect_denied |
| discovery |  | redirect_limit | discovery/redirect_limit |
| discovery |  | resolution_failed | discovery/resolution_failed |
| discovery |  | revoked_key | discovery/revoked_key |
| discovery |  | source_unavailable | discovery/source_unavailable |
| discovery |  | tls_failed | discovery/tls_failed |
| discovery |  | transport_unavailable | discovery/transport_unavailable |
| discovery |  | unexpected_media_type | discovery/unexpected_media_type |
| discovery |  | unexpected_status | discovery/unexpected_status |
| discovery |  | unknown_key | discovery/unknown_key |
| jose | crypto | deadline_exceeded | jose/crypto.deadline_exceeded |
| jose | crypto | decryption_failed | jose/crypto.decryption_failed |
| jose | crypto | entropy_failure | jose/crypto.entropy_failure |
| jose | crypto | invalid_signature | jose/crypto.invalid_signature |
| jose | crypto | quorum_not_met | jose/crypto.quorum_not_met |
| jose | crypto | signer_failed | jose/crypto.signer_failed |
| jose | input | algorithm_not_permitted | jose/input.algorithm_not_permitted |
| jose | input | compression_unsupported | jose/input.compression_unsupported |
| jose | input | deadline_exceeded | jose/input.deadline_exceeded |
| jose | input | detached_payload | jose/input.detached_payload |
| jose | input | duplicate_member | jose/input.duplicate_member |
| jose | input | invalid_base64 | jose/input.invalid_base64 |
| jose | input | invalid_header | jose/input.invalid_header |
| jose | input | invalid_iv | jose/input.invalid_iv |
| jose | input | invalid_options | jose/input.invalid_options |
| jose | input | invalid_policy | jose/input.invalid_policy |
| jose | input | invalid_serialization | jose/input.invalid_serialization |
| jose | input | invalid_tag | jose/input.invalid_tag |
| jose | input | key_denied | jose/input.key_denied |
| jose | input | key_fingerprint_unknown | jose/input.key_fingerprint_unknown |
| jose | input | limit | jose/input.limit |
| jose | input | payload_mismatch | jose/input.payload_mismatch |
| jose | input | protected_mismatch | jose/input.protected_mismatch |
| jose | input | unexpected_member | jose/input.unexpected_member |
| jose | input | unexpected_payload | jose/input.unexpected_payload |
| jose | input | unsupported_critical_header | jose/input.unsupported_critical_header |
| jose | input | unsupported_header | jose/input.unsupported_header |
| jose | input | unsupported_serialization | jose/input.unsupported_serialization |
| jose | key | algorithm_mismatch | jose/key.algorithm_mismatch |
| jose | key | issued_for_mismatch | jose/key.issued_for_mismatch |
| jose | key | key_denied | jose/key.key_denied |
| jose | key | key_fingerprint_unknown | jose/key.key_fingerprint_unknown |
| jose | key | key_resolver_failed | jose/key.key_resolver_failed |
| jose | key | unknown_key | jose/key.unknown_key |
| jose | nesting | content_type_mismatch | jose/nesting.content_type_mismatch |
| jose | nesting | nesting_depth | jose/nesting.nesting_depth |
| replay |  | install_mismatch | replay/install_mismatch |
| replay |  | invalid_claim | replay/invalid_claim |
| replay |  | invalid_options | replay/invalid_options |
| replay |  | invalid_store | replay/invalid_store |
| replay |  | late_replay | replay/late_replay |
| replay |  | maintenance_overdue | replay/maintenance_overdue |
| replay |  | maintenance_undeclared | replay/maintenance_undeclared |
| replay |  | maintenance_unverified | replay/maintenance_unverified |
| replay |  | store_failed | replay/store_failed |
| replay |  | store_full | replay/store_full |
| replay |  | store_indeterminate | replay/store_indeterminate |
| replay |  | store_timeout | replay/store_timeout |
| replay |  | store_unavailable | replay/store_unavailable |
| adapter |  | already_scoped | adapter/already_scoped |
| adapter |  | already_verified | adapter/already_verified |
| adapter |  | ambiguous_path | adapter/ambiguous_path |
| adapter |  | body_unavailable | adapter/body_unavailable |
| adapter |  | body_uninspected | adapter/body_uninspected |
| adapter |  | cross_origin_redirect | adapter/cross_origin_redirect |
| adapter |  | digest_conflict | adapter/digest_conflict |
| adapter |  | invalid_options | adapter/invalid_options |
| adapter |  | invalid_query | adapter/invalid_query |
| adapter |  | invalid_request | adapter/invalid_request |
| adapter |  | invalid_scope | adapter/invalid_scope |
| adapter |  | limit | adapter/limit |
| adapter |  | not_captured | adapter/not_captured |
| adapter |  | not_final_step | adapter/not_final_step |
| adapter |  | parser_order | adapter/parser_order |
| adapter |  | path_not_covered | adapter/path_not_covered |
| adapter |  | path_rewritten | adapter/path_rewritten |
| adapter |  | request_not_sent | adapter/request_not_sent |
| adapter |  | request_rejected | adapter/request_rejected |
| adapter |  | response_rejected | adapter/response_rejected |
| adapter |  | scope_in_body | adapter/scope_in_body |
| adapter |  | scope_in_header | adapter/scope_in_header |
| adapter |  | scope_in_query | adapter/scope_in_query |
| adapter |  | signing_failed | adapter/signing_failed |
| adapter |  | single_attempt_required | adapter/single_attempt_required |
| adapter |  | template_mismatch | adapter/template_mismatch |
| adapter |  | tenant_lookup_timeout | adapter/tenant_lookup_timeout |
| adapter |  | tenant_mismatch | adapter/tenant_mismatch |
| adapter |  | unsupported_component | adapter/unsupported_component |
| adapter |  | unsupported_delivery | adapter/unsupported_delivery |
| adapter |  | untrusted_proxy | adapter/untrusted_proxy |
| adapter |  | unverified | adapter/unverified |
| fingerprint |  | invalid_input | fingerprint/invalid_input |
| idempotency |  | ambiguous_idempotency_key | idempotency/ambiguous_idempotency_key |
| idempotency |  | body_unavailable | idempotency/body_unavailable |
| idempotency |  | content_not_checked | idempotency/content_not_checked |
| idempotency |  | invalid_idempotency_key | idempotency/invalid_idempotency_key |
| idempotency |  | invalid_message | idempotency/invalid_message |
| idempotency |  | invalid_options | idempotency/invalid_options |
| idempotency |  | invalid_policy | idempotency/invalid_policy |
| idempotency |  | invalid_record | idempotency/invalid_record |
| idempotency |  | invalid_response | idempotency/invalid_response |
| idempotency |  | invalid_store | idempotency/invalid_store |
| idempotency |  | invalid_verification | idempotency/invalid_verification |
| idempotency |  | legacy_response | idempotency/legacy_response |
| idempotency |  | method_not_covered | idempotency/method_not_covered |
| idempotency |  | missing_idempotency_key | idempotency/missing_idempotency_key |
| idempotency |  | store_failed | idempotency/store_failed |
| idempotency |  | store_full | idempotency/store_full |
| idempotency |  | store_indeterminate | idempotency/store_indeterminate |
| idempotency |  | store_timeout | idempotency/store_timeout |
| idempotency |  | store_unavailable | idempotency/store_unavailable |
| idempotency |  | target_not_covered | idempotency/target_not_covered |
| journal |  | already_answered | journal/already_answered |
| journal |  | credential_field | journal/credential_field |
| journal |  | digest_conflict | journal/digest_conflict |
| journal |  | invalid_entry | journal/invalid_entry |
| journal |  | invalid_message | journal/invalid_message |
| journal |  | invalid_options | journal/invalid_options |
| journal |  | invalid_outcome | journal/invalid_outcome |
| journal |  | invalid_store | journal/invalid_store |
| journal |  | journal_corrupt | journal/journal_corrupt |
| journal |  | limit | journal/limit |
| journal |  | operation_key_mismatch | journal/operation_key_mismatch |
| journal |  | signer_mismatch | journal/signer_mismatch |
| journal |  | signing_failed | journal/signing_failed |
| journal |  | store_failed | journal/store_failed |
| journal |  | store_full | journal/store_full |
| journal |  | store_indeterminate | journal/store_indeterminate |
| journal |  | store_timeout | journal/store_timeout |
| journal |  | store_unavailable | journal/store_unavailable |
| verification_record |  | invalid_record | verification_record/invalid_record |
| verification_record |  | not_accepted | verification_record/not_accepted |
| core | input | body_unavailable | core/input.body_unavailable |
| core | replay | limit | core/replay.limit |
| replay |  | externally_managed | replay/externally_managed |
| decision_evidence |  | invalid_evidence | decision_evidence/invalid_evidence |
| decision_evidence |  | not_captured | decision_evidence/not_captured |
| decision_evidence |  | unsupported_kind | decision_evidence/unsupported_kind |
| decision_evidence |  | untrusted_operator | decision_evidence/untrusted_operator |
| decision_evidence |  | untrusted_partner | decision_evidence/untrusted_partner |
| jose | input | audience_mismatch | jose/input.audience_mismatch |
| jose | input | client_mismatch | jose/input.client_mismatch |
| jose | input | expiration_too_far | jose/input.expiration_too_far |
| jose | input | invalid_claims | jose/input.invalid_claims |
| jose | input | issued_in_future | jose/input.issued_in_future |
| jose | input | issuer_mismatch | jose/input.issuer_mismatch |
| jose | input | missing_claim | jose/input.missing_claim |
| jose | input | not_yet_valid | jose/input.not_yet_valid |
| jose | input | subject_mismatch | jose/input.subject_mismatch |
| jose | input | tenant_mismatch | jose/input.tenant_mismatch |
| jose | input | unsupported_claim | jose/input.unsupported_claim |
