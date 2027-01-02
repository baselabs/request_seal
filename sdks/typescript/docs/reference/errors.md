# Error reasons

Use this reference to handle a failed `Result`. Every result error has a
`kind` and `reason`. Core and JOSE errors also have a `layer`. Branch on
those fields. See the [generated error vocabulary](error-parity.md) for the
source pin and the [HTTP status mapping](../guides/signing-and-verifying.md#reason-to-http-status-recommendation)
for use in an HTTP handler.

Stability and additive changes follow the [compatibility contract](compatibility.md).

Adapter errors can carry the underlying error in `error.source`; the [adapter section](#adapter) says when. A few reasons are part of the vocabulary shared with RequestSeal for Elixir and are never returned by this package; they are marked "Not returned here."

## core

Returned by `sign`, `verify`, `verifyQuorum`, Bounded Authority, Web Bot Auth, Accept-Signature, policy construction, and `requestScope`. `layer` says which stage failed.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `core/binding.actor_unbound` | Not returned here. | None. |
| `core/binding.invalid_binding` | Not returned here. | None. |
| `core/binding.invalid_verification` | A value passed as a Verification is not one this library produced. | Pass the Verification from `verify` unchanged. |
| `core/binding.scope_unbound` | The Node request has no completed path-scope attempt. | Call `scopeRequest` after successful `verifyRequest` and await the result. |
| `core/binding.tenant_unbound` | Not returned here. | None. |
| `core/binding.unattributed` | Not returned here. | None. |
| `core/content.body_unavailable` | A required digest check, or digest generation while signing, needs body bytes the message does not hold. | Supply the required retained bytes, completed digest state, or full representation. Keep required content checks enabled. |
| `core/content.digest_mismatch` | The recomputed digest differs from the signed one: the body changed. | Reject the request. |
| `core/content.digest_not_covered` | The policy requires a digest field that the signature does not cover. | The sender must cover `content-digest` (or `repr-digest`). |
| `core/content.digest_unsupported` | The digest field is missing or malformed, carries an algorithm your policy does not accept, or the hasher failed. | Check the field and hasher; have the sender use the digest algorithms your policy requires. |
| `core/crypto.invalid_signature` | The signature does not verify with the resolved key. | Reject the request. |
| `core/crypto.signature_base_failed` | An exact-input spec could not build its signature base; `detail` names the base reason. | Fix the `signatureInput` or the message. |
| `core/crypto.signer_failed` | A signer function threw, returned an error, or returned something other than 1 to 1,024 signature bytes. | Fix the signer function. |
| `core/crypto.signing_failed` | A KeyHandle failed to sign; `source` holds the custody error. | Read `source`; retry only if `source.retryable`. |
| `core/crypto.verifier_failed` | A KeyHandle could not check the signature: its custodian threw, failed, or returned a malformed result. | Fix the custodian, or check the key service. |
| `core/fields.duplicate_label` | `Signature-Input` or `Signature` repeats a label. | Reject the request. |
| `core/fields.duplicate_parameter` | A signature or Accept-Signature entry repeats a parameter. | Reject the request. |
| `core/fields.invalid_signature_agent` | The `Signature-Agent` field breaks the Web Bot Auth rules; `detail` says how. | Reject the request. |
| `core/fields.invalid_signature_field` | The `Signature` field, or a signature passed to `Profile.verifyLabel`, is malformed. | Reject the request, or pass the parsed signature unchanged. |
| `core/fields.invalid_signature_input` | `Signature-Input` or a spec's `signatureInput` is malformed. | Reject the request, or fix the spec. |
| `core/fields.label_in_use` | Signing would reuse a label already on the message. | Choose another label. |
| `core/fields.label_mismatch` | `Signature-Input` and `Signature` carry different labels. | Reject the request. |
| `core/fields.missing_signature` | The message has no `Signature` field. | Ask the sender to sign. |
| `core/fields.missing_signature_input` | The message has no `Signature-Input` field. | Ask the sender to sign. |
| `core/fields.no_web_bot_auth_signature` | No signature carries the `web-bot-auth` tag. | Treat the request as unsigned. |
| `core/fields.unknown_label` | The label you asked for is not on the message. | Require the configured label; correct a sender or receiver configuration mismatch out of band. |
| `core/freshness.created_in_future` | `created` is later than your clock plus `skew`. | Reject; check the sender's clock. |
| `core/freshness.expired` | `expires` has passed. | The sender signs again. |
| `core/freshness.invalid_clock` | Your clock threw, or returned something other than a Unix second or an ordered `[lower, upper]` pair in range. | Fix the clock. |
| `core/freshness.lifetime_exceeded` | `expires` minus `created` exceeds the Web Bot Auth `maxLifetime`. | Reject; have the sender use the agreed lifetime bound. |
| `core/freshness.missing_created` | The signature has no `created`, which a policy with `maxAge` needs. | The sender adds `created`. |
| `core/freshness.missing_expires` | The signature has no `expires`, and your policy requires it. | The sender adds `expires`. |
| `core/freshness.too_old` | `created` is older than `maxAge` plus `skew`. | The sender signs again. |
| `core/input.algorithm_mismatch` | A spec's `signatureInput` names an `alg` other than the spec's algorithm. | Make them agree. |
| `core/input.invalid_message` | The value is not a valid branded Message. | Build it with `Message.request`, `Message.response`, or `Message.create`. |
| `core/input.invalid_options` | An options object has an unknown key or a bad value. | Fix the options. |
| `core/input.invalid_policy` | A policy is missing a choice, has an unknown key, or has a bad value. | Fix the policy. |
| `core/input.invalid_profile` | A profile stamp is malformed or reserved, or generic `verify` received `profile` or `principal`. | Fix the stamp or options. |
| `core/input.invalid_quorum` | A quorum is missing a choice, has an unknown member or a bad value, or can never be met within its limits. `verifyQuorum` also returns it for a value that `Quorum.create` did not brand. | Fix the quorum. |
| `core/input.invalid_request` | Signing covers `content-length`, and the message's `Content-Length` disagrees with its body. | Fix the message. |
| `core/input.issued_for_mismatch` | The spec's `issuedFor` differs from the handle's purpose, or a signer function was given a purpose. | Name the purpose of the key you sign with. |
| `core/input.key_denied` | The spec's `deny` set lists the key you are signing with. | Sign with another key. |
| `core/input.key_fingerprint_unknown` | The spec has a `deny` set, and the signer is a function, holds an HMAC key, or cannot state its public key. | Sign with a handle that states its public key, or omit `deny`. |
| `core/input.limit` | An input exceeds a size, count, or depth bound, or a quorum exceeds its checks or search steps. | Reject, or send less. |
| `core/input.signer_algorithm_mismatch` | An exact-input spec's KeyHandle is bound to another algorithm. | Use a handle for the spec's algorithm. |
| `core/internal.internal` | An unexpected fault inside the library; `detail` names the bounded exception class. Not marked retryable. | Report it; the same input is not retried blindly. |
| `core/input.unsupported_component` | Signing would cover a component it refuses (`host`, `;tr`, or `;req` on a request), or a generated base cannot be built. | Cover `@authority` instead of `host`, or fix the components. |
| `core/key.agent_unresolved` | Web Bot Auth trust could not connect the signature to a key; `detail` says why. | See [Web Bot Auth errors](../guides/web-bot-auth.md#errors-you-will-see). |
| `core/key.algorithm_mismatch` | The resolver answer states trusted facts, and its algorithm differs from the handle's algorithm or names a purpose for a JOSE selection. | Return the algorithm of the key you resolved. |
| `core/key.key_denied` | The policy's `deny` set lists the key, or a key that signed the agent's directory. | Reject the request. |
| `core/key.key_fingerprint_unknown` | The policy has a `deny` set, and the key is an HMAC key or its handle cannot state a public key. In Web Bot Auth, also a directory proof that does not name 1 to 64 signers. | Reject the request. Resolve public keys when the policy has a set. |
| `core/key.key_identity_changed` | Under the policy's `keyIdentitySalt`, the resolver's `identity` is a tag for that salt, and the custodian computes another tag or none. | Correct the recorded identity, or the handle that the resolver returns. |
| `core/key.key_issued_for_mismatch` | The key's purpose differs from the policy's `requireIssuedFor`, or the answer's `issuedFor` differs from the handle's own purpose. | Reject the request, or correct the purpose in your key records. |
| `core/key.key_resolver_failed` | The resolver could not decide, threw, or returned an invalid entry or inconsistent key facts. | Check resolver availability and configuration. Return `ok(null)` for an unknown key. |
| `core/key.unknown_key` | The resolver returned `ok(null)`. | Reject the request. |
| `core/negotiation.inapplicable_component` | An Accept-Signature request names a component that cannot apply to its target. | Reject the Accept-Signature field. |
| `core/negotiation.invalid_accept_signature` | An Accept-Signature value is malformed. | Reject the field or fix the option. |
| `core/negotiation.negotiation_unfulfillable` | Fulfillment could not produce a requested signature: the chooser refused or the signer failed. | Check the chooser and signer. |
| `core/negotiation.negotiation_unfulfilled` | No qualifying signature meets one of the `acceptSignature` requests. | Reject; the sender signs with the requested label, components, and parameters. |
| `core/policy.algorithm_mismatch` | The sender's `alg` parameter differs from the resolved key's algorithm. | Reject the request. |
| `core/policy.algorithm_not_permitted` | The algorithm is not in your policy's `algorithms`. | Reject; have the sender use an agreed algorithm from your allowlist. |
| `core/policy.invalid_keyid` | A Web Bot Auth `keyid` is not an RFC 7638 thumbprint. | Reject the request. |
| `core/policy.missing_required_component` | The signature does not cover a component your policy requires. | The sender covers it. |
| `core/policy.nested_coverage_incomplete` | An outer Web Bot Auth signature does not cover the inner signature it vouches for. | Reject the request. |
| `core/policy.test_key_rejected` | The key is a published example key. | Reject; allow only with `testKeys: "allow"` in tests. |
| `core/policy.unexpected_component` | The signature covers a component that `extraComponents: "reject"` refuses. | Reject unexpected coverage; change the policy only when the integration contract changes. |
| `core/policy.unexpected_signature` | A signature lacks the `web-bot-auth` tag under `untagged: "reject"`, or a replay policy with a `commitment` has more than one selected signature. | A `commitment` needs exactly one selected signature. Use a library replay key for nested envelopes. |
| `core/quorum.ambiguous_key_identity` | A required quorum slot has only signatures whose HMAC key custody cannot identify. | Set `keyIdentitySalt` on the quorum, or state the key's identity. |
| `core/quorum.binding_unsatisfied` | No choice of signatures satisfies the quorum's bindings. | Reject the request. |
| `core/quorum.deadline` | Quorum verification ran out of time or was cancelled. | Answer with a transient error, or allow more time. The claim may have been stored. |
| `core/quorum.nonqualifying_signature` | A signature failed every slot that selects it, and the quorum rejects such signatures. `detail` is the reason of the last failed slot in ID order. | Reject the request. |
| `core/quorum.quorum_not_met` | The valid signatures do not fill the required slots or the needed number of units. | Reject; the missing signers sign the request. |
| `core/quorum.unexpected_signature` | No slot selects a signature, and the quorum rejects such signatures. | Reject the request. |
| `core/replay.ambiguous_replay_scope` | The policy or `Replay.key` needs a signer scope that is absent or unusable, or the selected Web Bot Auth signatures have different scopes. | Return `replayScope`, `credentialId`, or an identifiable key from the resolver, as the policy scope requires. |
| `core/replay.commitment_failed` | Your commitment threw or returned anything but 1 to 256 bytes. | Fix the commitment. |
| `core/replay.install_mismatch` | The store reports that its target belongs to another install or lacks a required database object. | Fix the store's installation. |
| `core/replay.late_replay` | The store refused a claim whose retention window has ended. | Reject the request; the sender can sign again. |
| `core/replay.limit` | A framed replay key would exceed 1,536 bytes. | Use the digest encoding, or name fewer or shorter operation components. |
| `core/replay.maintenance_overdue` | The store reports that its maintenance is overdue. | Run the store's maintenance, then accept new claims. |
| `core/replay.maintenance_undeclared` | The store reports that no live maintenance registration exists. | Register the store's maintenance. |
| `core/replay.maintenance_unverified` | The store reports that its maintenance lacks a current verified result. | Verify the store's maintenance. |
| `core/replay.missing_replay_identifier` | Replay protection is required and the signature has no nonce, or a component of the operation identity is absent. | The sender adds a nonce, or covers and sends every operation component. |
| `core/replay.replay_identity_mismatch` | Selected Web Bot Auth signatures, or the qualifying signatures of a quorum, name different uses, or one lacks the nonce or operation value. | The sender signs every selected signature with one nonce and one operation. |
| `core/replay.replayed` | The signature was already used. | Reject the request. |
| `core/replay.retention_exceeded` | The claim would have to be kept past the largest supported time (253,402,300,799), or the policy's `retainUntil` ends before the signature does. | Reject; shorten the signature window or move `retainUntil` later. |
| `core/replay.store_failed` | The replay store failed or is full; the claim may or may not have landed. | Answer with a transient error; the sender signs again. |
| `core/replay.store_indeterminate` | The replay claim result was lost; it may have committed. | Answer with a transient error; the sender signs again. |
| `core/replay.store_timeout` | The replay claim ran out of time; it may have committed. | Answer with a transient error; the sender signs again. |
| `core/replay.store_unavailable` | The adapter could not dispatch the replay claim; the call stored nothing. | Answer with a transient error. |
| `core/profile.method_not_permitted` | The profile does not cover this HTTP method. | Use a method listed by the profile. |
| `core/profile.target_mismatch` | The request is outside the configured origin or is not in origin form. | Check the signed target and configured origin. |
| `core/profile.unexpected_label` | The signature dictionary has another label. | Use the selected profile to sign and verify. |
| `core/profile.invalid_signature_params` | The signature input fails the exact profile grammar. | Use the matching profile signer to produce the signature input. |
| `core/profile.window_exceeded` | The signature lifetime is zero, negative, or greater than 300 seconds. | Sign again with a lifetime of 1 to 300 seconds. |
| `core/profile.idempotency_key_required` | A mutation needs an idempotency key. | Supply a key for the operation and sign again. |
| `core/profile.unexpected_idempotency_key` | A read carries an idempotency key. | Remove the idempotency key and sign again. |
| `core/profile.invalid_idempotency_key` | The key fails the profile grammar. | Choose a key that the profile accepts. |
| `core/profile.body_not_empty` | A read carries a body or lacks retained evidence that it is empty. | Send and retain an empty body. |
| `core/profile.body_required` | A decision response has an empty body. | Supply the response content and sign again. |
| `core/profile.unexpected_grant` | A read carries a grant or proof. | Omit the grant on reads. |
| `core/profile.incomplete_grant` | A mutation has only one member of the grant and proof pair. | Supply both values or omit both. |
| `core/profile.invalid_header` | A profile field is missing, repeated, malformed, too long, or present in trailers. The detail identifies the field. | Check that field against the profile wire rules. |
| `core/profile.invalid_nonce` | A request signing nonce fails the profile grammar. | Use the generated nonce or supply a valid token. |
| `core/profile.invalid_keyid` | The signing key ID fails the profile grammar. | Use the configured key ID in the format the profile accepts. |
| `core/profile.invalid_related_request` | The response lacks a retained request with exactly one canonical Authority signature in its headers. | Link the signed Authority request. |
| `core/profile.test_key_rejected` | The resolver returned a published test key. | Use a trusted deployment key. |
| `core/profile.origin_mismatch` | The adapter selected an origin other than the one in the policy. | Check the Host field, proxy configuration, and policy origin. |
| `core/input.body_unavailable` | Service signing needs retained bytes to compute or check the request digest. | Retain the request body through signing. |

## message

Returned by `Message`, `FieldOccurrence`, `Body`, and `TransportFacts` construction.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `message/invalid_body` | A body value is malformed. | Fix the body. |
| `message/invalid_field` | A field name or value is not valid HTTP. | Fix the field. |
| `message/invalid_message` | A message attribute is malformed, such as a non-HTTP(S) URL, a fragment, or a bad status. | Fix the message. |
| `message/invalid_transport` | Transport facts are malformed. | Fix the transport facts. |

## structured_fields

Returned by Structured Fields parsing and serialization.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `structured_fields/duplicate_key` | A dictionary repeats a key under `uniqueKeys`. | Reject the field. |
| `structured_fields/duplicate_parameter` | A parameter repeats under `uniqueParameters`. | Reject the field. |
| `structured_fields/invalid_field` | A field occurrence passed to `parseField` is malformed. | Fix the input. |
| `structured_fields/invalid_limits` | Parse options or limits are malformed. | Fix the options. |
| `structured_fields/invalid_message` | `parseField` did not receive a branded Message. | Pass a Message. |
| `structured_fields/invalid_schema` | A schema is malformed. | Fix the schema with `createSchema`. |
| `structured_fields/invalid_value` | A value to serialize is not a valid Structured Fields tree. | Fix the value. |
| `structured_fields/limit` | Input exceeds a size, count, or depth bound. | Reject the field. |
| `structured_fields/missing_field` | The requested field is absent. | Treat the field as missing. |
| `structured_fields/revision_type` | A value uses a type the selected RFC revision does not allow. | Choose the right revision or reject. |
| `structured_fields/schema_type` | A value has a type the schema does not allow. | Reject the field or widen the schema. |
| `structured_fields/syntax` | The text is not valid Structured Fields, including a byte sequence with nonzero base64 padding bits. Missing `=` padding is accepted. | Reject the field. |
| `structured_fields/unavailable_section` | The requested section (such as pending trailers) is not available. | Read the section once it is complete. |

## signature_base

Returned by `SignatureBase.build`, `SignatureBase.components` and `SignatureBase.parse`,
and as `detail` of core errors from signing and verification.

See [error parity](error-parity.md) for signature-base parse refusals.
`SignatureBase.components` retains build's errors.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `signature_base/ambiguous_query_parameter` | `@query-param` names a parameter that appears more than once. | Reject the ambiguous parameter; agree on unique parameters or cover the complete raw query through a suitable adapter. |
| `signature_base/duplicate_component` | The component list repeats a component. | Remove the duplicate. |
| `signature_base/incompatible_parameters` | A component combines `bs` with `sf` or `key`. | Use one form. |
| `signature_base/invalid_component` | A component identifier is malformed. | Fix the component list. |
| `signature_base/invalid_component_parameters` | A component carries an unknown or malformed parameter, or `@query-param` lacks `name`. | Fix the parameters. |
| `signature_base/invalid_field_schema` | A field schema is malformed. | Fix `fieldSchemas`. |
| `signature_base/invalid_message` | The value is not a branded Message. | Pass a Message. |
| `signature_base/invalid_options` | Build options are malformed. | Fix the options. |
| `signature_base/invalid_query_encoding` | The query cannot be decoded as form data. | Do not cover `@query-param` for that request. |
| `signature_base/invalid_signature_parameters` | The signature parameters are malformed. | Fix the parameters. |
| `signature_base/invalid_structured_field` | A field covered with `sf` or `key` is not valid under its schema. | Reject, or fix the schema. |
| `signature_base/limit` | The base would exceed a size or count bound. | Cover less. |
| `signature_base/malformed` | A serialized base within the byte ceiling fails structural inspection. | Reject the serialized base; inspection does not authenticate it. |
| `signature_base/missing_dictionary_key` | A `key` parameter names a member the dictionary lacks. | Reject the request. |
| `signature_base/missing_field` | A covered field is absent. | Reject, or cover only present fields. |
| `signature_base/missing_query_parameter` | `@query-param` names a parameter the query lacks. | Reject the request. |
| `signature_base/missing_request_context` | A `;req` component has no related request. | Link the request with `Message.response(..., { request })`. |
| `signature_base/non_ascii` | A covered value contains bytes outside visible ASCII. | Reject, or cover with `bs`. |
| `signature_base/noncanonical_query_name` | A `@query-param` name is not in canonical encoded form. | Use the canonical encoding. |
| `signature_base/unavailable_origin` | A derived component needs a scheme and authority the message lacks. | Build the message with an absolute URL or set them. |
| `signature_base/unavailable_trailers` | A trailer component was requested while trailers are pending. | Verify after the trailers arrive. |
| `signature_base/unknown_component` | A derived component name is not defined by RFC 9421. | Fix the component list. |
| `signature_base/unknown_field_schema` | An `sf` or `key` component has no schema for a field that needs one. | Supply it in `fieldSchemas`. |
| `signature_base/wrong_message_kind` | A component does not apply to this kind of message, such as `@status` on a request. | Fix the component list. |

## digest

Returned by `digest`, `DigestState`, `checkDigest`, and the digest field helpers.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `digest/body_unavailable` | The body bytes are not retained. | Retain the body or stream through `DigestState`. |
| `digest/conflicting_digest` | The digest field repeats an algorithm. | Reject the field. |
| `digest/invalid_body` | A body value is malformed. | Fix the body. |
| `digest/invalid_chunk` | An update received something other than bytes. | Pass `Uint8Array` chunks. |
| `digest/invalid_digest_length` | A digest value has the wrong length for its algorithm. | Reject the field. |
| `digest/invalid_field` | The digest field is not a valid dictionary of byte sequences. | Reject the field. |
| `digest/invalid_kind` | The kind is not `content` or `representation`. | Use one of those. |
| `digest/invalid_message` | The value is not a branded Message. | Pass a Message. |
| `digest/invalid_options` | Options, such as `maxBytes`, are malformed. | Fix the options. |
| `digest/invalid_preference` | Not returned here. | None. |
| `digest/invalid_state` | A `DigestState` was misused, such as an update after finish or overlapping calls, or the hasher failed its self-test. | Use one state per body, sequentially. |
| `digest/limit` | Input exceeds the work bound. | Raise `maxBytes` for a stream, or reject. |
| `digest/mismatch` | The recomputed digest differs from the field. | Reject the message. |
| `digest/representation_required` | A representation check was asked for without the representation. | Pass `representation`. |
| `digest/uncomputed_algorithm` | The field lists an algorithm the state did not compute. | Create the state with that algorithm. |
| `digest/unsupported_algorithm` | The algorithm is not SHA-256 or SHA-512. | Use one of those. |

## crypto

Returned by `Crypto.sign`, `Crypto.verify`, and `publicKey.verify`.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `crypto/invalid_data` | The data is not bytes or exceeds `maxBytes`. | Pass bytes within the bound. |
| `crypto/invalid_key` | The key cannot be used for the operation. | Use a valid key for the algorithm. |
| `crypto/invalid_options` | The trailing options are malformed. | Fix the options. |
| `crypto/invalid_signature` | The signature does not verify. | Reject. |
| `crypto/key_denied` | The `deny` set passed to `Crypto.verify` lists the key. | Reject. |
| `crypto/key_fingerprint_unknown` | `Crypto.verify` has a `deny` set, and the key has no public half. | Use a public key, or omit `deny`. |
| `crypto/key_mismatch` | The key does not fit the algorithm. | Use a key of the right type. |
| `crypto/unsupported_algorithm` | The algorithm is not supported. | Use a supported algorithm. |
| `crypto/unsupported_format` | The key format is not supported. | Import a supported format. |

## custody

Returned by `Custody.local`, `Custody.generate`, `Custody.derive`, KeyHandle methods, `createKeyHandle`, `createSshAgent`, `Gate`, and deadlines. The `gate_*` reasons belong to [one-time approval](../guides/one-time-approval.md), which says what each refusal spent.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `custody/custodian_failure` | Custodian code threw or returned a malformed result. | Fix the custodian. |
| `custody/custodian_protocol` | The custodian, such as an ssh-agent, sent a malformed or incomplete reply. | Check the agent. |
| `custody/custodian_rejected` | The custodian refused, such as an ssh-agent that does not hold the key. | Load the key into the agent. |
| `custody/custodian_unavailable` | The custodian could not be reached. Retryable. | Retry later. |
| `custody/deadline_exceeded` | The Context deadline passed or was canceled. Retryable. | Retry with a fresh deadline. |
| `custody/decryption_failed` | Decryption or a key unwrap failed, or the content key has another width than `length`. | Reject. |
| `custody/digest_mismatch` | The bytes do not have the `declaredDigest`. | Sign the bytes you declared. |
| `custody/gate_coverage` | The signature lacks a required component, `created`, `expires`, or `nonce`, or has another tag, key ID, or algorithm than the approval configuration. | Fix the signing spec or the configuration. |
| `custody/gate_denied` | Your `port` denied the request. | Do not sign. Get an approval first. |
| `custody/gate_malformed_base` | The input of an approved key is not a valid signature base. | Sign through `sign`, or build the base with `buildSignatureBase`. |
| `custody/gate_mismatch` | The approval names another commitment or nonce. | Get an approval for this exact request. |
| `custody/gate_spent` | The decision was already spent. | Get a new approval. |
| `custody/gate_store_failed` | The store failed, was full, or did not answer in time. The decision may be spent. | Check the store, then get a new approval. |
| `custody/gate_unavailable` | Your `port` reported `unavailable`, threw, or returned a malformed answer. Retryable. | Retry later; if it persists, fix the `port`. |
| `custody/gate_unrecorded` | Your recorder failed, so the signature was withheld. The decision is spent. | Fix the recorder and get a new approval. |
| `custody/gate_window` | A time rule failed: `created`, `expires`, the lifetime, or the approval's end, or the clock gave no valid time. | Sign and send within the approved time; check the clock. |
| `custody/invalid_data` | The data is not bytes, exceeds `maxBytes`, or is not an input of the assigned key's protocol; a content key is not 16 or 32 bytes; the `params` of an unwrap do not fit the algorithm; or a derivation domain is not 1 to 255 bytes. | Pass bytes within the bound, of the key's own protocol, and the exact `params`. |
| `custody/invalid_handle` | `createKeyHandle` received a malformed custodian, capability list, or purpose, or a purpose for a custodian that states no assignment; or `Gate.wrap` received no handle. | Fix the custodian. |
| `custody/invalid_key` | The key material is invalid, or failed its health check. | Use valid key material. |
| `custody/invalid_options` | Options are malformed. | Fix the options. |
| `custody/invalid_signature` | A custody verification failed. | Reject. |
| `custody/invalid_signing_output` | A handle returned empty, non-byte, or oversized signature output. | Fix the custodian. |
| `custody/issued_for_mismatch` | The request names another purpose than the key has. | Use the key for its own purpose, and name that purpose. |
| `custody/key_denied` | The `deny` set lists the key that you load or verify with. | Use another key. |
| `custody/key_fingerprint_unknown` | `expectedThumbprint` or `deny` was given for a symmetric key, which has no thumbprint, or the custodian cannot state its public key. | Remove the option, or use a key with a public half. |
| `custody/key_mismatch` | The key does not fit the algorithm, is not the expected public key, or its custodian states another algorithm or purpose than the handle. | Use the right key, and create the handle again. |
| `custody/key_not_found` | The handle was released, or the agent no longer holds the key. | Create a new handle. |
| `custody/limit` | Input exceeds a bound. | Send less. |
| `custody/no_public_key` | The handle has no public key, as for HMAC and AES. | Do not ask a symmetric handle for a public key. |
| `custody/unavailable` | A derived key was used before its custodian committed it, or a commit came after a release or a second time. | Derive the key again. In your own custodian, use the key only after its commit. |
| `custody/unsupported_algorithm` | The algorithm is not supported by this custody. | Use a supported algorithm. |
| `custody/unsupported_format` | The key format is not supported. | Import a supported format. |
| `custody/unsupported_operation` | The handle lacks the capability, such as `sign`; an assigned or approved key was asked for raw use or another protocol; or the key has no salted identity. | Use a handle with that capability, and pass the key's `operation`. |

## discovery

Returned by discovery sources, snapshots, key sets, caches, and the Node transport. `retryable` marks transient failures.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `discovery/address_denied` | An address is malformed or denied by the discovery address policy. | Reject the destination. Permit an exact address only for a publisher you intentionally configured. |
| `discovery/ambiguous_key_source` | A client metadata document carries both `jwks` and `jwks_uri`. | Reject the document. |
| `discovery/cache_overloaded` | The cache is at its source or waiter bound. Retryable. | Retry later or raise the bounds. |
| `discovery/client_id_mismatch` | A client metadata document's `client_id` differs from its location. | Reject the document. |
| `discovery/connect_failed` | No connection could be made. Retryable. | Retry later. |
| `discovery/deadline_exceeded` | The fetch ran out of time. Retryable. | Retry later. |
| `discovery/directory_signature_invalid` | A key directory's possession proof does not verify. | Reject the directory. |
| `discovery/directory_unsigned` | A directory has no proof and the source requires one. | Require the signed proof, or explicitly trust an offline snapshot through a separate trusted channel. |
| `discovery/embedded_key_mismatch` | The embedded key differs from the pinned key or its restrictions. | Reject the signature or supply the correct public key. |
| `discovery/invalid_key_set` | The key set is malformed or contains a key the source refuses, such as a private or duplicate key. | Reject the response. |
| `discovery/invalid_options` | Options are malformed. | Fix the options. |
| `discovery/invalid_response` | The response is malformed: bad JSON, encoding, cache headers, or framing. | Reject the response. |
| `discovery/invalid_source` | A source description is malformed. | Fix the source. |
| `discovery/key_not_valid_at` | The pinned key's validity window excludes part of the evaluation time. | Verify against a key pinned for the trusted evaluation time. |
| `discovery/limit` | The response exceeds a size, key, or removal bound. | Reject, or raise the source limits. |
| `discovery/not_cached` | Cache-only resolution would need a fresh fetch for this lookup. It is nonretryable. | Refresh separately before requesting cache-only resolution. |
| `discovery/redirect_denied` | A redirect is not allowed: `maxRedirects` is 0, the `Location` is malformed, or it leaves `redirectScope`. | Fix the source URL, or allow the redirect. |
| `discovery/redirect_limit` | More redirects than `maxRedirects`. | Raise `maxRedirects` if intended. |
| `discovery/domain_not_found` | DNS answered authoritatively that the configured domain does not exist. Not marked retryable. | Fix the configured location. |
| `discovery/resolution_failed` | DNS resolution failed, transiently or otherwise. Retryable. | Retry, or check the DNS servers. |
| `discovery/revoked_key` | The key was removed or revoked. | Reject. |
| `discovery/source_unavailable` | No usable keys are available for the source now, such as a miss without a fetch function. Retryable. | Fetch or refresh the source. |
| `discovery/tls_failed` | The TLS handshake or certificate check failed. | Check the certificate and `cacerts`. |
| `discovery/transport_unavailable` | `cacerts: "os"` has no usable OS trust store: the runtime lacks the API (Node before 22.15.0), the store is empty, or access is denied. | Supply DER roots in `cacerts`, or run where the system store is available. |
| `discovery/unexpected_media_type` | The response content type does not match the source type. | Reject, or pass the correct `content-type`. |
| `discovery/unexpected_status` | The final status is unsupported, a protocol switch was attempted, or more than four interim responses preceded it. Conditional 304 handling is separate. Retryable for 5xx. | Retry 5xx later; check status and protocol rules for other rejections. |
| `discovery/unknown_key` | The key set has no fresh, compatible key with that ID. | Reject, or refresh the set. |

## fingerprint

Returned by `Fingerprint` helpers.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `fingerprint/invalid_input` | The domain, fields, limits, hasher, or fingerprint state is invalid, or hashing failed. | Fix the input or the hasher. |

## jose

Returned by `JWT`, `JWS`, `JWE`, and `Nested`.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `jose/crypto.deadline_exceeded` | The operation ran out of time. Retryable. | Retry with a fresh deadline. |
| `jose/crypto.decryption_failed` | Decryption failed. Every secret-dependent failure returns this one error. During encryption, the recipient's key gives no usable agreement, or custody wrapped another key width. | Reject the token, or the recipient key. |
| `jose/crypto.entropy_failure` | The runtime's random generator failed. Not marked retryable. | Treat it as a runtime fault and check the runtime. |
| `jose/crypto.invalid_signature` | The signature does not verify, or is empty. | Reject. |
| `jose/crypto.quorum_not_met` | Every token verifies, but fewer distinct keys signed than `mode` requires. | Reject; the missing signers sign the payload. |
| `jose/crypto.signer_failed` | A signer failed, or a recipient handle could not wrap the content key, for example because it does not grant `wrap`. | Fix the signer or the handle. |
| `jose/input.algorithm_not_permitted` | The token's algorithm is not in your policy, or encryption does not support the requested one. | Reject; require an algorithm from the configured allowlist. |
| `jose/input.audience_mismatch` | The authenticated audience differs from the recipient rule. | Reject the token. |
| `jose/input.compression_unsupported` | The header carries `zip`. | Reject. |
| `jose/input.deadline_exceeded` | `resolve_timeout` ended before the token's checks did, so the resolver was not called. Retryable. | Do not block the thread between the call and its result, or raise `resolve_timeout`. |
| `jose/input.detached_payload` | The payload is empty or detached. | Reject. Use `JWS.verifyDetached` if the payload travels separately. |
| `jose/input.duplicate_member` | The protected header repeats a member, or the header you encrypt with already has `epk`. | Reject the token, or omit your `epk`. |
| `jose/input.expiration_too_far` | Expiration exceeds the enrollment's maximum future window. | Reject the token. |
| `jose/input.invalid_base64` | A segment, or a coordinate of `epk`, is not canonical base64url. | Reject. |
| `jose/input.invalid_claims` | The JWT claims are malformed, mistyped, or inconsistent. | Reject the token. |
| `jose/input.invalid_header` | The protected header is malformed, its required embedded `jwk` is missing or is not an accepted public key, `epk` is not a valid public key, `apu` or `apv` is malformed, too long, or equal to the other, or a JSON object does not decode. | Reject. |
| `jose/input.invalid_iv` | The initialization vector is malformed. | Reject. |
| `jose/input.invalid_options` | Options are malformed, or a JWE recipient is neither a PublicKey nor a KeyHandle. ECDH-ES accepts only a PublicKey. | Fix the options or the recipient. |
| `jose/input.invalid_policy` | The policy is missing a key or has a bad value. | Fix the policy. |
| `jose/input.invalid_serialization` | The compact token has the wrong shape. | Reject. |
| `jose/input.invalid_tag` | The authentication tag is malformed. | Reject. |
| `jose/input.issued_in_future` | Issuance time exceeds the latest clock second plus skew. | Reject the token. |
| `jose/input.issuer_mismatch` | The authenticated issuer differs from the enrolled issuer. | Reject the token. |
| `jose/input.key_denied` | The `deny` set lists the signing key or the JWE recipient. | Use another key. |
| `jose/input.key_fingerprint_unknown` | The options have a `deny` set, and the signer or recipient has no known public key. A JWE recipient must then be a PublicKey. | Pass a key whose public half is known, or omit `deny`. |
| `jose/input.limit` | Input exceeds a size, depth, or member bound. | Reject. |
| `jose/input.missing_claim` | A claim required by policy is absent. Missing expiration has a core freshness reason. | Reject the token. |
| `jose/input.not_yet_valid` | The JWT start bound is later than the earliest clock second plus skew. | Reject the token. |
| `jose/input.payload_mismatch` | Two tokens of one quorum carry different payloads. | Reject. |
| `jose/input.protected_mismatch` | A member in the policy's `expected` is absent or has another value. | Reject. |
| `jose/input.subject_mismatch` | The authenticated subject differs from the enrolled subject. | Reject the token. |
| `jose/input.tenant_mismatch` | An ID-JAG tenant differs from the enrollment or appears under an absent mode. | Reject the token. |
| `jose/input.client_mismatch` | The ID-JAG client ID differs from the enrolled client. | Reject the token. |
| `jose/input.unexpected_member` | The protected header has a member that is not in `expected` or `permitted`. | Reject, or name the member in the policy if your application handles it. |
| `jose/input.unexpected_payload` | `JWS.verifyDetached` received a token that carries a payload. | Use `JWS.verify`, or have the sender detach the payload. |
| `jose/input.unsupported_claim` | The token carries a `cnf` claim. | Reject the token. |
| `jose/input.unsupported_critical_header` | The header carries `crit`. | Reject. |
| `jose/input.unsupported_header` | The header carries `jku`, `x5u`, or `b64`, or carries `jwk` where the policy does not require an embedded key. | Reject. |
| `jose/input.unsupported_serialization` | A compact operation received a JSON envelope. | Use the operation for the envelope's serialization. |
| `jose/key.algorithm_mismatch` | The resolved, pinned, embedded, signing, or recipient key does not fit the algorithm, or its JWK excludes this use. | Use a key for the token's algorithm. |
| `jose/key.issued_for_mismatch` | The key's purpose differs from `issuedFor` when signing, or from the policy's `requireIssuedFor` when verifying. An embedded key has no purpose. | Use a key with that purpose. |
| `jose/key.key_denied` | The JWS policy's `deny` set lists the verification key. | Reject. |
| `jose/key.key_fingerprint_unknown` | The JWS policy has a `deny` set, and the resolved key is symmetric or its handle cannot state a public key. | Reject. Resolve public keys when the policy has a set. |
| `jose/key.key_resolver_failed` | The resolver could not decide, threw, returned a malformed entry, missed a JWE resolution deadline, or returned a key that conflicts with the embedded-key policy. | Check resolver availability and configuration. |
| `jose/key.unknown_key` | Your resolver returned an error, or no quorum pin has the token's `kid`. | Reject. |
| `jose/nesting.content_type_mismatch` | The outer `cty` is not one of your `content_types`. | Reject. |
| `jose/nesting.nesting_depth` | The inner token is not a single compact JWS, or its `cty` declares another JOSE envelope. Ordinary payload types such as `application/json` are allowed. | Reject. |

## replay

Returned by replay claims, stores, and `Replay` helpers. During verification these become `core/replay.*` reasons.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `replay/externally_managed` | The store's cleanup is delegated to an external retention manager, so it cannot be swept here. | Do not call `Replay.sweep`; run the external manager's cleanup. |
| `replay/install_mismatch` | The store reports that its target belongs to another install or lacks a required database object. | Fix the store's installation. |
| `replay/invalid_claim` | Claim bytes or retention are malformed. | Fix the claim. |
| `replay/invalid_options` | Options, a sweep time, or retention inputs are malformed. | Fix the input. |
| `replay/invalid_store` | A store port or PostgreSQL table name is malformed. | Fix the store. |
| `replay/late_replay` | The store refused a claim whose retention window has ended. | Reject the request; the sender can sign again. |
| `replay/maintenance_overdue` | The store reports that its maintenance is overdue. | Run the store's maintenance, then accept new claims. |
| `replay/maintenance_undeclared` | The store reports that no live maintenance registration exists. | Register the store's maintenance. |
| `replay/maintenance_unverified` | The store reports that its maintenance lacks a current verified result. | Verify the store's maintenance. |
| `replay/store_failed` | The store failed, or a built-in store refused a claim that ends at or before its last sweep. | Check the store and the claim's retention. |
| `replay/store_full` | The store is full: the memory store reached `maxEntries`, or a caller store port returned `"full"`. | Sweep, or use a larger or shared store. |
| `replay/store_indeterminate` | The store operation result was lost; it may have committed. | Treat the outcome as unknown. |
| `replay/store_timeout` | The store operation ran out of time; it may have committed. | Treat the outcome as unknown. |
| `replay/store_unavailable` | The adapter could not dispatch the store operation. | Check the database. |

## idempotency

Returned by [`Idempotency`](stored-responses.md) operations and its stores. Outcomes such as `in_progress`, `conflict` and `expired` are values inside `ok`, not errors.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `idempotency/ambiguous_idempotency_key` | The request has more than one key field. | Reject the request. |
| `idempotency/body_unavailable` | The request body is not retained, or is longer than 1 MiB. | Capture the body, or reject the request. |
| `idempotency/content_not_checked` | The signature does not cover `content-digest`, the verification did not check it, or the request does not have exactly one digest field without outer whitespace. | Require the digest in the policy; otherwise reject. |
| `idempotency/invalid_idempotency_key` | The key is empty, longer than 256 bytes, or has outer whitespace. | Reject the request. |
| `idempotency/invalid_message` | The value is not a branded request Message. | Pass the request you verify. |
| `idempotency/invalid_options` | An option or the Context is malformed, or the policy sets `spend: "caller"`. | Fix the call. |
| `idempotency/invalid_policy` | The policy does not require nonce replay, a content digest in the headers, and plain coverage of the method, target URI, digest and key. | Fix the policy. |
| `idempotency/invalid_record` | The record or reservation was not made by this library. | Pass the value you received from `prepare`, `facts` or `reserve`. |
| `idempotency/invalid_response` | The response breaks a status, header or body rule, or the stored bytes are malformed. | Fix the response, or repair the stored row. |
| `idempotency/invalid_store` | A store port, PostgreSQL option or table name is malformed. | Fix the store. |
| `idempotency/invalid_verification` | The verification was not made by this library, or does not belong to this request. | Pass the verification of this exact request. |
| `idempotency/legacy_response` | The stored bytes are well formed but hold a header that is no longer stored. | Delete the row, or let it expire. |
| `idempotency/method_not_covered` | The signature does not cover `"@method"`. | Require it in the policy; otherwise reject. |
| `idempotency/missing_idempotency_key` | The request has no key field, or the signature does not cover it. | Reject the request. |
| `idempotency/store_failed` | The store failed, returned an undeclared value, or refused a sweep cutoff ahead of its clock. | Check the store and the cutoff. |
| `idempotency/store_full` | The memory store reached `maxEntries`, or a caller store returned `"full"`. | Sweep, or use a larger or shared store. |
| `idempotency/store_indeterminate` | The store operation result was lost; it may have committed. | Treat the outcome as unknown and reconcile. |
| `idempotency/store_timeout` | The store operation ran out of time; it may have committed. | Treat the outcome as unknown and reconcile. |
| `idempotency/store_unavailable` | The store could not be reached, and nothing was written. | Check the database. |
| `idempotency/target_not_covered` | The signature does not cover `"@target-uri"`. | Require it in the policy; otherwise reject. |

## journal

Returned by [`Journal`](send-journal.md) operations and its stores. Outcomes such as `conflict` and `not_found` are values inside `ok`, not errors.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `journal/already_answered` | The receiver answered an attempt of this entry. | Do not send the operation again. |
| `journal/credential_field` | The request has a credential field, which the journal never stores. | Remove it, and pass it to `reissue` in `attach`. |
| `journal/digest_conflict` | `Content-Digest` is malformed or does not match the body. | Fix the request. |
| `journal/invalid_entry` | The entry was not made by this library, already has attempts, or its `Content-Length` does not match the body. | Pass the value from `Journal.entry`, or fix the request. |
| `journal/invalid_message` | The request cannot be stored and rebuilt, or the signed request is not the recorded one. | Pass the request you recorded, signed. |
| `journal/invalid_options` | An option or the Context is malformed. | Fix the call. |
| `journal/invalid_outcome` | The attempt number is not 1 to 64, or the outcome is not `answered`, `refused` or `unknown`. | Fix the call. |
| `journal/invalid_store` | A store port, PostgreSQL option or table name is malformed. | Fix the store. |
| `journal/journal_corrupt` | The stored row is malformed, or its request does not match its digest. | Do not send it. Inspect the row and its writer. |
| `journal/limit` | The request exceeds a size or field limit, including the room a signature needs. | Send a smaller request. |
| `journal/operation_key_mismatch` | `Idempotency-Key` occurs more than once or differs from `operationKey`. | Send one key, equal to `operationKey`. |
| `journal/signer_mismatch` | The signature does not match the entry's signer pin. | Use the pinned signer, or pass an explicit `rotation`. |
| `journal/signing_failed` | The signer failed, or its result changes the request or lacks required coverage. | Fix the signer or the signature specification. |
| `journal/store_failed` | The store failed, returned an undeclared value, or holds malformed attempts. | Check the store. |
| `journal/store_full` | The entry has 64 attempts, the memory store reached `maxEntries`, or a caller store returned `"full"`. | Settle the operation, sweep, or use a larger store. |
| `journal/store_indeterminate` | The store operation result was lost; it may have committed. | Load the entry and reconcile its attempts. |
| `journal/store_timeout` | The store operation ran out of time; it may have committed. | Load the entry and reconcile its attempts. |
| `journal/store_unavailable` | The store could not be reached, and nothing was written. | Check the database. |

## verification_record

Returned by `VerificationRecord`. Neither reason says which check failed. See [verification records](verification-records.md).

| Reason | Meaning | What to do |
| --- | --- | --- |
| `verification_record/invalid_record` | The bytes are not an exact version 1 record, a relation or the signature in it is wrong, or `digest` received an unsupported value. | Do not rely on the record. |
| `verification_record/not_accepted` | The value is not a Verification made with `capture: true`, or `directory` does not agree with it. | Verify with `capture: true` and pass that result unchanged. |

## adapter

Returned by the Node HTTP and Fetch adapters. `stage` names the step and `attempt` the client attempt. `source` is set only when the adapter wraps a failed core, custody, or message Result, such as a rejected verification or signature; it is null when the adapter's own check failed, when the underlying error has another kind, or when an unexpected exception was caught. An expired Context normally returns `custody/deadline_exceeded`. Signed-path scope reports `adapter/tenant_lookup_timeout`.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `adapter/already_scoped` | Another call has already attempted to bind this request. Any earlier binding is revoked. | Call `scopeRequest` once and use `requestScope` to read the stored result. |
| `adapter/already_verified` | The request was already verified, or verification is in progress. | Read `verification(req)`. |
| `adapter/ambiguous_path` | The captured path contains an empty, dot, encoded, or otherwise unsafe segment. | Send literal URI-unreserved segments. |
| `adapter/body_uninspected` | A nonempty body lacks one matching Content-Type or cannot be inspected as a supported JSON object or form. | Send a well-formed body with one matching Content-Type. |
| `adapter/body_unavailable` | The body could not be read whole, its length disagrees with `Content-Length`, or a Fetch response policy requires content. | Check framing. If response integrity is required, use Node HTTP rather than disabling the digest check on Fetch. |
| `adapter/cross_origin_redirect` | A redirect leaves the origin and is not in `allowedOrigins`. | Follow only origins your application explicitly trusts; otherwise reject. |
| `adapter/digest_conflict` | Signing found an existing `Content-Digest` that disagrees. | Remove or fix the existing digest. |
| `adapter/invalid_options` | Options are malformed, or used in the wrong order. | Fix the call. |
| `adapter/invalid_query` | The live query differs from the captured query, or the captured query has invalid encoding or nesting. | Preserve the query spelling and send valid UTF-8 form encoding with at most 32 keys per nested name. |
| `adapter/invalid_request` | The request or URL is not acceptable here: on Fetch, a GET or HEAD with a body, an empty-query URL on Node below 24, or verification on a runtime outside `FETCH_VERIFICATION_RUNTIMES`; on Node, a URL with userinfo or a fragment, a method that is not a token, a value that is not a Node request, or `captureBody` on a request that is already captured. (A GET or HEAD body on the Node client is `invalid_options`.) | Fix the request, or verify on a supported runtime. |
| `adapter/invalid_scope` | A captured segment fails the scope's token or UUID validator. | Send the expected lowercase capture format. |
| `adapter/limit` | The body exceeds `maxBytes`. | Reject, or answer 413. |
| `adapter/not_captured` | The request was not captured before verification. | Call `captureRequest` or `capture(server)` first. |
| `adapter/not_final_step` | Not returned here. | None. |
| `adapter/parser_order` | Another consumer read the request stream while capture owned it. | Capture before any body parser. |
| `adapter/path_not_covered` | The successful verification does not establish signed path coverage for scope. | Cover `@path` or use a built-in Bounded Authority request profile. |
| `adapter/path_rewritten` | The captured target is outside origin form or the live route differs from the captured path. | Send an origin-form target and preserve the route's path through middleware. |
| `adapter/request_not_sent` | The only `signedRequest` transport call failed with proof that it wrote no request bytes. The stage is `transport`. | Check connectivity and the destination's certificate identity. |
| `adapter/request_rejected` | Request verification failed. `source` holds the core error when verification returned one, and is null when an unexpected exception was caught. | Map `source` when present; otherwise treat it as a failed verification. |
| `adapter/response_rejected` | Response verification failed. `source` holds the core error when verification returned one, and is null when an unexpected exception was caught. | Map `source` when present; otherwise treat it as a failed verification. |
| `adapter/scope_in_body` | The captured JSON or form contains a refused selector name. | Supply the tenant only in the signed path. |
| `adapter/scope_in_header` | A captured or live header has a refused selector name. | Supply the tenant only in the signed path. |
| `adapter/scope_in_query` | A captured query name contains a refused selector name. | Supply the tenant only in the signed path. |
| `adapter/signing_failed` | Signing or `onSigned` failed. A callback failure has a null `source`. A core or custody signing error is kept as `source` when present. | Check the source, spec, signer, or callback's approval. |
| `adapter/single_attempt_required` | `onSigned` requires zero retries and redirects. The stage is `attach`. | Omit `maxRetries` and `maxRedirects` or set both to zero. |
| `adapter/template_mismatch` | The captured path does not match the configured template. | Send the route covered by this scope policy. |
| `adapter/tenant_lookup_timeout` | Principal lookup reached its deadline or the caller's context ended. | Check the lookup and the time budget. |
| `adapter/tenant_mismatch` | The lookup failed to confirm the tenant in the captured path. | Reject the request and check the principal's tenant assignment. |
| `adapter/unsupported_component` | Fetch signing covers a field the runtime controls (`host`, `content-length`, `accept-encoding`, `connection`, `transfer-encoding`, `trailer`, `keep-alive`, `proxy-connection`, `te`, `upgrade`, and `sec-fetch-mode` on Node) or a `;tr` component. Node response signing covers `transfer-encoding`, `connection`, `trailer`, `keep-alive`, `proxy-connection`, `te`, or `upgrade`. Fetch verification refuses a policy or signature covering `@request-target`, `@target-uri`, `@path`, `@query`, `cookie`, or a `bs` or `tr` parameter, because Fetch cannot show those bytes as sent. | For signing, cover `@authority` instead of `host` and `content-digest` instead of `content-length`. For verification of those components, use the Node HTTP adapter or core `verify` with a Message built from the wire. |
| `adapter/unsupported_delivery` | The response cannot be signed as delivered: headers already sent, an informational status, or pending cookies covered. | Sign before writing the response. |
| `adapter/untrusted_proxy` | The socket peer is not in `trustedProxies`. | Reject. Configure only infrastructure proxies whose addresses and forwarding behavior you control. |
| `adapter/unverified` | The request has no successful `verifyRequest` result. | Capture and verify the request before binding its scope. |

## decision_evidence

Returned by `DecisionEvidence`. A failed key, clock or replay store call keeps its own kind.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `decision_evidence/invalid_evidence` | The decision statement or supplied review input fails authentication or a format or consistency check. | Reject the evidence. Check that the statement, records and trust input belong together. |
| `decision_evidence/not_captured` | The result does not carry eligible captured request evidence or its directory resolution does not match. | Capture evidence from a request verified with a policy that requires it. |
| `decision_evidence/unsupported_kind` | The statement names a decision kind this reader does not support. | Review it with a release that supports that kind. |
| `decision_evidence/untrusted_operator` | The operator key is missing or differs from the independently trusted key. | Reject, or obtain the operator key through a trusted channel. |
| `decision_evidence/untrusted_partner` | An attachment has no matching independently trusted partner pin. | Reject, or obtain the partner pin through a trusted channel. |
