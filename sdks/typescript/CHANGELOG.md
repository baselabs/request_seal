# Changelog

## Unreleased

### Added

- Derive and atomically claim a replay key for a custom authenticated profile with `Replay.claimDerived`.
- Import and export SEC 1 compressed P-256 and P-384 public points and deterministic COSE_Key public keys with `PublicKey`.
- Use `Custody.ed25519` to sign and verify JWS and pinned-key JWTs with the exact `Ed25519` name from RFC 9864.
- Convert P-256 and P-384 ECDSA signatures between DER and fixed-width `r || s` with `Crypto.convertEcdsaSignature`.
- Sign and verify RFC 7523 client assertions and authorization grants with RFC 10070 audience rules. Support the signed, separately authenticated client subset of ID-JAG draft -06.
- Sign and verify flattened and General JWS JSON with `JWS.signJson` and `JWS.verifyJson`. Both forms support detached payloads.
- Encrypt and decrypt flattened and General JWE JSON with `JWE.encryptJson` and `JWE.decryptJson`. Both forms support additional authenticated data.
- Verify and issue signed compact JWTs through `JWT.policy`, `JWT.signingPolicy`, `JWT.verify`, and `JWT.sign`.
- Use a shared atomic replay store to accept signed JWTs once. Resolve verification keys from a configured JWKS through the caller's discovery cache.
- Capture, encode, and review decision evidence for one accepted HTTP request signature. TypeScript uses the same statement and retained record bytes as Elixir.

### Changed

- `PublicKey.import` checks that P-256 and P-384 points are on their curve before the runtime imports them. Deno could previously accept an off-curve JWK that other runtimes refused.
- JWT claim refusals widen the exported `Reason<'jose'>` union. Update exhaustive switches and reason maps to handle the added reasons.

## 0.7.0 - 2027-01-01

### Breaking

- Existing PostgreSQL replay tables need a permanent cutoff row shared with RequestSeal for Elixir, starting in 2.0.0. Run Elixir 2.0.1 or later on a shared table. Stop legacy writers and sweepers, initialize the row with `cutoffDdl`, and have the READ COMMITTED autocommit `Query` return the number of selected rows on follow-up reads. [Upgrade guide](docs/guides/upgrading-to-0.7.0.md)
- Memory stores refuse claims whose retention ends at or below a completed sweep, including a sweep that removes zero claims. Use a freshly authenticated request with a retention end after the cutoff.
- HTTP resolvers accept a `PublicKey` or `KeyHandle` as `key`. A function as `key` returns `core/key.key_resolver_failed`. Use a custodian for delegated verification. The `Verifier` type is removed.
- JWS resolvers return exactly `{algorithm, key}`. An `{algorithm, verify}` answer returns `jose/key.key_resolver_failed`. Use a public key or a handle such as `createKeyHandle({jws: "EdDSA"}, custodian, ["verify"])`.
- JWE resolvers return exactly `{algorithm, key}` with an unwrap handle. The old `{algorithm, unwrap}` answer returns `jose/key.key_resolver_failed`. Put delegated unwrap code in a custodian.
- Remove `KeyManagement`, `KeyManagementHandle`, `isKeyManagementHandle`, and `WrapResult`. Use `Custody.local`, `KeyHandle`, `isKeyHandle`, and `WrappedKey`. The old `decrypt` method returned raw content-key bytes. Use `handle.unwrap` for a confined key or `JWE.decrypt` for authenticated plaintext. AES-KW `handle.wrap` takes a `{jwe}` selector and returns `{encrypted_key, params}`.
- JWE encryption takes a `PublicKey` for RSA-OAEP and ECDH-ES, or a matching custody handle for A128KW or A256KW. With a supported encryption algorithm and no deny list, a recipient function returns `jose/input.invalid_options` and an RSA-OAEP handle returns `jose/key.algorithm_mismatch`. Encrypt to its public key.
- A128GCMKW, A256GCMKW, and `dir` are decrypt-only. Encryption with them returns `jose/input.algorithm_not_permitted`. Coordinate an AES-KW algorithm with the recipient for new symmetric encryption.
- JWS and JWE policies require `protected`, including both policies in `Nested.decrypt`. Specify `expected`, `permitted`, and, for JWS, `embedded_key`. JWE requires `resolve_timeout` and `unwrap_timeout` whose sum is less than `timeout`. Missing required members return `jose/input.invalid_policy`. [Protected members](docs/reference/jose.md#protected-members)
- Direct `Custodian.sign`, `verify`, and `unwrap` calls require a final request argument. The sign and verify request carries bounds, purpose, operation, and any declared digest. The unwrap request carries length and algorithm parameters. `Custodian.verify` returns `Result<boolean>` within its promise. Implementations can omit unused trailing parameters.
- Structural `KeyHandle` values require `issuedFor`, `operationFamily`, `confirm`, `binding`, `mac`, `saltedIdentity`, and `wrap`. Capabilities add `wrap`, `mac`, and `derive`. `CustodyAlgorithm` adds `{derive: "hkdf-sha256"}` and the JWE selectors added to `UnwrapAlgorithm`.
- `Discovery.fetchWithValidators(source, etag, storedLifetime, options)` becomes `Discovery.fetchWithValidators(source, validators, options)`. Get `{etag, freshness}` or null from `Discovery.validators(keySet)`. Calls to a `DiscoveryFetch` callback must supply `options.validators`, even when it is null. A custom `NotModified` must supply merged `freshness` header pairs and may supply `address`.
- `Freshness.clock` and the `clock` passed to a `DiscoveryFetch` callback return `ClockReading`. Match a Unix second or a readonly `[lower, upper]` pair at call sites. A clock implementation that returns a number still works.
- `DiscoverySource` requires `addressOrder`. `KeySet`, `Resolution`, and `AgentPrincipal.provenance` require a nullable `address`. `Resolution` also requires `notBefore` and `proofSigners`.
- Structural `FreshnessFacts` require `checked`. `Policy` requires `keyIdentitySalt`, `requireIssuedFor`, and `deny`. `WebBotAuthPolicy` requires `requireIssuedFor` and `deny`. The new policy fields default to null in the constructors. `serializeVerification()` still omits `checked`.
- `Policy.replay` and `WebBotAuthPolicy.replay` can contain a `ReplayKeyPolicy`. Narrow with `"commitment" in policy.replay` after excluding `"not_required"`. Existing callback policies keep their keys, facts, and retention.
- `Verification.replay` and `WebBotAuthVerification.replay` can contain `ReplayPending`. Narrow with `isReplayPending` before reading a receipt's `store`. If the caller owns the spend, require `Replay.spend` to succeed before admission.
- `Verification.principal` includes `BoundedAuthorityPrincipal` with a tuple `kind`. Update exhaustive matches. Node `VerifiedRequest` requires `message`, the exact verified message.
- `ReplayStoreFailure` adds `indeterminate` and maintenance outcomes. A direct `ReplayStore.sweep` call returns `ReplaySweepResult` and can report `externally_managed`. Verification surfaces `core/replay.store_indeterminate`, `late_replay`, `maintenance_undeclared`, `install_mismatch`, `maintenance_unverified`, and `maintenance_overdue` from claim failures. The maintenance failures previously fell through to `core/replay.store_failed`.
- `JweResult` requires `object`, which is null unless the policy has `content: "object"`.
- Narrow `TelemetryEvent` by `event.event` before reading `reason`, `layer`, `detail`, or `durationMs`. `joseContentAuthentication` reports `outcome`, `custodyUnwrap` reports `durationMs` and `items`, `custodyWrap` reports `durationMs` and `outcome`, and `joseDecryptMany` reports counts. `replayPair` reports `operation` and `position`. `TelemetryOutcome` adds `reserved`, `stored`, `in_progress`, `conflict`, `expired`, and `not_reserved`. Content authentication and wrap can report `failed`.
- `signedRequest` reports `request_not_sent` at `transport` when its sole transport attempt proves it wrote no HTTP bytes. It previously returned `invalid_request` at `sign`. Delivery still classifies as `refused`.
- `signedFetch` now classifies transport failures as `unknown` on every runtime. Node Fetch can resend after a 421 and expose only the later connection error. Use `signedRequest` if the caller needs evidence of a pre-write failure.
- `signedFetch` refuses `Host` in `init.headers` with `adapter/invalid_options` at `attach`, before the browser's Request constructor can discard it.
- `parseSignatureBase` now checks compatibility of covered values. An invalid wire base returns `signature_base/malformed` in place of `signature_base/invalid_signature_parameters`. Oversized inputs still return `signature_base/limit`.
- Exhaustive error matches must include the `fingerprint`, `verification_record`, `idempotency`, and `journal` kinds, adapter stages `transport` and `scope`, signed-path refusals, `single_attempt_required`, core `binding.scope_unbound` and `input.body_unavailable`, profile refusals, and additional `CoreDetail` values. [Error reference](docs/reference/errors.md)
- The error vocabulary adds `core/input.issued_for_mismatch`, `jose/key.issued_for_mismatch`, and the custody reasons `issued_for_mismatch`, `digest_mismatch`, `key_fingerprint_unknown`, `gate_malformed_base`, `gate_coverage`, `gate_window`, `gate_denied`, `gate_unavailable`, `gate_mismatch`, `gate_spent`, `gate_store_failed`, `gate_unrecorded`, and `unavailable`. Only `gate_unavailable` is retryable. Update exhaustive matches. The [error reference](docs/reference/errors.md#custody) lists each one.
- The error vocabulary adds the kind `verification_record` with `not_accepted` and `invalid_record`, and adds `key_denied` and `key_fingerprint_unknown` to `core` and `jose` (`input` and `key`) and `crypto`, and `key_denied` to `custody`. Update exhaustive matches. The [status mapping](docs/guides/signing-and-verifying.md#reason-to-http-status-recommendation) lists each one.
- The error vocabulary adds `core/key.key_identity_changed`. Update exhaustive matches. The status mapping recommends 500.
- The error vocabulary adds `core/input.invalid_quorum`, `core/negotiation.negotiation_unfulfilled`, and `core/quorum.ambiguous_key_identity`, `binding_unsatisfied`, `deadline`, `nonqualifying_signature`, `quorum_not_met`, and `unexpected_signature`. Update exhaustive matches. The [status mapping](docs/guides/signing-and-verifying.md#reason-to-http-status-recommendation) lists each one.
- The error vocabulary adds the kinds `idempotency` and `journal`. Update exhaustive matches on `kind`. [Stored-response errors](docs/reference/errors.md#idempotency), [send-journal errors](docs/reference/errors.md#journal)
- The error vocabulary adds `core/key.algorithm_mismatch`, `core/key.key_issued_for_mismatch`, `core/replay.ambiguous_replay_scope`, `core/replay.replay_identity_mismatch`, and `core/replay.limit` for library keys and trusted key facts.
- The error vocabulary adds `jose/input.deadline_exceeded`, `unexpected_member`, `protected_mismatch`, `unexpected_payload`, and `payload_mismatch`, and `jose/crypto.quorum_not_met`. Only `deadline_exceeded` is retryable. Update exhaustive matches. The [error reference](docs/reference/errors.md#jose) lists each one.

### Added

- Run the 531-case Elixir 2.0.0 corpus with one conformance command. The report counts Elixir-only cases and runtime limitations separately from executed outcomes.
- Run the reciprocal exchanges against the published RequestSeal for Elixir 2.0.1 package. [Reciprocity](docs/reference/reciprocity.md)
- Sign and verify Bounded Authority management requests, decision requests, and request-bound decision responses. The Node adapter admits either request profile with replay keys and retention shared with RequestSeal for Elixir. Use `VerifiedRequest.message` to link a response. [Bounded Authority guide](docs/guides/bounded-authority.md)
- Bind a verified Node request to the tenant in its signed path with `PathScope.create` and `scopeRequest`. Read the binding or refusal with `requestScope`. [Node HTTP guide](docs/guides/node-http.md#bind-the-tenant-from-the-signed-path)
- Record or approve the final signed request before delivery with `onSigned(message, context)` on `signedFetch` and `signedRequest`. Return `ok(true)` to send with retries and redirects disabled.
- Pass `{unknownStatuses}` to either adapter's `classify` to mark additional HTTP statuses as unknown.
- Send through `signedRequest` to IPv6 literals over HTTP and HTTPS. A caller-supplied `Host` can match the signed authority exactly, and a redirect to another authority replaces it.
- Let callers verify RFC 9421 and Web Bot Auth signatures before atomically spending the derived replay claim with `Replay.spend`.
- Add `Fingerprint.digest` for one-shot framed SHA-256 and `Fingerprint.init`, `update`, and `finish` for reusable incremental states. The `node-hasher` entry point adds `createNodeFingerprintHasher` for the incremental port.
- Build replay keys in the library. A replay policy with `scope` (`"key"`, `"principal"`, or `"credential"`) and `identifier` (`"nonce"` or `{operation: [...]}`) needs no `commitment` and claims the key bytes that RequestSeal for Elixir 2.0.0 builds. `encoding` selects a 32-byte digest or a framed key; `retainUntil` fixes the retention end. [Key bytes and rules](docs/reference/replay.md#library-keys)
- Verify several independent signatures on one message with `Quorum.create` and `verifyQuorum`. A quorum counts distinct keys, principals, or roles, binds signatures to each other, checks `Accept-Signature` requests, and spends one replay claim with the key bytes that RequestSeal for Elixir 2.0.0 builds. Set `retainUntil` when different signers can approve one operation. [Quorum guide](docs/guides/quorum.md)
- Add the `verifyQuorum` telemetry event, one for each call.
- Return the stored first response to a client that retries a signed operation with `Idempotency.prepare`, `facts`, `reserve`, `store`, and `sweep`. Use `createIdempotencyMemoryStore`, or the PostgreSQL store from `@request-seal/core/idempotency-postgres`. The application remains responsible for its effect. [Stored responses guide](docs/guides/stored-responses.md)
- Record a request before it is sent and sign it again after a crash or lost answer with `Journal.entry`, `record`, `load`, `sent`, `outcome`, `reissue`, `sweep`, and `forget`. Use `createJournalMemoryStore`, or the PostgreSQL store from `@request-seal/core/journal-postgres`. [Send journal guide](docs/guides/send-journal.md)
- Share the stored-response and send-journal PostgreSQL tables with RequestSeal for Elixir 2.0.0. Both libraries use the same stored record format.
- Add the `idempotencyReserve` and `idempotencyStore` telemetry events.
- Give a key one purpose with `issuedFor` in `Custody.local`, `Custody.generate`, `createKeyHandle`, and `createSshAgent`. Its custodian refuses another purpose, raw bytes, and another protocol. Both `sign` forms, Accept-Signature, Web Bot Auth, the HTTP adapters, and JWS signing take `issuedFor`; a JWS policy takes `requireIssuedFor`. [Key purposes](docs/guides/key-custody.md#give-a-key-one-purpose)
- Sign each approved request once with `Custody.local(..., {admission})`, `Custody.generate(..., {admission})`, or `Gate.wrap`. `Gate.commitment` names the approved components, and `Gate.check` admits a signature for an external signer. Decisions are spent in any replay store and, through one PostgreSQL table, together with RequestSeal for Elixir 2.0.0. [One-time approval guide](docs/guides/one-time-approval.md)
- Create non-extractable signing, RSA-OAEP, AES key wrap, ECDH-ES, and MAC keys with `Custody.generate`. An ECDH-ES key requires a `curve` of `P-256`, `P-384`, or `X25519`.
- Check that a handle holds the public key you expect with `handle.confirm` at startup, or with the `expectedThumbprint` option of `Custody.local` and `createSshAgent`.
- Compute framed HMAC-SHA256 tags with `handle.mac` and a key that has `capabilities: ["mac"]` and grants nothing else.
- Handles have `issuedFor`, `operationFamily`, and `binding()`. `handle.sign` and `handle.verify` take `issuedFor` and `operation`, and `handle.sign` takes `declaredDigest`.
- A `Custodian` can supply `binding`, `signingAssignment`, and `mac`. [Enforce a purpose](docs/guides/key-custody.md#enforce-a-purpose-in-your-custodian)
- Add `Replay.key` to build the same key from a verified message without a claim.
- Resolver answers accept the trusted facts `issuedFor`, `credentialId`, `identity`, and `replayScope`, and policies accept `requireIssuedFor`. [Trusted key facts](docs/reference/sign-and-verify.md#trusted-key-facts)
- Web Bot Auth accepts several selected signatures with a library replay key when they share one signer and one use. They spend one claim.
- Add `Replay.pair` to migrate a replay policy between two stores under one deadline. A `replayPair` event reports each consulted store by position.
- Generic verification, Web Bot Auth, the HTTP adapters, `Replay.spend`, and discovery accept bounded clock readings. Signature freshness uses the upper bound. Discovery checks key and proof validity across the interval. [Clock readings](docs/reference/sign-and-verify.md#policy-and-verification-bounds)
- `verification.freshness` has `checked`, which is false when the signature has neither `created` nor `expires`.
- Services that share an HMAC secret can share one `"key"` replay scope without a label. Set the same 32-byte `keyIdentitySalt` in each policy so custody computes the same tag. `KeyIdentity.symmetric(tag, {salt})`, `KeyHandle.saltedIdentity`, and an optional `Custodian.saltedIdentity` support your own custody. [Key identity salt](docs/reference/sign-and-verify.md#key-identity-salt)
- A custodian's `verify` can return `ok(false)` for a wrong signature. Verification reports `invalid_signature`.
- Refuse a listed public key by its RFC 7638 thumbprint with `DenySet.create` and the `deny` option of HTTP, Web Bot Auth, and JWS signing and verification, `JWE.encrypt`, `Crypto.verify`, `handle.verify`, `Custody.local`, and `createSshAgent`. These paths check the key before use or a replay claim. [Deny a leaked key](docs/guides/key-rotation.md#deny-a-leaked-key)
- Keep proof of an accepted public-key signature with `capture: true` and `VerificationRecord.fromVerification`, `encode`, `decode`, `reverify`, and `digest`. Records have the same bytes as in RequestSeal for Elixir 2.0.0. [Verification records guide](docs/guides/verification-records.md)
- `Profile.verifyLabel` takes a last argument `{capture?}`, so an extension profile can be recorded.
- Declare required and allowed JOSE protected members. The verifier refuses unexpected members before resolution. For `JWE.decryptMany`, each item supplies `expected` and the batch policy supplies `protected.permitted`. [Protected members](docs/reference/jose.md#protected-members)
- Verify a JWS that carries its own public key with `embedded_key: "require"`. Your resolver receives the key and accepts it with `key: "embedded"`. This verifies possession of the key. A caller that uses DPoP still supplies its own DPoP checks. [Embedded keys](docs/reference/jose.md#embedded-keys)
- Verify a JWS whose payload travels separately with `JWS.verifyDetached`.
- Require several pinned signers over one payload with `JWS.verifyQuorum`. Each key counts once. [Signature quorums](docs/reference/jose.md#signature-quorums)
- Read an unverified header and payload with `JWS.peek`. Its `UnverifiedJws` result cannot pass as a verified one.
- Decode one bounded JSON object with `decodeJoseObject`, or set `content: "object"` in a JWE policy and read `object` from the result. Duplicate members are refused at every depth.
- Add the `joseContentAuthentication` and `custodyUnwrap` telemetry events. [Encryption and decryption events](docs/reference/telemetry.md#encryption-and-decryption-events)
- Encrypt to a partner's P-256, P-384, or X25519 `PublicKey` with ECDH-ES, ECDH-ES+A128KW, and ECDH-ES+A256KW, and decrypt such tokens. Put `apu` and `apv` in the protected header if your partner uses them. Direct ECDH-ES and key agreement with AES key wrap have the same wire form as in RequestSeal for Elixir 2.0.0. [JWE keys](docs/reference/jose.md#jwe-keys)
- Encrypt and decrypt with a shared AES key through a custody handle and A128KW or A256KW.
- Hold every JWE key with `Custody.local`: RSA-OAEP, AES key wrap, AES-GCM key wrap, `dir`, and ECDH-ES. A JWE policy can list all ten algorithms.
- Add `handle.wrap` and the capability `"wrap"`, and the `params` option of `handle.unwrap`. `createKeyHandle` accepts a `KeyManagementCustodian`, which needs only the methods that its capabilities use. [Key services](docs/guides/key-custody.md#hold-jwe-keys-in-your-key-service)
- A custodian's `unwrap` can answer the raw 16 or 32 bytes of a content key. The handle copies and confines them.
- Import and export X25519 public keys as JWK with `PublicKey`. They verify no signature. An `x` that is not reduced returns `crypto/invalid_key`, and key discovery skips X25519 keys.
- Add the `custodyWrap` telemetry event, one for each wrap and for each JWE encryption through a handle.
- Export the types `KeyManagementCustodian`, `UnwrapRequest`, `UnwrapParams`, `GcmKeyWrapParams`, `KeyAgreementParams`, and `WrappedKey`.
- Derive a separate key for each tenant or purpose from one root key with `Custody.local({derive: "hkdf-sha256"}, {ikm})` and `Custody.derive`. Targets are Ed25519, HMAC-SHA256, A128KW, A256KW, and ECDH-ES on P-256, P-384, and X25519. The same root, algorithm, and domain give the same key as in RequestSeal for Elixir 2.0.0. [Derive keys from one root](docs/guides/key-custody.md#derive-keys-from-one-root)
- A failed `Custody.derive` has `cleanup` when a key service may have kept the key. Call `cleanup.release()` until it returns `ok(true)`. `isDerivationCleanup` checks the value.
- Decrypt up to 10,000 JWEs with `JWE.decryptMany`. One deadline and aggregate size limits bound the batch. Results are per item. Each handle gets one batch request, and a custodian without `unwrapMany` gets one `unwrap` call per item. [Batch decryption](docs/reference/jose.md#batch-decryption)
- A custodian can have `derive`, which answers an uncommitted key and its `commit`, and `unwrapMany`, which unwraps the keys of a batch in one call. [Key services](docs/guides/key-custody.md#unwrap-many-keys-in-one-call)
- Add the `joseDecryptMany` telemetry event, one for each batch. `custodyUnwrap.items` is the number of keys that a batch asked a handle for.
- Export the types `DerivationAlgorithm`, `DerivationResult`, `DerivationCleanup`, `DerivationCustodian`, `DeriveRequest`, `DerivedCandidate`, and `UnwrapItem`.
- A discovery `Resolution` has `proofSigners`, the thumbprints of the keys that signed its directory.
- A discovery `Resolution` has `notBefore`. A cached key can resolve once its validity starts while the snapshot is still fresh.
- Check literal addresses with `Discovery.checkAddress`, using the same policy as the Node transport.
- Verify an archived signature offline with `Discovery.pinned`, `PinnedKeySet.keyAt`, and `Discovery.resolver(pinned, {algorithms, at})`. The resolution preserves the caller's validity window and key restrictions. The new nonretryable discovery errors are `key_not_valid_at` and `embedded_key_mismatch`.
- Resolve from an existing cache entry with `fetch: false` on `cache.resolve` or its resolver bridge. If a fetch would be required, the result is nonretryable `not_cached`.
- A discovery source can select `addressOrder: "lowest"` and record the selected peer on the key set, resolutions, and 304 outcomes. Web Bot Auth exposes that address in agent provenance.

### Fixed

- JWE reports an over-budget resolver as `jose/key.key_resolver_failed` and over-budget custody as `jose/crypto.decryption_failed` while the overall deadline still has time. Input checks that exhaust the resolution budget return `jose/input.deadline_exceeded`. The overall deadline continues to return `jose/crypto.deadline_exceeded`.
- JOSE resolver answers without `algorithm` now return `jose/key.key_resolver_failed`. A different algorithm in an otherwise admissible answer returns `jose/key.algorithm_mismatch`.
- An HTTP resolver that returns a handle for a different algorithm now gets `core/key.algorithm_mismatch`. Previously, without trusted key facts, this was `core/crypto.verifier_failed`.
- HTTP verification accepts a branded `identity` in resolver answers and checks it where used. Return the matching identity or omit the member.
- A branded discovery `unknown_key`, `revoked_key`, or `key_not_valid_at` now maps to `unknown_key` at the verification key stage. Unavailable data, invalid clocks, and discovery deadlines map to `key_resolver_failed`. Generic HTTP verification formerly mapped key misses to `key_resolver_failed`. JOSE formerly mapped returned discovery errors to `unknown_key`. The status guide recommends 401 for key misses and 503 for resolver failures. [Status mapping](docs/guides/signing-and-verifying.md#reason-to-http-status-recommendation)
- Discovery set freshness follows HTTP, with caps for the source, outer CIMD document, and directory proof. Each key's expiry applies to its own lookups.
- Conditional discovery keeps a validator with the URL that supplied it and reuses only valid RFC 9110 entity tags. A matching 304 merges freshness fields by name. A 304 without a usable ETag refetches unconditionally under the same deadline.
- `createSshAgent` asks the agent to sign 69 fresh bytes instead of an empty message.
- Web Bot Auth refuses a key from a signed directory when a published test key signed that directory, unless `testKeys` is `"allow"`. The agent's own key was already checked.
- JSON and inspection of a `Policy` show only `algorithms`, `extraComponents`, and `maxSignatures`. Read the other members from the policy itself.
- Web Bot Auth reads the freshness clock once for each selected signature. The times, the agent's key, and the signature are judged at that reading, so an advancing clock no longer rejects a signature during verification.
- A key set's `keys` shows the keys valid at the fetch, and `lookup` can also find a key that has started since. Use `lookup` to select a key.
- After a 304 response, the lifetime of a cached key set counts from the request, so the set can expire a few seconds earlier. A CIMD key set records the time of its nested JWKS response as `fetchedAt`.
- Removing a key that signed a cached directory also withdraws the keys that its signature proved.
- PostgreSQL replay stores report `store_timeout` when a server `lock_timeout` ends a statement (SQLSTATE `55P03`), as RequestSeal for Elixir does. This was `store_failed`.
- `Claim.create` and caller stores can accept a valid framed library key up to 1,536 bytes. Raise a smaller storage limit before selecting `encoding: "framed"`. A shared namespace uses one key form. To switch from a `commitment` callback, stop the old verifiers and let their claims reach their retention ends. [Change the key form](docs/reference/replay.md#change-the-key-form)
- `Custody.generate` and ECDH-ES encryption retry Web Crypto key generation after an `OperationError`, up to four attempts. This handles an intermittent Ed25519 and X25519 generation failure observed in WebKit 27.2 on Linux.
- Parallel operations under one `Context` share one abort listener. Node 22.12.0 reported `MaxListenersExceededWarning` for more than ten of them.

## 0.6.0 - 2026-11-30

- Publish the package from baselabs/request_seal, with the API reference at https://baselabs.github.io/request_seal/.
- Include the license, contribution terms and RequestSeal name policy in the npm package.
- Read signature-base input lengths through the shared TypedArray intrinsic, preserving the byte ceiling before any copy.
- Put the Profile extension interface under the compatibility promise and freeze the reserved namespace set.
- Document stable exports, results, reasons, bounds, wire bytes, profiles and telemetry, with explicit 0.x compatibility boundaries and release/deprecation rules.
- Explain selected verified agent labels, held-key thumbprints and application record matching.
- Add delivery classification for Fetch and Node HTTP: received statuses other than 502/504 are answered, only calls proven to have sent no request bytes are refused, and verification and later-attempt failures remain unknown without retaining runtime diagnostics.
- Add signature-base parsing and component inspection with shared construction bounds, canonical reconstruction and duplicate identities. Parse refusals use the v1.0.0-tied `signature_base/invalid_signature_parameters`; input above 1,048,576 bytes returns `signature_base/limit`. Public Elixir 2.0 returns `malformed` for those parse refusals.

## 0.5.1 - 2026-11-17

- Make the RSA-OAEP custody key agreement check deterministic by fixing only the health-check CEK's first octet to `0x01`; the remaining octets and real JWE CEKs stay random.
- Declare WebKit 27.2's Linux x64 defect that drops leading-zero CEK octets as `custody/rsa_oaep_leading_zero_cek`, observed as `jose/decryption_failed`.

## 0.5.0 - 2026-11-11

### Security

- Web Bot Auth required replay could accept a captured request again after relabeling, removing or recombining its signatures (every release through 0.4.0; [GHSA-wqp2-3rvg-936p](https://github.com/baselabs/request-seal-typescript/security/advisories/GHSA-wqp2-3rvg-936p)). Affected: `WebBotAuth.verify` with a required replay policy. Not affected: generic `verify`, and `WebBotAuth.verify` with `replay: "not_required"`. What to do: upgrade; if you verify nested or multi-signature envelopes with required replay, switch them to `replay: "not_required"` and enforce single use in your application.
- Bound retained body collection by 16,384 producer chunks, discard empty chunks, and preserve cancellation deadlines.
- Validate Ed25519 point decompression on every key import (RFC 8032 Section 5.1.3).
- Trim discovery field boundaries using SP and HTAB only (RFC 9110 Section 5.6.3), and reject root-only CIMD identifiers.

### Breaking changes

- Required Web Bot Auth replay accepts exactly one selected signature. More than one returns `unexpected_signature` at `policy` after verification and before claiming. Nested envelopes require `replay: "not_required"`.
- Web Bot Auth replay commitments receive one flat map with `identifier`, `algorithm`, `keyid`, `agent`, `created`, `expires`, and `profile`. It uses `agent` in place of generic verification's `tag` and omits the uncovered label (RFC 9421 Section 7.2.5).
- URL-built and captured messages preserve the sent URI spelling for `@target-uri`, including host case and explicit default ports; `@authority` still normalizes.
- Remove quorum verification, its adapter entry point, policy and result types, constants, telemetry event, and error vocabulary. Verify each label you accept.
- Key resolver results contain exactly `algorithm` and `key`. The removed `identity` and the `verify` alias reject as `key_resolver_failed`.

### Fixed

- Discovery corrected age includes each response's request delay (RFC 9111 Section 4.2.3), retaining the maximum TTL and key-expiry clamps.

## 0.4.0 - 2026-10-17

- Add the versioned telemetry contract v1. `Telemetry.attach(subscriber)` returns a caller-owned handle whose `detach` stops delivery. It is opt-in, has no dependencies and accepts at most sixteen subscribers. Four frozen events carry low-cardinality payloads: `verify` and `webBotAuthVerify` report `ok` or `error` with the rule ID, layer and bounded detail the caller receives; `replayClaim` reports `claimed`, `already_claimed`, or `error`; `custodySign` reports `ok` or `error` with the custody reason. `durationMs` is monotonic milliseconds over the emitting call. No signature label, key ID, URL, principal, nonce, bytes, or exception message enters an event. A throwing subscriber never fails the operation it observes. Event names, outcomes and fields are additive within minor versions.
- Add `ddlIndex(table)` to `@request-seal/core/replay-postgres`, the retention-sweep index DDL mirroring the reference `ddl_index/1`: without it the periodic `DELETE ... WHERE retain_until <= now` scans the whole growing table; the table name is additionally bounded to 46 characters so the derived index identifier fits PostgreSQL's 63-byte limit.
- Make `verify`, Web Bot Auth `verify`, and `sign` total at their entry points: an unexpected internal fault returns the new bounded `core/internal.internal` with the exception class (`TypeError`, `Error`, `throw`) as `detail` instead of escaping or masking as `invalid_options`/`invalid_policy`. Caller callbacks keep their deliberate classifications (a throwing key resolver stays `key_resolver_failed`, a failing signer `signer_failed`, a throwing extension pipeline step `invalid_policy`).
- Split DNS resolution failures: an authoritative NXDOMAIN on every query returns the new nonretryable `discovery/domain_not_found`, while any other resolution trouble returns `discovery/resolution_failed`, which is now retryable as the reference marks it.
- Skip interim 1xx responses (RFC 9110 Section 15.2): up to four informational responses preceding the final status are skipped instead of rejecting the fetch with `unexpected_status`; a fifth interim or a 101 protocol switch still rejects.
- Check a CIMD document's nested `jwks_uri` against the origin that served the document rather than the configured origin, so a permissive `redirectScope: "any_https"` with a cross-origin redirect to a mirror resolves the mirror's key set instead of failing `redirect_denied`.
- Revalidate conditionally (RFC 9111 Section 4.3.4): a fetched key set carries the publisher's `ETag` (at most 512 bytes), `Discovery.fetchWithValidators(source, etag, storedLifetime, options)` sends `If-None-Match` and returns a `NotModified` outcome on 304. The stored lifetime persists when the 304 carries no freshness directives, a 304 naming a different validator rejects `invalid_response`, and a validator never crosses a redirect. A cache wired with the conditional fetcher sends its stored validator when every stored key is still alive (a dead key forces a full fetch) and never for a CIMD source; `DiscoveryFetch` gains the `validators` option and the `NotModified` result. This is a breaking type change.
- Narrow the nested-JOSE inner `cty` rule to JOSE media types (RFC 7515 Sections 4.1.10 and 9.2.1): an inner JWS `cty` of `application/jose`, `application/jose+json`, `application/jws`, `application/jwe`, or `application/jwt` (case-insensitively, with parameters stripped before the abbreviation rule, so `JWT`, `jose`, and `JWT;x="a/b"` all classify) rejects `nesting_depth`, while any other inner `cty` such as `application/json` names ordinary typed payload content and verifies.
- Accept both registry spellings of a JWK `alg` assertion and normalize once at import to the JOSE name. An RFC 7517 set that asserts `RS256` or `EdDSA` now resolves through either allowlist spelling, the HTTP identifier (`rsa-v1_5-sha256`) or the `{jws}` selector, and PS256 and PS384, which exist only as JOSE names, select by selector. A key whose `alg` names an algorithm this verifier never uses (an encryption key such as `RSA-OAEP`, or a name outside both registries) or a well-formed key of an unsupported `kty`/curve (RFC 7517 Section 5) is skipped while the rest of the set still resolves; an import failure classified `invalid_key` (an unknown `kty`, an unsupported curve, an oversized component) skips the same way, and an all-skipped set resolves empty with lookups failing closed. Leaked private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`) still reject the whole set loudly before any skip decision, a malformed non-string `alg` still rejects, and `maxKeys` still counts every listed key. `Resolution.assertedAlgorithm` now carries the normalized JOSE name instead of the raw HTTP token, and an asserted key's `Resolution.algorithm` is the `{jws}` selector. These are breaking type changes.
- Zero discovery snapshot freshness when `no-store` or `no-cache` arrives qualified, as in `no-cache="content-type"` (RFC 9111 Sections 5.2.2.3 and 5.2.2.4, including the RFC 7234 quoted form whose member can itself contain commas). The zero-freshness check compared whole comma-split elements, so a qualified directive did not zero the lifetime and its keys cached up to the 86,400 s default `maxTtl`. The directive name before any `=` now decides.
- Match IP-literal discovery hosts against the certificate's IP addresses with OpenSSL (`X509Certificate.checkIP`). On Node 22.23.1, `tls.checkServerIdentity` normalizes the host with `domainToASCII` before its IP test, which turns `::1` into an empty string, so every `https://[IPv6]` source failed with `discovery/tls_failed`. DNS hosts still use `tls.checkServerIdentity`.
- Report a missing or empty OS trust store as `discovery/transport_unavailable` instead of custody `unsupported_format` when `@request-seal/core/discovery-node` creates or fetches a `cacerts: "os"` source. Node before 22.15.0, including 22.12.0, and Deno 2.5.6 have no `tls.getCACertificates`; the refusal stays (bundled roots are never a fallback) but now has a discovery kind, the same as a denied store. Callers matching the old custody reason must update.
- Add an optional `clock` to `Discovery.resolver`, so a key's freshness is checked on the same clock as the policy. With a cache, the clock decides only the returned key's freshness; the cache keeps fetching, storing, and expiring its entries on its own clock. A clock that throws or returns an invalid time gives `invalid_options`. Without it the key set bridge keeps system time, which disagreed with a policy running on a fixed or offset clock.
- Give each request captured by `capture(server)` its own deadline: the new `timeoutMs` option (1 to 300,000 ms, default 5,000) applies per request, and `context` is now refused with `adapter/invalid_options`. A Context passed to `capture(server)` was one absolute deadline shared by every later request, so once it passed, every capture on that server failed with `custody/deadline_exceeded`.
- Bound exact-input function signers by `signingTimeout` when no `context` is passed, as generated specs already did; the option was accepted and ignored, and such signers always ran under a fixed 5,000 ms deadline. A function that outlasts its `signingTimeout` now returns `signer_failed`.
- Generate `Content-Digest` in `Message.request` and `Message.response` with the `crypto.subtle.digest` captured at load, as every other cryptographic operation already did; code that replaces the global after RequestSeal loads can no longer change a generated digest.
- Declare a WebKit 27.2 limitation on Linux x64: the engine rejects PKCS8 import of an Ed25519 private key whose seed begins with `0x00`, so `Custody.local` returns `custody/invalid_key` for that form; pass such keys as JWK. Correct the runtime matrix: Node 22.12.0 and Deno 2.5.6 refuse `cacerts: "os"`, Fetch verification is refused on every runtime except Deno 2.5.6 (including Node 22.12.0 and Bun 1.3.14), and WebKit verifies empty-message Ed25519 signatures on Linux.
- Document supported versions and how to verify release provenance with `npm audit signatures` in SECURITY.md.

### Migrating from 0.2.x

- `Resolution.assertedAlgorithm` in discovery is the normalized JOSE name (`JwsAlgorithm | null`), and an asserted key's `Resolution.algorithm` is the `{jws}` selector. Code that matched the raw HTTP token must compare JOSE names.
- A cache `fetch` callback may receive a `validators` option and return a `NotModified` outcome. A callback that ignores both still works.
- `CoreError.retryable` is `boolean`, and `discovery/resolution_failed` is retryable.
- `capture(server, { context })` now returns `adapter/invalid_options`. Replace `context` with `timeoutMs` (1 to 300,000 ms, default 5,000), which gives each request its own deadline. Pass a `context` per call to `captureRequest` instead if you need one.
- A function signer used with an exact-input spec (`signatureInput`) and no `context` now runs under `signingTimeout` (default 5,000 ms). A signer slower than its `signingTimeout` now fails with `signer_failed`; raise `signingTimeout` or pass a `context` with the deadline you want.
- `@request-seal/core/discovery-node` now reports a missing or empty OS trust store as `discovery/transport_unavailable`. Code that matched custody `unsupported_format` for `cacerts: "os"` should match `discovery/transport_unavailable`, or supply DER roots in `cacerts`.

## 0.2.0 - 2026-10-11

- Add eleven usage guides, threat-model documentation, a generated API reference, and a migration guide from `http-message-signatures` 1.0.6.
- Interoperate with RequestSeal for Elixir 0.4.1 for every HTTP and JWS algorithm, all JWE alg/enc pairs, nested JWS-in-JWE, signed TLS Web Bot Auth directories, and shared PostgreSQL replay claims.
- Sign Requests in runtimes without a Request body accessor (Firefox) by reading the already materialized body with the byte bound applied after the copy; a Request that merely hides its body stream still goes through the bounded reader. Fetch verification eligibility is checked before any Request is constructed, so an ineligible runtime never disturbs the caller's body. Node discovery reports `discovery/transport_unavailable` only when the runtime denies access to OS trust roots; other trust-store errors keep their existing reasons.
- Test on Node 22.12.0, 24.21.0, and 26.11.1, Deno 2.5.6, and Bun 1.3.14, plus Chromium 156.0.8078.4, Firefox 157.0, and WebKit 27.2; document exact runtime limitations and OS trust permissions.
- Return bounded `discovery/transport_unavailable` when system-root access is denied. Refuse ineligible Fetch verified delivery before consuming request bytes.
- Try IPv6 discovery addresses before IPv4, stable within each family, and remove duplicate answers before the 64-address bound, as RequestSeal does. A host whose IPv6 route silently drops traffic now spends the deadline on the IPv6 address first.
- Add the Profile extension surface with bounded package stamps, shared selected-label verification, profile-bound replay facts.
- Widen `Verification.profile` and `ReplayFacts.profile` to include extension stamps; exhaustive narrowing consumers must handle the two-string extension name tuple. `ProfileStamp<MetadataKey>` restricts named metadata to scalar values while runtime validation enforces integer, Unicode, and size bounds.
- Encode explicit verification facts as UTF-8, convert null stamp metadata to the reference's empty string, and canonicalize whole-stamp key order for replay commitments. Bound name parts and keys to 255 Unicode code points and reject lone surrogates in every stamp string.
- Render Deno inspection of Verifications, Web Bot Auth envelopes and policies, discovery values, key handles, public keys, key identities, content keys and JOSE results through the callback Deno passes to `Deno.customInspect`; Deno previously printed `[object Object]`. Each still shows only its redacted view.
- Align crypto and custody with RequestSeal for Elixir 0.4.1: add trailing per-call `maxBytes` options (1 to 16,777,216; default 1,048,576), validate options before key and algorithm checks, enforce direct callback ceilings, and forward larger SSH-agent requests with bounded peer errors. Invalid byte options return `invalid_options`: crypto for `Crypto.sign`, `Crypto.verify` and `publicKey.verify`, custody for `KeyHandle.sign`, `KeyHandle.verify` and `KeyHandle.unwrap`, which accepts no `maxBytes`. `publicKey.verify` takes the same trailing options. `Crypto.sign`, `Crypto.verify` and `publicKey.verify` check the data size before key validity, as the reference does. Expose `Crypto.maxBytesCeiling()` and the exported `CRYPTO_MAX_BYTES_CEILING` and `CRYPTO_DEFAULT_MAX_BYTES` constants. A caller custodian's fourth argument carries the ceiling; custodians enforce their own input limit and pass the ceiling when delegating. The ssh-agent retains its practical payload limit, including protocol overhead: a peer refusal returns `custodian_protocol` through `KeyHandle.sign` and crypto `invalid_key` through `Crypto.sign`. Keep Message, Body, JWS, adapter, and SignatureBase limits fixed.

## 0.1.0 - 2026-10-10

First npm release of `@request-seal/core`, published without provenance.

- Parse and serialize RFC 8941 and RFC 9651 Structured Fields with ordered typed trees, explicit schemas, unique modes and canonical output. Byte sequences with nonzero padding bits reject.
- Represent HTTP requests, responses, fields, bodies and transport facts losslessly with copied bytes, target-form validation and optional Content-Digest generation. Bracketed authorities must be RFC 3986 IPv6 or IPvFuture.
- Build RFC 9421 signature bases with every derived component, related requests, trailers, Structured Fields selection and exact query encoding.
- Sign and verify HTTP messages with explicit algorithms, frozen policies, layered verifications and canonical facts. Handle signing enforces `signingTimeout` (default 5,000 ms) and reports `signer_algorithm_mismatch` or `signing_failed` with a bounded custody source.
- Parse and fulfill RFC 9421 Accept-Signature with caller-owned signers.
- Compute and check RFC 9530 digests, including bounded incremental SHA-2 through the Node hasher subpath.
- Add source-bound Web Bot Auth protocol-00 signing and verification, trusted agent provenance, nested coverage evidence, and profile-separated replay protection.
- Sign and verify compact JWS, and encrypt and decrypt JWE, with one-level nesting, explicit policies and separately branded results. OpenSSL interoperability covers RSA-OAEP (SHA-1 and SHA-256), A128GCMKW and A256GCMKW (empty AAD), and direct A128GCM and A256GCM in both directions.
- Hold private keys in confined local key handles or a caller-selected OpenSSH agent, with DER, PEM and JWK import, thumbprints, opaque identities and deadline containment.
- Fetch keys from bounded JWKS, directory and CIMD sources through `./discovery-node`, with pinned-address TLS, IANA address denial, manual redirects, cancellation, body ceilings and caller-owned caches.
- Claim replay identifiers through branded claims and receipts, a bounded single-isolate memory store and the dependency-free `replay-postgres` subpath. Verification refuses a claim whose retention end exceeds the clock bound with `retention_exceeded`.
- Capture and replay Node HTTP requests, sign final responses, use bounded signed clients, and sign Fetch requests. Fetch verification is restricted to eligible runtimes.
- Bound callbacks with deadline contexts that hold the process only while a run is active and settle with `deadline_exceeded`.
- Return bounded, redacted errors and inspection values.
- Read the shared conformance corpus. Declared overrides cite their clause and may replace valid, invalid, or acceptable published Wycheproof verdicts.
