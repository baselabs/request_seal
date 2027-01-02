# Changelog

## Unreleased

### Added

- Derive and atomically claim a replay key for a custom authenticated profile with `RequestSeal.Replay.claim_derived/3`.
- Import and export SEC 1 compressed P-256 and P-384 public points and deterministic COSE_Key public keys with `RequestSeal.PublicKey`.
- Sign and verify JWS and pinned-key JWTs using the exact JWS algorithm name `Ed25519` from RFC 9864.
- Convert P-256 and P-384 ECDSA signatures between DER and fixed-width `r || s` with `RequestSeal.Crypto.convert_ecdsa_signature/4`.
- Sign and verify RFC 7523 client assertions and authorization grants with RFC 10070 audience rules. Support the signed, separately authenticated client subset of ID-JAG draft -06.
- Sign and verify flattened and General JWS JSON, including detached payloads. General verification requires every configured signature.
- Encrypt and decrypt flattened and General JWE JSON with optional additional authenticated data. General decryption opens one configured recipient.
- Verify and issue signed compact JWTs under explicit issuer, audience, protected type, time, subject, and ID rules.
- Accept a signed JWT once across replicas that share its replay store and namespace. Verify with keys from a configured JWKS.
- Capture and review an operator-signed decision for one accepted HTTP request signature. Review can check the retained sender signature and compare supplied body bytes with its signed digest.
- Capture a bounded Plug request with `RequestSeal.Capture.capture/2` and choose the final response on refusal.

### Changed

- Update the development lock for `ash_hooks` to 4.6.0.

## 2.0.1 - 2027-01-01

### Security

- Refuse an X25519 public key that is not the reduced value of RFC 7748 Section 5. Version 2.0.0 accepted more than one encoding of a key. Each encoding has its own thumbprint, so a deny set with the standard thumbprint did not stop encryption to the same key in another encoding. `RequestSeal.PublicKey.import/2` and every use of a supplied key now return `:invalid_key` for any other encoding. Key generators already produce the reduced value. A received `epk` may still use any encoding. See security advisory GHSA-gxc9-4fq4-59pc.

### Fixed

- Skip X25519 keys in discovery when a source uses `key_id: :directory`. In version 2.0.0, one X25519 key without a `kid` made the whole key set fail with `:invalid_key_set`.
- Include `freshness: :unbounded` in the `RequestSeal.Ash.Scope.t()` type. `RequestSeal.Ash.scope/2` already returned it.

## 2.0.0 - 2026-12-31

### Added

- Sign and verify Bounded Authority requests and related responses with Ed25519.
- Sign and verify Bounded Authority service requests, including their body and idempotency key when required.
- Admit both Bounded Authority request profiles in Plug and map explicitly trusted profile stamps to Ash scopes.
- Verify a quorum of HTTP signatures with an optional replay claim and a verdict that identifies selected signatures, slots, and failed checks.
- Verify HTTP, Web Bot Auth, and quorum signatures before spending the resulting replay claim with `RequestSeal.Replay.spend/1`.
- Build digest or framed nonce and operation replay keys from verified scopes.
- Derive salted symmetric key identity tags inside custody.
- Hash large fields incrementally using bounded four- or eight-byte length frames, and authenticate framed bytes with a purpose-bound, dedicated HMAC-SHA256 handle.
- Reserve verified idempotency keys and replay stored responses from ETS or PostgreSQL.
- Journal requests and classify send attempts in ETS or PostgreSQL. Reissue retained intent with fresh signatures and optional signer pins.
- Require both replay stores to admit a claim during a storage migration.
- Capture and reverify accepted public-key HTTP and Web Bot Auth signatures using canonical version 1 verification records. Symmetric verification has no portable public-key record.
- Import public keys from a pinned certificate path evaluated at a supplied time.
- Screen custody import, HTTP and JWS signing and verification, and JWE encryption with caller-owned deny sets.
- Require a trusted held-key purpose in Web Bot Auth policies.
- Confirm that a signing handle holds the expected public key with a fresh proof of possession.
- Check a caller-declared SHA-256 before signing or spending an approval.
- Bind signing and verification to a caller-selected purpose. Require single-use admission for new or existing HTTP signing handles.
- Supervise named OpenSSH signing handles and reserve local Ed25519 signing handles per operation.
- Bind Plug tenant context to a signed path and pass it into Ash scope mapping.
- Integrate RequestSeal key handles with AshOnetime token custody.
- Support ash_hooks 4.x alongside 3.x.
- Seal ash_hooks signing and sender keys in a tenant-bound, host-owned Ash store. Rotate the key-encryption key without changing webhook signatures.
- Classify Req and Finch delivery as answered, refused, or unknown, with caller-selected additional unknown statuses.
- Record a signed Req attempt before transport with `on_signed:` and preserve refusal evidence with `single_attempt:`.
- Parse canonical HTTP signature bases and inspect the ordered components.
- Generate RSA, ECDSA, Ed25519, HMAC, AES-KW, and ECDH keys inside local custody.
- Derive keys inside custody and expose a redacted cleanup capability when a failed commit cannot confirm destruction.
- Decode bounded JSON objects with `RequestSeal.JOSE.decode_object/2` or request authenticated JWE object content.
- Verify JWS with an embedded public key when the protected policy and resolver explicitly approve it.
- Inspect compact JWS as unverified data, verify detached bytes, and require a quorum of distinct pinned signers.
- Resolve caller-pinned public keys at a historical time and use fresh discovery cache entries without fetching.
- Check literal discovery addresses and select a single deterministic HTTPS peer with recorded address provenance.
- Open ordered JWE batches with aggregate limits and one indexed unwrap operation per recipient handle.
- Encrypt and decrypt JWE with RFC 3394 AES Key Wrap.
- Encrypt and decrypt JWE with ECDH-ES, ECDH-ES+A128KW, and ECDH-ES+A256KW for P-256, P-384, and X25519.
- Import and export X25519 public keys in JWK and raw formats.
- Verify the Hex package, docs, corpus, and SBOM against the release attestations. See the [release verification guide](https://request-seal.hexdocs.pm/2.0.0/verifying-releases.html).

### Changed

- JWE decryption is slower than in 1.0.0. On four-core GitHub-hosted runners, the median time to open one small token rose from about 21 to 150 microseconds. Opening 100 JSON tokens rose from about 2.7 to 4.1 milliseconds. See the [upgrade guide](https://request-seal.hexdocs.pm/2.0.0/upgrading-to-2-0.html).
- **Breaking:** Require an explicit protected-member policy for JWS verification and JWE decryption. Unexpected members and mismatched expectations have distinct refusals.
- **Breaking:** Require JWE admission/resolution, unwrap, and content-authentication budgets.
- **Breaking:** Replace single-key custody unwrap with indexed outcomes sent directly to a revocable sink. Accepted positions survive a later refusal or timeout.
- **Breaking:** Require closed, decoded key-management parameters in `RequestSeal.JOSE.KeyManagement.unwrap/4`.
- **Breaking:** Require AshOnetime 2.x and a caller-owned install for durable replay. Include the install in the store reference and run AshOnetime's migrations and maintenance. Refuse claims inside a caller repo transaction and report expired claims and installation or maintenance failures explicitly.
- **Breaking:** Raise the required telemetry floor and the optional ash_hooks, Req, and Finch floors. See the 2.0 upgrade guide for the old and new ranges.
- **Breaking:** Durable replay stores own the claim commit and can report `{:error, :indeterminate}`. Verification returns `:store_indeterminate` when the nonce might already be spent.
- **Breaking:** Initialize existing Postgrex replay tables with `RequestSeal.Replay.Postgres.cutoff_ddl/2` and a trusted upper bound on prior sweeps. Use a connection or pool in place of a checked-out transaction reference.
- **Breaking:** Custom replay stores enforce their cutoff atomically with claims and sweeps. Library-framed claim keys can be larger than the limit on custom callback keys.
- **Breaking:** ETS replay stores require a local owner PID.
- **Breaking:** Require a 400 to 599 status when Plug verification or response signing sends an error response.
- Accept one caller Host that equals the signed authority in Req and Finch. Req sends the authority including the port for IPv6 literals.
- Accept trusted clock intervals for HTTP freshness and add `checked?` to evaluated freshness facts. Check future creation, expiration and maximum age against the upper bound.
- **Breaking:** Report `:unbounded` in Ash scope when evaluation finds no freshness bound. Check the binding before verification validity when both are invalid.
- **Breaking:** Prove SSH key possession with a fresh challenge at construction. Retire SSH custody handles when their creator exits or releases them.
- **Breaking:** Rebuild custody contexts and handles that outlive a release. Provide a bound public key from `binding/2` for confirming, screening, or capturing assigned public keys.
- **Breaking:** Bound JWE policies, protected expectations, and resolver handles, including closure environments. Return a bounded error when they are too large.
- **Breaking:** Refuse a struct passed as the header to `RequestSeal.JOSE.KeyManagement.wrap/4`.
- **Breaking:** Discover multiple candidate keys per ID and keep future keys in snapshots for lookup at the right time. Rebuild discovery sources and refresh old snapshots.
- **Breaking:** Evaluate the discovery cache clock under its operation deadline. An invalid clock value can fail at first use instead of at startup.

### Removed

- **Breaking:** Remove function signers from core HTTP, Req, Finch, Plug response signing, Web Bot Auth signing, and JWS. Replace generic HTTP and JWS verification functions and JWE wrap or unwrap functions with the relevant handles or public keys. Pass a list of handles to Accept-Signature fulfillment.
- **Breaking:** Remove `RequestSeal.Policy.signer()`, `RequestSeal.Policy.verify_fun()`, `RequestSeal.WebBotAuth.Policy.signer()`, and `RequestSeal.Custody.unwrap_algorithm()`. Use the handle, public key, and current custody algorithm types.
- **Breaking:** Remove AES-GCMKW and `dir` from JWE encryption and direct key wrapping. Decryption still accepts those algorithms.

### Fixed

- Send unretained Req enumerable bodies once.
- **Breaking:** Revalidate Req request step ordering and response verification options after request steps and body retention.
- **Breaking:** Require repeated Plug verification to match the previous policy source, label, and name before reusing the result.
- **Breaking:** Verify the digest of bytes handed out by the Plug replay adapter, including when the replay buffer is later restored.
- Enforce monotonic replay cleanup cutoffs and refuse claims whose retention already ended at the cutoff.
- Recheck retained directory proof signers when selecting a key, including when cached responses are revalidated.
- **Breaking:** Merge matching 304 response metadata without extending the original key or proof lifetime. Refetch when a 304 fails to identify the retained representation.
- **Breaking:** Parse quoted Cache-Control arguments without treating embedded commas as directive separators. Refuse malformed quoting.
- **Breaking:** Refuse a nonce longer than 1,024 bytes during signature-base construction and Web Bot Auth verification. Component inspection enforces the same cap.
- **Breaking:** Report an invalid GCMKW IV width before reporting a wrong encrypted-key width.

### Security

- **Breaking:** Require Ash 3.43.0 or later within the supported range (EEF-CVE-2026-133554, EEF-CVE-2026-140865, EEF-CVE-2026-147603, EEF-CVE-2026-147785, EEF-CVE-2026-154312, EEF-CVE-2026-155842).
- **Breaking:** Require Plug 1.21.0 or later within the supported range (EEF-CVE-2026-130409, EEF-CVE-2026-135639, EEF-CVE-2026-155471). Plug's default JSON body limit decreases to 1,000,000 bytes.
- **Breaking:** Require Postgrex 0.23.1 or later within the supported range (EEF-CVE-2026-139965).
- Update the PostgreSQL integration lock to db_connection 2.10.3 (EEF-CVE-2026-133555).
- Use Phoenix 1.8.18 or later for the controller example (EEF-CVE-2026-121807).
- Use Bandit 1.15.0 or later for the example receiver (GHSA-j9wq-h5xx-5qx5). Disable compression when signing response body bytes.

## 1.0.0 - 2026-11-11

The first stable release. From 1.0.0 the public API follows the [compatibility and deprecation policy](https://request-seal.hexdocs.pm/1.0.0/compatibility.html). It fixes a Web Bot Auth replay weakness present in every earlier release, removes quorum verification, and tightens several parsers and resource bounds. Every application upgrading from 0.5 changes its requirement; the notes under "Upgrading from 0.5" say who must change more.

### Security: Web Bot Auth replay (every release before 1.0.0)

Advisory: [GHSA-vj55-78vg-59wf](https://github.com/baselabs/request_seal/security/advisories/GHSA-vj55-78vg-59wf).

- **Affected:** applications that call `RequestSeal.WebBotAuth.verify/3` with a required replay policy (any `replay:` setting other than `:not_required`). **Not affected:** generic `RequestSeal.verify/3`, and Web Bot Auth verification with `replay: :not_required`.
- **Before:** one replay claim covered the whole set of selected signatures, and each signature's facts included its label, which RFC 9421 Section 7.2.5 leaves uncovered. Someone holding a captured request, without the signing key, could get it accepted again by giving its signature a new label (when the commitment hashed every fact), by removing one of several signatures, or by combining separately captured signatures.
- **After:** required replay accepts exactly one selected signature and claims over that signature's covered values only. A message with more than one selected signature returns `:unexpected_signature` at `:policy` before any claim.
- **What to do:** upgrade. If your commitment reads `label` or `signatures`, rewrite it over the facts map described below. If you verify nested or multi-signature envelopes with required replay, switch them to `replay: :not_required` and enforce single use in your application, because RequestSeal no longer claims for them.

### Upgrading from 0.5

- Change your requirement to `{:request_seal, "~> 1.0"}`; `~> 0.5` never matches 1.0.0. With the optional integrations, allow `{:ash_onetime, "~> 1.9 and >= 1.9.2"}` and `{:ash, "~> 3.37 and >= 3.37.2"}`; ash_hooks 2.x and 3.x are both accepted.
- `RequestSeal.verify_quorum/3` and `RequestSeal.Quorum` are removed. Verify each signature label with `RequestSeal.verify/3`, and decide in your application which verified signers you accept. Remove handlers for the `[:request_seal, :verify_quorum, :stop]` telemetry event and matches on the `:quorum` error layer.
- Web Bot Auth replay commitments: before, the commitment received `%{profile: profile, signatures: [fact, ...]}`, each fact with a `label`; now it receives one facts map, `identifier` (the nonce), `algorithm`, `keyid`, `agent`, `created`, `expires` and `profile`, the same shape generic verification passes with `agent` in place of `tag`. Commit to `identifier`, `keyid` and `agent[:identifier]`, as the [Web Bot Auth guide](https://request-seal.hexdocs.pm/1.0.0/web-bot-auth.html) shows.
- Key resolvers: before, a result could carry an optional `:identity`; now it is exactly `%{algorithm: algorithm, key: key}`, and any other key rejects with `:key_resolver_failed` at `:key`.
- `RequestSeal.Message.request/5`: before, `message.scheme` and `message.authority` were lowercased with default ports removed; now they keep the URL's spelling (`"HTTPS"`, `"Telemetry.Example:443"`). Code that reads or compares those fields changes, and signatures covering `@target-uri` for such URLs sign the URL as written. `RequestSeal.Req` and `RequestSeal.Finch` keep the host's case and omit only the scheme's default port, matching the Host Mint sends.
- `RequestSeal.Finch`: before, a caller-supplied `Host` header was sent; now it rejects with `:invalid_options`. Remove it and let Mint derive Host from the URL.
- Retained request bodies and Req response collection: before, only bytes were bounded. Now retaining a request body (`{:retain, max}`) also stops with `:limit` at 16,384 chunks (empty chunks count) or after a fixed 5,000 ms, and Req's response collection also stops with `:limit` at 16,384 chunks.
- Ed25519 public keys: before, a 32-byte value that is not a curve point imported; now it rejects with `:invalid_key` at import and when a supplied struct is validated. A stored `RequestSeal.PublicKey` or JWKS entry holding such a value fails; it could never verify a signature.
- Discovery: field values are trimmed of space and horizontal tab only, so a response that relied on other whitespace around `Content-Length`, `Transfer-Encoding`, `Content-Encoding` or a media type now rejects as `:invalid_response`. A CIMD source whose client identifier path is only `/` now rejects at `RequestSeal.Discovery.Source.new/1`. Key-set freshness now corrects `Age` by the response delay, so a slow fetch goes stale sooner and refetches.
- With `RequestSeal.Plug.Capture`, `origin: :connection` takes the authority from the request's Host line, which the sender chooses; declare your origin in production, as the [Phoenix and Plug guide](https://request-seal.hexdocs.pm/1.0.0/phoenix-and-plug.html) explains.

### Removed

- `RequestSeal.verify_quorum/3`, `RequestSeal.Quorum` and `RequestSeal.Quorum.Verification`, with the `[:request_seal, :verify_quorum, :stop]` telemetry event, the `:invalid_quorum` reason and the `:quorum` error layer.
- The key resolver's optional `:identity` member.

### Changed

- The optional ash_hooks integration accepts ash_hooks 3.0 (`~> 2.0 or ~> 3.0`).
- The optional ash_onetime requirement rises from `~> 1.5` to `~> 1.9 and >= 1.9.2`, the oldest release with everything `RequestSeal.Replay.AshOnetime` relies on: AshSql 0.8.6 or later (0.8.4 and 0.8.5 were retired for a security issue), AshPostgres 2.15.2 or later, and the cleanup fixes that keep nonce retention running.
- A [compatibility and deprecation policy](https://request-seal.hexdocs.pm/1.0.0/compatibility.html) states what 1.x keeps stable, what a minor release may add, how security fixes may tighten acceptance, and how APIs are deprecated. `RequestSeal.Profile` is covered by it. `RequestSeal.KeyHandle`'s `ref`, `RequestSeal.Digest`'s hash contexts and `RequestSeal.KeyIdentity`'s fields are implementation state outside it. The telemetry contract covers measurement units and the meaning of each value.
- `SECURITY.md` declares supported versions: the latest 1.x minor receives security fixes; 0.x receives none, and 0.x releases affected by a published advisory are retired on Hex.

### Fixed

- `@target-uri` carries the target URI as sent. For a URL with uppercase host letters or an explicit default port, signatures covering `@target-uri` previously disagreed with other RFC 9421 implementations. `@authority` and `@scheme` still normalize when derived (RFC 9421 Sections 2.2.2 and 2.2.3). `RequestSeal.AshHooks.Http` signs the authority its bounded transport sends.
- Discovery freshness corrects a received `Age` by the response delay (RFC 9111 Section 4.2.3); a slow fetch no longer extends key-set freshness.
- `RequestSeal.AshHooks.verify_signature/4` rebuilds the message from the provider context's ordered `:header_list` when present (ash_hooks 3.0), so a covered header sent on several lines verifies exactly, including with `;bs`. A present but malformed `:header_list` fails closed; contexts without it (ash_hooks 2.x) still verify from the headers map.

### Security

- The Web Bot Auth replay fix above ([GHSA-vj55-78vg-59wf](https://github.com/baselabs/request_seal/security/advisories/GHSA-vj55-78vg-59wf)).
- `RequestSeal.Finch` and `RequestSeal.Req` bound the work of retaining a streamed request body at 16,384 chunks and a fixed 5,000 ms deadline, both checked before the producer is asked for more, and Req's response collection at 16,384 chunks. Previously only bytes were counted, so an endless or empty-chunk producer ran unbounded.
- Ed25519 public keys must decode to a curve point (RFC 8032 Section 5.1.3).
- `RequestSeal.Finch` rejects a caller-supplied `Host` header before signing, as `RequestSeal.Req` already did, so the signed `@authority` always matches the Host Mint sends (RFC 9112 Section 3.2).
- Discovery trims only space and horizontal tab around HTTP field values (RFC 9110 Section 5.6.3), so other whitespace no longer turns a malformed field into a valid one.
- CIMD discovery sources reject a root-only `/` client identifier (draft-ietf-oauth-client-id-metadata-document-03 Section 3).
- The documentation states that `origin: :connection` trusts the sender's Host line and shows a declared origin for production (RFC 9421 Section 7.4.3, RFC 9110 Section 7.4).
- The optional Ash integration requires `ash >= 3.37.2` (EEF-CVE-2026-96581, EEF-CVE-2026-114214).

## 0.5.2 - 2026-10-16

### Changed

- `RequestSeal.Plug.Verify`'s `{:halt, status}` rejection now sets the halted flag before sending the response instead of after. The wire behavior is identical (Plug reads the flag only after the pipeline returns); `register_before_send` callbacks now observe the final halted state.

## 0.5.1 - 2026-10-16

### Fixed

- A JWKS key whose `alg` names an algorithm RequestSeal does not verify with is now skipped, and the rest of the key set still fetches and resolves. Previously any out-of-registry `alg` rejected the whole set with `:invalid_key_set`, so a publisher's JWKS that mixed signing keys with an encryption key was unusable. A malformed non-string `alg` still rejects the whole set. The `:max_keys` bound still counts every listed key.

## 0.5.0 - 2026-10-16

### Breaking changes

- `RequestSeal.AshHooks.Http.request/5` now requires a nonce on every signed attempt: a signing spec with `nonce: nil` returns `{:error, {:terminal, :request_seal_signing_failed}}` before any request is sent. It previously signed such attempts without a nonce. Remove `nonce: nil` from ash_hooks signing specs.
- `RequestSeal.Plug.Verify` on an already verified connection: a repeat with the same `:policy` and `:label` now reuses the first result; a repeat with any other policy or label fails closed. `RequestSeal.Plug.verification/1` then returns `:error`, private state holds `{:error, %RequestSeal.Adapter.Error{reason: :already_verified}}`, every Verify assign is removed, and `on_reject` applies. Previously any repeat replaced the result with that error. Migration: install Verify once per pipeline; if a route needs stricter checks, verify once with the stricter policy instead of stacking a second Verify.

### Added

- `RequestSeal.Replay.Postgres.ddl_index/1` returns a `CREATE INDEX` statement on `retain_until` for the replay table, so caller-scheduled sweeps delete through an index instead of a scan that grows with the table. Execute it once beside `ddl/1`; it accepts table names of at most 46 bytes so the derived index identifier (17 more bytes) fits PostgreSQL's 63-byte name limit.
- `RequestSeal.verify_quorum/3` accepts an absolute monotonic `:deadline` option and reports expiry with the retryable `:deadline` reason at `:quorum`.
- A versioned telemetry contract (ADR 0006): `RequestSeal.Telemetry` documents the v1 events (`[:request_seal, :verify, :stop]`, `[:request_seal, :verify_quorum, :stop]`, `[:request_seal, :web_bot_auth, :verify, :stop]`, `[:request_seal, :replay, :claim]`, and `[:request_seal, :custody, :sign, :stop]`), each with a native-unit `:duration` measurement and low-cardinality `outcome`/`reason`/`layer`/`detail` metadata only; no label, key ID, URL, byte, or exception text ever appears. The `:telemetry` package (`~> 1.0`, no transitive dependencies) becomes the library's single required dependency. Both signing forms emit the custody event: generated-spec function signers now run through the shared custody signing path, which also applies its documented 1 to 1,024-byte signature bound to them (previously only the explicit form enforced it for function signers).
- `RequestSeal.Plug.Verify` accepts a `:name` option (atom, or 1..256-byte binary): a later Verify on the same connection reuses the first result when its `:name` and `:label` are equal, even when the `:policy` value is a rebuilt-equivalent policy whose function fields make `==` fail. The name is the caller's explicit assertion that the policy is the same. A repeat with a different name, no name, or a different label still fails closed `:already_verified`.
- Discovery caches revalidate conditionally: when a `:jwks_uri` or `:directory` source serves an `ETag`, refetches send `If-None-Match` (RFC 9111) and an unchanged source's 304 keeps the stored key set while extending freshness under the 304's own cache directives (the stored representation's lifetime persists when the 304 omits them, per RFC 9111 Section 3.2; a 304 naming a different validator rejects `:invalid_response`, per Section 4.3.4; a kept key still expires at its own `exp` or the directory proof's bound, whichever it reached first). The stored validator is visible as `RequestSeal.Discovery.KeySet`'s new `etag` field. Validators never cross a redirect (they identify their own request target) and CIMD sources always revalidate unconditionally: a CIMD document's 304 says nothing about the nested JWKS it names. An unsolicited 304 (no conditional was sent) rejects `:unexpected_status` as before.

### Changed

Closed error reasons that callers may match on changed as follows (old → new).

- `RequestSeal.Discovery.Cache.resolve/4` and `refresh/2` on a cache that is not running: `:invalid_response` (not retryable) → `:source_unavailable` (retryable), as `remove/3` and `invalidate/2` already returned.
- `RequestSeal.Replay.Postgres`: a lost connection or a shutting-down server, `:store_failed` → `:store_unavailable`; a server-side statement cancellation or lock timeout, `:store_failed` → `:store_timeout`. Other database errors stay `:store_failed`.
- `RequestSeal.Replay.Postgres` and `RequestSeal.Replay.AshOnetime`: a pool queue timeout, or a connection failure or rolled-back transaction observed after the claim's deadline (a client timeout), `:store_unavailable` or `:store_failed` → `:store_timeout`.
- `RequestSeal.sign/4` with a generated signing spec and a key handle bound to another algorithm: `:invalid_options` → `:signer_algorithm_mismatch` (layer `:input`), like the explicit form. Req, Finch, and Plug keep `:invalid_options` and carry the core error in `source`.
- `RequestSeal.Profile.dictionaries/2` with an invalid message or a `max` outside 1..64: `:invalid_signature_input` → `:invalid_message` or `:invalid_options`, checked before parsing. `RequestSeal.Profile.preflight/4` with an `extra` other than `:allow` or `:reject`, or invalid freshness values such as a negative skew: used as given (for example `:unexpected_component` or `:expired`) → `:invalid_policy`.
- `RequestSeal.Req.attach/2` with a `verify` map whose `max_stream_bytes` is nil: `:unsupported_delivery` → `:invalid_options`, as for any other non-integer or negative value.
- `RequestSeal.Plug.Verify.init/1` with a Boolean `:assign`: accepted → raises `RequestSeal.Adapter.Error` with `:invalid_options`.
- `RequestSeal.JOSE.JWS.sign/4` and `RequestSeal.JOSE.JWE.encrypt/4` with a header that is not a list of `{name, value}` pairs: `:limit` → `:invalid_header`. More than 64 pairs stays `:limit`.
- `RequestSeal.WebBotAuth.sign/4` with an invalid caller-supplied `:agent` location, such as a non-HTTPS URL: `:invalid_signature_agent` at `:fields` → `:invalid_options` at `:input`. An invalid existing `Signature-Agent` field keeps `:invalid_signature_agent`.
- Verify and sign entry points are total: an unexpected internal fault returns the new closed reason `:internal` at the new layer `:internal`, with the exception class (the raised exception's module, or `:exit`/`:throw`) in `detail`; previously such a fault escaped `RequestSeal.verify/3`, `verify_quorum/3`, Web Bot Auth verification, or `sign/4` as an uncaught exception. The crypto layer's blanket rescue is narrowed to OTP's argument/runtime error classes, so logic-defect classes surface as `:internal` instead of masking as input reasons; the `[:request_seal, :verify, :stop]` telemetry event makes them observable. `RequestSeal.Error`'s `retryable` field widens from the literal `false` to `boolean()` (`:deadline` is the only retryable reason).
- DNS resolution failures split: an authoritative NXDOMAIN on every queried family returns the new nonretryable `:domain_not_found` (the configured host does not exist), while every other `:resolution_failed` becomes retryable (possibly-transient resolver trouble). `RequestSeal.Discovery.Error`'s retryable set gains `:resolution_failed`.
- JWKS keys may assert `alg` with standard RFC 7517 JOSE names (`"EdDSA"`, `"RS256"`, ...) as well as HTTP registry identifiers; either spelling normalizes once at import to its standard JOSE name, and `{:jws, name}` tuples in algorithm allowlists match either asserted spelling in `RequestSeal.Discovery.KeySet.lookup/3` and directory signature verification, including `PS256` and `PS384`, which exist only as JOSE names. An `alg` outside both registries still rejects the whole set `:invalid_key_set`.
- `RequestSeal.JOSE.Nested.verify/4` accepts an inner JWS carrying a non-JOSE `cty` (for example `application/json`); only values naming another JOSE envelope reject `:nesting_depth`: `application/jose`, `application/jose+json`, the per-structure `application/jws` and `application/jwe`, and RFC 7519's `application/jwt` (abbreviated `JWT`), case-insensitively, with RFC 7515 Section 4.1.10's abbreviation rule and media-type parameters ignored for the classification. Previously any inner `cty` rejected.
- Signature-base hot path: field-value OWS trimming uses binary parts instead of integer-list round-trips (the 1 MiB / 256-component base measures ~2.5× faster at p50, ~5× at p99), message builder counting is single-pass, and a verification validates the message once instead of ~5× (the parse/build/check internals gained validated fast paths used by the verification pipeline; the public entry points validate exactly as before).

### Fixed

- `RequestSeal.sign/4` (explicit form) no longer raises an uncaught `MatchError` when the one-entry Signature-Input dictionary would serialize past the 65,536-byte Structured Fields ceiling (for example, a signature input at the ceiling with any label, or a 256-byte label); it returns `{:error, reason: :limit, layer: :input}`. The Signature and field-occurrence serialization sites in the same pipeline received the same total mapping.
- `RequestSeal.Discovery` cache freshness now honors RFC 9111's qualified `no-cache` and `no-store` spellings, such as `no-cache="content-type"` and the RFC 7234 `#field-name` form with commas inside the quoted value. Previously only the bare tokens forced a zero freshness lifetime, so a publisher demanding revalidation could have its keys served from the caller cache up to `max_ttl` (default 86,400 seconds). The directive name before `=` is now matched case-insensitively in every form.
- `RequestSeal.Discovery`'s HTTP/1.1 client skips up to four interim 1xx responses (for example 103 Early Hints from a CDN) before the final status, per RFC 9110 Section 15.2. A 1xx used to be read as the final status and rejected as non-retryable `:unexpected_status`, making an Early Hints origin permanently unfetchable.
- A CIMD document's nested `jwks_uri` is now checked against the origin that actually served the document instead of the originally configured origin. Under `redirect_scope: :any_https` with a cross-origin redirect, the previous check rejected a same-origin-with-the-document JWKS and, when satisfied, labeled key provenance with the wrong origin.
- `RequestSeal.JOSE` resolver entries without an `:algorithm` key now reject with `:key_resolver_failed`, as documented; `:algorithm_mismatch` stays reserved for a present, different algorithm. Oversized caller-supplied JOSE header strings (over 16,384 bytes per value or key) reject with `:limit` before serialization allocates, instead of building the full JSON first.
- `RequestSeal.Plug`'s request-local state reader tolerates a foreign `conn.private[:request_seal]` value by treating it as absent (no capture), instead of raising inside `Plug.Parsers`; the value is server-controlled and inside the documented trust boundary, so this hardens the parser path only.
- The Plug delivery adapter's replay-digest comparison hashes the retained bytes directly instead of finalizing the shared incremental hash state, so post-verification body reads keep updating a live state instead of relying on undocumented OTP crypto reuse semantics.
- `RequestSeal.AcceptSignature.fulfill/5` reports the underlying signing failure's bounded reason in the error's `detail` when it returns `:negotiation_unfulfillable`.
- `RequestSeal.AshHooks.Http.request/5` returns `{:error, {:terminal, :request_seal_signing_failed}}` for a malformed options container instead of raising out of the ash_hooks callback.
- `RequestSeal.Digest.check_stream/3` rejects an invalid message with `{:error, %RequestSeal.Digest.Error{reason: :invalid_message}}`; it previously surfaced the same reason as a `RequestSeal.StructuredFields.Error` through the field parser. `check/3` is unchanged.
- `RequestSeal.Custody`'s `identity/1` callback specification admits the documented `{:error, reason}` return that function-signer and JOSE custodian bridges produce.

### Documentation

- `RequestSeal.sign/4` now states that its explicit form preserves caller metadata beyond what `verify/3` accepts: a `nonce` above verification's 1,024-byte bound still signs and is rejected by the verifier with `:limit`. Callers signing for RequestSeal verifiers should keep nonces within that bound. The Req adapter documents that cross-origin credential stripping is monotonic across the redirect chain. `Message.request/5` documents that a generated `content-digest` occurrence counts toward the combined 1,024 field bound. The key-custody guide states that CEKs cannot be zeroized on the BEAM and names the process-level mitigation; the key-discovery guide covers qualified `no-cache` spellings and interim 1xx responses.

- Every public function now documents its parameters, options with defaults and bounds, return shape, the error reasons it can return, and executed doctest examples. `RequestSeal.Req.attach/2`, `RequestSeal.Req.verification/1`, the `RequestSeal.Finch` functions, `RequestSeal.JOSE.JWS.sign/4`, `RequestSeal.JOSE.KeyManagement.wrap/4` and `unwrap/4`, and `RequestSeal.JOSE.Nested.verify/4` had no documentation before. Replay store callbacks are documented on each adapter.
- `RequestSeal.Ash.Scope`'s type now admits `replay: :claimed`, which `RequestSeal.Ash.scope/2` already produced.
- New guides: diagnose and handle errors, rotate signing keys, and test your integration. New Livebooks: core signing and verification, a Plug webhook receiver, Web Bot Auth, and JOSE; the RFC 9421 notebook now verifies the published vector through RequestSeal.
- Corrected documentation: size limits of `Body` and Plug capture, the spec-form nonce option, Web Bot Auth `max_lifetime`, the Req redirect default, the TypeScript package name (`@request-seal/core`), SECURITY.md's description of the library and its private vulnerability reporting route (GitHub's "Report a vulnerability").

## 0.4.1 - 2026-10-10

- `RequestSeal.Custody.sign/3`, `verify/4`, `RequestSeal.Crypto.sign/4` and `verify/5` accept `max_bytes:` (1 to 16,777,216, default 1,048,576). The default and the existing `:invalid_data` rejection are unchanged. Out-of-range or non-integer values reject with `:invalid_options` before handle, capability, or algorithm validation. `unwrap/3` does not accept it. `Crypto.max_bytes_ceiling/0` exposes the shared ceiling.
- Direct `Custody.Local.sign/4`, `Local.verify/5`, `Custody.SSHAgent.sign/4`, and `SSHAgent.verify/5` callback calls (outside `RequestSeal.Custody`) accept up to the 16,777,216-byte ceiling; `Local` previously stopped at 1 MiB. They reject larger or nonbinary inputs with the bare reason `{:error, :invalid_data}` before reading the key reference, so such inputs no longer report `:key_mismatch` or a `RequestSeal.Crypto.Error` struct first. The public `RequestSeal.Custody` and `RequestSeal.Crypto` functions are unchanged for callers that pass no `max_bytes:`.
- Third-party custodians that sign with `Crypto.sign/4` or verify with `Crypto.verify/5` must pass `max_bytes: RequestSeal.Crypto.max_bytes_ceiling()`; custody has already enforced the caller's bound.
- The SSH-agent custodian forwards larger requests unchanged. [OpenSSH caps the whole agent message at 256 KiB](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/ssh-agent.c), including protocol overhead, so the practical payload limit is slightly under 262,144 bytes. Observed with OpenSSH 9.9 and Ed25519: 262,000 bytes signed successfully; 262,200 returned `:custodian_protocol`.
- `Message.request/5` and `Message.response/4` (1 MiB body default), message field totals, and compact JWS keep their 1 MiB limits; `Body.new/1` and `RequestSeal.Plug.Capture` keep their caller-selected bounds. This release does not propagate the new custody/crypto opt-in to those APIs. `RequestSeal.SignatureBase` retains its separate 1 MiB ceiling.

## 0.4.0 - 2026-10-10

- Accept an algorithm-bound `RequestSeal.KeyHandle` in the explicit
  `RequestSeal.sign/4` form. `signing_timeout` accepts 1 to 300,000 ms, default 5,000.
  The existing arity-two function signer stays synchronous and preserves its
  existing errors and wire bytes.
- A handle/spec algorithm mismatch in that form returns reason
  `:signer_algorithm_mismatch`, layer `:input`, and the exact message string
  `"signer algorithm does not match signature specification"`.
- Preserve custody signing failures as `RequestSeal.Error` with reason
  `:signing_failed`, layer `:crypto`, and a bounded `RequestSeal.Custody.Error`
  in `source`. For the existing signing-spec path with a `KeyHandle`, the reason
  was `:signer_failed`, now `:signing_failed` with the custody error as `source`.
  Core errors add `message` and `source` fields, both nil for existing
  non-custody failures. Malformed signing output uses custody
  `:invalid_signing_output`; malformed custody errors use `:custodian_failure`
  on both HTTP signing paths.
- Add caller-supervised `RequestSeal.Custody.Local.Owner` for Ed25519 seeds
  from tagged environment, file, and file-from-environment sources. Encodings
  are `:base64url`, `:base64`, `:hex`, and `:raw`; source inputs are bounded to
  4,096 bytes and decoded seeds to 32 bytes. Files require mode 0600 or stricter
  and must be regular, not symbolic links. Bad keys report bounded statuses
  and fail closed without preventing startup.
- Owner restart rereads sources and retires cached handles. Fetch per operation
  or fetch again and retry once on `:key_not_found`; prefer direct file sources
  in production. Environment variables are never deleted by the Owner.
- Owner queries distinguish `:owner_unavailable` from an unconfigured key.
  Empty environment values and empty file paths from environment variables
  report `:unconfigured`. Files removed or replaced after initial checks report
  `:insecure_file`. Encoded seeds require canonical trailing bits and trim only
  ASCII space, tab, CR, and LF. Base64url padding remains optional.
- Owner terminate and crash reports discard private reason terms while retaining
  configured key names, bounded statuses, and an atom failure reason.

## 0.3.1 - 2026-10-09

- Exclude `.DS_Store` files from the corpus archive. Library behavior is unchanged.

## 0.3.0 - 2026-10-09

- Reject Structured Fields byte sequences with nonzero unused base64 pad bits
  under RFC 4648 Section 3.5; retain missing-padding recovery under RFC 8941
  Section 4.2.7. Pin the affected HTTP WG cases to rejection.
- Enforce RFC 3986 Section 3.2.2 IP-literal grammar for message authorities:
  accept IPv6 and IPvFuture, reject bracketed IPv4 forms and zone identifiers.
- Add a language-neutral conformance corpus with source provenance and a digest
  inventory, published as a checksummed archive beside each release.
- Bound caller clocks and replay sweeps at 253,402,300,799 Unix seconds;
  retain the Structured Fields wire integer range. ETS and Postgres sweeps now
  reject negative inputs. Generic verification rejects negative caller clocks.
- Reject replay claims whose retention end exceeds 253,402,300,799; no accepted
  sweep clock can evict them. Stores return their existing invalid-claim failure.
- Reject generic and Web Bot Auth verification whose derived replay retention
  end exceeds 253,402,300,799 with `:retention_exceeded` at `:replay` before
  commitment or storage. Bound policy `max_age` at the same maximum;
  larger values reject with `:invalid_policy`. Skew retains its existing
  0..86,400-second range.
- Upgrade note: Postgres replay rows written before 0.3.0 with `retain_until`
  above 253,402,300,799 are never swept by `sweep/3`. Operators can remove them
  manually (replace `replay_claims` with the caller-selected table name):
  `DELETE FROM "replay_claims" WHERE retain_until > 253402300799;`
- Reserve hyphenated core profile package names.

## 0.2.0 - 2026-10-09

- Document `RequestSeal.Custody.run/2` as a public deadline and cancellation
  boundary, with sensitive workers, caller and context-owner monitoring,
  nested cancellation, bounded failures, and revocable replies with cleanup.
- Change the formerly undocumented `Custody.run/2` return contract: bare `:ok`
  returns `{:ok, :ok}`; other bare returns become `:custodian_failure`; non-Context
  arguments return `:invalid_options` instead of raising; context-owner death
  returns a nonretryable `:custodian_failure` error instead of silence. An owner
  already dead at entry prevents callback execution.
- Document the dirty-NIF cancellation limit: cleanup waits for the runner's exit,
  so a long native call can overshoot the deadline.
- Add `RequestSeal.Profile.valid_signature_input?/1` for parsed RFC 9421
  Signature-Input Inner List semantics, delegating to the shared validator.
- Document `RequestSeal.Replay.Claim.valid?/1` without changing its validation.
- Document JWS verification and JWE encryption/decryption arguments, exact
  policy shapes, error results, and executable cryptographic examples.

## 0.1.0 - 2026-10-08

First public release: RFC 9421 HTTP Message Signatures, source-selected Web Bot Auth,
compact and nested JOSE, caller-owned key custody and discovery, replay protection,
and optional Plug/Phoenix, Req, Finch, Ash, ash_hooks, and ash_onetime integrations.
Includes executable guides, published-vector checks, and Livebooks.

- Cover webhook URL queries, generate a new nonce per attempt, reject duplicate
  signed fields, and preserve transport exceptions with distinct signing errors.
- Bind inbound webhook policy resolution to tenant and key reference.
- Validate durable replay claims before encoding and anchor retention to the
  database transaction clock; retain spent nonces across indeterminate timeouts.
- Added optional `RequestSeal.Replay.AshOnetime` for independently committed durable nonce claims, deadline propagation, and ash_onetime-managed retention and cleanup. It is the recommended durable store; `Replay.Postgres` remains available.
- Added `RequestSeal.AshHooks.Http` for final-byte RFC 9421 signing through ash_hooks' bounded transport, and `RequestSeal.AshHooks.verify_signature/4` for Provider delegation. Added executable webhook and durable replay examples.
- Optional ash_onetime `~> 1.5` and ash_hooks `~> 2.0` require Elixir 1.20 or newer. The Ash dependency floor is 3.34.3.
- Req and Finch accept the same defaulted signing specs as `RequestSeal.sign/4`, with fresh nonces per attempt and unchanged full-spec wire bytes.
- Plug verification accepts zero-arity policy functions and policy MFAs, validates their results per request, and contains callback failures.
- Req and Finch reject the `:nonce` option; selected nonces regenerate per attempt or invocation.
- Spec signing preserves `:unsupported_component` and `:invalid_request` errors and bounds callback faults without hiding internal exceptions.
- Core spec signing defaults metadata and requires a positive integer expiry; negative clocks reject.
- `sign/4` documents separate types for explicit-input function signing and spec function or key-handle signing.
- The request builder lowercases scheme/host, omits default ports, and rejects fragments and invalid UTF-8 before URL parsing.
- Added lossless request/response builders and framework-free spec signing shared with the Req and Finch adapters. The quick start uses exact body bytes and an explicit verification policy.
- Custody runners and middle processes now set sensitivity before every operation. JWE handle-binding failures follow the same random-CEK authentication path and complete error as OAEP/GCM failures; direct unwrap rejects empty OAEP plaintext with `:decryption_failed`. Added recipient-handle guides and startup health checks.
- Added algorithm-bound local RSA-OAEP and RSA-OAEP-256 decryption custody, private PEM/PKCS #8 DER/JWK import, and `RequestSeal.Custody.unwrap/3`; JWE resolvers accept unwrap handles while retaining random-CEK fallback and identical OAEP/GCM failure errors.
- Added executable installation and integration examples, task-oriented guides, Livebooks, and grouped API documentation.
- JOSE protected headers now use compact JSON with top-level members in caller order.
- Feature-adaptive public-key encoding supports Elixir 1.18 or newer on OTP 27 or newer. PKCS #8 v2 (OneAsymmetricKey) containers reject.
- Compact and nested JOSE parsing stops at the first excess segment instead of allocating all attacker-supplied segments.
- Discovery rejects trailing non-JSON whitespace according to [RFC 8259 Section 2](https://www.rfc-editor.org/rfc/rfc8259.html#section-2).
- Added a package-namespaced extension surface for named application profiles.
- Added explicit directory-assigned discovery key IDs while retaining computed thumbprints for identity, revocation, and removal.
- Added `RequestSeal.JOSE.JWS.sign_protected/4` for caller-serialized protected JSON bytes with the same bounds and header rejections as `Header.json/1`.
- Added explicit Web Bot Auth protocol-00 signing and source-bound verification with nested coverage and whole-envelope replay.
- `RequestSeal.Verification` inspection no longer shows `principal` for any profile; access authenticated principals explicitly.
- Plug verification requires the original replay adapter and, after any replay read, full draining with a digest matching the complete captured body. Partial reads, unread-suffix tampering, and replaced adapters reject before key resolution. The configured RequestSeal body reader records invocation; custom readers that bypass both it and the adapter remain a documented caller-configuration boundary.
- Invalid replay lengths return bounded errors without rewinding. Malformed response callback state produces an empty unsigned failure; absent callback state remains supported. Parameterized `set-cookie` coverage also rejects pending cookies.
- Plug verification permits unread raw bodies after pass-through parsing, including requests without a content type. Trusted IPv6 ranges containing IPv4-mapped addresses also match native IPv4 peers; unrelated transition forms do not acquire IPv4 trust.
- Plug Capture omits connection headers on HTTP/2 rejects. Retained-body replay runs at the adapter for multipart and default readers, honors read lengths, and checks a handed-out byte digest before verification. Wrapper readers must preserve returned bytes.
- Plug response signing runs after registered callbacks and rejects covered `set-cookie` fields when response cookies await Plug's later merge, including cookies added by session callbacks. Explicit final cookie headers remain signable.
- Plug verification rejects required or covered `@request-target`, `@target-uri`, and `@query` with `:unsupported_component` when exact transport evidence is unavailable. Response signing refuses the same related-request components; path, method, authority, fields, and content coverage remain usable.
- Added optional Plug/Phoenix request capture, explicit trusted-origin reconstruction, private verification results, parser body replay, and final-response signing bound to the captured request.
- Added bounded compact JWS/JWE and one-level nesting with pinned algorithms, protected bytes, sensitive results, published RFC/Wycheproof vectors, real entropy failure, and reciprocal Node WebCrypto/OpenSSL checks.
- Req signing rejects transport overrides outside an explicit option allowlist; allowed cross-origin redirects strip standard and caller-declared credential headers. Verified responses use bounded collection and verification before retry or redirect, including intermediate responses. Function signers share custody deadlines and cancellation.
- Local custody now keeps key material in sensitive per-handle holder processes with random 32-byte tokens and constant-time token checks; holders live until creator exit or explicit `RequestSeal.Custody.Local.release/1`, so long-lived owners must release unused handles or reuse handles created at startup.
- Added explicit Ash actor/tenant/context bindings, authorization-enabled scopes, and real ETS policy denial and tenant-isolation checks.
- Added optional Req/Finch adapters with final-attempt signing, fresh retry/redirect parameters, explicit origin policy, exact response association, and bounded verified streaming delivery.
- Added RFC public-key thumbprints and explicit HTTPS directory/JWKS/CIMD discovery with signed possession proofs, address and byte limits, cancellation, and a caller-started cache for freshness, rotation, removal, and revocation.
- Discovery cache freshness honors Cache-Control before Expires with Date/Age accounting; fallback freshness defaults to 300 seconds and negative entries are capped at 300 seconds. CIMD failures are not cached, expired snapshots are not served after refresh failure, and 5xx status failures are retryable while 4xx failures are not.
- Added post-validation nonce replay commitments, bounded deadlines and retention, atomic caller-owned ETS and optional Postgrex stores, and real concurrency checks.
- `verify/3` intentionally fails closed with `:duplicate_label` for repeated labels within or across Signature-Input or Signature field occurrences, per [RFC 9421 Section 3.2](https://www.rfc-editor.org/rfc/rfc9421.html#section-3.2).
- Signing and verification reject repeated parameter names in either signature dictionary with `:duplicate_parameter`.
- Added opaque caller-owned key handles, local OTP/private PEM/JWK custody, trusted symmetric equivalence, monitored deadlines and cancellation, and verified non-exporting OpenSSH agent signing.
- Added explicit generic RFC 9421 policy, single-label layered verification, caller-owned signing functions, bounded safe errors, and published signed-message checks.
- Added six HTTP signature primitives, explicit JWS algorithm selection, public key formats and binding, published vectors, and reciprocal OpenSSL checks.
- Added RFC 9530 content/representation digests, bounded incremental SHA-256/SHA-512 hashing, explicit trailer checks, and digest preference fields.
- Added RFC 9421 signature-base construction with all derived components, ordered field parameters, bounded safe errors, and independent Sections 2, 4.3 and Appendix B vectors.
- Added bounded RFC 8941/9651 Structured Fields parsing, canonical serialization, explicit field type schemas, and ordered Message occurrence processing with independent HTTP WG vectors.
- Digest `check/3` and `check_stream/3` reject repeated supported checksum algorithms with `:conflicting_digest`, including identical checksums.
- Streaming `init/3` accepts an explicit `max_bytes` above 16 MiB; retained-body `compute/3` and `check/3` keep that hard limit.
- Digest `preferences/3` rejects sections other than `:headers` and `:trailers`.
- Added lossless HTTP message constructors and validators for raw ordered fields, request-target forms, response linkage, explicit trailers, caller-owned body availability, and declared transport facts, with bounded errors and redacted inspection.
- Added executable API documentation, published RFC inputs, and a captured HTTP exchange for message preservation and rejection tests.
