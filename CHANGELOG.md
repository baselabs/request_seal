# Changelog

## Unreleased 2.0.0

- Accept a signature's `created` anywhere inside a trusted clock interval. An
  interval `{lower, upper}` says true time lies somewhere within it, so `created`
  is refused only beyond `upper` plus the skew. Expiration and maximum age still
  bind at `upper`. Integer clocks behave as before. The rule applies to generic,
  Web Bot Auth, and quorum verification and to `RequestSeal.Replay.spend/1`.

- Raise optional dependency floors past published advisories: Ash 3.43.0
  (EEF-CVE-2026-133554, EEF-CVE-2026-140865, EEF-CVE-2026-147603,
  EEF-CVE-2026-147785, EEF-CVE-2026-154312, EEF-CVE-2026-155842), Plug 1.21.0
  (EEF-CVE-2026-130409, EEF-CVE-2026-135639, EEF-CVE-2026-155471), and Postgrex
  0.23.1 (EEF-CVE-2026-139965). The Phoenix requirement for the controller example
  moves to 1.8.18 (EEF-CVE-2026-121807). Plug 1.21 lowers the default JSON body
  limit from 8,000,000 to 1,000,000 bytes; set the parser's `:length` to at least
  `RequestSeal.Plug.Capture`'s `max_body_bytes` to accept larger bodies.

- Support ash_hooks 4.x alongside 3.x for webhook signing and verification.

- Organize the guides by reader task, ship usage rules, and generate an ExDoc Markdown index.

- Let callers verify RFC 9421, Web Bot Auth, and quorum signatures before
  atomically spending the derived replay claim with `RequestSeal.Replay.spend/1`.
- Report a lost durable replay claim result as `{:error, :indeterminate}` from
  the store and `:store_indeterminate` from RequestSeal. `:unavailable` now
  means the call stored nothing. An indeterminate claim may have spent the nonce,
  so the sender must sign a new request to try again.
- Record whether verification checked a time bound and report `:unbounded`
  in Ash scope when a freshness policy accepted a signature without timestamps.
- Require HTTP error statuses (400–599) when Plug verification, scope binding,
  or response signing sends a failure response.
- Require repeated Plug verification to match the configured policy source,
  label, and name before reusing an earlier result.
- Derive Web Bot Auth replay commitments for key- and principal-scoped nonce
  and operation claims, and enforce the configured retention bound.
- Check the digest of bytes delivered by Plug body replay against the captured
  body, including when the replay buffer is restored before verification.
- Qualify the TypeScript SDK in this repository and use a package selector for
  Hex and npm publication. The npm package keeps its name, @request-seal/core.

- Accept the expanded custody context in replay stores and combine purpose-bound
  resolver results with credential or principal replay scopes.
- Read built-in custody references once for signing and ordinary verification,
  checking the retained assignment in the same operation that uses the key.

- Require `binding/2` to return a public key for screened verification and
  record capture on assignment-aware custody handles.

- Enforce monotonic sweep cutoffs across replay adapters. Initialize existing
  Postgrex tables with `RequestSeal.Replay.Postgres.cutoff_ddl/2` using a trusted
  upper bound on prior sweeps.
- Adopt AshOnetime 2.x for durable replay. The store requires a host-owned install
  and uses AshOnetime's native nonce cleanup bound. Transfer a legacy cutoff with
  `RequestSeal.Replay.AshOnetime.cleanup_handover_ddl/2`. Replay claims and verification
  preserve specific nonretryable nonce-window, install, and maintenance refusals.
- Use `RequestSeal.AshOnetime.Custody` for AshOnetime token signing and verification
  with RequestSeal key handles.
- Require durable replay adapters to own their commit and preserve the
  claims of a running ETS owner when installing its trusted sweep cutoff.
- Reject late replay claims at the local store's sweep cutoff and account for
  principals, roles, and selectors when checking quorum policy feasibility.
- Bound idempotency clock callbacks, exclude exchange-specific HTTP
  authentication fields from response recovery, and reject partial journal
  snapshots before signing.
- Evaluate quorum freshness at one trusted instant, reject policies whose
  mandatory verification exceeds the pair budget, and validate deadline
  intervals before starting workers.
- Validate quorum tag selectors as Structured Fields Strings.
- Preserve journal and idempotency stores on misrouted calls and reserve
  signed field capacity when admitting unsigned journal entries.
- Require known key identities and shared structured operation schemas for
  quorum decisions, bound verifier callbacks, and reuse equivalent digest
  checks. Frame operation identifiers and values independently.
- Check idempotency admission and completion against the store clock, normalize
  adapter returns, and validate journal reconstruction before recording.

- Verify configurable signature quorums and atomically claim one replay key
  derived independently of labels, signatures, and optional-signer selection.

- Add library-built nonce and operation replay commitments, verified idempotency
  with stored responses, and a request journal for freshly signed retries.

- Recheck cached directory proof signers at each lookup, using the same
  interval selector as the key lookup.
- Keep CIMD refresh unconditional across the document and nested JWKS.
  Respect quoted Cache-Control arguments and bound clock callbacks by the
  operation deadline.
- Validate covered request facts and field representations together, enforce
  aggregate occurrence limits, and check dictionary member source overhead.
  Preserve the negotiation error for inapplicable `@status;req`.
- Use the same interval-aware key selection for directory proofs, body lookup,
  and snapshots. Scope cached ETags to their response URI and skip unusable tags.
- Check canonical combined and structured field values in retained signature
  bases, including leading whitespace and empty final occurrences.
- Support framed MAC-only custody for signing-permitted HS256 JWK imports.
- Retain directory key validity windows across uncertain fetches. Reject
  directory IDs with overlapping eligible keys and use the original fetch
  time when a legacy resolution has no known start.
- Merge matching 304 freshness fields with the stored response, preserving
  absolute expiration. Refetch without a validator when a 304 omits its ETag.
  Start negative freshness at the lower end of the failure interval.
- Apply source revocations to retained directory proof signers. Resolve,
  screen, and verify handle-bound public keys inside custody before capture.
- Require canonical byte-sequence framing for `;bs` fields in signature
  bases and retained verification records.
- Reject struct-valued deny-set containers at HTTP, Web Bot Auth, JWS, and custody admission.
- Keep discovery cache deadlines conservative across clock intervals and 304
  revalidation. Evaluate retained key starts at each lookup and use the
  original fetch time for legacy entries that lack a start.
- Invalidate dependent directory keys when a proof signer is removed from
  the cache. Apply the Web Bot Auth test-key policy to directory proofs.
- Reject explicit directory provenance on Web Bot Auth held-key records.
- `RequestSeal.SignatureBase.build/3` and `components/3` return `:limit` for a
  nonce over 1,024 bytes. Low-level `RequestSeal.sign/4` with `signature_input:`
  returns `:signature_base_failed` with detail `:limit` before signing that input.
- Reject impossible derived component values and overlong nonces in retained
  signature bases and stop scanning at the component ceiling.
- Preserve custody verification when screening or capturing public keys, validate
  deny-set entries, and screen imported seeds before the possession probe.
- Preserve established directory provenance and restricted PSS keys in records.
  Accept HTTP verification policy structs created before deny sets were added.
- Check directory keys and proof lifetimes over the full trusted clock interval
  and apply the Web Bot Auth deny set to every directory proof signer.
- Support opt-in capture and offline checking of canonical public-key HTTP signature records.
- Add framed SHA-256 and a dedicated framed HMAC-SHA256 custody operation with independent corpus vectors.
- Screen public signatures against caller-owned deny sets and check expected public thumbprints on custody import.
- Check HTTP signature freshness across caller-supplied trusted clock intervals.
- Validate parsed signature-base identifiers like live signature inputs and preserve internal field tabs.

- Require matching purpose and operation family for assigned signing keys.
  HTTP and JWS propagate that requirement into custody. Assigned operations
  require a retained assignment from the custodian. Custodians reporting an
  assignment do so even for operations that omit a purpose. HTTP verification
  checks the assignment and family for handles and public-key resolver entries.
  Assigned and gated keys require protocol input validation. Local HTTP signing
  can require single-use admission for a valid typed base. Assignment-aware
  public verification uses one custody read. Signing admission follows the key
  creator's lifetime. Validate derived HTTP values before assigned key use or
  admission and pin commitment bytes in the corpus. Apply the builder's
  component applicability and canonical field rules in `SignatureBase.parse/1`,
  which admission and assigned key use call. Preserve ordinary interior tabs
  and validate Byte Sequence wrapping.
  Prefer a custodian's atomic binding when available and restrict legacy
  behavior to unassigned operations on custodians without assignment callbacks.
  Accept-Signature and Web Bot Auth accept a trusted caller-side purpose.

- Keep SSH socket operations within custody. SSH handles expire on creator
  exit or release, including handles transferred to another process. Recreate
  key handles and holders during upgrade. Previous HTTP policy structs continue
  to select unassigned keys.

- Bind Plug tenant context to a verified path and pass it through to Ash scope
  mapping. Reject conflicting captured or current headers and indeterminate
  nested request parameters. Check every captured query name for selectors
  that the merged query map can discard. Inspect raw JSON and form selectors
  before merging and refuse other nonempty body formats. Carry live requests
  over the previous Plug state shape during upgrade.

- Add paired replay stores for migrations that require both stores to admit
  each claim. Direct claims and sweeps validate the context and bound both
  adapters and telemetry by the shared deadline. A store-backed signing
  admission also cancels the claim worker when the signing caller exits.
  ETS checks local lifetime owners before inserting queued claims.
  The corpus covers both stores' state after fresh and duplicate claims.

- Document RequestSeal's steward, license, and name policy, and require matching
  Developer Certificate of Origin sign-offs in qualification.

- Check that qualification and the covering command use the same ordered
  edit checks, and declare the setup steps specific to hosted CI.
  Require each qualification matrix to use the declared runtime pins.

- Refuse a PostgreSQL image pin that differs from the public platform engine
  digest before pulling the integration fixture.

- Gate publication on near-cap JWE teardown and hosted paired JWE page and
  single-open measurements against RequestSeal 1.0.0.

- Align documented dependency requirements with the package declarations and reject drift in installation examples.

- Require Finch `>= 0.25.0 and < 0.26.0`. Classify its HTTP/1 transport
  failures with `phase: :connect` as `:refused`, proving no request byte was
  sent; Req 0.7.x drops that phase and retains conservative socket-error
  classification. Keep HTTP/2 partial-upload reruns `:unknown`, and exercise
  delivery classification in the fresh dependency-floor consumer.

- Lock `db_connection` to `2.10.3` (EEF-CVE-2026-133555).

- Qualify PostgreSQL replay stores against the public PostgreSQL 18 platform
  engine. Check its registry digest anonymously before pulling the pinned
  reference, use password-authenticated disposable loopback containers, and
  always remove their scratch after testing.

- Add executable guides for custody generation and committed derivation, strict
  authenticated JSON object content, and migration from every changed 1.x key
  operation and JOSE policy. Include them in ExDoc and the package inventory.
- Use generated custody handles throughout key-use guides, recipes, and
  notebooks. Preserve explicit imports for provisioned keys and published
  vectors; cover P-256, P-384, and X25519 in the ECDH notebook. Update the README
  and references for protected maps, decrypt budgets, indexed unwrap results,
  handle-only key operations, object content, and matching version/corpus pins.

- Remove key closures from signing, verification resolver results, negotiation,
  and JOSE wrapping. Every private-key operation takes an algorithm-bound
  custody handle; public-key resolvers remain callbacks. Accept-Signature
  selects from distinct-algorithm handles and refuses unavailable choices with
  `:negotiation_unfulfillable`. Remove the `signer` and `verify_fun` types.
- Add `RequestSeal.JOSE.decode_object/2` with an explicit byte budget and the
  same strict duplicate, depth, width, string and integer rules as protected
  headers and authenticated `content: :object` payloads. Decode failures return
  only a bounded error and expose no plaintext.

- Generate RSA, ECDSA, Ed25519, HMAC, AES-KW, and ECDH keys inside sensitive
  custody holders with `RequestSeal.Custody.Local.generate/2`. Add HKDF-SHA256
  parent handles and domain-separated derivation for seven families, with
  RFC 9180 DHKEM for P-256, P-384, and X25519. No raw generated or derived key
  export is provided.
- Add the custody `derive/3` and `commit/3` callback pair. A derive-capable
  custodian must also implement confirmed, idempotent `release/2`. Children
  remain unusable before atomic commitment and expire or end on owner death.
  `Custody.derive/4` uses one deadline and attempts one fresh 1,000 ms release
  after a lost commit result. Unconfirmed destruction returns
  `{:cleanup_required, cleanup, error}`; callers retry `Custody.cleanup/2` until
  `:ok`. Add the nonretryable custody `:unavailable` reason for uncommitted or
  refused commit state. Add independent derivation corpus surfaces and pins.
- Add an executable ECDH-ES notebook covering P-256 and X25519, all three
  agreement modes, a published public-key check, and rejection cases.
- Add an executable JWE batch notebook covering ordered results, outer limits,
  handle grouping, resolver expiry, caller cancellation, and key release.
- Pin every documented public module, function, macro, type and callback in an
  exact inventory, checked with all optional integrations on the latest runtime.
- Check all eleven emitted error vocabularies against their closed reason types
  and the error guide, including documented variable-reason boundaries.
- Add `RequestSeal.Req.classify/1` and `RequestSeal.Finch.classify/2` to distinguish
  answered, refused and unknown delivery outcomes. Gateway 502/504 responses
  remain unknown; automatic retries require evidence that processing was refused.
- Classify delivery across every attempt of a Req call. A signing refusal on
  attempt two or later is unknown because an earlier attempt may have sent the
  operation. Req's final error step now returns later transport failures as
  `RequestSeal.Adapter.Error` with reason `:transport_failed`, stage `:transport`,
  the final attempt number and `source: nil`, discarding the framework exception
  after Req's retry handling. Other first-attempt transport errors keep Req's shape;
  removing or moving the final error step rejects signing before transport.
- Require the exact sent `Finch.Request` in `RequestSeal.Finch.classify/2`.
  HTTP/2 stream and pool refusals are refused only with a nil request body;
  any non-nil body, including `""`, leaves earlier delivery unknown because
  Finch can discard and rerun a partially sent upload. Req records the sent
  Finch body distinction and reports these refusals as `:transport_failed` on
  any signing attempt, including attempt one. Raw DNS and ALPN failures keep
  their pre-send classification; HTTP/2 background connection failures surface
  as pool errors subject to the body rule.
- Add canonical signature-base inspection with `RequestSeal.SignatureBase.parse/1`
  and `components/3`, sharing build derivation and resource limits. Include
  published RFC bases and canonical-form rejections in the conformance corpus.
- Exercise finalized Finch uploads over Bandit, comparing returned and received
  bytes, rejecting mutations, and proving post-send timeout/drop and pre-send
  refusal classifications with reversing mutations in qualification.
- Add a runnable decision-hook recipe with signed requests, request-bound signed
  allow/deny responses, and rejection of changed, transplanted or unsigned replies.
- Add a runnable credential-proxy recipe using caller-owned generated custody and the
  existing Req and Finch adapters, including refusal when custody is unavailable.

- Qualify each candidate in one hosted run, with every runtime lane, mutation sweep
  and performance harness self-check feeding the exact final verdict. Pull
  requests execute no project code. Enforce installed runtime identity, measured
  timeouts, locked tooling and both dependency advisory feeds. Add development-only
  mix_audit and isolate fresh packed-archive consumers from committed locks.
  Restore dependency and build caches by toolchain lane, Mix environment,
  runner OS and architecture, and lockfile, plus the latest lane's Dialyzer PLT.
  The default-branch warmer alone saves
  caches. Declare npm for the locked peer tool and disable automatic
  package-manager caching in qualification.
- Build and attest the exact Hex package, HTML docs, corpus and SBOM in
  qualification. Publish those archives from an approved default-branch dispatch
  for the qualified commit. Read-back compares both served archives byte for
  byte and verifies the release evidence. The original qualification supports
  approval retries. New GitHub releases use `baselabs_request_seal-v<version>`
  tags and notes from the packaged changelog. Tag pushes start no workflow.

- Compact settled JWE coordinator positions, batch at most four authenticated
  failure controls, and skip terminal cleanup passes. Filter joined resolver
  rows in bounded guard sweep pages. Preserve absolute teardown bounds, fallback
  authentication, deadlines, ordered caller results, and caller-owned custody.
  Record worker heap/reduction snapshots outside the measured teardown interval,
  with explicitly scoped GC deltas.
- Release decoded JWE headers after resolver requests and release handles and
  key-management inputs after worker contributions. Reconstruct successful
  result headers from the original authenticated protected bytes; retain real
  fallback AEAD for every undelivered position.
- Keep JWE custody placement handshakes out of the caller's mailbox. Stamp every
  monitored end in a dedicated high-priority receiver, retaining receiver backlog,
  observer lag, complete role counts and cancellation phase diagnostics. Keep
  reduction-statistics setup outside the caller-death timing interval.
- Skip custody-group scans after normal range completion, release revoked worker
  state before fallback authentication, and read fixed reply fields once per pass.

- End JWE range workers as soon as their final position settles, independently
  of coordinator reply and exit cleanup. Skip resolver kills and contributor
  notices for already settled work. Record closed exit reasons, role end ranges
  and coordinator phase stamps in teardown diagnostics.
- Skip repeated validated whitespace words with a native common-prefix search.
  Load the byte-unit modules before the unit checkpoint, as production does,
  and report that setup separately without executing or discarding a sample.

- Classify JWE whitespace eight bytes per step without compiling a large binary
  pattern set. Preserve compact token slices and JSON refusal precedence.
  Register sensitive signing runners through their live custody handshake in
  socket teardown tests. At U, notify each range once and settle terminal results
  without rebuilding unchanged admission and resolution counters.
- Reserve 10 ms inside the unchanged JWE caller wait bound for upward timer
  rounding and scheduling in every wait phase. Report incomplete guard and
  coordinator work at collection caps as linear-teardown failures. Isolate
  whole-VM custody counts and join test publishers, handlers and tracers at
  teardown, including failed runtime placements.
- Measure JWE teardown using VM exit timestamps and conservative dedicated monitor-receipt
  timestamps for sensitive children. Separate the collection hang cap from the
  unchanged runtime bounds, retain every timed sample with placement and lifecycle
  diagnostics, and check caller-stamped return and wait-end times. Limit timed
  message tracing while retaining the full untimed message oracles.
- Find compact separators with bounded native binary searches, without per-token
  regular-expression compilation or rescanning classified leading whitespace.
  Retarget the second-trigger mutation to the reached post-sweep join loop.

- Join JWE child notices with scalar counters after the registry sweep. At U,
  cancel all unfinished custody groups before sending summaries, revoke worker
  routes first, and rebuild remaining positions once after authentication.
  Share the blocked-resolver placement between verify and the teardown gate;
  preserve the due wake that debug suspension pauses on OTP 29.
  Select reversing mutations by test name so moving test lines cannot retarget
  them, and check a forbidden past-F notice transfer before its racing exit reason.

- Rebuild JWE expiry state once per phase and preserve the original unwrap clock
  across R. Join custody teardown without repeated resolver lookups or growing
  the ended set after its sweep. Preserve compact parts and leading JSON
  whitespace with bounded searches and shared token bytes.

- Verify JWE byte placements on suspended Codec stacks and drain earlier traces
  before sweep placement. Preserve the caller-bound mutation's claimed assertion.
- Arm absolute JWE phase, guard and caller wakeups across descheduling. Reduce
  per-notice guard work with empty ordered-set notices and retain Codec
  continuations across token scans, including mixed JSON whitespace. Keep
  routed custody sinks opaque through their typed constructor.
- Keep the JWE library process tree on native map operations and preserve
  algorithm-mismatch and malformed-capability refusals at resolver ingress.
  Count every shared-list occurrence against the traversal budget and build
  bounded tuple work lists and batch policy keys without append operations.
- Synchronize JWE deadline and cancellation checks with real process end and
  registry ownership markers. Observe placement events once and isolate
  reduction measurements from topology setup and the later registry sweep.
- Recheck JWE completion after deadline transitions, preserve an early unwrap
  deadline when resolver notices arrive late, and keep worker group intake and
  route revocation linear. Reserve receive-timeout rounding within the existing
  caller wait bound and scan leading serialization whitespace within the token byte cap.
- Report broken JWE library lifecycles as `:internal_failure`, retain caller
  notices through exception cleanup, and join registered children before return.
  Preflight cannot send a validation verdict after successful admission; final
  intake retries early timeouts, and guards refuse caller-notice handoff past F.
- Close unexpected preflight and resolver exits without logging exception terms;
  reject malformed resolver handles promptly and preserve worker internal failures.
  Join a guard before draining a caller-notice handoff that raced its timeout.
  Prepare all JWE telemetry measurements before publishing outcome events;
  raising handlers retain telemetry's normal isolation and the caller's result.
- Verify 72 distinct JWE reversing mutations with a passing clean baseline per
  selected test and commit, then the named rejection and a clean reversal.
  The teardown and release gates account for tick resolution in CPU admission.
  Release admission spans both workloads and their warmups in each sample set.
  The teardown gate measures absolute Bounds limits with host identity, retry
  evidence, and an off-heap final-report observer. The Python runner brackets
  retained per-attempt counters with its own Linux readings and independently
  checks the derivation.
- Regenerate native JOSE inventories and disclosure allowlists after removing
  obsolete native case files from every generated surface, without leaving Python
  bytecode caches. Malformed native allowlist blocks have a named error.
- Isolate JWE cancellation in a guard with an inherited registry and private
  child end notices. Teardown uses B(n) = 20 ms + 15 microseconds per item;
  caller wait-end is bounded by D + 100 ms + B(n), before caller handlers.
- Bound each JWE expectation and the policy excluding that expectation to
  4,096 words, including closure environments. Expectations carry at most
  16,384 binary bytes; permitted names carry at most 16,384 UTF-8 bytes each.
  Violations return `:invalid_policy`. Resolvers can reference large keyrings.
- Bound returned JWE handles to 4,096 words and 16,384 binary bytes at the
  producer, and normalize sink deliveries before sending. Oversized resolver
  answers return positional `:key_resolver_failed`.

- Documentation between releases links to `main`; development versions refuse
  to publish to Hex. Release source links and install requirements follow the version.
- Each GitHub release carries the verified Hex tarball, corpus archive and checksum,
  and a CycloneDX 1.6 SBOM, with build provenance and an SBOM attestation.
  Optional integrations and their dependencies carry scope `optional`; required
  dependency paths carry scope `required`.
  Verify them using the commands in the [release verification guide](https://github.com/baselabs/request_seal/blob/main/documentation/how-to/verifying-releases.md).
- Pre-release tags create GitHub pre-releases. Release documentation links are versioned.
- SBOM generation verifies upstream binaries on Linux and macOS, on x86-64 and ARM64.
- The check and SBOM scripts bound each command's run time and remove their child
  processes and scratch files on termination.
- Hex publishing and the release gate require a dated, nonempty CHANGELOG section.
- Security fixes cover the latest minor of the latest stable major and, for
  6 months after its first stable release, the latest minor of the previous major.

- Pipeline bounded sensitive JWE admission ranges into deadline-checked resolvers,
  reuse bounded content-authentication workers, and await child end notices during
  finalization. Preserve one unwrap call per handle at the batch-wide barrier.
- Stop Local unwrap ranges between items when the operation owner dies, with
  the documented cancellation limit for an already-running native item.
- Add native protected-policy, batch-isolation and embedded-signature-key corpus
  cases and the versioned protected and batch-decryption adapter surfaces.

- Require explicit protected-member policies for JWS verification and JWE
  decryption; add `:unexpected_member` and `:protected_mismatch` input reasons.
  JOSE verification resolves public keys, verification handles, or explicitly
  required embedded signature keys; decryption resolves unwrap handles only.
- Split JWE admission/resolution, unwrap, and content-authentication budgets.
  Width-failed tokens bypass resolution and unwrap, then authenticate under the
  unconditionally prepared fallback CEK. GCMKW parameter errors precede width
  failures. Holder timeout and all other unwrap failures share the authenticated
  `:decryption_failed` path.
- Add positional `JWE.decrypt_many/2` with aggregate bounds, one custody call per
  handle, prefix-preserving sinks, bounded sensitive AEAD workers, and cancellation.
  Add content-authentication and batch telemetry; unwrap measurements now include
  `:items` beside `:duration`, without per-item outcomes.

- Add ECDH-ES, ECDH-ES+A128KW, and ECDH-ES+A256KW with P-256, P-384,
  and X25519 recipients. `KeyManagement.agree/4` generates ephemeral keys and
  CEKs inside a sensitive worker; Concat KDF uses the complete RFC 7518 encoding,
  and the wrapping stage shares the existing RFC 3394 implementation.
- Add X25519 public JWK/raw import and export, and unwrap-only local ECDH
  handles with private EC/X25519 JWK import and real construction round trips.
  X25519 signature use rejects as `:algorithm_mismatch`.
- Validate exact public `epk` members, curve points, and bounded distinct decoded
  parties before resolution. Held-key mismatch and zero X25519 agreement use
  JWE's existing fallback CEK path. Direct ECDH requires an empty encrypted key.
  ECDH encryption requires public recipients; callbacks never receive a CEK.
- Add deterministic KDF/agreement corpus surfaces, published RFC 7518/7520/7748/
  8037 vectors, complete Wycheproof AES-KW/ECDH/X25519 item ledgers, and reciprocal
  checks with npm jose 6.2.17 and Erlang jose 1.11.13. Tools are isolated from
  runtime dependencies and removed after each check.

- Replace single-key custody unwrap with indexed lists and an owner-owned,
  revocable sink. Accepted positions survive a later stall or callback failure;
  expiry revokes delivery and settles only unfinished positions. CEKs travel
  directly from sensitive holders to their owner, bypassing custody runners.
- Add RFC 3394 A128KW/A256KW primitives and local wrap/unwrap handles. AES uses
  OTP ECB, all unwrap rounds run before the complete default ICV check, and
  KEKs have exact 16/32-byte widths. Add published RFC 3394 corpus cases and a
  complete upstream-item ledger.
- Add `Custody.wrap/3` and idempotent `Custody.release/1`, whose success confirms
  destruction. Wrap telemetry contains only an outcome; unwrap telemetry has no
  per-item outcome or key identity.
- Refuse GCMKW and `dir` encryption and primitive wrap as
  `:algorithm_not_permitted`, layer `:input`, before recipient or key work.
  Their local handles grant unwrap only and now work as JWE `key:` entries.
- Change `KeyManagement.unwrap/4` to closed decoded params instead of headers.
  Parameter shapes and operation allowlists are checked before key operations.
- Set stable dependency ranges from each locked version through the next major,
  retaining the existing ash_onetime requirement.
- Require Finch 0.24.0 or later. Finch 0.23 HTTP/2 pools return
  `:pool_not_available` before their connection is ready, directly and through
  Req. CI now compiles and tests a fresh consumer at every published
  dependency floor.
- Document Bandit 1.15.0 or later for the example receiver; it fixes
  GHSA-j9wq-h5xx-5qx5. Bandit 1.15 skips compressing bodies under 300 bytes, so
  an enabled compressor breaks covered bytes only for larger responses; keep
  `compress: false` on signed responses.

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
- Documentation describes current behavior only, with complete public specs, and the guides and Livebooks were brought up to date with this release.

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
- The optional Ash integration requires `ash >= 3.37.2` (EEF-CVE-2026-96581, EEF-CVE-2026-114214). Advisories in test and development tooling (Bandit, phoenix_html, jose, AshPostgres) are resolved in the repository's locks; none of them is a runtime dependency of the package.

## 0.5.2 - 2026-10-16

### Changed

- Architectural decision records moved out of the public repository and package into the maintainer's private records; the published documentation no longer references them. The architecture and threat model describe the accepted decisions in place (source-bound profiles, the extension surface, the atomic replay envelope), and the public document list shrank accordingly. No library behavior changed.
- `RequestSeal.Plug.Verify`'s `{:halt, status}` rejection now sets the halted flag before sending the response instead of after. The wire behavior is identical (Plug reads the flag only after the pipeline returns); `register_before_send` callbacks now observe the final halted state. The Plug transport test harness reports its observed connection from a `before_send` hook, so the report strictly precedes the response bytes and can no longer be lost when a client closes the connection immediately after receiving a rejection.

## 0.5.1 - 2026-10-16

### Fixed

- A JWKS key whose `alg` names an algorithm RequestSeal does not verify with — an encryption key (`"RSA-OAEP"`, `"A128GCM"`), or a signing name outside both the HTTP and JOSE registries (`"ES512"`) — is now skipped, and the rest of the key set still fetches and resolves. Previously any out-of-registry `alg` rejected the whole set with `:invalid_key_set`, so a publisher's JWKS that mixed signing keys with an encryption key was unusable. A malformed non-string `alg` still rejects the whole set. The `:max_keys` bound still counts every listed key.
- The Plug target-fidelity test suite no longer flakes on saturated CI runners: each real-Bandit-transport assertion drains the helper's per-request reports so the mailbox never backs up between iterations, and the observed-result window is 15 seconds (a starved handler process can trail the client's received response by more than the previous 5-second window; the identical 0.5.0 tree passed one lane and failed a cold-cache rerun of another purely on this timing). No library code changed.

## 0.5.0 - 2026-10-16

### Breaking changes

- `RequestSeal.AshHooks.Http.request/5` now requires a nonce on every signed attempt: a signing spec with `nonce: nil` returns `{:error, {:terminal, :request_seal_signing_failed}}` before any request is sent. It previously signed such attempts without a nonce. Remove `nonce: nil` from ash_hooks signing specs.
- `RequestSeal.Plug.Verify` on an already verified connection: a repeat with the same `:policy` and `:label` now reuses the first result; a repeat with any other policy or label fails closed. `RequestSeal.Plug.verification/1` then returns `:error`, private state holds `{:error, %RequestSeal.Adapter.Error{reason: :already_verified}}`, every Verify assign is removed, and `on_reject` applies. Previously any repeat replaced the result with that error. Migration: install Verify once per pipeline; if a route needs stricter checks, verify once with the stricter policy instead of stacking a second Verify.

### Added

- `RequestSeal.Replay.Postgres.ddl_index/1` returns a `CREATE INDEX` statement on `retain_until` for the replay table, so caller-scheduled sweeps delete through an index instead of a scan that grows with the table. Execute it once beside `ddl/1`; it accepts table names of at most 46 bytes so the derived index identifier (17 more bytes) fits PostgreSQL's 63-byte name limit.
- `RequestSeal.verify_quorum/3` accepts an absolute monotonic `:deadline` option and reports expiry with the retryable `:deadline` reason at `:quorum`.
- A versioned telemetry contract (ADR 0006): `RequestSeal.Telemetry` documents the v1 events — `[:request_seal, :verify, :stop]`, `[:request_seal, :verify_quorum, :stop]`, `[:request_seal, :web_bot_auth, :verify, :stop]`, `[:request_seal, :replay, :claim]`, and `[:request_seal, :custody, :sign, :stop]` — each with a native-unit `:duration` measurement and low-cardinality `outcome`/`reason`/`layer`/`detail` metadata only; no label, key ID, URL, byte, or exception text ever appears. The `:telemetry` package (`~> 1.0`, no transitive dependencies) becomes the library's single required dependency. Both signing forms emit the custody event: generated-spec function signers now run through the shared custody signing path, which also applies its documented 1–1,024-byte signature bound to them (previously only the explicit form enforced it for function signers).
- `RequestSeal.Plug.Verify` accepts a `:name` option (atom, or 1..256-byte binary): a later Verify on the same connection reuses the first result when its `:name` and `:label` are equal, even when the `:policy` value is a rebuilt-equivalent policy whose function fields make `==` fail — the name is the caller's explicit assertion that the policy is the same. A repeat with a different name, no name, or a different label still fails closed `:already_verified`.
- Discovery caches revalidate conditionally: when a `:jwks_uri` or `:directory` source serves an `ETag`, refetches send `If-None-Match` (RFC 9111) and an unchanged source's 304 keeps the stored key set while extending freshness under the 304's own cache directives (the stored representation's lifetime persists when the 304 omits them, per RFC 9111 Section 3.2; a 304 naming a different validator rejects `:invalid_response`, per Section 4.3.4; a kept key still expires at its own `exp` or the directory proof's bound, whichever it reached first). The stored validator is visible as `RequestSeal.Discovery.KeySet`'s new `etag` field. Validators never cross a redirect (they identify their own request target) and CIMD sources always revalidate unconditionally — a CIMD document's 304 says nothing about the nested JWKS it names. An unsolicited 304 (no conditional was sent) rejects `:unexpected_status` as before.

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
- DNS resolution failures split: an authoritative NXDOMAIN on every queried family returns the new nonretryable `:domain_not_found` (a configuration error — the configured host does not exist), while every other `:resolution_failed` becomes retryable (possibly-transient resolver trouble). `RequestSeal.Discovery.Error`'s retryable set gains `:resolution_failed`.
- JWKS keys may assert `alg` with standard RFC 7517 JOSE names (`"EdDSA"`, `"RS256"`, ...) as well as HTTP registry identifiers; either spelling normalizes once at import to its standard JOSE name, and `{:jws, name}` tuples in algorithm allowlists match either asserted spelling in `RequestSeal.Discovery.KeySet.lookup/3` and directory signature verification — including `PS256` and `PS384`, which exist only as JOSE names. An `alg` outside both registries still rejects the whole set `:invalid_key_set`.
- `RequestSeal.JOSE.Nested.verify/4` accepts an inner JWS carrying a non-JOSE `cty` (for example `application/json`); only values naming another JOSE envelope reject `:nesting_depth` — `application/jose`, `application/jose+json`, the per-structure `application/jws` and `application/jwe`, and RFC 7519's `application/jwt` (abbreviated `JWT`), case-insensitively, with RFC 7515 Section 4.1.10's abbreviation rule and media-type parameters ignored for the classification. Previously any inner `cty` rejected.
- Signature-base hot path: field-value OWS trimming uses binary parts instead of integer-list round-trips (the 1 MiB / 256-component base measures ~2.5× faster at p50, ~5× at p99), message builder counting is single-pass, and a verification validates the message once instead of ~5× (the parse/build/check internals gained validated fast paths used by the verification pipeline; the public entry points validate exactly as before).
- Development and test dependency refresh within pins: ash 3.34.6 → 3.36.1, ash_hooks 2.0.3 → 2.0.4, ash_onetime 1.5.0 → 1.6.0 (lockfile only; no package requirement changed). Development-only additions: dialyxir in the declared gate (static analysis with an exact-entry `.dialyzer_ignore.exs`; the CI latest lane caches the PLT) and a grouped Dependabot configuration for the two Mix environments and GitHub Actions.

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
- `corpus/index.json`'s `elixir_release` now follows the package version, and the declared gate fails whenever it differs from `v` plus the `mix.exs` version. At the v0.4.1 tag the corpus was identical to v0.4.0's, `elixir_release: "v0.4.0"` included, so the corpus release workflow refused the tag and v0.4.1 has no corpus release. The field follows the package version from this change on; this release publishes its corpus once the gate passes.
- Development and test dependency Bandit moved to `~> 1.13.1`, pulling thousand_island to 1.6.0, clearing `mix hex.audit` advisories EEF-CVE-2026-105659 (HIGH) and EEF-CVE-2026-105660 (MEDIUM) against Bandit 1.12.5. Bandit is a test-only dependency and ships in no published package; no package requirement changed. The notebook toolchain's Bandit override moved with it.
- The internal signature-fields component parser's `inner/1` (used by policies, adapters, and Web Bot Auth) returns one error shape — `{:error, %RequestSeal.StructuredFields.Error{}}` — instead of also returning a bare `:error`; every in-tree caller is updated in the same pass and the Plug target check no longer relies on an internal match that could raise.
- `RequestSeal.Digest.check_stream/3` rejects an invalid message with `{:error, %RequestSeal.Digest.Error{reason: :invalid_message}}`; it previously surfaced the same reason as a `RequestSeal.StructuredFields.Error` through the field parser. `check/3` is unchanged.
- `RequestSeal.Custody`'s `identity/1` callback specification admits the documented `{:error, reason}` return that function-signer and JOSE custodian bridges produce (a callback_type_mismatch found by the new static analysis).

### Documentation

- `RequestSeal.sign/4` now states that its explicit form preserves caller metadata beyond what `verify/3` accepts — a `nonce` above verification's 1,024-byte bound still signs and is rejected by the verifier with `:limit` — and that callers signing for RequestSeal verifiers should keep nonces within that bound. The Req adapter documents that cross-origin credential stripping is monotonic across the redirect chain. `Message.request/5` documents that a generated `content-digest` occurrence counts toward the combined 1,024 field bound. The key-custody guide states that CEKs cannot be zeroized on the BEAM and names the process-level mitigation; the key-discovery guide covers qualified `no-cache` spellings and interim 1xx responses.

- Every public function now documents its parameters, options with defaults and bounds, return shape, the error reasons it can return, and executed doctest examples. `RequestSeal.Req.attach/2`, `RequestSeal.Req.verification/1`, the `RequestSeal.Finch` functions, `RequestSeal.JOSE.JWS.sign/4`, `RequestSeal.JOSE.KeyManagement.wrap/4` and `unwrap/4`, and `RequestSeal.JOSE.Nested.verify/4` had no documentation before. Replay store callbacks are documented on each adapter.
- `RequestSeal.Ash.Scope`'s type now admits `replay: :claimed`, which `RequestSeal.Ash.scope/2` already produced.
- New guides: diagnose and handle errors, rotate signing keys, and test your integration. New Livebooks: core signing and verification, a Plug webhook receiver, Web Bot Auth, and JOSE; the RFC 9421 notebook now verifies the published vector through RequestSeal.
- Corrected documentation: size limits of `Body` and Plug capture, the spec-form nonce option, Web Bot Auth `max_lifetime`, the Req redirect default, the TypeScript package name (`@request-seal/core`), SECURITY.md's description of the library and its private vulnerability reporting route (GitHub's "Report a vulnerability"), and the release runbook.

## 0.4.1 - 2026-10-10

- `RequestSeal.Custody.sign/3`, `verify/4`, `RequestSeal.Crypto.sign/4` and `verify/5` accept `max_bytes:` (1–16,777,216, default 1,048,576). The default and the existing `:invalid_data` rejection are unchanged. Out-of-range or non-integer values reject with `:invalid_options` before handle, capability, or algorithm validation. `unwrap/3` does not accept it. `Crypto.max_bytes_ceiling/0` exposes the shared ceiling.
- Direct `Custody.Local.sign/4`, `Local.verify/5`, `Custody.SSHAgent.sign/4`, and `SSHAgent.verify/5` callback calls (outside `RequestSeal.Custody`) accept up to the 16,777,216-byte ceiling; `Local` previously stopped at 1 MiB. They reject larger or nonbinary inputs with the bare reason `{:error, :invalid_data}` before reading the key reference, so such inputs no longer report `:key_mismatch` or a `RequestSeal.Crypto.Error` struct first. The public `RequestSeal.Custody` and `RequestSeal.Crypto` functions are unchanged for callers that pass no `max_bytes:`.
- Third-party custodians that sign with `Crypto.sign/4` or verify with `Crypto.verify/5` must pass `max_bytes: RequestSeal.Crypto.max_bytes_ceiling()`; custody has already enforced the caller's bound.
- The SSH-agent custodian forwards larger requests unchanged. [OpenSSH caps the whole agent message at 256 KiB](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/ssh-agent.c), including protocol overhead, so the practical payload limit is slightly under 262,144 bytes. Observed with OpenSSH 9.9 and Ed25519: 262,000 bytes signed successfully; 262,200 returned `:custodian_protocol`.
- `Message.request/5` and `Message.response/4` (1 MiB body default), message field totals, and compact JWS keep their 1 MiB limits; `Body.new/1` and `RequestSeal.Plug.Capture` keep their caller-selected bounds. This release does not propagate the new custody/crypto opt-in to those APIs. `RequestSeal.SignatureBase` retains its separate 1 MiB ceiling.

## 0.4.0 - 2026-10-10

- Accept an algorithm-bound `RequestSeal.KeyHandle` in the explicit
  `RequestSeal.sign/4` form. `signing_timeout` accepts 1–300,000 ms, default 5,000.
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

- Tighten corpus validators to skip `.DS_Store` only for empty regular files or
  files starting with Finder metadata magic; reject other contents and directories.
  Refuse release packaging if any `.DS_Store` exists and exclude the name from tar
  as a second guard.

## 0.3.0 - 2026-10-09

- Reject Structured Fields byte sequences with nonzero unused base64 pad bits
  under RFC 4648 Section 3.5; retain missing-padding recovery under RFC 8941
  Section 4.2.7. Pin the affected HTTP WG cases to rejection.
- Enforce RFC 3986 Section 3.2.2 IP-literal grammar for message authorities:
  accept IPv6 and IPvFuture, reject bracketed IPv4 forms and zone identifiers.
- Add a canonical conformance corpus, source provenance, digest inventory, full
  batch execution, rejection rule mapping, and mutation checks.
- Execute all twelve RFC 9421 signature bases and five Appendix B.4
  transformations independently; correct rejection inputs to isolate one defect.
- Publish deterministic checksummed corpus assets from release tags.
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
- Document the separate TypeScript package in progress and corpus vendoring.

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
- Preserve portable replay guide coverage and require optional integration
  metadata and Elixir 1.20 or newer for publishing.
- Added optional `RequestSeal.Replay.AshOnetime` for independently committed durable nonce claims, deadline propagation, and ash_onetime-managed retention and cleanup. It is the recommended durable store; `Replay.Postgres` remains available.
- Added `RequestSeal.AshHooks.Http` for final-byte RFC 9421 signing through ash_hooks' bounded transport, and `RequestSeal.AshHooks.verify_signature/4` for Provider delegation. Added executable webhook and durable replay examples.
- Optional ash_onetime `~> 1.5` and ash_hooks `~> 2.0` run on the latest Elixir lane; Elixir 1.18/1.19 omit them. Raised the Ash dependency floor to 3.34.3.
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
- Added executable installation and integration examples, task-oriented guides, and grouped API documentation. Documentation metadata is retained in hidden HTML comments; the documentation check requires byte-identical tested Elixir examples.
- The TypeScript counterpart and npm package remain deferred; this release targets the Elixir library.
- JOSE protected headers now use compact JSON with top-level members in caller order.
- Feature-adaptive public-key encoding supports Elixir 1.18 or newer on OTP 27 or newer, tested in CI on Elixir/OTP pairs 1.18.4/27, 1.19.5/28, and 1.20.4/29. PKCS #8 v2 (OneAsymmetricKey) containers reject. CI validates all three pairs and optional client floors on the floor toolchain.
- Added fixed-seed parser, signature, and replay properties with 300 runs per property, real cryptography, and caller-provisioned PostgreSQL storm checks.
- Compact and nested JOSE parsing stops at the first excess segment instead of allocating all attacker-supplied segments.
- Discovery rejects trailing non-JSON whitespace according to [RFC 8259 Section 2](https://www.rfc-editor.org/rfc/rfc8259.html#section-2).
- Added reproducible input-ceiling and RSA-OAEP failure-timing measurements; the threat model records the observed distributions.
- Added a package-namespaced extension surface for named application profiles.
- Added explicit directory-assigned discovery key IDs while retaining computed thumbprints for identity, revocation, and removal.
- Added `RequestSeal.JOSE.JWS.sign_protected/4` for caller-serialized protected JSON bytes with the same bounds and header rejections as `Header.json/1`.
- Added explicit Web Bot Auth protocol-00 signing and source-bound verification with nested coverage and whole-envelope replay; deployed-verifier acceptance remains open.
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
- Established the local Elixir library scaffold and exact development toolchain.
- Defined HTTP signature and Web Bot Auth scope, architecture decisions, public technical explanations, and interoperability principles.
- Added official-Livebook execution tooling and a published RFC signature learning notebook.
