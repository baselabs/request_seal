<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# RequestSeal threat model

RequestSeal processes attacker-controlled wire data at an authentication boundary. Its primary security goal is to report exactly what was cryptographically established, by which trusted association, under which profile, without granting the caller any authorization.

This package and the RequestSeal library for Elixir are two native implementations of one contract.
They share an independently sourced conformance corpus and an error vocabulary, and they share these
invariants. The first part of this document restates the invariants and the threat table that both
implementations answer to. The second part, [TypeScript boundaries](#typescript-boundaries),
records what is specific to this package. The rest of the file details custody, JOSE, and timing
boundaries.

## Assets and trust boundaries

Assets are private signing authority, private recipient keys, verified message bytes, content-integrity state, principal attribution, replay uniqueness, stored responses and journaled requests, nested signature binding, and diagnostic confidentiality.

Trust boundaries exist between wire input and the lossless message model; the model and a profile; a profile and key discovery; verification and the replay store; RequestSeal and each framework adapter; independent corpus data and each implementation; and an authenticated principal and caller authorization.

The caller controls accepted profiles, trusted origins and proxies, trust anchors, discovery endpoints, key handles, clocks, the replay store, resource limits, and authorization. An input message controls none of those merely by naming a key, URL, label, algorithm, tag, or identity.

## Security invariants

1. **Verified means exact bytes under a named policy.** Verification covers exactly the selected bytes, validated under an explicitly selected source-bound profile. `verify` takes a `Policy` and a label; `WebBotAuth.verify` takes its own policy. Enforced in `test/sign-verify-contract.test.ts` and `test/web-bot-auth.test.ts`.
2. **A signature covers only what it names.** A signed digest field authenticates body content only after digest recomputation succeeds. Enforced in `test/sign-verify.test.ts` (`digest_mismatch`) and `test/digest-policy-negotiation.test.ts`; the migration tests in `interop/migration/claims.test.ts` show the contrast with a library that never reads a body.
3. **Key possession is not identity.** Identity needs a trusted, profile-valid key association with provenance. A generic verification records `principal: "unattributed"`; Web Bot Auth records an agent principal only when a configured source vouched for the key, and a held-key principal otherwise. Enforced in `test/sign-verify-contract.test.ts` and `test/web-bot-auth-discovery.test.ts`.
4. **Authentication is not authorization.** Every verification, JWS result, and JWE result carries `authorization: "not_evaluated"`. RequestSeal never permits an application action.
5. **Replay success needs one atomic claim over covered facts.** The claim runs last, after cryptography and required content checks. A library key names the profile, the verified signer, and the nonce or covered operation. Several selected Web Bot Auth signatures share one claim only when they agree on signer and use; the callback form accepts one signature. A quorum makes one claim that every qualifying signature must agree on. Enforced in `test/quorum.test.ts`, `test/replay-key.test.ts`, `test/replay-verify.test.ts`, `test/replay-fixes.test.ts`, `test/web-bot-auth-replay.test.ts`, and the real PostgreSQL store tests.
6. **Private keys stay behind custody handles.** No error, inspection, serialization, or telemetry path exports them. See [custody and cryptographic boundaries](#custody-and-cryptographic-boundaries).
7. **Failed or incomplete verification never yields a partially trusted principal.** A verification is a frozen, branded value that exists only after every required layer succeeds; every other outcome is an error `Result`.
8. **Profile labels do not weaken rules.** There is no generic or legacy fallback after a named-profile failure.

## Threats and controls

| Threat | Control | Proof in this package |
| --- | --- | --- |
| Canonicalization confusion | Preserve the raw target, ordered field occurrences, trailers, parameter order, and ordered JSON occurrences; derive every component through one source-bound rule set. | The published RFC 9421 vectors (`test/sign-corpus.test.ts`), `test/signature-base.test.ts`, and adapter tests that keep raw targets such as `/a%2Fb?` (`test/adapters-node-http.test.ts`, `test/adapters-fetch-wire.test.ts`). |
| Algorithm and key confusion | Exact algorithm identifiers; a policy allowlist; key type, use, and operation checks; separate HTTP and JOSE registries. | `conformance/cases/verify/algorithm-denied.json`, run by `test/sign-corpus.test.ts`, proves allowlist denial; `test/policy.test.ts` proves exact-identifier validation. `test/crypto-corpus.test.ts`, `test/crypto.test.ts`, and `test/jose-conformance.test.ts` cover cryptographic key and algorithm checks. |
| Component omission | The policy requires coverage explicitly; results expose covered components; digest recomputation is independent. | `test/policy.test.ts`, `test/sign-verify.test.ts`, `test/digest.test.ts`. |
| Signature substitution | Verify each label you accept against its complete policy. Map its verified key to application identity or authority; coverage never pools. | `test/sign-verify.test.ts`, `test/target-uri-fidelity.test.ts`, and `test/accept-signature.test.ts`. |
| One signer counted twice | A quorum groups signatures by proven key identity, and one group fills at most one slot. An HMAC key that custody cannot identify never counts as independent of another. The claim excludes labels, key IDs, and the selected set. | `test/quorum.test.ts`, `test/quorum-policy.test.ts`, and the two-signer exchange in `test/replay-v2-reciprocal.test.ts`. |
| Replay race or poisoning | Validate the signature, profile, and linked objects before the caller commitment function or the atomic store runs. Bind the verified nonce to caller-defined scope. Reject ambiguous required input and required callback or store failures. | `test/replay-verify.test.ts`, `test/replay-memory.test.ts`, `test/replay-postgres.test.ts` against a real server, the twenty-way race in the [replay guide](../guides/replay-protection.md), `test/replay-reciprocal.test.ts`, and `test/replay-v2-reciprocal.test.ts`. |
| Stored response given to another request or principal | The row key has the namespace, principal and key field. The fingerprint covers the method, target URI, digest and body, and another fingerprint is a `conflict`. Key and digest must be covered and occur once. A library-branded record is required. | `test/idempotency.test.ts` and `test/replay-v2-reciprocal.test.ts`. |
| Late or repeated completion | A random token for each lease, one completion, and a clock read after the row is held. A late store result is discarded and its state reported as unknown. | `test/idempotency.test.ts`, and `test/stored-state-postgres.test.ts` against a real server. |
| Secret kept in stored state | Credential, cookie, signature and connection fields are never stored in a response. A journal entry with a credential field is refused. | `test/idempotency.test.ts` and `test/journal.test.ts`. |
| Duplicate effect after an uncertain send | The caller can save the signed Message before dispatch. Fetch transport failures and failures after a prior attempt are unknown. Node HTTP requires proof of a pre-write failure before reporting a transport refusal. Receiver deduplication still governs repeat effects. | `test/adapters-delivery.test.ts` exercises a lost answer, a journal reissue, and a 421 followed by a closed listener. |
| Journaled request changed before it is signed again | The digest of the stored request is computed again on each load. The signer's result must keep the request and match the signer pin. | `test/journal.test.ts` and `test/stored-state-postgres.test.ts`. |
| Discovery SSRF | Caller-configured HTTPS sources, bounded and rechecked redirects, admission of every DNS answer, and a check of the connected peer before writing HTTP bytes. Callers using their own transport can apply the same address policy to each literal. | `test/discovery-node.test.ts` and `test/discovery-fixes.test.ts` exercise real TLS peers, IPv4 and IPv6 literals, redirects, oversized bodies, and cancellation. |
| Stale or removed key acceptance | Representation freshness, separate key validity, and removal that survives refresh. Conditional validators stay with the configured representation. Pinned history requires a caller-selected trusted evaluation time. | `test/discovery-cache.test.ts`, `test/discovery-node.test.ts`, `test/discovery-pinned.test.ts`, and `test/web-bot-auth-discovery.test.ts`. |
| A leaked key used again | A deny set refuses the key by its RFC 7638 thumbprint before custody, cryptography, or a claim is used. The thumbprint comes from the public key that does the work, and a key without one is refused. In Web Bot Auth, the keys that signed the directory are checked too. | `test/deny-set.test.ts` and `test/custody-gate-postgres.test.ts`. |
| A changed verification record | Decoding accepts one exact encoding and checks the digest, key, covered components, and signature again. | `test/verification-record.test.ts` and `test/replay-v2-reciprocal.test.ts`. |
| Unexpected or substituted token header | The policy names each protected member a token must or may carry, and compares expected values exactly. Duplicate names are refused at every depth. | `test/jose-policy.test.ts` and `test/jose-corpus.test.ts`. |
| One token signer counted twice | A JWS quorum pins each key by `kid`, checks every token over the same payload, and counts RFC 7638 thumbprints. | `test/jose-quorum.test.ts` and `test/replay-v2-reciprocal.test.ts`. |
| A key used for another purpose or protocol | The custodian compares the requested purpose, protocol, and algorithm with its own record in the call that uses the key, and an assigned key accepts only its protocol's input. | `test/custody-purpose.test.ts`, `test/custody-corpus.test.ts`, and `test/custody-ssh-agent-purpose.test.ts` with a real OpenSSH agent. |
| An approval used twice or for another request | The approval names a digest of the covered components and values. One atomic claim spends it before the key is used, and it stays spent after a later failure. | `test/custody-gate.test.ts`, `test/custody-gate-postgres.test.ts`, and `test/replay-v2-reciprocal.test.ts`. |
| Key exfiltration | Opaque handles; signing, wrapping, unwrapping, and key agreement inside custody; public-only serialization; redaction; no secret fields in inspection. | `test/custody.test.ts`, `test/crypto-fixes.test.ts`, and the allocation tracker in `test/support/zeroing.ts`. |
| A derived key that is used for another tenant or algorithm, or that nobody holds | The derivation binds the key family and the domain, each with its length. A derived key works only after an acknowledged commit, and an unconfirmed one is returned as a duty to release it. | `test/custody-derivation.test.ts`, `test/jose-corpus.test.ts`, and `test/replay-v2-reciprocal.test.ts`. |
| One bad or slow message that affects others in a batch | Totals are checked before any resolver runs. Each item has its own result, every item that lacks its key authenticates with a fallback key, and one clock ends the call. | `test/jose-decrypt-many.test.ts`. |
| Forwarded-header spoofing | An explicit trusted-proxy policy and one authoritative external origin; ingress and reconstructed facts stay separate. | `test/adapters-node-http.test.ts` and `test/adapters-node-fixes.test.ts`, and the proxy program in the [Node HTTP guide](../guides/node-http.md). |
| Competing tenant selectors | Signed-path scope requires a verified path, checks current routing, refuses competing selectors, and confirms the path tenant against the verified principal. The application decides access. | `test/adapters-node-scope.test.ts` and the [decision exchange guide](../guides/bounded-authority.md). |
| Retry or redirect reuse | Every hop and attempt signs afresh with new time and nonce; a cross-origin hop needs approval and drops credential fields; responses bind to the supplied request. | `test/adapters-node-fixes.test.ts`, `test/adapters-fetch-fixes.test.ts`, and the retry program in the [Fetch guide](../guides/fetch.md). |
| Parser and resource exhaustion | Bounded bytes, members, depth, signature, component, and key counts, numeric magnitudes, deadlines, and streaming work. | `test/structured-fields.test.ts`, `test/json.test.ts`, `test/numbers.test.ts`, `test/discovery-core-fixes.test.ts`, and the context tests. |
| Error oracle and data leak | Stable, bounded public reasons; redacted default inspection; one uniform decryption error. | `test/errors.test.ts`, `test/error-branding.test.ts`, `test/jose-uniform.test.ts`. |
| Cross-profile replay | The trusted profile is part of every library replay key and of the facts a commitment receives. No fallback between profiles. | `test/replay-key.test.ts`, `test/web-bot-auth-replay.test.ts`, `test/profile.test.ts`. |
| Corpus compromise | Immutable provenance, independent expected values, a pinned index digest, and a consumer that never regenerates expectations. | `test/conformance.test.ts`, `test/conformance-vendor.test.ts`, `test/upstream-integrity.test.ts`, and `npm run conformance`. |
| Supply-chain substitution | Zero runtime dependencies, exact development pins, locked dependencies, a package file allowlist, CI actions pinned by commit, release provenance through the trusted publisher with human approval. | `scripts/pack-check.ts`, `test/ci-workflow.test.ts`, and [`publish.yml`](../../../../.github/workflows/publish.yml). |

## Profile-specific hazards

Web Bot Auth discovery can turn a signed field into a network capability. The selected draft permits more
than one discovery type. Selection is configuration, not content negotiation by an attacker. Directory
signatures and requests have their own profile rules; support for `req` in one does not imply support in
the other. Nested signatures must independently satisfy required coverage.

Required replay never uses the uncovered label (RFC 9421 Section 7.2.5), so a relabeled capture
cannot claim afresh. With a library key, several selected signatures spend one claim when they share
one signer scope and one use, so a stripped or recombined capture meets the same claim. A
`commitment` callback accepts exactly one selected signature.

## Generic JOSE threats

HTTP and JOSE use separate parsers and exact algorithm registries. Protected headers and finalized ciphertext bytes stay exact. Decryption withholds plaintext until complete authenticated-encryption validation. Recipient integrity alone establishes neither origin, identity, nor request association. Caller callbacks select keys and application trust explicitly; generic JOSE cannot infer them from wire data.

A policy names the protected members that a token must and may carry. Any other member is refused before the resolver runs, so a header that your code does not handle cannot pass unnoticed. A token supplies its own verification key only where the policy requires an embedded `jwk`, and the resolver must accept that key. The signature then proves possession of the key and nothing about its holder, the request, or freshness. `JWS.peek` authenticates nothing, and its result has its own type and brand.

## Failure behavior

Malformed or unsupported input returns a stable error before cryptographic work when that is safe. Verification continues past a failure only when an explicit multi-signature policy needs it; it never silently accepts the first convenient label. Required digest, discovery, clock, custody, replay, or related-request data that is unavailable fails closed for that profile.

Custody, discovery, JOSE callbacks, Web Bot Auth trust callbacks, and required replay receive bounded deadlines and caller cancellation. A timeout is distinct from invalid cryptography and from policy rejection, and none produces an authenticated principal. Replay errors are always nonretryable, because a timed-out claim may have committed. Discovery separates transient failures, such as a 5xx status, from nonretryable ones, such as a 4xx status. Callers own retry scheduling and whether repeating the whole operation is safe. Errors retain no attacker-controlled diagnostics.

## Residual boundaries

RequestSeal cannot establish that a caller's trust anchors, proxy configuration, authorization policy, or external key-custody service are correct. It makes their inputs, provenance, and unevaluated state explicit so the caller cannot receive an accidental success signal. Assurance for a configured adapter comes from the real-substrate tests listed above, not from the existence of an interface.

Stored responses do not make an effect happen once. It can commit before its response is stored, and a
retry after the lease ends then gets a new reservation. The application enforces the operation key
where the effect commits. Both tables hold request or response bodies as plain bytes, and the
application protects them. A writer with access to the journal table can change attempts and retention
without detection, because the entry's digest covers only the request, operation key and signer pin.

A verification record is not an authorization, and it does not prove that its key is trusted now.
The digest inside it detects damage, not replacement: anyone who can replace both a record and its
digest can make another consistent record with their own key. The application keeps the digest or
the expected key where such a writer cannot reach it. A record holds the signed field values as plain
data, so the application also limits who can read it.

A deny set acts only where the application passes it. It does not stop a copy of the private key from
signing, and a receiver without the set still accepts that key.

## TypeScript boundaries

These controls implement the security properties described above.

## The WebCrypto boundary

The portable core uses WebCrypto. The Node hasher subpath uses Node crypto
for streaming SHA-2. The core imports no Node module, which `npm run typecheck:web`
enforces by compiling it against browser-style globals with no Node types; only the four locations that
need Node (`src/node_hasher.ts`, `src/discovery/node.ts`, `src/adapters/node-http/`,
`src/custody/ssh-agent/`) are excluded, and each ships as its own subpath.

`src/crypto/subtle.ts` captures `crypto.subtle` methods and `getRandomValues` once, at module load, so
code that replaces those globals later cannot change a verdict. This includes `Content-Digest` generation
in `Message.request` and `Message.response`. Verification accepts only a literal `true` from the runtime.
The library implements no cryptographic primitive.

This boundary trades portability for exposure to each runtime's WebCrypto behavior, which is why [runtime limitations](#runtime-limitations) are declared and not hidden. The accepted decision: zero runtime dependencies and WebCrypto primitives only.

## Option snapshots are read once

Every public function that takes an options object reads it through `snapshotOptions` (`src/brand.ts`).
That function accepts only own, string-keyed properties from an allowlist, rejects the whole object if
any other own key is present, reads each allowed value exactly once into a null-prototype snapshot, and
freezes the snapshot. Inherited properties never become choices, a getter runs at most once, and a getter
that throws, or an input that is an array or not an object, becomes `invalid_options` with no detail.

This closes time-of-check to time-of-use gaps for options supplied by hostile or buggy callers.
`test/options-probes.test.ts` and `test/brand.test.ts` count getter reads and pollute prototypes for
every option key.

## Branding uses private WeakSets

Values that carry trust, such as policies, messages, verifications, key handles, public keys, contexts,
replay claims, receipts and stores, and errors, are recognized by membership in a module-private
`WeakSet`, not by their shape or a public symbol. A caller cannot forge a `Verification` or an error with
a lookalike object, and a spread copy loses its brand.

The consequences are visible in the API: `isVerification({...v})` is false, adapters reject foreign
errors, and `Result` values carrying a foreign error payload throw a `TypeError`.
`test/error-branding.test.ts`, `test/brand.test.ts`, and the brand checks in each subsystem's tests cover
this.

## Context deadlines

Every operation that can wait takes a `Context`: an absolute deadline plus an `AbortSignal`. A run holds
one referenced timer only while it is active, so a callback that never settles still ends with
`deadline_exceeded`, and an idle context keeps nothing alive. Contexts with external signals keep one
unreferenced timer so their listeners are released at the deadline. The race that decides the outcome
uses an owned promise receiver, so replacing `Promise.race` or `Promise.resolve` later cannot forge a
result.

A callback that ignores the signal is abandoned, not stopped; cancellation cannot interrupt a native
operation already submitted to the runtime. The accepted decision: one referenced timer per active run,
one unreferenced timer per externally signaled context, and an owned promise receiver for the deciding
race.

## Runtime limitations

Where a runtime's WebCrypto or `node:https` disagrees with a published vector or with the other runtimes,
the package records the exact runtime version in `tools/conformance/runtime-limits.json` and reports the
affected items as `runtime_limited`. It does not weaken the assertion or add a cryptographic fallback.
Stale entries, a different rejection, and an unlisted divergence all fail the run. This keeps a green
result meaningful.

The accepted decision: divergences are declared per runtime version, never silently weakened. See the
[observed runtime conformance](#observed-runtime-conformance) results below.

## The Fetch verification allowlist

Fetch implementations differ in how they treat whitespace in repeated fields, cookies, `Set-Cookie`,
unusual methods, and the exact request target. Because a signature covers those bytes, the Fetch adapter
verifies only on runtimes whose behavior was measured in `test/fixtures/adapters-fetch-wire.json` and
`test/adapters-fetch-wire.test.ts`. `FETCH_VERIFICATION_RUNTIMES` is that list, and it is currently
`deno:2.5.6`.

On any other runtime or version, `verifyRequest` and `verifyResponse` return `invalid_request` before
they read the body, call a clock, or resolve a key. Even on an allowed runtime they refuse
`@request-target`, `@target-uri`, `@path`, `@query`, `cookie`, and `bs` or `tr` parameters, because the
`Request` object cannot reproduce the wire target. The runtime marker is checked against the runtime's
own user agent, so a planted `Deno` global on Node does not enable verification.

## Adapter capture

The Node HTTP adapter captures a request before any parser runs and verifies against the capture, not
against what a framework later exposes. Capture keeps the raw header occurrences in order, the exact
request target, trailers after the body ends, and at most `maxBytes` of body, and it marks the connection
facts it observed separately from anything declared.

The captured body is handed to a parser only through a replay stream, and verification checks a digest of
every byte the stream delivered, so a parser that read a partial or transformed stream is detected. One
verification is allowed per request. Forwarded headers have no authority unless the socket peer matches
an explicit `trustedProxies` list.

See `test/adapters-node-http.test.ts`, `test/adapters-express.test.ts`, and
`test/adapters-fastify.test.ts`, which run against real servers and the pinned Express and Fastify
versions.

## Custody and cryptographic boundaries

The boundary confines references within one JavaScript realm. Local handles retain CryptoKey
references only in private fields, behind a frozen, independently branded handle. Public resolution
returns public components, not a runtime key. Signing returns signature bytes. Unwrapping
returns a separately branded AES operation capability with a private, non-extractable key; it can
authenticate and decrypt content without exporting the content key. Both 128-bit and 256-bit content
keys are supported; callers select the expected length explicitly.

`test/custody.test.ts` imports a real HMAC CryptoKey as a positive control. On Node,
`KeyObject.from(key).export()` returns the secret even when `extractable: false`; that flag constrains
WebCrypto export only. Deno 2.5.6 rejects that Node compatibility conversion.
`test/crypto-fixes.test.ts` confirms that structuredClone and postMessage of a CryptoKey yield a
usable copy on Node 22.12.0 and 24.21.0, Deno 2.7.13, and Bun 1.3.14.

On Deno 2.5.6, both copies lose the CryptoKey brand and signing rejects with TypeError. This version
difference does not establish reference confinement: handles therefore never let a CryptoKey escape their
private fields. A CryptoKey reference is still a cryptographic capability. boundary tests
traverse results, JSON, inspection output, and structured clones with a visited set and an actual
CryptoKey positive control. Cloning a handle or an unwrapped capability yields no reachable CryptoKey.

The Node conversion rejects the handle itself. Inspection hooks expose public facts only. These checks
describe the tested representations, not heap confidentiality.

Local import accepts explicit PEM, PKCS #8 DER, and private JWK material. RSA moduli, exponents, and CRT
components are checked before runtime import. EC/OKP public components supplied with private material
must pass a real agreement check. When public components are absent, import performs one temporary
extractable import, exports a JWK, retains only public members, and imports the operational key
non-extractably. The temporary key is discarded.

The DER decoder creates strings only for public n, e, x, and y components, curve names, and algorithm
OIDs; CRT checks consume INTEGER content bytes directly. Owned DER copies, parser content buffers
(including rejected trees), and the final PKCS #8 import buffer are overwritten after import. The wrapper
copies private octets directly into one preallocated final buffer.

the allocation tracker with positive controls in `test/support/zeroing.ts` checks RSA d, a
P-256 scalar, and an Ed25519 seed on PEM, PKCS #8 DER, and JWK imports and rejections. It also checks
that DER decoder results and imported public JWKs contain no private component members. Caller PEM text
and Base64 body strings, caller JWK private component strings, and private strings from a temporary
runtime JWK export still exist and cannot be zeroed. Exported private members are deleted after public
projection.

JavaScript strings and bigints cannot be overwritten, and garbage collection provides no memory-erasure
guarantee.

PSS-only containers retain their binding to RSA-PSS algorithms. Only absent parameters
are accepted. An empty sequence selects SHA-1, MGF1 SHA-1, and salt 20 default
restrictions under RFC 4055 and rejects, as do all present parameters. They cannot
become PKCS #1 or OAEP keys. PSS-only public keys cannot export to JWK, which has no
equivalent type restriction. Metadata-restricted public keys cannot export to SPKI or
PEM, which would discard their restrictions.

HMAC equivalence is an optional nonsecret caller-supplied identity or a salted tag
that custody computes with the secret as the HMAC key. The library never derives an
unsalted digest of the secret. A holder of a tag and its salt can test guesses of a
weak secret, so salts and tags stay out of JSON, inspection, errors and telemetry.

Unknown identities never establish equality. Asymmetric equivalence
uses canonical public members; RSA and PSS-only RSA normalize to the same public
identity. Identity inspection omits the equivalence value.

Every operational handle call shares a branded absolute deadline. Late signature results are
discarded, and late AES capabilities are released. Releasing a handle drops its operational
references and subsequent operations return `key_not_found`. Cancellation cannot interrupt a native
operation already submitted to WebCrypto. Trusted custom custodians must propagate the context and
avoid logging secrets; the handle wrapper bounds exceptions and validates successful result types.

### Purposes and approvals

A purpose is enforced by the custodian, not by the handle's visible members. The built-in custodians
keep the purpose in private state and check it with the key. A caller's custodian states its assignment
before each use, and that assignment can change before the key is used. The library then relies on the
custodian to check the request again in the call that uses the key.

An approval binds the covered components and their values, not the signature parameters. The approval's
`port`, clock, store, and recorder are trusted application code. A store that is not atomic, or two
stores that do not share their records, can spend one decision twice. Whoever holds the inner handle of
`Gate.wrap` can sign without an approval.

Release and cancellation are checked between every two steps, and the signature is withheld. Work that a
callback, a store, an agent, or WebCrypto already received can still finish or commit. Decision
identifiers, digests, covered values, nonces, and key IDs stay out of JSON, inspection, errors, and
telemetry. The `port` and the recorder receive them and must protect them.

A generated private key is non-extractable from its creation, so its bytes never reach JavaScript. This
is a boundary of the engine, not hardware isolation.

### Derived keys

A root key is a non-extractable HKDF key. Custody computes derived bytes inside one call, imports them as a
non-extractable key, and overwrites them, also after a failure. For Ed25519 and ECDH the engine computes
the public half, which takes a temporary extractable import and a JWK export. The private strings in that
JWK cannot be overwritten; the library drops them at once. The caller's own root bytes stay with the caller.

Whoever holds the root bytes, or a handle that grants `derive`, can obtain every derived key or use it. A
derived key therefore separates purposes and limits what one handle can do. It does not protect one tenant
from a leaked root. The domain is not secret in the derivation, but it can name a tenant, so it stays out of
errors, JSON, inspection, and telemetry.

Your own custodian is trusted to keep a candidate unusable before its commit, to end it at the deadline, and
to confirm a release only when the key is gone. The library cannot check any of these. If a commit has no
known result, it asks once for a release and otherwise returns `cleanup`. An application that drops `cleanup`
can leave a working key in the service.

### Captured methods and verdicts

Subtle methods are captured at module load. The library uses exact HTTP and JWS registries, fixed
PSS salt lengths, raw ECDSA widths and scalar bounds, canonical Ed25519 S, and `subtle.verify` for
HMAC. Verification accepts only literal `true`. The codec accepts definite, canonical DER lengths
under byte, depth, and node ceilings. It never implements cryptographic primitives.

Handle, PublicKey, KeyIdentity, and content-key prototypes and constructors are
frozen at module load. Crypto verification calls captured module functions, so
replacing the library's own prototype methods cannot forge a verdict. Promise
statics and explicit Promise method calls are captured at module load.

The boundary does not defend against a holder using its handle capability, heap
snapshots, debugger/inspector access, memory disclosure, malicious trusted
custodian code, globals patched before module load, or after-load patches to
Object.prototype (such as a `then` getter) or Promise.prototype. Callers own
authorization,
trust, replay policy, and the decision to expose authenticated plaintext.

## Observed runtime conformance

published vectors and reciprocal OpenSSL commands execute in `test/crypto.test.ts`,
`test/crypto-corpus.test.ts`, and `test/openssl.test.ts`. The pinned Wycheproof source is commit
`12fd3aa`. Node 24.21.0, Node 22.12.0, and Deno 2.5.6 assert all 151 Ed25519 and all 262 ECDSA
P-256 P1363 items.

Bun 1.3.14 on `darwin-arm64` rejects valid ECDSA items 261 (`s = 2^128`) and 262 (`s = n - 2^128`).
Direct WebCrypto calls reproduce both rejections through raw, SPKI, and JWK imports. Node and OpenSSL
verify those same published signatures. The merged batch adapter asserts all 262 ECDSA items against
their published verdicts.

The CLI and crypto tests share the exact-version consumer policy in
`tools/conformance/runtime-limits.json`, which reports these two divergences as `runtime_limited` only on
Bun 1.3.14 on `darwin-arm64`; Linux is outside this exception. Stale entries and other divergences fail.
Corpus semantics stay unchanged; the core adds no cryptographic fallback or acceptance override.

The Linux Bun CI lane runs without `--isolate`: Bun 1.3.14 per-file isolation intermittently
recreates process stdio and returns `EEXIST` from `epoll_ctl` ([upstream
issue](https://github.com/oven-sh/bun/issues/37968)). The lane still runs every test file and its
declared documentation fences. See the [runtime matrix](../reference/runtime-matrix.md) for the
runtime and platform boundaries.

HMAC verification timing distinguishes valid from invalid tags at the complete
boundary, because the two results take different error-handling paths. Callers receive that validity bit
explicitly. The `bench/ceilings.ts` measurement does not establish resistance to all timing attacks
or attribute every timing difference to a cryptographic comparison.

## JOSE key custody and uniform failure

Every JWE private or shared key is held by a KeyHandle. Encryption creates the content key as
operation-local bytes, imports it non-extractably for the content cipher, and overwrites the bytes. For
A128KW and A256KW the handle receives a copy that it overwrites after the wrap. Local custody imports that
copy into a temporary extractable key, because WebCrypto `wrapKey` takes a key; the temporary key stays
inside the operation. A custodian is trusted code: it can retain a content key that it wraps or unwraps.

Local RSA-OAEP, AES key wrap, and AES-GCM key wrap use native `unwrapKey` into a non-extractable AES
capability, so a recovered content key never enters library memory. ECDH-ES derives the shared secret and
the agreed key as bytes, because WebCrypto has no Concat KDF. The library overwrites both after use. Raw
bytes that a custodian answers are copied, imported, and overwritten; the custodian keeps its own array.
The width of a recovered key must match the selected `enc`. Released and mismatched handles follow the
same failure path as a failed unwrap.

A received `epk` is checked before the resolver runs: exact members, exact widths, and a point on its
curve. This stops invalid-curve input. Curve25519 accepts every 32-byte value, so the library refuses an
all-zero X25519 secret with a check that reads every byte. A recipient key
must have its one reduced [`x` value](../reference/jose.md#jwe-keys), so a deny set finds it.

Every decryption generates a fresh non-extractable AES fallback key through WebCrypto `generateKey`,
including successful unwraps. No fallback key bytes enter library memory. Failed unwrap still attempts
authentication using the fallback. No plaintext is released before authentication and the valid unwrap
check. Malformed input keeps its own input reason. One uniform error covers unwrap, agreement, and
authentication failures. Cancellation cannot interrupt an already submitted native operation.

A JWE policy has separate time budgets for the resolver and for custody. Custody that is unfinished at
`unwrap_timeout` counts as a failed unwrap: content decryption runs with the fallback key and returns the
same error as a forged tag. An encrypted key of an impossible size takes that path without a call to the
resolver. That call is visible to your resolver, and its absence can be visible in timing. The length of
an encrypted key is public.

Late operation results are withheld and owned temporary plaintext buffers are overwritten. A content key
that a handle delivers late is released. Telemetry reports an unwrap without an outcome, so it does not
tell a wrong key from a forged tag.

`JWE.decryptMany` follows the same path for each item and returns the same error. It makes one fallback key
for each content cipher in the call, not one for each item, and no item succeeds with it. Items are grouped
by the handle object, so your custodian and the `groups` count show how many handles a batch used. Every
resolver runs at the same time, up to 10,000 for one call: bound the work that yours starts. Results arrive
together, but the total time depends on the number of items and on your service, and no claim is made about it.

`test/jose-uniform.test.ts` uses OpenSSL raw RSA operations to change the OAEP leading zero,
masked seed, and masked data block independently. Both RSA-OAEP hash selections and a changed GCM tag
return the complete object `{kind: "jose", reason: "decryption_failed", layer: "crypto", correlation:
null, retryable: false}`.

Independent OpenSSL EVP GCM and CLI OAEP operations run against the library in
`test/jose-openssl.test.ts`: RSA-OAEP in both directions, and decryption of A128GCMKW, A256GCMKW, and `dir`
tokens with both AES-GCM content widths. `test/jose-key-agreement.test.ts` covers malformed `epk` values, points of small order,
and the uniform error of ECDH-ES. `test/custody-key-wrap.test.ts` and `test/custody-unwrap.test.ts` cover
the symmetric keys, custodian answers, and the absence of key bytes in results and events.

`bench/ceilings.ts` measures HMAC and OAEP failure timing with real keys,
positive controls, warmups, and pairwise distribution comparisons.
Run it from the repository root:

```sh
node --experimental-strip-types --no-warnings bench/ceilings.ts
```

OAEP failure classes may have distinguishable timing at the runtime boundary.
Uniform decryption errors do not guarantee indistinguishable timing.
No constant-time claim is made.


## Verification and result boundaries

RequestSeal reports the checks your policy required. Generic verification returns an unattributed
principal; Web Bot Auth can attribute a configured agent or held key. A signed header does not
authenticate a body unless your policy requires and checks its digest. Freshness alone does not
prevent replay. No verification authorizes an application action.

Private keys stay behind custody handles. Errors carry bounded reasons without raw inputs or
callback diagnostics. Default result views redact key material and signature parameters; explicit
payload, plaintext, and verification serializers expose their documented data. Inputs and
asynchronous work have bounds, and discovery and replay run only where you configure them. See
[SECURITY.md](../../SECURITY.md) for vulnerability reports.

Errors carry bounded reasons. JSON preserves member order and duplicate names; callers must apply
their surface's duplicate policy. Bytes are copied on entry. Cancellation discards late callback
results; it does not undo external effects.

## Bounded Authority messages

The built-in request profiles require a configured HTTPS origin, exact component
coverage, and a verified principal. A shared replay store with matching policy
settings protects one nonce across Elixir and TypeScript instances. The response
signature covers the Authority signature of its related request, so a different
valid request with the same method, target, and body fails verification. Grants
and proofs are opaque to these profiles. Grant evaluation and authorization belong
to the application.
