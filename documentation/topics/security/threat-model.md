<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# RequestSeal threat model

Use this threat model to assess RequestSeal at an HTTP or JOSE authentication boundary. It describes
the assets, threats, controls, and security properties that an integrating application owns.

RequestSeal processes attacker-controlled wire data at an authentication boundary. Its primary security goal is to report exactly what was cryptographically established, by which trusted association, under which profile, without granting caller authorization or payment authority.

RequestSeal and its [TypeScript counterpart](../foundations/architecture.md#typescript-counterpart-and-conformance) share the independently sourced conformance corpus and its digest and cardinality checks.

Report vulnerabilities privately as described in [SECURITY.md](../../../SECURITY.md).

## Assets and trust boundaries

Assets are private signing authority, private recipient keys, verified message bytes, content-integrity state, principal attribution, replay uniqueness, nested signature binding, and diagnostic confidentiality. Trust boundaries exist between wire input and the lossless model; model and profile; profile and key/discovery; verification and replay store; RequestSeal and each framework adapter; independent corpus data and the Elixir consumer; and authenticated principal and caller authorization.

The caller controls accepted profiles, trusted origins/proxies, trust anchors, discovery endpoints, key handles, clocks, replay adapter, resource limits, and authorization. An input message controls none of those merely by naming a key, URL, label, algorithm, tag, or identity.

## Security invariants

1. Verified means exact selected bytes validated under an explicitly selected source-bound profile.
2. A signature authenticates only its covered components. A signed digest field authenticates body content only after digest recomputation succeeds.
3. Key possession is not identity. Identity requires a trusted, profile-valid key association with provenance.
4. Authentication is not authorization. RequestSeal never permits an application action or payment.
5. Replay success requires one atomic claim, under the caller's namespace, over covered values of exactly one verified signature; uncovered values such as labels never enter a claim.
6. Private keys stay behind custody handles. No error, telemetry, inspection, or serialization path exports them.
7. Failed or incomplete verification never yields a partially trusted principal object that a caller can mistake for success.
8. Profile labels do not weaken rules. There is no generic or legacy fallback after a named-profile failure.

## Threats and controls

| Threat | Control | Required proof |
| --- | --- | --- |
| Canonicalization confusion | Preserve raw target, ordered field occurrences, trailers, parameter order, and ordered JSON occurrences; derive through one source-bound rule set. | Published vectors, mutation cases, and real adapter preservation. |
| Algorithm/key confusion | Exact algorithm identifiers; profile allowlist; key-type/use/operation checks; separate HTTP and JOSE mappings. | Every active IANA algorithm plus cross-algorithm and wrong-key tests. |
| Component omission | Profiles require coverage explicitly; results expose covered components; digest recomputation is independent. | Removal/substitution of every required component and body mutation. |
| Replay race or poisoning | Validate signature/profile/linked objects before invoking the caller commitment function or atomic store. Bind the selected verified nonce, challenge, or transaction identifier to caller-defined scope; reject ambiguous required inputs and required callback/store failures. | Real concurrent backend race; same identifier through direct and every adapter constructor; caller-scope checks; callback error/cancellation; unauthenticated poison attempt. |
| Discovery SSRF | Caller-controlled allowlist; HTTPS; no automatic redirects; DNS/IP revalidation; private/link-local/loopback denial; response/decompression/key-count/time bounds. | Real controlled network probes for IPv4/IPv6, redirect, rebinding, oversized response, cancellation. |
| Stale/removed key acceptance | Source-bound cache expiry, fetched-at metadata, refresh semantics, explicit removed-key behavior, no stale resurrection. | Actual rotation/removal against the named discovery adapter. |
| Key exfiltration | Generation and derivation inside sensitive holders; opaque handle; signing, key-wrapping, and key-unwrapping custody boundaries; public-only serialization; redaction; no secret fields in inspection. | Real local and remote signer error pathways plus log/telemetry scan. |
| Forwarded-header spoofing | Explicit trusted-proxy policy and authoritative external origin; retain ingress and reconstructed facts. | Actual proxy route with trusted and untrusted hops. |
| Cross-origin relay | `@authority` coverage binds a signature to its origin, so the verifier's origin must come from its own configuration: a declared origin, or a connection origin only where the application answers for its own authorities alone (RFC 9421 Section 7.4.3). `origin: :connection` takes the authority from the sender's Host line. | A request signed for another authority sent to a server answering for any host. |
| Retry/redirect reuse | Req re-signs each final attempt and requires cross-origin policy; selected nonce/time parameters regenerate. Finch signs each explicit caller invocation; callers own its retry/redirect loop. Responses bind to the supplied request. | Actual redirect/retry flows, including cross-origin denial. |
| Parser/resource exhaustion | Bounded bytes, members, depth, signature/component/key counts, numeric magnitudes, deadlines, retained-body chunk counts and producer work. Dirty native work can overrun a deadline, and trusted callbacks must propagate cancellation to their own work. | Just-inside/outside bounds, fuzz corpus, timeout/cancel paths, measured resource receipts. |
| Error oracle/data leak | Stable bounded public reasons and redacted default inspection. The versioned telemetry contract carries only low-cardinality outcome/reason/layer atoms. | Real negative paths with sensitive canaries absent from output, event metadata, and event names. |
| Cross-profile replay | Commitment facts carry the selected profile stamp; the caller's namespace and commitment separate profiles. No fallback. | Same nonce under generic, Web Bot Auth, and package-namespaced extension profiles; tag substitution rejection. |
| Corpus compromise | Immutable provenance, independent expected values, digest manifest, source review, and the Elixir consumer prohibited from regenerating expectations. | Tampered-case red proof in Elixir and manifest verification. |
| Supply-chain substitution | Exact development pins, locked dependencies, package content allowlist, advisory/license review, provenance/checksums, isolated notebook toolchain. CI actions use immutable commit SHAs; `.github/postgres.ref` alone names the PostgreSQL platform engine by tag and digest. CI pulls and starts that reference by digest; moving it to a new platform engine is a reviewed change to that file. | Fresh clone, package inspection, audit output, and consumer install on required platforms; source checks require the complete reference and no comparison with a moving registry tag or guest file, reject workflow-managed service containers and engine literals elsewhere, and require disposable startup, TCP readiness and unconditional removal. |


Generated keys and HKDF-derived children never pass through a caller or custody runner as raw
material. Derive children remain unusable until acknowledged atomic commitment. They monitor their
final owner from creation and expire uncommitted at their deadline. A lost commit result is
uncertain until release confirms destruction; `Custody.Cleanup` retains that obligation without
granting key operations. A cleanup timeout is not proof of destruction.

## Profile-specific hazards

Web Bot Auth discovery can turn a signed field into a network capability. The selected draft permits
multiple discovery types. Selection is configuration, not content negotiation by an attacker. Directory
signatures and requests use their own profile rules; support for `req` in one does not imply support in
the other. Nested signatures must independently satisfy required coverage.

Required replay accepts exactly one selected signature and claims over its covered values only: labels
are uncovered (RFC 9421 Section 7.2.5), and a claim over a set of signatures would let a relabeled,
stripped, or recombined capture claim afresh.

## Generic JOSE threats

HTTP and JOSE use separate parsers and exact algorithm registries. Protected
headers and finalized ciphertext bytes remain exact. Decryption results withhold
plaintext until complete AEAD validation. Recipient integrity alone establishes
neither origin, identity, nor request association. Caller callbacks select keys
and application trust explicitly; generic JOSE cannot infer them from wire data.

Protected-member expectations are public context, checked before authentication. A matching forged
header can still reach resolution and custody, so resolvers must not authorize, consume replay
state, or perform other trusted side effects. An application that treats the expectation predicate
as sensitive normalizes `:protected_mismatch` at its boundary. Unknown members reject unless
explicitly expected or permitted; embedded JWS signature keys require explicit approval. Certificate
chains remain uninterpreted caller data under the same member rule.

JWE prepares a random fallback CEK before every key-management branch. A wrong public encrypted-key width
bypasses resolution and unwrap, then authenticates with that fallback. Custodian refusals, failed unwrap
calls, and unwrap-budget overruns also authenticate under the fallback and share `:decryption_failed`.
The success flag additionally requires an accepted, width-valid key delivery. No key-management failure
can become successful plaintext, even if its fallback were to authenticate.

Admission deadline failures have the input layer, resolver deadlines the key-resolver failure, and only
unfinished content authentication uses the admitted-work `:deadline_exceeded` crypto result.

Batch admission workers process contiguous ranges with per-item exception boundaries. The coordinator
accepts only assigned, unsettled positions dequeued before R. Admission and resolution share one barrier
before grouping, so a late admission cannot cause another unwrap call to a previously selected handle.
Every child, including idle pool workers, is cancelled and reaped before normal finalization; linked
workers also terminate on abnormal coordinator exit. Batch sinks settle each index once.

Summary failure settles only undelivered positions, preserving an accepted prefix. The sensitive
coordinator owns all results and revokes aliases before discarding late deliveries. Caller death cancels
the coordinator and its disposable workers; no partial plaintext reaches the caller.
Content-authentication telemetry carries only an outcome, batch telemetry only aggregate counts, and
custody unwrap only duration and item count.

## Failure behavior

Malformed or unsupported input returns a stable error before cryptographic work when safe. Generic verification requires an explicitly selected signature label. Required digest, discovery, clock, custody, replay, or related-request data that is unavailable fails closed for that profile.

Custody, discovery, JOSE callbacks, Web Bot Auth trust callbacks, and required replay receive bounded
deadlines and caller cancellation. Generic policy resolver and clock callbacks run synchronously in the
calling process. Every private-key operation runs through algorithm-bound custody handles and monitored
workers under its deadline; callers own their external-work deadlines or delegate to bounded
custody/discovery operations.

A work-deadline timeout is distinct from invalid cryptography and policy rejection; the JWE unwrap-budget
timeout deliberately shares the authenticated key-management failure path described above. None produces
an authenticated principal. Replay errors are always nonretryable; a timeout may have committed.
Discovery classifies transient failures separately, including retryable 5xx and nonretryable 4xx status
failures. Callers own retry scheduling and whether replaying the whole operation is safe.

Errors retain no attacker-controlled diagnostics.

## Residual boundaries

RequestSeal cannot establish that a caller's trust anchors, proxy configuration, authorization
policy, payment decision, or external key-custody service are correct. It makes their inputs,
provenance, and unevaluated state explicit so the caller cannot receive an accidental success
signal. Actual assurance for a configured adapter comes from real-substrate evidence (see the
[testing guide](../../../CONTRIBUTING.md#what-each-kind-of-evidence-establishes)) , not from the
existence of the interface.

## Bounded parsing

Compact and nested parsing stop at the first excess segment; tests enforce a 10,000-reduction
separator-storm budget at the complete configured byte ceiling. Discovery trailing whitespace
permits only SP, HTAB, LF, and CR under
[RFC 8259 Section 2](https://www.rfc-editor.org/rfc/rfc8259.html#section-2) .

## Decryption timing

RequestSeal makes no constant-time claim across machines, loads, keys, ciphertext lengths, or repeated remote observations.

RSA-OAEP padding failures and GCM authentication failures return the identical complete error:
`%RequestSeal.JOSE.Error{reason: :decryption_failed, layer: :crypto, correlation: nil, retryable: false}`
. Run `MIX_ENV=test mix run bench/ceilings.exs` for parser resource measurements and OAEP timing
distributions.


JWE callback exit reasons never enter library control queues: while a caller-code
child owns its private end-notice table, neither guard nor coordinator links to
or monitors it. The runtime transfers the empty table on exit; library roles
exit with closed atoms. Callback-created unlinked descendants and external
side effects remain the callback owner's responsibility.
