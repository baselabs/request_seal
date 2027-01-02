<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# RequestSeal architecture

Read this overview when integrating RequestSeal or implementing a compatible consumer. It describes
the library boundary, wire representation, verification policy, and caller ownership of keys and
application decisions.

RequestSeal is a framework-independent Elixir library for signing and verifying HTTP messages and
generic compact JOSE. It also signs and verifies compact JWTs under explicit issuer policies.
It includes Web Bot Auth protocol-00 and the
[Bounded Authority profiles](bounded-authority-profiles.md).
`RequestSeal.Message`, `FieldOccurrence`, `Body`, and `TransportFacts` represent a message without
losing field order, repeats or exact bytes.

`RequestSeal.StructuredFields` parses and serializes Structured Fields under explicit type schemas.
`RequestSeal.SignatureBase` builds RFC 9421 signature bases. `RequestSeal` signs and verifies one
selected label under an explicit `RequestSeal.Policy`. Each module's documentation defines its input
forms, limits, and errors.

`RequestSeal.AcceptSignature` negotiates signatures. The library also includes caller-owned custody,
bounded discovery, replay protection, optional Req, Finch, Plug and Phoenix adapters, Ash scope mapping,
compact JWS and JWE, one-level JWS-in-JWE nesting, and `RequestSeal.JWT` for signed JWTs.
`RequestSeal.WebBotAuth` signs and verifies Web
Bot Auth protocol-00 with explicit trust, discovery and nested coverage. Its required replay makes one
claim over covered values. Callback policies accept one selected signature.

## Core concepts

- **Key handle:** an algorithm-bound capability held by a custodian, such as a local holder process or an SSH agent. Use `Local.generate/2` for fresh keys; private operations take handles, and resolvers return public keys or handles. A local holder lives until you call `RequestSeal.Custody.Local.release/1` or its creator exits; the introductory example leaves cleanup to process exit.
- **Message:** the request or response, including its exact body and ordered headers.
- **Signing spec:** the label, algorithm, coverage, and lifetime of a signature.
- **Covered components:** the `("@method" ...)` list is RFC 9421's syntax for which parts of the request are signed.
- **Policy:** the verifier's explicit choices about keys, coverage, freshness, body integrity, and replay.
- **Verification result:** the facts established by those checks. Your application decides access.

## Application responsibilities

- **Decide access.** A verification result states facts about a signature; your application, or Ash policies, decide what the caller may do.
- **Choose trust.** Every policy names its algorithms, keys, covered components, freshness, body integrity, and replay rules. Keys come from your resolver or from discovery sources you configure; a key ID or URL in a request never selects one by itself.
- **Start and supervise processes.** Loading the library starts no process, pool, store, or network fetch. You start and supervise key holders, replay stores, discovery caches, and HTTP pools.
- **Choose a JWT enrollment.** Bind each issuer and use to a policy selected from trusted context.
  Map verified subjects to local identities and interpret extra claims in the application.

## Architectural contract

The library owns five pieces of knowledge:

1. Lossless HTTP message representation and RFC 9421 signature-base construction.
2. RFC 9651 Structured Fields parsing/serialization under the field schema each standard actually references.
3. Explicit policies for generic RFC 9421, Web Bot Auth, Bounded Authority, and direct JWT verification and issuance.
4. Layered verification results that separate cryptography, authenticated facts, and caller authorization.
5. Independently sourced vectors and a portable conformance corpus with a shared cross-language format.

It does not own an application server, general-purpose HTTP client or connection pool, global key store, replay database, identity provider, authorization engine, or payment execution. The optional discovery adapter implements bounded HTTP/1.1 GET over caller-started OTP TLS under explicit source policy; its cache is caller-started. Importing the package starts no process and performs no network or storage operation. Optional adapters translate those boundaries without moving their policy into the core.

```text
Req / Finch / Plug / Phoenix / Ash / ash_hooks
                         │ lossless adapter contract
                         ▼
              Profiles and policy evaluation
      RFC 9421 │ Web Bot Auth │ Bounded Authority │ extensions
                         │
            Verification result and signed output
                         │
        HTTP wire model · Structured Fields · digest
                         │
             crypto / key / discovery / replay ports
                         │
       caller-owned handles and optional concrete adapters
```

## Generic JOSE contracts

Generic compact JWS/JWE and one-level JWS-in-JWE nesting are implemented by `RequestSeal.JOSE.JWS`,
`RequestSeal.JOSE.JWE`, and `RequestSeal.JOSE.Nested`. Their module documentation defines per-call
algorithm pinning, protected-byte preservation, bounded inputs, caller-owned custody, and explicit-access
results. Verification and decryption require explicit protected-member policies; JWS can require and
approve an embedded public signature key. The raw JOSE operations check the envelope.
[JWT verification](../../how-to/verifying-jwts.md) applies the configured claim, time, and
issuer-binding rules after signature verification.

Single and batch JWE opens share admission/resolution, unwrap, and authentication budgets. Batch
decryption groups exact handles into one custody call each, with a sensitive coordinator owning sinks and
results and a bounded pool of sensitive AEAD workers. Published vectors and reciprocal Node
WebCrypto/OpenSSL checks exercise these generic contracts.

JWS/JWE serialization stays separate from RFC 9421 signature bases and Structured
Fields. Shared custody, exact final-body ownership, resource limits, and safe
results do not imply a common wire format or application trust. Authenticated
decryption establishes recipient integrity; origin, identity, request association,
and authorization require independently selected caller policy.

## Public data model and authentication APIs

The lossless model preserves the following semantics. Its executable module documentation
defines constructor options, validation, limits, and errors. Generic single-label
signing and verification use these declaration reference fragments:

```text
# Implemented message model and generic single-label API.
@type message :: %RequestSeal.Message{
  kind: :request | :response,
  method: binary() | nil,
  raw_target: binary() | nil,
  target_form: :origin | :absolute | :authority | :asterisk | nil,
  scheme: binary() | nil,
  authority: binary() | nil,
  status: 100..599 | nil,
  fields: [RequestSeal.FieldOccurrence.t()],
  trailers: [RequestSeal.FieldOccurrence.t()] | :pending | :unavailable,
  body: RequestSeal.Body.t(),
  related_request: RequestSeal.Message.t() | nil,
  transport: RequestSeal.TransportFacts.t()
}

@type signature_spec :: %{
  required(:label) => binary(),
  required(:signature_input) => binary() | RequestSeal.StructuredFields.Value.t(),
  required(:algorithm) => RequestSeal.Crypto.algorithm(),
  optional(:issued_for) => atom() | nil,
  optional(:deny) => RequestSeal.DenySet.t() | nil
}

@spec RequestSeal.sign(RequestSeal.Message.t(), signature_spec(), RequestSeal.KeyHandle.t(), keyword()) ::
        {:ok, RequestSeal.Message.t()} | {:error, RequestSeal.Error.t()}

@spec RequestSeal.verify(RequestSeal.Message.t(), RequestSeal.Policy.t(), keyword()) ::
        {:ok, RequestSeal.Verification.t()} | {:error, RequestSeal.Error.t()}
```

`RequestSeal.verify/3` requires an explicit `RequestSeal.Policy` and a `:label` option selecting exactly
one signature. `RequestSeal.Policy.new/1` requires algorithms, components, key resolver, freshness,
content, and replay choices; replay is explicitly `:not_required` or a bounded replay policy. The
explicit-input form of `RequestSeal.sign/4` requires `:label`, `:signature_input`, and `:algorithm`
and accepts `:issued_for` and `:deny`. Its signer is an algorithm-bound `KeyHandle` granting `:sign`.

The signature input is a serialized Inner List or a `RequestSeal.StructuredFields.Value`. Signing returns
the message with appended `Signature-Input` and `Signature` header occurrences. Options default to `[]`,
also exposing `sign/3`. The explicit form requires an algorithm-matching `KeyHandle`; `:field_schemas`
and `:signing_timeout` are its options. Custody signing uses the timeout (1 to 300,000 ms, default
5,000).

Handle/spec algorithm mismatch returns `:signer_algorithm_mismatch`; custody failures retain
`:signing_failed` with a bounded custody source. See the key-custody guide for the exact error contract.
Both APIs return bounded `RequestSeal.Error` values on rejection.

`Message.request/5` and `Message.response/4` build validated messages from ordered header tuples and
exact retained body bytes. Optional `digest:` adds Content-Digest without re-encoding.
`RequestSeal.sign/4` also accepts `t:RequestSeal.signing_spec/0` (required `:label`, `:algorithm`,
`:components`, and `:expires_in`, or the full `:parameters` form) used by Req and Finch, through one
shared internal pipeline.

It generates explicit metadata with a caller clock and optional caller-owned nonce entropy, and accepts
an opaque custody handle with bounded execution. The explicit-input form preserves caller-supplied
metadata.

Signing accepts one specification and an algorithm-bound custody handle; verification resolves
public keys or `:verify` handles through `Policy.key_resolver`.

`FieldOccurrence` preserves one field name and raw value; ordered occurrence lists retain repeats, source
section (`:headers` or `:trailers`), and adapter provenance. It never collapses duplicates into a map.
`Body` distinguishes bytes already retained, a one-pass stream, consumed content, and an unavailable
body. A stream handle can remain unread after transport completes; known trailers do not imply body
consumption.

`RequestSeal.Digest` implements bounded caller-fed incremental hashing without promising replayability.
Single-label verification accepts `:digest_state` at caller-established EOF and never reads a stream
handle. The Req adapter bounds retained response chunks and withholds delivery until verification
succeeds; Finch exposes caller-fed digest verification. Plug capture retains bounded request bytes before
downstream parsing and replays them through Plug readers.

Required content checks fail before replay consumption when the needed body or digest state is
unavailable. `transport` records only enumerated HTTP-version and TLS declarations with `evidence:
:declared`. Authoritative scheme and authority belong to the Message, selected by caller policy;
forwarded headers never supply them implicitly.

Parsed `RequestSeal.StructuredFields.Value` parameters preserve order and exact typed values;
verification exposes decoded parameters in its result. Implemented RFC 9421 signature-base components
include all nine derived components plus field components and the `sf`, `key`, `bs`, `tr`, `req`, and
`@query-param`'s required `name` parameters. Requests, responses, related-request context, and trailers
are implemented. `RequestSeal.AcceptSignature` implements signature requests and fulfillment.

The implemented HTTP algorithm registry covers `rsa-pss-sha512`, `rsa-v1_5-sha256`, `hmac-sha256`,
`ecdsa-p256-sha256`, `ecdsa-p384-sha384`, and `ed25519`. RFC 9421's JWS-algorithm extension follows a
separate explicit registry mapping. Algorithm identifiers remain exact wire tokens; HTTP, JOSE, and case
variants never share implicit normalization.

## Algorithm and digest fidelity

The implemented `RequestSeal.Crypto` boundary fixes wire encodings independently of runtime defaults.
[RFC 9421 Section 3.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-3.3) requires P-256/P-384
ECDSA signatures as fixed-width `r || s` (64/96 bytes), and RSA-PSS SHA-512 with MGF1 SHA-512 and a
64-byte salt for signing and verification. Translate ECDSA to/from the runtime representation at that
boundary. Reject malformed integers, widths, and algorithm/key mismatches.

HMAC verification uses a constant-time comparison inside the custodian, such as OTP's
[`crypto:hash_equals/2`](https://www.erlang.org/doc/apps/crypto/crypto.html#hash_equals/2). No runtime
default substitutes for the selected algorithm contract.

The implemented generic authentication digest policy permits `sha-256` and `sha-512`. Weak,
unknown, or unselected algorithms cannot satisfy integrity policy. The policy selects either
`Content-Digest` or `Repr-Digest`, its algorithms, and its header or trailer section explicitly,
and requires complete signature coverage. Those fields never substitute for one another. Hash the
exact content or representation each field defines, including content encoding and range/HEAD
semantics. A digest observed without the required coverage is not authenticated integrity.

## Protocol and profile ownership

The protocol core accepts no implicit default profile. A generic RFC 9421 policy must still state its required components, permitted algorithms, key resolver, freshness, replay, and content-digest rules because RFC 9421 assigns those choices to applications. A valid signature establishes only that the selected key signed the reconstructed base.

Named profiles are immutable source-bound definitions:

| Profile | Source identity | Required distinction |
| --- | --- | --- |
| Generic HTTP Message Signatures | [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html), [IANA registry](https://www.iana.org/assignments/http-message-signature) | Caller-supplied application policy; no authentication claim from generic validity alone. |
| Signed compact JWT | [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html), [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) | The `:jwt` profile pins the issuer, audience, protected type, and keys. Claim times are whole seconds. |
| JWT client authentication | [RFC 7521](https://www.rfc-editor.org/rfc/rfc7521.html), [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html), [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html#section-4) | Requires the registered client as subject and the authorization server issuer as sole audience. |
| JWT authorization grant | [RFC 7521](https://www.rfc-editor.org/rfc/rfc7521.html), [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html), [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html#section-4) | Requires a subject and an exact enrollment for the authorization server issuer or token endpoint. |
| ID-JAG | [`draft-ietf-oauth-identity-assertion-authz-grant-06`](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html) | Pins the identity provider, Resource Authorization Server, client, tenant rules, and protected type. |
| Web Bot Auth draft | [`draft-ietf-webbotauth-httpsig-protocol-00`](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-00) | Dictionary-member `Signature-Agent`, thumbprint key IDs, tag, signed discovery and nested signatures. |
| Bounded Authority | [RequestSeal wire contracts](bounded-authority-profiles.md) | Explicit request, response, and service signatures with fixed coverage and trusted principal selection. |

There is no permissive fallback from one profile to another. Source revision selection is explicit
in configuration and result data. Web Bot Auth accepts only the selected draft's field
representation and predicates. The
`RequestSeal.Profile` extension surface, covered by the major-version compatibility policy, consists
of package-namespaced names, bounded metadata, explicit verification predicates, and consumer
allowlists. A profile stamp records selection, not proof that an extension's rules ran.

## Several signatures on one message

`RequestSeal.verify/3` verifies one selected label. Use
`RequestSeal.verify_quorum/3` with an explicit policy to require independent
signers and make one replay claim after the verdict. See
[quorum verification](../security/quorum.md) and ADR 0043 (quorum replay commitment).

## Keys, discovery, and replay

Private key material never enters a general message or result structure. A `KeyHandle` is an opaque
caller value understood only by the selected signing, verification, or key-unwrapping custodian. The
custodian signing callback returns signature bytes, never a secret. Custody exposes public metadata
through separate operations. Asymmetric verification resolves public key material; symmetric HMAC
verification resolves an opaque `:verify` custody handle, keeping the secret inside its custodian.

HMAC proves shared-secret possession, not a unique signer or public verifiability. Generic policy
resolution supplies an authoritative algorithm and a public key or verification handle. A resolver for
credential- or principal-scoped replay also supplies the trusted `replay_scope`. `Discovery.Resolution`
separately exposes source type, location, origin, fetched-at time, expiry, revision, and possession-proof
status.

The generic resolver supplies algorithm and key, and can include trusted purpose and replay-scope
facts. Web Bot Auth applies caller trust before recording an agent association and provenance.

`RequestSeal.Custody` implements a cancellation- and deadline-aware contract for opaque, algorithm-bound
`KeyHandle` values. `Custody.Local` holds OTP signing and RSA-OAEP, ECDH-ES, AES-KW, AES-GCMKW, and direct
recipient descriptors in sensitive per-handle processes, imports unencrypted private PEM/PKCS #8 DER/JWK,
and verifies HMAC within custody. Each handle binds one algorithm. AES-KW handles grant wrap and/or
unwrap. RSA-OAEP, ECDH-ES, AES-GCMKW, and direct handles grant unwrap only.

JWE resolvers return these handles so key operations stay in the sensitive holder; CEKs travel directly
through a revocable owner-owned sink to the sensitive JWE worker. The custody runner receives only the
summary. JWE's sensitive coordinator owns accepted deliveries and authenticates content in sensitive
workers. The decrypt caller receives only authenticated results, and a batch releases its positional list
only at finalization. Direct unwrap callers receive unwrapped bytes and own their protection.

OAEP rejection retains random-CEK fallback and the same complete error as GCM authentication failure.
`Custody.SSHAgent` optionally signs through an explicit caller-owned OpenSSH agent socket, selects exact
public components, and verifies every returned signature before release. Operations run in monitored
workers; deadline expiry or caller death terminates the worker and closes its connections. Local handles
reference only the holder PID and token.

The holder monitors its creator and exits on creator death or explicit `Local.release/1`; stopped holders
return `:key_not_found`. Private state is excluded from handle serialization, function environments,
process inspection, and system introspection. A custodian can report a nonsecret symmetric identity or
derive a comparison tag under a caller-supplied salt. These operations establish mathematical validity only. A KMS or HSM custodian would
implement the same `RequestSeal.Custody` behavior; none ships with RequestSeal.

`Custody.Local.Owner` supervises Ed25519 seed sources. Discovery is an explicit caller-configured adapter
with HTTPS requirements, redirect policy, address/range restrictions, response and decompression limits,
key-count limits, bounded caches, and rotation/removal semantics.

A source that serves a valid `ETag` can make cache revalidation conditional (`If-None-Match`, RFC 9110
Section 13.1.2 and RFC 9111 Section 4.3). A matching 304 keeps the stored key set and merges freshness
metadata while preserving the original key and proof lifetimes.

JWKS keys may assert `alg` in either the RFC 7517 JOSE or HTTP registry spelling (normalized once at
import), and DNS answers split the nonretryable authoritative `:domain_not_found` from the retryable
`:resolution_failed`. `Discovery.Source` is caller-configured; a signature key ID never selects a URL.

`Discovery.fetch/2` performs a bounded fetch only on explicit invocation, with SSL started by the caller.
The generic resolver accepts a snapshot or caller-started cache/source pair. Cache refresh, removal, and
invalidation are explicit, with no background timers or stale-key fallback. IDs default to RFC
thumbprints; JWKS/CIMD may select directory-assigned IDs while retaining thumbprints for revocation and
removal. Directory sources require thumbprint IDs.

Freshness honors HTTP cache directives and key/proof expiry; CIMD failures are not negatively cached.

`Local.generate/2` draws material inside the sensitive holder. HKDF-SHA256 parents grant only `:derive`;
the parent sends derived material directly to a child owned by the original caller. Derivation and atomic
commitment use the same absolute deadline. The child refuses every operation while uncommitted, destroys
itself on abandonment or owner death, and accepts commitment only with a live owner, a constant-time
token match and a clock strictly before expiry. Releasing a parent does not release its children.

Lost commit results cause one fresh 1,000 ms release attempt. Unconfirmed destruction returns a redacted,
caller-owned cleanup capability, retried with `Custody.cleanup/2` until `:ok`. Neither operation exports
raw generated or derived material.


Replay protection is an optional port where applicable. In callback-based nonce mode, the caller
supplies the commitment function. In built-in nonce and operation modes, RequestSeal derives the
commitment from trusted scope and authenticated values. See ADR 0042 (stable operation identity) and
ADR 0043 (quorum replay commitment). The replay behavior has these callback declaration reference
fragments.

```text
# Implemented RequestSeal.Replay callbacks.
@callback claim(term(), RequestSeal.Replay.Claim.t(), RequestSeal.Custody.Context.t()) ::
  :claimed | :already_claimed | {:error, RequestSeal.Replay.claim_failure()}
@callback sweep(term(), 0..253_402_300_799, RequestSeal.Custody.Context.t()) ::
  {:ok, non_neg_integer()} | {:error, atom()}
```

Stores implement atomic `claim/3` and explicit `sweep/3`; the atomic single claim they implement is the
canonical replay contract. The selected profile validates its required replay identifier. Only after
validation does the caller commitment function receive the authenticated facts; missing or ambiguous
required inputs fail closed. Retention metadata does not alter its result. The generic profile selects a
nonempty authenticated nonce in nonce mode.

Its operation mode selects the exact signed values of ordered mandatory components. Required replay uses
bounded freshness, one shared commitment/store deadline, and caller cancellation. ETS is
caller-supervised and local; Postgres uses a caller connection and explicit DDL. `Replay.AshOnetime`
(see [compatibility](compatibility.md)) is the recommended durable store; its sweeping
belongs to ash_onetime. Claims never evict, and explicit sweeps delete only at the exclusive retention
end.

Expiration is exclusive; max-age is inclusive. Thus retention ends at the minimum of `expires + skew` and
`created + max_age + skew + 1`, over present bounds. Validate the selected signature, its coverage and
the body before one atomic claim. Missing or failed required storage rejects authentication. Direct and
framework construction paths preserve that same identity. Actual backend concurrency evidence establishes
the advertised store guarantee.

## Layered verification and authorization boundary

The implemented `RequestSeal.Verification` is returned only after every required
policy layer succeeds and contains one explicitly selected label:

| Layer | Meaning |
| --- | --- |
| `label` | The explicitly selected signature label. |
| `signature` | Authoritative resolver algorithm, canonical ordered covered identifiers, decoded signature parameters, optional keyid, and `crypto: :valid`. Explicit public-key capture also retains the base, signature, and public key. |
| `profile` | Generic `%{name: :rfc9421}`, Web Bot Auth name and exact draft revision, or a package-namespaced `{package, kind}` name via `RequestSeal.Profile`. |
| `content` | `:not_required` or digest facts: `kind`, `checked`, `bytes`, and `unsupported`. |
| `freshness` | `:not_evaluated` or `now`, `created`, `expires`, `max_age`, `skew`, and `checked?`. |
| `replay` | `:not_required`, `RequestSeal.Replay.Receipt`, or `RequestSeal.Replay.Pending`. |
| `principal` | Generic `:unattributed`, a Web Bot Auth agent association, or a trusted Bounded Authority principal. |
| `authorization` | Always `:not_evaluated` in RequestSeal. |

`RequestSeal.WebBotAuth.Verification` maps independently validated labels to these per-signature facts
and records nested coverage evidence. Callback replay accepts one selected signature and claims
over its covered values after it succeeds; more than one selected signature rejects with
`:unexpected_signature`. A directory agent identifier is the resolved well-known URL; origin remains a
separate principal field. Bounded Authority policies attribute the resolved principal and stamp the
checked profile. The [wire reference](bounded-authority-profiles.md) defines their contracts.

A policy rejection returns an error without a partial verification value. The versioned
`RequestSeal.Telemetry` contract emits bounded metadata and event-specific measurements for
verification, replay, idempotency, custody, and JWE. The `:telemetry` package is the single
required dependency.

`RequestSeal.Ash.scope/2` maps successful verification through explicit actor and tenant bindings into
an authorization-enabled scope. The caller allowlists named profile stamps and chooses how to
handle unattributed results. Ash policies make authorization decisions.

## Adapters

- **Req:** signs after final URI/header/body transformations; every retry regenerates selected time/nonce parameters and re-signs; redirects require explicit cross-origin policy; response verification retains the associated request.
- **Finch:** translates a finalized Finch request/response without starting a pool. Caller supervision and transport remain outside RequestSeal.
- **Plug/Phoenix:** captures ordered headers and bounded request bytes before parsers; replays retained bytes through Plug readers; trusted external origin is explicit; verification facts go into private connection state; response signing runs after registered callbacks. Unavailable exact target or trailer evidence rejects required coverage. Pending response cookies reject `set-cookie` coverage, and later server transformations must be disabled when covering response bytes. See `RequestSeal.Plug` for supported components and delivery limits.
- **Ash:** maps successful verification through explicit caller actor/tenant bindings into bounded context and an authorization-enabled scope. Authorization stays in Ash policies and actions.
- **ash_hooks (Elixir 1.20):** `RequestSeal.AshHooks.verify_signature/4` verifies provider webhooks under an explicit policy and label from the provider context's ordered `:header_list` (every line in arrival order), failing closed on a malformed list, and otherwise from the `:headers` map, which has already lost order and duplicates; `RequestSeal.AshHooks.Http` signs final bytes through ash_hooks' transport. Prefer Plug capture when verified facts or rejection before handling matter.

Each adapter must refuse when its framework cannot supply a required component faithfully. It cannot synthesize a plausible value and call the signature valid.

### Integration entry points

| Integration | Optional dependency | Entry module | What it does |
| --- | --- | --- | --- |
| Plug (including Phoenix) | `:plug` | `RequestSeal.Plug` | Capture request bytes, verify before controllers, sign final responses |
| Req | `:req`, `:finch` | `RequestSeal.Req` | Sign each finalized attempt and verify responses before decoding or delivery |
| Finch | `:finch` | `RequestSeal.Finch` | Sign requests and verify responses against the exact sent request |
| Ash | `:ash` | `RequestSeal.Ash` | Map verified facts to actors, tenants, and scopes with authorization enabled |
| ash_onetime | `:ash_onetime` | `RequestSeal.Replay.AshOnetime` | Recommended durable atomic replay with caller-owned Postgres |
| ash_hooks | `:ash_hooks` | `RequestSeal.AshHooks.Http`, `RequestSeal.AshHooks`, `RequestSeal.AshHooks.Custody` | Sign deliveries, verify ingress, and seal webhook keys in a host-owned Ash store. ash_hooks owns transport and ledger. |
| PostgreSQL replay | `:postgrex` | `RequestSeal.Replay.Postgres` | Atomically claim nonces using your connection and table |

## TypeScript counterpart and conformance

The [TypeScript SDK](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/README.md)
ships as `@request-seal/core` and runs a pinned release of the same corpus. Install it with
`npm install @request-seal/core`. The [conformance corpus](../conformance/corpus-format.md) stores
inputs, exact signature bases, outputs, rejection rule IDs, provenance, and externally owned source
references; consumers must not generate their own expected values during a conformance run.

## Sources

See [standards and counterpart contracts](standards.md) for the normative sources.
The [testing guide](../../../CONTRIBUTING.md#what-each-kind-of-evidence-establishes)
explains what published vectors, local construction, and peer evidence establish.
