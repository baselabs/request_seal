# Signing and verification

`sign(message, spec, signer, options)` appends ordered `Signature-Input` and
`Signature` header occurrences and returns a new branded Message in a Result.
The signer is a branded KeyHandle or a callable `(algorithm, base, context) =>
Result<Uint8Array>` (asynchronous results are supported) that returns 1 to 1,024
signature bytes. Function length does not determine validity; returned Results and
signature bytes do.

Exact-input specs contain `label`, `signatureInput`, `algorithm`, and optionally `issuedFor`; their
options are `fieldSchemas`, `signingTimeout`, and `context`. Generated specs contain
`label`, `components`, `algorithm`, `expiresIn`, and optional choices; their options are `clock`, a fresh
32-byte `nonce`, `signingTimeout`, and `context`. `signingTimeout` accepts integer
milliseconds from 1 through 300,000, default 5,000.

`issuedFor` in either form names the [purpose](../guides/key-custody.md#give-a-key-one-purpose) of a
KeyHandle and is null by default. A purpose that differs from the handle's, and any purpose with a
function signer, return `issued_for_mismatch` at `input` before the signature base is signed.
Accept-Signature fulfillment takes `issuedFor` in the callback's choice and reports every mismatch as
`negotiation_unfulfillable`.

Deadlines depend on the signer:

- A KeyHandle's deadline starts immediately before the custody call, after
  signature-base construction, and is capped at `signingTimeout` even under a longer
  caller Context. A caller Context can shorten it.
- A function signer, on either spec form, runs under the caller's `context` when one
  is passed, and otherwise under `signingTimeout`. A function that has not settled by
  then returns `signer_failed`. This differs from RequestSeal for Elixir, whose
  synchronous function signers are not interrupted.

Errors: an exact-input handle algorithm mismatch returns `signer_algorithm_mismatch`
at `input` with message `"signer algorithm does not match signature specification"`;
a generated spec reports the same mismatch as `invalid_options`. Handle failures on
both forms return `signing_failed` at `crypto`, with a bounded custody error in
`source`. The outer error is nonretryable; `source.retryable` can be true for
`deadline_exceeded`, `custodian_unavailable`, or `gate_unavailable`. Empty, non-binary, or over-1,024-byte
handle signatures use source `invalid_signing_output`; malformed custody errors use
`custodian_failure`. Function failures on both forms return `signer_failed` with null
`source`. Other core errors have null `message` and `source`. A label already present
returns `label_in_use` at `fields`. Generated specs report signature-base failures as
`limit` or `unsupported_component` at `input`, and refuse the `host` component, the
`;tr` parameter, and `;req` on a request with `unsupported_component`; exact-input
specs report base failures as `signature_base_failed` at `crypto`.

Generated defaults are `created: true`, `nonce: "random"`, and `alg: true` for HTTP
algorithms (false for JWS selections, where an explicit `alg: true` rejects). Optional
`keyid` and `tag` are printable ASCII of at most 1,024 characters, or null. A numeric
`expiresIn` requires `created: true`. A nested `parameters` object accepts the same
metadata choices and `expiresIn`, and excludes the top-level metadata keys. Complete
specs put all six choices in `parameters` and also provide `digest` and
`fieldSchemas`; only those permit `expiresIn: null`. Metadata order is created,
expires, nonce, alg, keyid, tag. `digest` lists `sha-256`, `sha-512`, or both, needs
a retained body (otherwise `body_unavailable` at `content`), and adds
`Content-Digest`; an existing `Content-Digest` must carry exactly those algorithms
(otherwise `digest_mismatch` at `content`).

`Policy.create()` requires six explicit choices: `algorithms`, serialized
`components`, `keyResolver`, `freshness`, `content`, and `replay`; every failure is
`invalid_policy` at `input`. `algorithms` holds 1 to 64 unique entries. HTTP algorithms
are exact tokens from `Crypto.algorithms()`. JWS selections use `{jws: name}`
for RS256, PS256, PS384, PS512, HS256, ES256, ES384, or EdDSA; sender `alg`
must be absent for these selections. A resolver receives `{keyid, label,
tag}` and Context, and returns a Result containing `{algorithm, key}` and optional
[trusted key facts](#trusted-key-facts); `null` means unknown key.

`key` is a PublicKey or a KeyHandle. An HMAC key is always a KeyHandle. To verify through your own
code, wrap it with [`createKeyHandle`](../guides/key-custody.md#hardware-vaults-and-key-services).
A handle that reports a wrong signature gives `invalid_signature` at `crypto`. Any other handle
failure gives `verifier_failed`, except an expired Context, which gives `custody/deadline_exceeded`.

The resolver's algorithm is authoritative. `ok(null)` maps to `unknown_key`, as do
branded discovery errors with `unknown_key`, `revoked_key`, or `key_not_valid_at`.
Other resolver errors, throws, malformed bindings, and unknown result members
return `key_resolver_failed` at `key`. See the [HTTP status guide](../guides/signing-and-verifying.md#reason-to-http-status-recommendation).

### Deny sets

`DenySet.create(thumbprints)` copies an array of 0 to 65,536 RFC 7638 SHA-256 thumbprints, each 43
characters of canonical unpadded Base64url, and returns a branded set. A repeated thumbprint is one
key; any other input is `invalid_options` at `input`. JSON and inspection do not show the entries.
`DenySet.check(set, key)` checks one PublicKey, and `DenySet.publishedTestKeys()` lists the published
example keys that Web Bot Auth refuses by default.

TypeScript and RequestSeal for Elixir 2.0.1 or later cover every encoding of a
denied X25519 key supplied for encryption. Both refuse noncanonical supplied keys
and check the thumbprint of the canonical key.

Pass the set as `deny`. Null, the default, turns the check off. A value that is not a set is refused
as an invalid option or policy. Where a `deny` is accepted:

| Entry point | Where `deny` goes | Error family and layer |
| --- | --- | --- |
| `sign`, `WebBotAuth.sign`, and the signing adapters | the spec | `core` at `input` |
| `verify`, `WebBotAuth.verify`, a quorum slot, and the verifying adapters | the policy | `core` at `key` |
| `JWS.sign`, `JWS.signProtected`, `JWE.encrypt` | the options | `jose` at `input` |
| `JWS.verify`, `JWS.verifyDetached`, `JWS.verifyQuorum` | the policy | `jose` at `key` |
| `Crypto.verify` | the options | `crypto` |
| `handle.verify`, `Custody.local`, `createSshAgent` | the options | `custody` |

A listed key returns `key_denied`. Any set, also an empty one, needs a known public key: an HMAC key,
a function signer, and a handle that cannot state its public key return `key_fingerprint_unknown`. A
handle with only a `signingAssignment` returns `unsupported_operation`, which HTTP signing wraps in
`signing_failed` and HTTP verification reports as `verifier_failed`.

The refusal comes before the custodian signs or verifies, before the cryptography, and before a
replay claim or an approval is spent. A wrong signature under a denied key therefore reports the
denial. `handle.sign`, `Custody.generate`, and `AcceptSignature.fulfill` take no set. In a quorum, a
denied signature does not qualify for that slot, and another slot can still accept it.

### Trusted key facts

A resolver answer can state what your key records say about the signer. Policy decisions use these
members; none comes from the request. An answer that has one must be a plain object with own data
properties.

| Member | Meaning |
| --- | --- |
| `issuedFor` | The purpose the key was issued for, or null. A KeyHandle states its own purpose; with one, omit this member or repeat the same value. A purpose needs an HTTP algorithm and must equal the policy's `requireIssuedFor`, which defaults to null. |
| `credentialId` | The credential that holds the key: 1 to 256 bytes, or text of that size in UTF-8. With `issuedFor`, it forms the credential scope. |
| `identity` | The KeyIdentity you expect. It must equal the identity of the returned key. For a symmetric handle with an unknown identity, it supplies the identity. Under a [`keyIdentitySalt`](#key-identity-salt), it must be the tag for that salt. |
| `replayScope` | `{principal}` or `{credential, purpose?}`, or null. It must agree with `credentialId` when both are present. |

A purpose is a name of at most 255 characters other than `nil`, `true`, and `false`, which Elixir
reserves. A different purpose returns `key_issued_for_mismatch` at `key`. A handle whose algorithm
differs from the answer returns `algorithm_mismatch` at `key`.
A malformed or contradictory member returns `key_resolver_failed`.

### Key identity salt

`keyIdentitySalt` is 32 bytes or null, the default. With it, the identity of an HMAC handle is the
tag that the custodian computes from the secret and the salt. Services that hold the same secret and
salt therefore claim the same [`"key"` replay scope](replay.md#signer-scope) without a shared label.
Public keys ignore the salt, and `WebBotAuth.Policy` does not accept it.

The identity is computed when a library replay key uses the `"key"` scope or when the resolver answer
has an `identity`. These rules apply to an HMAC handle under a salt:

| Resolver answer | Result |
| --- | --- |
| No `identity`, or an unknown one | The computed tag is the identity. |
| A tag for the same salt that equals the computed tag | The computed tag is the identity. |
| A tag for the same salt that differs, or that the custodian cannot compute | `key_identity_changed` at `key` |
| An unsalted identity, or a tag for another salt | `key_resolver_failed` at `key` |

`Policy.create()` copies the salt, and each read of `policy.keyIdentitySalt` returns a copy. Keep the
salt out of logs: with it, anyone who guesses a weak secret can confirm the guess against a tag. JSON
and inspection of a Policy show only `algorithms`, `extraComponents`, and `maxSignatures`.

### Policy and verification bounds

Freshness is `"not_evaluated"` or `{clock, maxAge, skew, requireExpires}`.
`maxAge` is null or a positive integer through 253,402,300,799 seconds; skew is
0 through 86,400 seconds. Expiration is exclusive, max age inclusive.

`clock` returns a `ClockReading`: one integer Unix second, or `[lower, upper]` when the time source
has a known error. Both bounds are integers from 0 through 253,402,300,799, and `lower` is at most
`upper`. Creation, expiration, and maximum age all use `upper`, so a wider interval never extends
acceptance. Any other value, or a clock that throws, returns `invalid_clock` at `freshness`.

`verification.freshness` records `upper` as `now`. Its `checked` member is true when the signature
has `created` or `expires`, and false when no time was compared.

Content is `"not_required"` or `{kind, algorithms, section}`, where kind is
`"content"` or `"representation"`, algorithms select SHA-256/SHA-512, and section
is `"headers"` or `"trailers"`. Optional `extraComponents` is `"allow"` (the default)
or `"reject"`, which requires exact coverage; `maxSignatures` defaults to 16 and may be 1 through 64.
`requireIssuedFor` is a purpose name or null, the default. `deny` is a [deny set](#deny-sets) or null.
`fieldSchemas` supplies explicit Structured Fields schemas by lowercase field name.

`verify(message, policy, {label, context?, representation?, digestState?, capture?})`
returns a frozen branded Verification only after required layers succeed.
Without `context`, verification runs under a 5,000 ms deadline. `profile` or
`principal` keys return `invalid_profile` at `input`. Representation and digest state
are mutually exclusive. Representation must be an explicit complete retained Body and
needs a `"representation"` content policy; a digest state's kind must match the
policy's content kind; otherwise `invalid_options`. Content checks require complete signed
coverage of the selected digest field. Every SHA-256 or SHA-512 member the field
carries must be one of the policy's algorithms (otherwise `digest_unsupported`), at
least one must be present, and each is recomputed.
Unknown algorithms are recorded but cannot establish integrity.

`capture: true` keeps the verified public key, the exact signed bytes, and the signature for a
[verification record](verification-records.md). A symmetric algorithm, and a handle whose
`publicKey` read fails, return `invalid_options` at `input`. A handle whose custodian states no public
key returns `verifier_failed` at `crypto`. The result and its JSON do not change. `verifyQuorum` and
the adapters do not accept `capture`.

`serializeVerification()` emits the ordered language-neutral facts documented in
[corpus format](corpus-format.md#canonical-verification). The freshness facts omit `checked`.
Every Verification prints and serializes to JSON as `label`, `profile`, `replay`, and `authorization` only.
Callers who need the full facts call `serializeVerification()`.
Generic success records `principal: "unattributed"` and
`authorization: "not_evaluated"`; callers decide authorization.

`Verification.profile` and `Verification.principal` are unions: the profile is
`rfc9421`, the `web_bot_auth` profile, a built-in Bounded Authority profile, or
extension stamps selected through `Profile.verifyLabel`. The principal is
`"unattributed"`, an agent principal, a held-key principal, or a
[Bounded Authority principal](profiles.md#bounded-authority).
Generic callers narrow `principal` before use, checking for `"unattributed"`
and then the `kind` discriminator: `"agent"` or `"key"` for Web Bot Auth, or a
two-item array for Bounded Authority, whose `value` is what your key resolver returned.
Use [signed-path scope](adapters.md#node-signed-path-scope) when a Node handler
needs the verified principal's tenant from the request path.

`digest(bytes, algorithms, {maxBytes?})` returns RFC 9530 dictionary bytes using
captured WebCrypto, with a 16 MiB hard work ceiling; `maxBytes` lowers it. `DigestState.create(kind, algorithms,
hasher, {maxBytes?})` validates a caller-injected IncrementalHasher against SHA-2
empty and multichunk known answers before use. `create`, session `update`,
and session `finish` must be own properties; explicitly bind prototype methods
when adapting class instances. Its `update()` and `finish()` methods return Results;
updates consume exact copied chunks and retain no body bytes. Finish marks EOF
at the caller's direction. Only incremental hashing permits a larger explicit
work budget. `createNodeHasher()` from `@request-seal/core/node-hasher` supplies the
Node-compatible SHA-2 port.

Replay is `"not_required"`, a library key policy such as `{scope: "key", identifier: "nonce",
namespace, store, timeoutMs}`, or a callback policy `{identifier: "nonce", namespace, commitment,
store, timeoutMs}`. The [replay reference](replay.md) lists both forms. Replay needs bounded
freshness: `requireExpires: true` or a non-null `maxAge`. A signature without the nonce or
operation component returns `missing_replay_identifier` at `replay`.

The caller-owned ReplayStore port
reads `claim`, `sweep`, and optional `identity` by own property; prototype
methods must be explicitly bound to own properties. `identity` is a public
ASCII adapter name (1 through 256 visible characters), defaulting to `"caller"`
for unnamed implementations. The port provides atomic `claim(claim, context)` and `sweep(now, context)` operations.
A claim returns a Result containing `"claimed"` or `"already_claimed"`.
A commitment callback receives authenticated facts without the label and returns 1 through
256 key bytes. One claim runs strictly after cryptography and required content
checks. The receipt carries only `store` (the public adapter identity) and
`retainUntil`; it exposes neither namespace nor commitment key. Cancellation
cannot undo an already committed claim. Replay deadlines map to nonretryable
`store_timeout`. A Context deadline during required content returns retryable
`custody/deadline_exceeded` with no commitment or store call. Hasher failures remain `digest_unsupported` at content.
Caller cancellation before a clock, resolver, or custody call returns
`custody/deadline_exceeded`. Handle signing failures, including deadlines, return `signing_failed` at the
crypto layer with a bounded custody source. Callable signing failures return
`signer_failed` with null source. Unrequired content skips digest work;
a deadline before required content begins remains retryable `custody/deadline_exceeded`.

See [replay protection](replay.md) for stores, retention, and PostgreSQL driver glue.

Canonical Verification serialization renders `replay.store` as the literal `"store"`.
The runtime receipt can retain the caller's store identity; canonical bytes use the
stable literal for cross-language comparisons.

A caller abort during the replay stage reports nonretryable `store_timeout`, since
the claim may already have committed. An abort during an earlier stage reports the
retryable `custody/deadline_exceeded` deadline instead.

## Quorum verification

`verifyQuorum(message, quorum, {context?, timeoutMs?, acceptSignature?})` checks several signatures on one
message and returns a branded QuorumVerification. The [quorum guide](../guides/quorum.md) has a
complete program and explains the choices. `Quorum.create(attrs)` copies and brands the policy
without calling a callback. Any malformed or impossible choice returns `invalid_quorum` at `input`.

| Quorum member | Values |
| --- | --- |
| `mode` | `"all"`, `"any"`, or `{threshold}`, an integer from 1 through the lower of the slot count and `maxSignatures`. |
| `unit` | `"key"`, `"principal"`, or `{role: {sharedPrincipal}}` with a boolean. |
| `slots` | 1 to 16 slots with distinct IDs. |
| `unexpected`, `invalid` | `"ignore"` or `"reject"`. |
| `replay` | `"not_required"`, or one [quorum claim](replay.md#quorum-claims). |
| `bindings` | Optional, at most 64 distinct `{nested: {outer, inner}}` or `{sameParameter: {name, slots}}` values. The name is `"nonce"`, `"tag"`, or `"created"`. |
| `maxSignatures` | Optional, 1 through 64. The default is 16. |
| `keyIdentitySalt` | Optional, 32 bytes or null. It applies to every slot, and a slot policy's own salt must be null or equal to it. |

| Slot member | Values |
| --- | --- |
| `id` | A name of at most 255 characters other than `nil`, `true`, and `false`. |
| `policy` | A Policy with `replay: "not_required"`. Its content is `"not_required"` or has kind `"content"`. |
| `required` | A boolean. Every required slot must be filled. |
| `label`, `tag` | Optional selectors. The slot checks only signatures with this label and this signed `tag`. |
| `principal` | 1 to 256 bytes or a string. Principal and role units need it, and so does the `"principals"` replay scope. |
| `role` | A name under the same rule as `id`. Role units need it. |

Slot order never decides the selection. Slots are filled in ID order and labels are tried in order, both
by code point, with labels from `acceptSignature` first. The result has the most units, then the most slots.

### Quorum limits and deadline

A message with more signatures than `maxSignatures`, or than the `maxSignatures` of any slot policy,
returns `limit` at `input` before a clock or resolver runs. A quorum with a claim checks at most 128
pairs of a label and a slot, and `Quorum.create` refuses one whose required signatures need more. Without
a claim the limit is 64 labels for 16 slots. The assignment search stops after 16,384 steps; it
returns a met quorum found by then, and otherwise `limit`.

Each distinct slot clock is read once. Every slot is judged at the largest upper bound.

`context` and `timeoutMs` set the deadline; with both, the earlier one applies. With neither, it is the
claim's `timeoutMs`, or 5,000 milliseconds without a claim. An expired deadline returns `deadline`
at `quorum`. If the claim's own `timeoutMs` ends first, the result is `store_timeout` at `replay`.
Without a receipt, treat the claim as possibly spent.

`acceptSignature` takes the value that `AcceptSignature.parse` returns. Another value returns
`invalid_accept_signature` at `negotiation`.

### Quorum verdict

| Member | Meaning |
| --- | --- |
| `profile`, `mode`, `unit` | `{name: "rfc9421"}` and the configured choices. |
| `required`, `satisfied` | Required and filled slot IDs in configured order. |
| `count` | The number of distinct units. |
| `qualifying` | The selected `{label, slot, principal, role}` of each filled slot. |
| `signatures` | The Verification of each selected label. |
| `nonqualifying` | Each failed `{label, slot, reason, layer}` check. The slot is null when no slot selects the label. |
| `bindings` | `"not_required"`, or each configured binding with `satisfied: true`. |
| `negotiation` | `"not_requested"` or `"fulfilled"`. |
| `replay` | `"not_required"`, a receipt, or a pending claim. |
| `principal`, `authorization` | Always `"unattributed"` and `"not_evaluated"`. |

JSON and inspection show `profile`, `mode`, `unit`, `required`, `satisfied`, `count`, `replay`,
`principal`, and `authorization` only. A Quorum shows `mode`, `unit`, and `maxSignatures`.

## Convert ECDSA signature bytes

`Crypto.convertEcdsaSignature(curve, signature, from, to)` synchronously returns a
`Result<Uint8Array>`. Pass a `Uint8Array`, either `"P-256"` or `"P-384"`, and opposite `"der"`
and `"p1363"` selectors. A successful result owns its bytes and retains both scalar values.

| Curve | P1363 bytes | DER bytes |
| --- | --- | --- |
| `P-256` | 64 | 8 to 72 |
| `P-384` | 96 | 8 to 104 |

DER requires one short-length SEQUENCE with two minimal positive INTEGERs. Either encoding
requires each scalar to be smaller than the curve order. Unsupported curves return
`unsupported_algorithm`. Unknown or identical selectors return `invalid_options`. Malformed or
out-of-range signatures return `invalid_signature`.
Use the [JOSE guide example](../guides/jose.md#convert-a-standalone-ecdsa-signature-from-der) to
convert a signature and verify it in a separate call.

## Per-call primitive and custody byte bounds

RequestSeal for Elixir 2.0.1 exposes `max_bytes` on crypto and custody signing and verification.
The TypeScript counterpart is an optional trailing options object with `maxBytes`:
`Crypto.sign(algorithm, handle, data, options?)`,
`Crypto.verify(algorithm, key, signature, data, options?)`,
`handle.sign(algorithm, data, context, options?)`,
`handle.verify(algorithm, signature, data, context, options?)`, and
`publicKey.verify(algorithm, signature, data, options?)`.
Context continues to carry the deadline and cancellation signal.

`maxBytes` is an integer from 1 through `Crypto.maxBytesCeiling()` (16,777,216).
The default stays 1,048,576. Invalid, unknown, or malformed options return
`invalid_options` before algorithm, handle, or capability validation. Own option
keys are read once. Arrays, including repeated-key entries, reject; JavaScript
object keys are unique before the call. Input over the selected bound returns
`invalid_data`. `Crypto.sign`, `Crypto.verify`, and `publicKey.verify` check the
data size before key validity, so oversized data with an unusable key reports
`invalid_data`. Existing octet-string and Uint8Array input shapes are preserved.
Unwrap does not accept this option.

`handle.sign` and `handle.verify` also take `issuedFor` and `operation` (`"raw"`, `"http"`, or
`"jws"`; raw by default), and `handle.sign` takes `declaredDigest`. `Crypto.sign` and `Crypto.verify`
with a handle are raw use, so they refuse a handle that has a purpose or an approval. See
[key purposes](../guides/key-custody.md#give-a-key-one-purpose).

Direct custodian callbacks require Uint8Array input within the ceiling before
reading their private reference. A custodian using another handle or primitive
must explicitly pass the ceiling after the managed boundary has checked the
caller's bound. A Body defaults to 1 MiB and its `maxBytes` can raise that; message
fields, JWS, adapters, and SignatureBase keep their fixed limits.

See the Elixir 2.0.1 [crypto](https://github.com/baselabs/request_seal/blob/baselabs_request_seal-v2.0.1/lib/request_seal/crypto.ex)
and [custody](https://github.com/baselabs/request_seal/blob/baselabs_request_seal-v2.0.1/lib/request_seal/custody.ex)
source. The [reciprocal peers](reciprocity.md#pins-and-ci) run Elixir 2.0.1.
The [error vocabulary](error-parity.md) and [corpus](corpus-format.md) pin
Elixir 2.0.0.
