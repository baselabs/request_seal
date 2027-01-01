# Web Bot Auth

`WebBotAuth` signs and verifies the source-bound protocol-00 request profile.
A `web-bot-auth` tag selects each signature. The profile requires created and
expires, a canonical SHA-256 JWK thumbprint key ID, authority or target URI
coverage, and the matching dictionary member of `Signature-Agent` when present.
Legacy string fields reject. No discovery connection starts implicitly in core.

`WebBotAuth.Policy.create()` requires `algorithms`, a callable `agents` trust
callback, `cache` (a caller-owned DiscoveryCache or null), `freshness`
(`clock`, `maxAge`, `skew`), `content`, and `replay`. These use the generic
[policy contracts](sign-and-verify.md); expiration is always required and HMAC
is forbidden. Optional choices are `components` (default `"()"`),
`maxLifetime` (1 to 604,800 seconds, default 86,400), `testKeys` (`"reject"` by
default or explicit `"allow"` for published test material), `untagged`
(`"ignore"` by default or `"reject"`), `maxSignatures` (1 to 64, default 16),
`fieldSchemas`, `deny` (a [deny set](sign-and-verify.md#deny-sets)), and `unresolved` (`"reject"` or
`{heldKeys: resolver}`). A held-key
resolver receives `({label, keyid, tag}, context)` and returns a Result containing
`{algorithm, key}` or null; the algorithm must equal one of the policy's algorithms,
or the signature is `agent_unresolved` with detail `unknown_key`.

The answer can add `issuedFor` and `credentialId` for a credential replay scope. An `issuedFor` of
null with a `credentialId`, and any other member, are `unknown_key`. `requireIssuedFor` in the policy
names the purpose that a held key must state; without it, a stated purpose is accepted and still
separates credential claims. Discovery states no purpose, so a required one returns
`key_issued_for_mismatch` at `key` for a signature that names a supported agent, without asking
`heldKeys`. Only a signature without one can meet a required purpose.

Construction invokes no callbacks. Each own option value is read once.

Trust receives `{identifier, location, type}` and returns a Result containing a
branded DiscoverySource or fresh KeySet, or null to refuse trust. Directory
members contain canonical HTTPS origins without a trailing slash. Their
identifier is the normalized well-known directory URL. JWKS and CIMD members
retain their exact location without the fragment; comparison identifiers
normalize the origin and path separately. Query-bearing locations remain
distinct principals. Configuration selects the source, never the key ID.
Redirect-enabled sources reject. Key resolution checks source type, location,
origin, actual key thumbprint, revocation, freshness, and required possession
proof. HTTP and explicit JOSE algorithm selections remain separate.

The TypeScript origin check normalizes the host as the WHATWG URL parser does.
Thus `https://[0:0::1]` and `https://0x7f.1` reject as `not_an_origin` here,
while the reference compares the host text. TypeScript fails closed for these
noncanonical host spellings. No corpus case covers this difference.

The three-key `sign()` form and `WebBotAuth.sign` accept a branded
KeyHandle and any callable, while the reference requires a two-argument function.
No wire bytes change; callable results still undergo signature validation.
`agents` and `heldKeys` accept any callable, while the reference requires arity-one functions.
Results are validated at invocation.

For a directory snapshot, default discovery requires a signed possession proof
covering `@authority;req` and `content-digest`. The response proof and request
profile use separate rules. An explicit `requireSignedDirectory: false` permits
caller-owned unsigned snapshots. See [discovery](discovery.md).

When a signed directory supplied the key, the policy also judges every key that signed that
directory. A published test key among them returns `test_key_rejected` at `policy` unless `testKeys` is
`"allow"`, and a listed one returns `key_denied` at `key`. A proof that does not name 1 to 64 signers
returns `key_fingerprint_unknown` at `key`. Held keys do not replace a key refused here, and `deny`
applies to held keys too.

`WebBotAuth.verify(message, policy, options)` validates every selected label
independently. Options are `representation`, `digestState`, `context`, `capture`, and
`timeoutMs` (1 to 300,000, default 5,000). With `capture: true`, pass one entry of `signatures` to
[`VerificationRecord.fromVerification`](verification-records.md). Trust, discovery, verification, content,
and replay share the caller's absolute Context deadline. Agent resolution
failures carry bounded details; URLs, key IDs, nonces, and callback diagnostics
never enter errors. Held-key fallback returns only a thumbprint principal and
cannot bypass source mismatch, revocation, non-origin directory members, or a
present field missing the selected member.

A deadline that fires during trust or discovery is reported as `agent_unresolved`
with detail `timeout`, matching the reference's resolution behavior.
A deadline that fires inside the per-signature check is reported as retryable
`custody/deadline_exceeded`. These are the agent-resolution and per-signature
verification phases, respectively.

Held-key fallback is attempted after refused trust, an unsupported agent type, an unknown key,
an unavailable source, or a timeout; never after `revoked_key`, `source_mismatch`, or `not_an_origin`.
It also handles an absent agent field, but a present field without the selected
member rejects before resolution. Fallback shares the Context deadline: an
expired Context prevents the held-key callback from starting. A source timeout
with time remaining in that Context permits the callback to run.

An outer signature covering `signature;key="inner"` must also cover the inner
label's `signature-input` member and its entire component set, including its
agent member. Coverage never pools across independently insufficient signatures.
An outer covering only `signature-input;key="inner"` authenticates metadata,
not the inner signature bytes; it adds no nested evidence. This matches the
reference's member-specific completeness rule.
The frozen, separately branded WebBotAuthVerification contains `profile`,
`signatures`, `evidence` of these inner labels, `ignored`, `replay`, and
`authorization: "not_evaluated"`. Individual signature facts retain their own
Verification brands, full trusted source provenance, and either an agent or
held-key principal. Inspection omits those principals and signature metadata.
`serializeVerification()` emits the pinned corpus's sorted per-label map;
canonical agent facts contain `{agent: origin, source: type, thumbprint}`.
Runtime attribution retains the directory identifier and origin separately.

Nested evidence records coverage only. An inner label listed in evidence may be
untagged or unverified. Callers intersect the evidence labels with the `signatures`
map before relying on them as verified signatures.

Required replay claims once, after the signature, content, and nested-coverage checks succeed.
A [library key policy](replay.md#library-keys) accepts several selected signatures when they share
one signer scope and one nonce or operation. They spend one claim, kept to the greatest retention
bound of the signatures and `maxLifetime`. Different scopes return `ambiguous_replay_scope`, and
different uses return `replay_identity_mismatch`, both at `replay` before storage.

An absent nonce returns `missing_replay_identifier` for the credential scope and
`replay_identity_mismatch` for the others. An absent operation component returns the other reason of
the two. This matches the reference.

A policy with a `commitment` accepts exactly one selected signature and returns
`unexpected_signature` at `policy` for more, before commitment or storage. The callback receives one frozen
facts map: `identifier` (nonce), `algorithm`, `keyid`, `agent`, `created`,
`expires`, and `profile: {name: "web_bot_auth", revision}`. This is the generic
verification shape with `agent` in place of `tag`; one commitment function can
serve both paths. Within the caller's namespace, commit to `identifier`, `keyid`,
and the agent's `identifier`. Agent facts are `{kind, identifier, type, origin, thumbprint}`
without `provenance`, so they omit source proof, cache revision, fetch time, and peer address;
held-key facts are `{kind: "key", thumbprint}` and have no agent identifier.
The facts have no signature list or label, and remain stable across directory
refreshes. Full provenance stays in the verification result. The
[Web Bot Auth guide](../guides/web-bot-auth.md#required-replay) provides a runnable example.
Include the profile name and revision in the caller's commitment encoding to
separate generic and Web Bot Auth claims. The library does not prefix the
namespace or commitment output with the profile; a nonce-only commitment in a
shared namespace collides across profiles, matching the reference. Use distinct
caller namespaces or the [profile-aware commitment recipe](replay.md).
The uncovered label is never included (RFC 9421 Section 7.2.5), so relabeling a
capture cannot change its claim. Refusing multiple selected signatures in the callback form prevents
stripped or recombined captures from producing new set commitments. Hash the
encoded facts and return a Result containing 1 to 256 commitment bytes. Retention
is the signature's acceptance end, bounded by the clock ceiling. See [replay](replay.md).

Verification reads the freshness clock once for each selected signature. The
profile check, the associated-key lookup, and the signature check share that
reading, which can be a [second or an interval](sign-and-verify.md#policy-and-verification-bounds).
A signature that expires during the key lookup is therefore judged at the time
of the reading; the verification deadline bounds that delay. A replay claim with
`spend: "caller"` reads the clock again when you spend it.

`WebBotAuth.Policy` does not accept `keyIdentitySalt`, because its keys are public.

`WebBotAuth.sign(message, spec, signer, {fieldSchemas?, context?})` requires a
request, `label`, `agent: {location, type}`, branded public `key`, `algorithm`,
explicit `created`, `expires`, and `nonce` (1 to 1,024 characters, or null). A signer
function of any arity receives `(algorithm, base, context)` and returns
a Result containing real signature bytes, synchronously or asynchronously.
A branded KeyHandle is also accepted; `issuedFor` in the spec names its purpose.
`deny` in the spec refuses the declared `key` and then the handle's own key. Function length is not a contract;
callback behavior is validated through its Result. Signing adds authority and the matching
agent member to optional `components`, derives the key ID from the public key,
and stamps protocol parameters in created, keyid, alg (HTTP only), expires,
nonce, tag order. Lifetime is positive and at most 86,400 seconds. Verification
policies may allow up to 604,800 seconds; the signing limit stays
86,400 seconds, matching the reference's distinct signing and policy bounds.
Existing agent members are preserved; conflicting members and incomplete nesting reject
before signing custody is invoked.
