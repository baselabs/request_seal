# Compact JOSE

This page lists the calls, policies, bounds, and errors of compact JWS, JWE, and nested tokens. The
[JOSE guide](../guides/jose.md) has complete programs.

## Signing

`JWS.sign(pairs, payload, signer, options)` serializes ordered protected pairs.
`JWS.signProtected(bytes, payload, signer, options)` signs caller-serialized JSON
exactly. A signer is a branded KeyHandle or any callable receiving
`(selector, signingInputBytes)` and returning `Result<Uint8Array>`, synchronously
or asynchronously. Function length does not determine validity; returned Results
and signature bytes do. The selector is `{jws: algorithm}`; a KeyHandle must be
bound to that algorithm or signing returns `algorithm_mismatch`. Function signers run under
the operation deadline and failures become `signer_failed`. Payloads must be nonempty; an empty payload returns
`detached_payload`. `options.issuedFor` names the purpose of the KeyHandle, null by default.
A different purpose, or any purpose with a function signer, returns `issued_for_mismatch` at `key`.
`options.deny` is a [deny set](sign-and-verify.md#deny-sets) or null, the default. A refused key, and a
function signer under a set, report at `input` before the signer is called.

## Verification

`JWS.verify(compact, policy, options)` requires `algorithms`, `timeout`
(milliseconds, 1 to 300,000), `key_resolver`, and [`protected`](#protected-members), and accepts
`requireIssuedFor` and `deny`. Supported names are RS256, PS256,
PS384, PS512, HS256, ES256, ES384, and EdDSA.

The resolver receives `{algorithm, header}` and a Context. `header` is an ordered
array of pairs containing the owned JSON nodes; numbers retain their lexemes.
Return `ok({algorithm, key})` with a PublicKey or KeyHandle. An entry must have
exactly these two members; any other entry, including `{algorithm, verify}` and one without
`algorithm`, means `key_resolver_failed`. To verify through your own code, wrap it with
[`createKeyHandle`](../guides/key-custody.md#hardware-vaults-and-key-services). The entry and the key must
match the selected wire algorithm (otherwise `algorithm_mismatch`). Resolver errors
mean `unknown_key`; throws mean `key_resolver_failed`.

`requireIssuedFor` in the policy names the [purpose](../guides/key-custody.md#give-a-key-one-purpose)
that the handle must have. It is optional and null by default. A handle with another
purpose, and a PublicKey under a required purpose, return `issued_for_mismatch` at
`key` before the signature is checked.

`deny` in the policy refuses a listed key with `key_denied` at `key`, before the signature is checked.

The checks run in this order: framing, header limits and refusals, algorithm, members, expected values,
embedded key, payload, signature encoding, resolver, purpose, `deny`, signature. A faulty policy is
refused before the token is read.

## Protected members

Each JWS and JWE policy has `protected`. A JWS policy takes exactly `{expected, permitted, embedded_key}`,
and a JWE policy exactly `{expected, permitted}`. The library copies it once at the call.

| Member | Value |
| --- | --- |
| `expected` | A plain object of at most 64 members and 16,384 bytes as JSON. Each member must be present with an equal JSON value. Member order is ignored, types differ (`1` is not `"1"`), and integers compare by value. |
| `permitted` | At most 64 unique names that can be present. |
| `embedded_key` | `"refuse"` or `"require"`. |

A received member that is neither read by the library nor listed returns `unexpected_member`. An absent or
different expected value returns `protected_mismatch`. Both report at `input`, do not name the member, and
come before the resolver. A name in both lists, a reserved name, and an unknown or missing key return
`invalid_policy`.

Reserved names are `alg` and `jwk` for a JWS, and `alg`, `enc`, `iv`, `tag`, `epk`, `apu`, and `apv` for a
JWE, whatever the algorithm. `x5c` is ordinary data: list it if tokens carry it, and check the
certificates yourself. In a JWE policy, `expected` is at most four levels deep and a permitted name at
most 16,384 bytes.

## Embedded keys

Under `embedded_key: "refuse"` a token with `jwk` returns `unsupported_header`. Under `"require"` the token
must carry a public `jwk` with exactly the members of its type:

| Key | Members |
| --- | --- |
| RSA, 2,048 to 8,192 bits | `kty`, `n`, `e` |
| EC P-256 or P-384 | `kty`, `crv`, `x`, `y` |
| Ed25519 | `kty`, `crv`, `x` |

Another or a missing member, a private member, and another key type return `invalid_header`. A valid key
that does not fit `alg` returns `algorithm_mismatch` at `key`.

The resolver request then has `embedded_key`, a PublicKey. Accept it with
`ok({algorithm, key: "embedded"})`. Any other key returns `key_resolver_failed`, and so does `"embedded"`
under `"refuse"`. `deny` screens the embedded key before the signature is checked. An embedded key has no
purpose, so a non-null `requireIssuedFor` returns `issued_for_mismatch`. `JWS.sign` and JWE headers refuse
`jwk`.

A valid signature proves possession of the embedded key. It is not DPoP
([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html)): claims, HTTP method, URI, time, token binding,
replay, and identity are not checked.

## Detached payloads

`JWS.verifyDetached(compact, payload, policy, options)` takes a token with an empty middle segment and the
caller's exact bytes ([RFC 7515 Appendix F](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-F)). The
payload can be empty. A token that carries a payload returns `unexpected_payload`. The received token, and
the token with its payload, are each limited to 1,048,576 bytes. Policy, order, and result are those of
`JWS.verify`, which refuses an empty payload segment with `detached_payload`.

## Inspection without verification

`JWS.peek(compact)` returns `Result<UnverifiedJws>` with `unverified: true`, `header`, and
`untrusted_payload`, a fresh copy for each read. It selects no key and checks no signature. The limits and
header refusals of `JWS.verify` apply, except that a `jwk` is returned as data. A detached payload and an
empty signature are refused. `isUnverifiedJws` checks the brand; `JWS.isResult` is false. JSON and
inspection show neither the header nor the payload.

## Signature quorums

`JWS.verifyQuorum(tokens, policy, options)` takes an array of 1 to 32 compact JWS of at most 1,048,576
bytes together. The policy is exactly these members, and optional `deny`.

| Member | Value |
| --- | --- |
| `signers` | A plain object of 1 to 32 `kid` names, each with exactly `{algorithm, key}`. The key is a PublicKey; HS256 is refused. |
| `mode` | `"any"`, `"all"`, or `{threshold: n}`, where `n` is at most the number of distinct pinned keys. |
| `timeout` | Milliseconds, 1 to 300,000, for the whole call. |
| `protected` | As above with `embedded_key: "refuse"` and up to 2,048 permitted names. `kid` is also reserved. |

Every token must verify, in every mode. Keys count once by RFC 7638 thumbprint, whatever their `kid`.

| Cause | Error |
| --- | --- |
| No token, or an entry that is not text or bytes | `invalid_serialization` at `input` |
| Over 32 tokens or the total size | `limit` at `input` |
| No pin for the token's `kid` | `unknown_key` at `key` |
| The token's `alg` differs from the pin | `algorithm_mismatch` at `key` |
| Different payload bytes | `payload_mismatch` at `input` |
| Too few distinct keys | `quorum_not_met` at `crypto` |

The result has `payload`, the sorted `signer_thumbprints`, `crypto: "valid"`,
`principal: "unattributed"`, and `authorization: "not_evaluated"`. A failure has neither a payload nor a
thumbprint. `isJwsQuorumResult` checks the brand.

## Encryption

`JWE.encrypt(pairs, plaintext, recipient, options)` supports RSA-OAEP,
RSA-OAEP-256, A128GCMKW, A256GCMKW, and dir with A128GCM or A256GCM.
A recipient is a compatible PublicKey, an RSA-OAEP handle whose public key is
resolved, or a trusted wrapper `(algorithm, generatedCekBytes, context)` returning
`ok({encrypted_key: bytes, header: pairs})`. Protected additions may contain only
GCMKW `iv` and `tag`; they follow the caller's members in name order. For dir,
the wrapper provisions the generated key through its own custody and returns
an empty encrypted key. The wrapper's temporary key bytes are overwritten after
settlement; copy them explicitly when provisioning recipient custody.

With `deny` in the encryption options, the recipient must be a PublicKey. A listed recipient returns
`key_denied`, and a handle or wrapper returns `key_fingerprint_unknown`, both at `input` before a
content key is wrapped. Decryption and `Nested.decrypt` options take no set; the `jws` policy of
`Nested.decrypt` can have one.

## Key management

`KeyManagement.local(algorithm, material)` creates a separately branded,
caller-owned custodian capability. AES material is 16 or 32 bytes; RSA material
uses the validated custody PEM, PKCS #8, or JWK import. Its `wrap` method supports
GCMKW; `unwrap` returns an operation-only, non-extractable AES capability.
Custodian-side `decrypt` authenticates and returns bytes for published primitive
stages, including OAEP messages that are not content keys. `release` drops its
key reference. Every operation returns a Result.

## Decryption

`JWE.decrypt(compact, policy, options)` requires `algorithms`, `encryption`,
`max_plaintext` (1 to 1,048,576), `timeout`, `resolve_timeout`, `unwrap_timeout`, `key_resolver`, and
[`protected`](#protected-members), and accepts `content`. Resolution receives
`{algorithm, encryption, header}` and Context, and returns
`ok({algorithm, key: rsaHandle})` or `ok({algorithm, unwrap})`. An unwrapper accepts
`(encryptedKeyBytes, header, context)` and returns a Result containing an
UnwrappedKey or 16/32-byte CEK. Callback capabilities remain caller owned:
decrypt borrows them and never releases them. Release or replace them in caller
custody after use. Raw callback bytes are copied before import and are not erased
by decrypt. Decrypt releases only capabilities created inside the operation,
including fallback keys and results from custody-handle unwrap. A handle may also occupy `unwrap`. Wrong bindings,
released handles, unwrap failures, and authentication failures yield the same
complete `jose/crypto.decryption_failed` error.

Each budget is 1 to 300,000 ms, and `resolve_timeout` plus `unwrap_timeout` must be less than `timeout`.
A parent `context` can end the call earlier. A step that finishes after its budget is late, also when it
blocked the thread and no timer could fire, and its answer is never used.

| Budget | Starts | When it ends first |
| --- | --- | --- |
| `resolve_timeout` | at the call | Token checks unfinished: `deadline_exceeded` at `input`, without a call to the resolver. Resolver unfinished: `key_resolver_failed` at `key`. |
| `unwrap_timeout` | when the resolver has answered | `decryption_failed` at `crypto`, the same error as a forged tag. |
| `timeout` | at the call | `deadline_exceeded` at `crypto`, in any step. |

The resolver and the unwrapper receive a Context that ends with their own budget. An encrypted key of a
size that the algorithm cannot produce skips the resolver and returns `decryption_failed`.

`content` is `"binary"`, the default, or `"object"`. With `"object"` the authenticated plaintext is also
decoded as one JSON object and returned as `object`, which is otherwise null. A plaintext that does not
decode returns an `input` error and no plaintext.

## JSON objects

`decodeJoseObject(bytes, {max_bytes})` decodes one JSON object of at most `max_bytes` (1 to 1,048,576). It
authenticates nothing, so pass it verified bytes. The bounds on depth, members, strings, and numbers are
those of a protected header, and a repeated member at any depth returns `duplicate_member`. Malformed JSON
and another top-level value return `invalid_header`; exceeded sizes return `limit`. The result is deeply
frozen, its objects have no prototype, and its numbers are safe integers. `content: "object"` uses the same
decoder with `max_plaintext`.

## Nested tokens

`Nested.decrypt(compact, {jwe: outerPolicy, jws: innerPolicy}, options)` verifies
one JWS inside one authenticated JWE. Each policy has its own `protected`; name `cty` in the outer one.
Both are copied at the call, and a fault in the inner policy is reported after the outer token opens. Options require a unique nonempty
`content_types` array. The outer `cty` must match your `content_types` exactly. An inner JWS `cty` that names a JOSE media type rejects as `nesting_depth`, because it declares another envelope level. These types are `application/jose`, `application/jose+json`, `application/jws`, `application/jwe`, and `application/jwt`. The comparison ignores case, with parameters stripped before the RFC 7515 Section 4.1.10 abbreviation rule (a value with no `/` prepends `application/`, so `JWT`, `jose`, and `JWT;x="a/b"` all classify). Any other inner `cty` (`application/json`, `json`, `application/example+jws`) names ordinary typed payload content and verifies. Each stage retains its own policy timeout. All APIs accept an
optional branded `context` to share a parent deadline. Signing and encryption
also accept `timeout` (1 to 300,000 ms, default 5,000); all other option keys reject
with `invalid_options`.

## Results and bounds

Successful results are frozen and independently branded. `JWS.isResult`,
`JWE.isResult`, and `Nested.isResult` (also exported as `isJwsResult`, `isJweResult`, and
`isNestedResult`) validate their respective types; `KeyManagement.isHandle` (also
`isKeyManagementHandle`) and `isUnwrappedKey` check those capabilities. Header
nodes are frozen; `payload` and `plaintext` return fresh byte copies. JSON and
inspection show public facts only. Protected segments are received bytes,
never reserialized for verification or authentication.

Compact input and output are bounded to 1,048,576 bytes; protected JSON is bounded
to 16,384 bytes, depth four, and 64 members or array entries per container.
Duplicate names reject at every depth. Headers reject `crit` (`unsupported_critical_header`), `zip`
(`compression_unsupported`), and `jku`, `x5u`, and `b64` (`unsupported_header`)
regardless of value, and `jwk` outside [embedded keys](#embedded-keys). JSON serializations,
floats, and integers outside ±999,999,999,999,999 reject. Malformed framing,
headers, IVs, and tags retain their specific input errors; uniform failure covers
unwrap and authentication. Cryptography establishes envelope integrity;
callers supply trust, identity, claims, replay, and authorization policy.

## Declared reference differences

For JWS signing, the reference requires a two-argument function, while this package accepts any callable or a KeyHandle without changing wire bytes.

A non-string wrapper addition value gives `unsupported_header`; the reference
gives `invalid_base64`. A function signer signals a deadline only with a branded error
whose reason is `deadline_exceeded`; an unbranded error with that reason gives
`signer_failed`. The reference also accepts a bare `deadline_exceeded` reason.

A key-management unwrap obtained through a callback remains caller owned.
Decrypt releases the returned capability only when decrypt created it. Callbacks
that create capabilities must retain and release their own references after use.
Decrypt generates its fallback key with WebCrypto `generateKey`, non-extractably,
so fallback key bytes never enter library memory.

For objects with 32 members or fewer, header validation walks UTF-8 member-name
order, and nested objects serialize in that order, matching reference small maps.
For 33 to 64 members, TypeScript uses deterministic UTF-8 name order for both walks
and emitted nested bytes. The reference uses runtime-specific hash-map order,
which is not portable across runtimes. Consequently, two invalid members in a
larger object can produce a different first reason, and nested serialized bytes
can differ. Top-level caller pair order and all received protected bytes remain
verbatim. Use `signProtected` when exact caller-serialized bytes are required.

JOSE header strings accept Unicode noncharacters, matching the reference's UTF-8
validation. The generic I-JSON decoder retains its stricter default; JOSE enables
noncharacters explicitly. `JoseHeader` is internal; use the JWS and JWE APIs. The exported
`JoseProtectedHeader` type is the ordered-pair header that resolvers and unwrappers
receive.
