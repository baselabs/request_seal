# JOSE

This page lists the calls, policies, bounds, and errors of JWS, JWE, and compact nested tokens. The
[JOSE guide](../guides/jose.md) has complete programs.

## Verify and issue signed JWTs

Use `JWT.policy(input)` to enroll a verifier for one issuer and `JWT.signingPolicy(input)` to
configure an issuer. Both return a `Result` containing an opaque policy. Choose the policy from
trusted context before reading a token. Raw `JWS` authenticates the envelope. `JWT` also validates
the authenticated claim set and its time window.

The following choices describe the generic `"jwt"` profile. The
[OAuth assertion guide](../guides/oauth-assertions.md) gives the fields and
recipient rules for RFC 7523 and ID-JAG draft -06.

| Field | Choice |
| --- | --- |
| `profile`, `issuer` | `"jwt"` and one exact issuer string. |
| `audience` | `{mode: "sole", value}` for exactly one recipient, `{mode: "member", value}` for membership, or `"absent"` to require omission. |
| `typ` | `{mode: "exact", value}` or `"absent"`. The protected spelling must match byte for byte. |
| `algorithms` | Unique allowed compact JWS algorithms. Enroll `"HS256"` alone with a custody handle. |
| `time` | A `clock` returning whole Unix seconds or an inclusive pair, `maxClockWidth` and `skew` in 0 to 300, and `exp`, `nbf`, `iat` as `"required"` or `"optional"`. Set `maxFutureExp` to 1 through 2,592,000 seconds and `maxAge` to that range or `"not_required"`. Optional `exp` requires a numeric age and required `iat`. |
| `subject`, `jti` | `"required"` or `"not_required"`. A subject can also be `{mode: "exact", value}`. A present value must be valid even when optional. |
| `timeout`, `deny` | 1 to 300,000 milliseconds and a `DenySet` or `"none"`. |

Verification adds `keySource`. A single source uses
`{mode: "single", kid, algorithm, key, purpose}`. A pinned source uses
`{mode: "pinned", entries}` with 1 to 32 entries keyed by the protected ID. Each entry
holds `{algorithm, key, purpose}`. The key is a `PublicKey` or a verify-capable
`KeyHandle`. Use `"unassigned"` for public keys and unassigned handles. For an
assigned handle use `{mode: "exact", value: purposeName}`.

Issuance adds `signer: {handle, algorithm, kid, purpose}` with a caller-owned
signing handle for the selected algorithm. For a single key or signer, `kid` is
`{mode: "exact", value}` or `"absent"`. An unknown key ID never causes another
key to be tried. The following uses a caller-owned Ed25519 signing handle to
demonstrate both policies.

```ts
import { Custody, JWT } from "@request-seal/core";

const created = await Custody.generate({ jws: "EdDSA" });
if (!created.ok) throw created.error;
const handle = created.value;
try {
  const publicKey = await handle.publicKey();
  if (!publicKey.ok) throw publicKey.error;
  const now = Math.floor(Date.now() / 1000);
  const issuer = "https://issuer.example.test";
  const recipient = "https://receiver.example.test";
  const rules = {
    profile: "jwt", issuer, audience: { mode: "sole", value: recipient },
    typ: { mode: "exact", value: "partner+jwt" }, algorithms: ["EdDSA"],
    time: {
      clock: () => Math.floor(Date.now() / 1000), maxClockWidth: 0, skew: 0,
      exp: "required", nbf: "optional", iat: "required", maxAge: 60, maxFutureExp: 300,
    },
    subject: "required", jti: "required", timeout: 5000, deny: "none",
  };
  const pin = { algorithm: "EdDSA", kid: { mode: "exact", value: "partner-1" } };
  const signer = JWT.signingPolicy({
    ...rules, signer: { handle, algorithm: pin.algorithm, kid: pin.kid, purpose: "unassigned" },
  });
  const verifier = JWT.policy({
    ...rules,
    keySource: { mode: "single", key: publicKey.value, algorithm: pin.algorithm, kid: pin.kid, purpose: "unassigned" },
  });
  if (!signer.ok) throw signer.error;
  if (!verifier.ok) throw verifier.error;
  const token = await JWT.sign({
    iss: issuer, aud: recipient, sub: "account-17", jti: "example-token-1", iat: now, exp: now + 60,
  }, signer.value);
  if (!token.ok) throw token.error;
  const result = await JWT.verify(token.value, verifier.value);
  if (!result.ok) throw result.error;
  if (result.value.claims.sub !== "account-17") throw new Error("Unexpected sample subject");
} finally {
  await handle.release();
}
```

`JWT.verify` and `JWT.sign` accept an optional `{context}` that caps the deadline
and carries cancellation. A successful `JwtVerification` records the profile,
algorithm, and upper clock endpoint as `checkedAt`. Read the deeply frozen
claims from `result.value.claims`. JSON serialization and inspection omit
claims. The caller maps subjects, validates extra claims, and decides access.
See the [Elixir JWT guide](https://request-seal.hexdocs.pm/verifying-jwts.html)
for the corresponding enrollment and time rules.

### Accept a token once

Verification can use `jti: {mode: "claim", namespace, store}` when `time.exp` is
`"required"`. Give every replica the same namespace bytes and an atomic store
shared across replicas. The program uses a memory store, which covers one process.

```ts
import assert from "node:assert/strict";
import { Custody, JWT, createMemoryStore, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const handle = must(await Custody.generate({ jws: "EdDSA" }));
const key = must(await handle.publicKey());
const clock = () => Math.floor(Date.now() / 1000);
const now = clock();
const rules = {
  profile: "jwt", issuer: "https://issuer.example.test",
  audience: { mode: "sole", value: "https://receiver.example.test" },
  typ: { mode: "exact", value: "partner+jwt" }, algorithms: ["EdDSA"],
  time: {
    clock, maxClockWidth: 0, skew: 0, exp: "required", nbf: "optional", iat: "required", maxAge: 60, maxFutureExp: 300,
  },
  subject: "required", jti: "required", timeout: 5000, deny: "none",
};
const kid = { mode: "exact", value: "partner-1" };
const issuance = must(JWT.signingPolicy({
  ...rules, signer: { handle, algorithm: "EdDSA", kid, purpose: "unassigned" },
}));
const compact = must(await JWT.sign({
  iss: rules.issuer, aud: rules.audience.value, sub: "account-17", jti: "example-token-1", iat: now, exp: now + 60,
}, issuance));

const store = must(createMemoryStore({ maxEntries: 1000 }));
const namespace = new TextEncoder().encode("partner-intake");
const policy = must(JWT.policy({
  ...rules, jti: { mode: "claim", namespace, store },
  keySource: { mode: "single", key, algorithm: "EdDSA", kid, purpose: "unassigned" },
}));
assert.equal(must(await JWT.verify(compact, policy)).replay, "claimed");
const again = await JWT.verify(compact, policy);
assert.ok(!again.ok && again.error.reason === "replayed");
must(await handle.release());
```

The store holds each issuer and `jti` within the namespace until `exp + 300`, exclusive.
A second valid presentation returns `core/replay.replayed`, including after key rotation.
A claim survives any later refusal. If a store times out, the result is nonretryable because
the store may have committed. A new attempt needs a newly issued token with a new `jti`.
[RFC 7519, Section 4.1.7](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.7)

### Use keys from a configured JWKS

JWT signing, single-key and pinned verification accept the exact names `Ed25519` and `EdDSA`,
including the RFC 7523 and ID-JAG profiles. A JWK with `alg: "Ed25519"` verifies an
`Ed25519` token under a policy that lists it. A configured JWKS policy with `Ed25519`
returns `invalid_policy`. Choose a single key or pins for a partner using that name.

Use a [caller-owned discovery cache](../guides/key-discovery.md) and a `DiscoverySource` of type
`"jwks_uri"`. Select one asymmetric JWS algorithm. When the publisher assigns its own key IDs,
set `keyId: "directory"` on the source. The token must carry its ID in the protected header.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Discovery, DiscoverySource, JWT, createCache, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const pair = generateKeyPairSync("ed25519");
const handle = must(await Custody.local(
  { jws: "EdDSA" }, pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string,
));
const clock = () => Math.floor(Date.now() / 1000);
const now = clock();
const rules = {
  profile: "jwt", issuer: "https://issuer.example.test",
  audience: { mode: "sole", value: "https://receiver.example.test" },
  typ: { mode: "exact", value: "partner+jwt" }, algorithms: ["EdDSA"],
  time: {
    clock, maxClockWidth: 0, skew: 0, exp: "required", nbf: "optional", iat: "required", maxAge: 60, maxFutureExp: 300,
  },
  subject: "required", jti: "required", timeout: 5000, deny: "none",
};
const kid = { mode: "exact", value: "partner-1" };
const issuance = must(JWT.signingPolicy({
  ...rules, signer: { handle, algorithm: "EdDSA", kid, purpose: "unassigned" },
}));
const compact = must(await JWT.sign({
  iss: rules.issuer, aud: rules.audience.value, sub: "account-17", jti: "example-token-1", iat: now, exp: now + 60,
}, issuance));

// Fetch these bytes from the issuer. Here they are a literal response.
const source = must(DiscoverySource.create({
  type: "jwks_uri", location: "https://issuer.example.test/keys", keyId: "directory",
}));
const body = new TextEncoder().encode(JSON.stringify({
  keys: [{ ...pair.publicKey.export({ format: "jwk" }), kid: kid.value, alg: "EdDSA" }],
}));
const snapshot = must(await Discovery.resolver.fromSnapshot(source, body, now, [
  ["content-type", "application/jwk-set+json"], ["cache-control", "max-age=600"],
]));
const cache = must(createCache({ clock }));
must(await cache.refresh(source, snapshot));

const policy = must(JWT.policy({ ...rules, keySource: { mode: "discovery", source, cache, fetch: false } }));
assert.equal(must(await JWT.verify(compact, policy)).claims.sub, "account-17");
cache.close();
must(await handle.release());
```

The policy above uses fresh cached keys only. With `fetch: true` the cache calls its configured
transport when it has no fresh key set. Under `fetch: false`, a missing or expired snapshot then
refuses verification. The JWT clock and deadline apply to lookup, and the key must still
be valid when verification finishes. JWT refuses a key set with per-key `issuer` members.
Use the issuer's own JWKS URI or pinned keys. Configure the URI from a trusted source.
[RFC 8414, Section 2](https://www.rfc-editor.org/rfc/rfc8414.html#section-2)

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
PS384, PS512, HS256, ES256, ES384, EdDSA, and Ed25519.

The resolver receives `{algorithm, header}` and a Context. `header` is an ordered
array of pairs containing the owned JSON nodes; numbers retain their lexemes.
Return `ok({algorithm, key})` with a PublicKey or KeyHandle. An entry must have
exactly these two members; any other entry, including `{algorithm, verify}` and one without
`algorithm`, means `key_resolver_failed`. To verify through your own code, wrap it with
[`createKeyHandle`](../guides/key-custody.md#hardware-vaults-and-key-services). The entry and the key must
match the selected wire algorithm (otherwise `algorithm_mismatch`).
A resolver that returns an error means `unknown_key`, and one that throws means
`key_resolver_failed`. A [discovery resolver](discovery.md) whose error leaves the key
undecided, such as `not_cached` or `source_unavailable`, also gives `key_resolver_failed`.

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

`JWE.encrypt(pairs, plaintext, recipient, options)` encrypts with A128GCM or A256GCM. The recipient
depends on `alg`:

| `alg` | Recipient |
| --- | --- |
| RSA-OAEP, RSA-OAEP-256 | An RSA PublicKey. |
| ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A256KW | A PublicKey on P-256, P-384, or X25519. |
| A128KW, A256KW | A KeyHandle for that algorithm that grants `wrap`. |

Another `alg` returns `algorithm_not_permitted`. A recipient that is neither a PublicKey nor a KeyHandle, and
a KeyHandle under ECDH-ES, returns `invalid_options`. A recipient for another algorithm returns
`algorithm_mismatch` at `key`, and so does one whose JWK `alg`, `use`, or `key_ops` excludes this use: an
ECDH-ES key with `key_ops` needs `deriveKey` or `deriveBits`. A failed `wrap` in custody returns
`signer_failed` at `crypto`.

ECDH-ES adds `epk`, the public half of a new key for each message, after your own members. Your own `epk`
returns `duplicate_member`. `apu` and `apv` come from your header. Each is Base64url of at most 1,024
bytes, and the two must differ when both are present; otherwise the call returns `invalid_header`. A
recipient key that gives an all-zero X25519 secret returns `decryption_failed` at `crypto`.

With `deny` in the encryption options, the recipient must be a PublicKey. A listed recipient returns
`key_denied`, and a handle returns `key_fingerprint_unknown`, both at `input` before a
content key is wrapped. Decryption and `Nested.decrypt` options take no set; the `jws` policy of
`Nested.decrypt` can have one.

## JWE keys

A KeyHandle holds every decryption key and every AES key. Create it with `Custody.local`,
`Custody.generate`, or your own [custodian](../guides/key-custody.md#hardware-vaults-and-key-services).

| `alg` | Material of `Custody.local` | Options of `Custody.generate` | Grants |
| --- | --- | --- | --- |
| RSA-OAEP, RSA-OAEP-256 | PEM, PKCS #8, or JWK | `bits` | `unwrap` |
| ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A256KW | PEM, PKCS #8, or JWK; X25519 only as JWK | `curve`: `"P-256"`, `"P-384"`, or `"X25519"` | `unwrap` |
| A128KW, A256KW | `{aes: bytes}` of 16 or 32 bytes, or an `oct` JWK | none | `wrap`, `unwrap` |
| A128GCMKW, A256GCMKW | `{aes: bytes}` of 16 or 32 bytes, or an `oct` JWK | not generated | `unwrap` |
| dir | `{cek: bytes}` of 16 or 32 bytes, or an `oct` JWK | not generated | `unwrap` |

A JWK with `alg` must name the algorithm of the handle, and `use` must be `"enc"`. For A128KW and A256KW,
`key_ops` limits the handle: `encrypt` or `wrapKey` gives `wrap`, and `decrypt` or `unwrapKey` gives
`unwrap`. The `capabilities` option narrows a handle further. A JWE key takes no `issuedFor`, `admission`,
or `equivalence`.

`handle.wrap(algorithm, contentKey, context)` wraps exactly 16 or 32 bytes and returns
`{encrypted_key, params: {}}`.

`handle.unwrap(algorithm, encryptedKey, context, {length, params})` returns an UnwrappedKey, which decrypts
and never shows its bytes. `length` is the content key's width in bits, 128 or 256, and 256 by default.
`params` has exactly the values that the algorithm reads from the header:

| `alg` | `params` |
| --- | --- |
| A128GCMKW, A256GCMKW | `iv` of 12 bytes and `tag` of 16 bytes |
| ECDH-ES and its AES key wrap forms | `epk` as a public JWK, `apu` and `apv` as bytes that can be empty, `algorithm_id`, and `key_bits` |
| Others | none |

`algorithm_id` is the `enc` value for ECDH-ES and the `alg` value for the AES key wrap forms. `key_bits` is
the width of the agreed key: that of the content key for ECDH-ES, otherwise that of the wrapping key. A
missing, extra, or wrong value returns `custody/invalid_data` before the custodian runs.

X25519 keys have a JWK form only ([RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html)). `PublicKey`
refuses their SPKI form with `invalid_key`, and `spki()` and `pem()` return `unsupported_format`. An X25519
key signs and verifies nothing.

`PublicKey` and `Custody.local` accept an X25519 `x` only below 2^255 - 19, the form that every key
generator writes. [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html#section-5) also maps larger values to
the same keys. They return `invalid_key`, so a key has one thumbprint and a
[deny set](sign-and-verify.md#deny-sets) cannot miss it. An `epk` can hold any 32 bytes.

## Decryption

`JWE.decrypt(compact, policy, options)` requires `algorithms`, `encryption`,
`max_plaintext` (1 to 1,048,576), `timeout`, `resolve_timeout`, `unwrap_timeout`, `key_resolver`, and
[`protected`](#protected-members), and accepts `content`. `algorithms` can name each `alg` of
[JWE keys](#jwe-keys).

The resolver receives `{algorithm, encryption, header}` and a Context, and returns exactly
`ok({algorithm, key: handle})`. The handle stays yours: decryption never releases it. Any other answer
returns `key_resolver_failed` at `key`, except that another `algorithm` returns `algorithm_mismatch`.
A handle for another algorithm, a handle without `unwrap`, a released handle, a failed unwrap, a wrong key,
and a forged tag return the same `decryption_failed` at `crypto`.

The header parameters of the algorithm are checked before the resolver runs. A128GCMKW and A256GCMKW read
`iv` and `tag`. The ECDH-ES algorithms read `epk`, `apu`, and `apv`. Under another algorithm these members
return `unexpected_member`.

- `epk` has exactly the public members of its type, coordinates of full width, and a point on P-256 or
  P-384, or 32 bytes for X25519. Another `epk` returns `invalid_header`, and a coordinate that is not
  canonical Base64url returns `invalid_base64`.
- `apu` and `apv` follow the rules of [encryption](#encryption).
- An `epk` on another curve than the handle's key returns `decryption_failed`.

Each budget is 1 to 300,000 ms, and `resolve_timeout` plus `unwrap_timeout` must be less than `timeout`.
A parent `context` can end the call earlier. A step that finishes after its budget is late, also when it
blocked the thread and no timer could fire, and its answer is never used.

| Budget | Starts | When it ends first |
| --- | --- | --- |
| `resolve_timeout` | at the call | Token checks unfinished: `deadline_exceeded` at `input`, without a call to the resolver. Resolver unfinished: `key_resolver_failed` at `key`. |
| `unwrap_timeout` | when the resolver has answered | `decryption_failed` at `crypto`, the same error as a forged tag. |
| `timeout` | at the call | `deadline_exceeded` at `crypto`, in any step. |

The resolver and custody receive a Context that ends with their own budget. An encrypted key of a
size that the algorithm cannot produce skips the resolver and returns `decryption_failed`.

`content` is `"binary"`, the default, or `"object"`. With `"object"` the authenticated plaintext is also
decoded as one JSON object and returned as `object`, which is otherwise null. A plaintext that does not
decode returns an `input` error and no plaintext.

## JWE JSON serialization

`JWE.encryptJson(protectedPairs, plaintext, recipients, options)` takes protected
pairs, `Uint8Array` plaintext, and recipients with a `key` and optional `header`
pairs. Set `serialization` to `"flattened"` for one recipient or `"general"` for
1 to 32 recipients. The producer takes optional shared `unprotected` pairs,
nonempty `Uint8Array` `aad`, `timeout`, `context`, `deny`, and `keyManagement`.

`JWE.decryptJson(wire, policy, options)` takes the same policy as `JWE.decrypt`
and reads UTF-8 bytes or a string. Set `serialization` and, for General, a
zero-based `recipient` index supplied by local configuration. The optional
`aad` policy takes `"absent"` (default), `"present"`, or `{ exact: bytes }`.
The optional `context` supplies a parent deadline or cancellation signal.

The default `keyManagement: "protected"` keeps `alg` and key-management
parameters in the protected header. For `keyManagement: "pinnedUnprotected"`,
choose a `recipientAlgorithm` from the open policy's allowlist. The peer can
carry that `alg` in protected, shared, or recipient headers. `enc` stays protected.
An ECDH producer in General form with more than one recipient requires
`"pinnedUnprotected"` for its per-recipient ephemeral public keys.

The envelope is limited to 1,048,576 UTF-8 bytes. Headers and additional
authenticated data are each limited to 16,384 bytes. The encrypted key is limited
to 1,024 bytes per recipient. Every header set for a recipient has distinct
names. Direct key modes require one recipient. Selected-recipient failures
share `decryption_failed`. Structural refusals and whole-call deadlines retain
their own reasons.

`JweJsonResult` carries the protected header, its exact encoded representation,
algorithm, content encryption, serialization, plaintext and optional decoded
`object`. `aad` returns a defensive copy of the authenticated bytes or `null`.
Inspection shows the cryptographic and authorization status fields.

## Batch decryption

`JWE.decryptMany(items, policy, options)` decrypts a list of compact JWEs under one clock. It returns
`ok(results)` with one result for each item, in order, and `ok([])` for an empty list. Each result is the one
that `JWE.decrypt` gives for that token, so one bad item never changes another.

An item is exactly `{token, expected}`. `expected` follows the rules of
[protected members](#protected-members) and belongs to this token alone. The list and its byte tokens are
copied at the call. Do not change an `expected` object before the promise settles.

The policy has the members of `JWE.decrypt`, with these differences:

| Member | Value |
| --- | --- |
| `protected` | Exactly `{permitted}`. A name that is also in an item's `expected` makes that item `invalid_policy`. |
| `max_tokens` | 1 to 10,000 items. |
| `max_total_input` | 1 to 67,108,864 bytes: each token, and the JSON of each accepted `expected`. |
| `max_total_plaintext` | 1 to 67,108,864 bytes, computed from the length of each ciphertext. |

All three totals are checked before any resolver runs. The call itself fails, without results, in these cases:

| Cause | Error |
| --- | --- |
| A faulty policy or option | `invalid_policy` or `invalid_options` at `input` |
| A value that is not a list | `invalid_serialization` at `input` |
| A total above its limit | `limit` at `input` |
| The context or `timeout` ended before the items were counted | `deadline_exceeded` at `crypto` |

An item of another shape has the result `invalid_serialization`, and one with a faulty `expected` has
`invalid_policy`.

The resolvers of all items run at the same time. Custody starts when the last one has answered, or when
`resolve_timeout` ends. An item whose encrypted key has an impossible size needs neither.

| Budget | Items that are unfinished when it ends |
| --- | --- |
| `resolve_timeout` | Not checked yet: `deadline_exceeded` at `input`. Resolver unfinished: `key_resolver_failed` at `key`. |
| `unwrap_timeout` | No key delivered: `decryption_failed` at `crypto`. |
| `timeout` | `deadline_exceeded` at `crypto`. Finished items keep their results. |

Custody gets one call for each KeyHandle object, with all of its items. Return the same handle for the same
key: two handles make two calls. A custodian takes the whole group with
[`unwrapMany`](../guides/key-custody.md#unwrap-many-keys-in-one-call). At most 32 content decryptions run at
once.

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
`isNestedResult`) validate their respective types; `isKeyHandle` and
`isUnwrappedKey` check those capabilities. Header
nodes are frozen; `payload` and `plaintext` return fresh byte copies. JSON and
inspection show public facts only. Protected segments are received bytes,
never reserialized for verification or authentication.

Compact input and output are bounded to 1,048,576 bytes; protected JSON is bounded
to 16,384 bytes, depth four, and 64 members or array entries per container.
Duplicate names reject at every depth. Headers reject `crit` (`unsupported_critical_header`), `zip`
(`compression_unsupported`), and `jku`, `x5u`, and `b64` (`unsupported_header`)
regardless of value, and `jwk` outside [embedded keys](#embedded-keys). Protected
headers refuse floats and integers outside ±999,999,999,999,999. The compact
entry points take compact envelopes. For JWS JSON, use
[`JWS.signJson` and `JWS.verifyJson`](../guides/jose.md#exchange-a-jws-in-json-form).
Malformed framing,
headers, IVs, and tags retain their specific input errors; uniform failure covers
unwrap and authentication. Cryptography establishes envelope integrity;
callers supply trust, identity, claims, replay, and authorization policy.

## Declared reference differences

For JWS signing, the reference requires a two-argument function, while this package accepts any callable or a KeyHandle without changing wire bytes.

A function signer signals a deadline only with a branded error
whose reason is `deadline_exceeded`; an unbranded error with that reason gives
`signer_failed`. The reference also accepts a bare `deadline_exceeded` reason.

Decrypt releases the capability that a handle delivers, also when it arrives late. A handle's `unwrap`
returns this capability where the reference returns key bytes, so it opens A128GCM and A256GCM content only.
In a batch, a custodian's `deliver` takes the key itself, not a result.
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
`JoseProtectedHeader` type is the ordered-pair header that resolvers receive.
