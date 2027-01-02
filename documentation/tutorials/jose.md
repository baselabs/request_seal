<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign JWS and encrypt JWE envelopes

Follow this tutorial to sign and encrypt JOSE envelopes in Elixir. It builds a compact JWS,
encrypts it inside a JWE, and verifies both envelopes before reading the payload. It also covers
flattened and General JWS and JWE JSON.

Install RequestSeal from the [README](../../README.md#installation), then run these blocks in
`iex -S mix`; no framework is needed. Sources:
[RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html),
[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html), and
[RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html).

## 1. Sign and verify JWS

Match the partner's exact protected `alg`. For `Ed25519`, generate or import custody with
`{:jws, "Ed25519"}` and set the signing header, policy allowlist and resolver answer to
`"Ed25519"`. The example uses `EdDSA` for a partner that still requires it. A handle and its
policy accept only their configured spelling. See [RFC 9864, Section 2.2](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2).

```elixir
{:ok, jose_handle} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
{:ok, jose_key} = RequestSeal.Custody.public_key(jose_handle)
{:ok, token} = RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}], "signed payload", jose_handle)
```

Trust the public key and allow only EdDSA when verifying:

```elixir
jws_policy = %{
  algorithms: ["EdDSA"],
  timeout: 5_000,
  protected: %{expected: %{}, permitted: ~w(kid typ cty x5c), embedded_key: :refuse},
  key_resolver: fn %{algorithm: "EdDSA"} ->
    {:ok, %{algorithm: "EdDSA", key: jose_key}}
  end
}

{:ok, result} = RequestSeal.JOSE.JWS.verify(token, jws_policy)
result.payload
# => "signed payload"
```

HTTP and JOSE algorithm tokens are separate; `{:jws, "EdDSA"}` binds this handle to JOSE. `JWS.sign_protected/4` accepts your serialized protected JSON when exact protected bytes matter. The resolver selects trusted key material; `kid` and `x5c` alone confer no trust.

JWS ES256 and ES384 signatures use fixed-width `r || s`. For a peer that sends a detached
ECDSA signature in DER, use `RequestSeal.Crypto.convert_ecdsa_signature/4` before passing the
signature bytes to the verifier. See [convert and verify a DER signature](../how-to/converting-ecdsa-signatures.md).

## 2. Encrypt the signed envelope and verify the inner signature

```elixir
{:ok, wrapping_handle} = RequestSeal.Custody.Local.generate({:jwe, "A256KW"}, [])

{:ok, encrypted} =
  RequestSeal.JOSE.JWE.encrypt(
    [{"alg", "A256KW"}, {"enc", "A256GCM"}],
    token,
    wrapping_handle
  )
```

Select the trusted wrapping key and verify the inner signature after decryption:

```elixir
jwe_policy = %{
  algorithms: ["A256KW"],
  encryption: ["A256GCM"],
  max_plaintext: 1_048_576,
  timeout: 5_000,
  resolve_timeout: 1000,
  unwrap_timeout: 1000,
  protected: %{expected: %{}, permitted: ~w(kid typ cty)},
  key_resolver: fn %{algorithm: "A256KW"} ->
    {:ok,
     %{
       algorithm: "A256KW",
       key: wrapping_handle
     }}
  end
}

{:ok, decrypted} = RequestSeal.JOSE.JWE.decrypt(encrypted, jwe_policy)
{:ok, inner} = RequestSeal.JOSE.JWS.verify(decrypted.plaintext, jws_policy)
inner.payload
# => "signed payload"
:ok = RequestSeal.Custody.release(wrapping_handle)
:ok = RequestSeal.Custody.release(jose_handle)
```

The wrapping key stays in its sensitive custody holder. Encryption uses fresh content-encryption keys and
IVs from the CSPRNG. `RequestSeal.JOSE.Nested.verify/4` also supports one-level JWS-in-JWE verification
with explicit outer/inner policies and `content_types: ["JWS"]` when the outer protected header declares
`cty: "JWS"`. The envelope above omits `cty`; add `{"cty", "JWS"}` to the JWE header before using
`Nested.verify/4`, or it rejects with `:content_type_mismatch`.

The inner JWS may itself carry a non-JOSE `cty` such as `application/json`; only values that name another
JOSE envelope (`application/jose`, `application/jose+json`, `application/jws`, `application/jwe`, or RFC
7519's `application/jwt`, with RFC 7515 Section 4.1.10's abbreviation rule) reject as `:nesting_depth`,
because `Nested` verifies exactly one level. Decryption withholds all plaintext until AEAD authentication
succeeds. Recipient integrity alone does not establish sender origin, identity, or request association.

## Decrypt with a recipient key handle

For RSA-OAEP or ECDH-ES, keep the recipient's private key in an algorithm-bound custody
handle and return that handle from the key resolver. [Decryption keys](../topics/security/key-custody.md#decryption-keys)
shows generation, the import alternative, the startup health check, and why a released handle fails
exactly like a forged message.

## ECDH recipients

The ECDH-ES family accepts `RequestSeal.PublicKey` recipients on P-256, P-384, or X25519 ([RFC 7518
§4.6](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6),
[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html)). Import EC JWKs or OKP JWKs with
`crv: "X25519"`; raw X25519 material is `{:x25519, public_bytes}` with exactly 32 bytes. X25519
cannot verify a signature. An imported X25519 key must be the reduced value of
[RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748.html#section-5), which every key generator
produces. Another encoding of the same key returns `:invalid_key`. A received `epk` may use any encoding.

For encryption, supply the public key to `JWE.encrypt/3`. Each call generates a fresh ephemeral
private key inside its sensitive worker. Direct `ECDH-ES` derives the CEK; the +KW variants derive a
KEK and wrap a separately generated CEK with RFC 3394. The protected header gains the public `epk`,
and additions cannot replace any caller member. Function recipients are refused for this family.

Optional protected `apu` and `apv` remain canonical Base64url in the header. Their decoded values
are each at most 1,024 bytes and must differ when both members are supplied. On decryption,
malformed points or parties reject as `:invalid_header` before resolution. The resolver returns a
handle bound to the exact selected ECDH family member; a wrong curve, released handle, zero X25519
agreement, or failed unwrap ends `:decryption_failed`, with no plaintext.

`KeyManagement.agree/4` is the primitive for caller-owned protocol work.
It accepts decoded parties and returns the CEK, encrypted key, and public header
additions. `KeyManagement.wrap/4` continues to admit only RSA-OAEP and AES-KW.
Primitive support for published CBC agreement stages does not enable CBC in JWE.

## Options and bounds

JWS algorithms are `RS256`, `PS256`, `PS384`, `PS512`, `HS256`, `ES256`, `ES384`, `EdDSA`,
and `Ed25519`.
JWE encryption uses `RSA-OAEP-256`, `RSA-OAEP`, `A128KW`, `A256KW`, `ECDH-ES`,
`ECDH-ES+A128KW`, or `ECDH-ES+A256KW`; decryption also admits `A128GCMKW`, `A256GCMKW`, and
`dir`; content encryption is `A128GCM` or `A256GCM`.

Choose exact algorithm allowlists, explicit protected-member choices, timeout, resolve and unwrap
budgets, content-encryption algorithms, and maximum plaintext. Compact envelopes are at most 1 MiB,
protected JSON at most 16 KiB and depth four. Base64url is canonical and unpadded. Duplicate JSON
members and floats reject. Compression, the `jku` and `x5u` key headers,
`b64`, and `crit` are unsupported. An embedded signature `jwk` requires explicit JWS policy; `x5c`
is uninterpreted and must be named by the protected-member policy. To check a compact JWS whose
payload travels separately, use
[`verify_detached/3`](#inspect-verify-detached-bytes-or-require-a-quorum).
Use the [JWS JSON functions](#exchange-a-jws-in-json-form) or [JWE JSON functions](#exchange-a-jwe-in-json-form) for JSON envelopes.

These raw JOSE calls authenticate envelopes. For issuer binding, JWT claim rules, and freshness, use the [JWT guide](../how-to/verifying-jwts.md). Tests use Node WebCrypto as an independent verifier, in addition to published vectors and local cryptography.

## Explicit protected context

Verification/decryption policies require `protected`. For JWE it is exactly `%{expected: public_context,
permitted: names}`; JWS also requires `embedded_key: :refuse | :require`. Each expected member must be
present and exactly equal as decoded JSON. Absence and difference both produce `:protected_mismatch`,
layer `:input`. Every member must be read by RequestSeal for the selected algorithm, expected, or
permitted; others produce `:unexpected_member`, layer `:input`.

In particular, name `kid`, `typ`, `cty`, and `x5c` when the application accepts them. `x5c` is passed to
the resolver without certificate path validation.

Expected context is at most 64 string keys and 16,384 serialized bytes; permitted is a unique list
of at most 64 strings. Overlap and naming library-read members are invalid policy. JWE reserves
`alg`, `enc`, `iv`, `tag`, `epk`, `apu`, and `apv`; JWS reserves `alg` and `jwk`. Empty
expectations are valid; selecting complete public context is the consumer's responsibility.

Admission checks compact/header refusals and algorithm selection first. JWE then checks content
structure and public key-management params, followed by member set and expected values.
Encrypted-key width is recorded here. Width failures still receive the member and expectation
checks, then bypass resolution and unwrap (including every RFC 3394 round). They run content
authentication under a fresh random CEK and end `:decryption_failed` /`:crypto`. Malformed GCMKW
iv/tag retain their input reason even with a wrong encrypted-key width.

All checks before authentication read untrusted data. A forged header matching
every expectation can reach the resolver and custody. Resolvers must have no
authorization, replay-consumption, or other trusted side effects. Expected
values are public context; a boundary that considers the mismatch predicate
sensitive must normalize that refusal. Plaintext stays private until AEAD and
key-management success both hold.

## Embedded signature keys

Under `embedded_key: :refuse`, `jwk` rejects, and resolvers may return only a public key or a `:verify`
custody handle. A resolver cannot return a key closure. For the RFC 9449 DPoP key primitive, select
`:require`. The protected `jwk` must be a public RSA object (only `kty`, `n`, `e`, 2,048 to 8,192 bits),
EC object (only `kty`, `crv`, `x`, `y`, P-256/P-384), or OKP Ed25519 object (only `kty`, `crv`, `x`).

Private fields, extra metadata, oct, X25519, missing fields, nonobjects, and import failures give
`:invalid_header`/`:input`. Shape is checked before algorithm binding; a valid incompatible key gives
`:algorithm_mismatch`/`:key`. Both precede resolution.

The resolver receives the imported `embedded_key` in addition to `algorithm` and `header`. Return
exactly `{:ok, %{algorithm: alg, key: :embedded}}` to accept it, or `:error` to reject. Under
`:require` every other resolver key is refused; under `:refuse` the `:embedded` sentinel is refused.
The signature uses the embedded key over the unchanged protected bytes. This supplies only DPoP's
key primitive ([RFC 9449 §4.2 to 4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)); the
application still checks method, URI, timestamps, identifiers, token binding, and replay.

## Decryption budgets and batch opens

All three budgets are required integers, 1 to 300,000 ms, with
`resolve_timeout + unwrap_timeout < timeout`. At call start t0, R is `t0 + resolve_timeout`, D is
`t0 + timeout`, and each group's U is actual resolution completion plus `unwrap_timeout`. Size the
reserve before D for the maximum ciphertext and workload.

| Unfinished work | Deadline | Reason / layer |
| --- | --- | --- |
| Admission | R | `:deadline_exceeded` / `:input` |
| Resolver | R | `:key_resolver_failed` / `:key` |
| Unwrap | U | `:decryption_failed` / `:crypto`, after fallback AEAD |
| Content authentication | D | `:deadline_exceeded` / `:crypto` |

`JWE.decrypt_many/2` accepts a list of exactly `%{token: bytes, expected: map}` items. Its policy
contains the decryption choices above, `protected` with only `permitted`, and required `max_tokens`
(1 to 10,000), `max_total_input`, and `max_total_plaintext` (1 to 67,108,864 bytes each). Expected
context belongs to each item. Aggregate limits are checked across the whole batch before key work;
input includes serialized expectations and plaintext limits count ciphertext widths. Empty input
returns `{:ok, []}`.

A guard owns the cancellation boundary and creates the registry with itself as heir. A coordinator
processes bounded control messages; sensitive preflight and range workers hold input, handles and content
keys. The range count is at most min(n, 32, online schedulers). Each admitted width-valid token starts
its resolver immediately. All resolver end notices precede custody creation. Groups use a handle digest
and full handle equality, and each group unwraps once into range-owned aliases.

Accepted deliveries survive later group failure; unsettled positions authenticate under their prepared
fallback. The public result remains withheld until finalization.

The policy excluding single-open `protected.expected` is at most 4,096 words, including function
environments. Each expectation is at most 4,096 words and 16,384 bytes of binaries in total. Each
permitted UTF-8 name is at most 16,384 bytes, checked before scanning it. Exceeding an expectation bound
is positional `:invalid_policy` in a batch; exceeding a policy or name bound is outer `:invalid_policy`.
Single open reports all three as `:invalid_policy`. Shared occurrences count individually.

A resolver with a large keyring captures a registered name, ETS table or `persistent_term` key. A
returned handle also has 4,096-word and 16,384-binary-byte bounds, including any reference closure
environment; an oversized answer is that item's `:key_resolver_failed`.

F is D + 100 ms. Teardown has B(n) = 20 ms + 15 microseconds per item, with n initially zero and
published when cardinality is accepted. The caller's wait-end is bounded by F + B(n), even with a
suspended guard. Cleanup and caller-owned telemetry handlers follow that stamp. The guard reacts to
caller notice ownership or F before dequeuing another message, kills the coordinator, and sweeps the
inherited registry once. Private heir notices observe callback completion without copying callback exit
reasons.

Children check caller ownership and their deadline immediately before invoking callbacks. Arbitrary
unlinked descendants created by caller code remain its responsibility.

At most n + 35 library-owned processes are alive simultaneously, 2n + 35 are
created over a call, and n + 3 ETS tables coexist, with one two-cell atomics
array. Single open uses six processes and five tables over its lifetime. These
are transient costs of isolating cancellation and custody.

Malformed items and invalid expectations are positional errors. Invalid policy,
a nonproper list, aggregate limits, or missing finalization are outer errors
with no result list. See `RequestSeal.JOSE.JWE.decrypt_many/2` for the complete
reason lists. When no deadline or custodian lifecycle change occurs, batch
results equal individual decryption under the corresponding item policies.

`[:request_seal, :jose, :content_authentication]` records once when each real AEAD returns and emits
after teardown, with only `outcome: :ok | :failed` and no measurements.
`[:request_seal, :jose, :decrypt_many]` has only `count`, `groups`, `failed`, and
`deadline_exceeded` measurements and empty metadata. Every custody unwrap event has only `duration`
and `items` measurements, with no per-item outcome.

## Errors

`RequestSeal.JOSE.Error` carries bounded reasons and no input text. `:invalid_signature` rejects a JWS
mismatch. `:decryption_failed` covers key unwrap and AEAD failure without releasing partial plaintext.
`:unexpected_member` and `:protected_mismatch` reject public context before resolution.
`:detached_payload` rejects empty JWS payloads. `:algorithm_not_permitted`, `:invalid_options`, and
`:limit` require a supported explicit contract or smaller input.

`:unknown_key` and `:key_resolver_failed` come from your resolver; `Nested` adds `:content_type_mismatch`
and `:nesting_depth`; a failing custody wrap operation is `:signer_failed`. Only `:deadline_exceeded` is
retryable. Each function's documentation lists the exact reasons it can return.

Module docs: `RequestSeal.JOSE`, `RequestSeal.JOSE.JWS`, `RequestSeal.JOSE.JWE`,
`RequestSeal.JOSE.Nested`, `RequestSeal.JOSE.KeyManagement`, `RequestSeal.JOSE.Error`.

## Decode an object

`RequestSeal.JOSE.decode_object(bytes, max_bytes: limit)` parses decoded JSON bytes as one strict
UTF-8 object. It does not authenticate bytes. Use an explicit byte limit from 1 through 1,048,576.
Duplicate members and floats reject, containers have at most 64 entries and four levels, strings and
member names have at most 16,384 bytes, and integers are within ±999,999,999,999,999. Invalid
options return `:invalid_options`, malformed objects return `:invalid_header`, duplicate names
return `:duplicate_member`, and exceeded bounds return `:limit`, all at layer `:input`.

Set `content: :object` on a JWE decryption policy to decode after authentication. A successful
result keeps `plaintext` and adds `object`; a decode failure returns only the decoder error. It
applies to single and batch decryption. Omitting `content:` or selecting `:binary` leaves
`object: nil`. The object byte budget is `max_plaintext`.
[Strict object content](../how-to/json-object-content.md) shows runnable success and rejection
examples, including batch positions.

## Inspect, verify detached bytes, or require a quorum

Use `JWS.peek/1` if you need an untrusted header to select a local policy.
Only a successful verification authenticates the payload.

```elixir
{:unverified, peeked} = RequestSeal.JOSE.JWS.peek(token)
peeked.header["alg"]
# => "EdDSA"
```

For a detached signature, supply the exact bytes from the transport. This
example removes the payload segment as described in
[RFC 7515 Appendix F](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-F).

```elixir
[protected, _payload, signature] = String.split(token, ".")
detached = protected <> ".." <> signature

{:ok, detached_result} =
  RequestSeal.JOSE.JWS.verify_detached(detached, "signed payload", jws_policy)
```

Pin each signer's public key and exact algorithm under its protected `kid`.
Every token must verify over the same payload. A signer with several IDs
counts once, by [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) thumbprint.

```elixir
payload = "signed payload"
{:ok, first_handle} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
{:ok, second_handle} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
{:ok, first_key} = RequestSeal.Custody.public_key(first_handle)
{:ok, second_key} = RequestSeal.Custody.public_key(second_handle)

{:ok, first_token} =
  RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}, {"kid", "first"}], payload, first_handle)

{:ok, second_token} =
  RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}, {"kid", "second"}], payload, second_handle)

{:ok, quorum_result} =
  RequestSeal.JOSE.JWS.verify_quorum([first_token, second_token], %{
    signers: %{
      "first" => %{algorithm: "EdDSA", key: first_key},
      "second" => %{algorithm: "EdDSA", key: second_key}
    },
    mode: {:threshold, 2},
    protected: %{expected: %{}, permitted: [], embedded_key: :refuse},
    timeout: 5_000
  })

:ok = RequestSeal.Custody.release(first_handle)
:ok = RequestSeal.Custody.release(second_handle)
```

To require a particular protected type from
[RFC 7515 Section 4.1.9](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.9),
set `protected.expected` to a map containing the exact `"typ"` value.

## Exchange a JWS in JSON form

Use `RequestSeal.JOSE.JWS.sign_json/3` and `RequestSeal.JOSE.JWS.verify_json/3` for
[RFC 7515 Section 7.2](https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2).
Choose `:flattened` for one signer or `:general` for 1 to 32 signers. Flattened
verification takes the compact verification policy. General requires every
configured signature in order and gives no per-signature breakdown on failure.
Both return the payload once, with protected evidence for each verified slot.

Keep the payload member for attached use. For detached use, sign with `detached: true`
and verify with `detached_payload: payload`. An empty payload works in both forms
with an unassigned signing handle. A purpose-assigned handle refuses to sign an
empty payload. Either handle type can verify one when the policy matches.

```elixir
payload = "artifact manifest"
{:ok, key} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
{:ok, public} = RequestSeal.Custody.public_key(key)

signer = %{
  key: key,
  protected: {:pairs, [{"alg", "EdDSA"}]},
  header: [{"kid", "manifest"}]
}

{:ok, envelope} =
  RequestSeal.JOSE.JWS.sign_json(payload, [signer], serialization: :general, detached: true)

slot = %{
  algorithms: ["EdDSA"],
  protected: %{expected: %{}, permitted: [], embedded_key: :refuse},
  key_resolver: fn _ -> {:ok, %{key: public, algorithm: "EdDSA"}} end
}

{:ok, json_result} =
  RequestSeal.JOSE.JWS.verify_json(
    envelope,
    %{timeout: 5_000, signatures: [slot]},
    serialization: :general,
    detached_payload: payload
  )

:ok = RequestSeal.Custody.release(key)
```

Set a pinned key or protected expectation for each position when signers
have distinct roles. Unprotected fields such as the example's `kid` are inert.
The result's `signatures` list includes each selected algorithm, decoded
protected header, and original encoded protected segment. Inspection shows
only verification status.

The envelope and each signing input are limited to 1 MiB. Detached envelopes
must also fit that limit with the encoded payload member restored. Each header
is limited to 16 KiB, four container levels, and 64 entries per container.
Use one `timeout` in milliseconds for the whole operation.

For fresh keys use [generation and derivation](../topics/security/key-generation-and-derivation.md);
for changed 1.x call shapes see [the 2.0 upgrade](../how-to/upgrading-to-2.0.md).


## Exchange a JWE in JSON form

Use `RequestSeal.JOSE.JWE.encrypt_json/4` and `RequestSeal.JOSE.JWE.decrypt_json/3`
for [RFC 7516 JSON serialization](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2).
General encryption sends the same content to several recipients. General
decryption opens one configured recipient. Its zero-based index comes from
the caller's configuration. Flattened uses a single recipient and takes no index.

The default AAD policy requires that the wire omit `aad`. Use `:present` to require
authenticated AAD or `{:exact, bytes}` to require its exact decoded value. Add AAD
to the producer as nonempty bytes. The open result releases the plaintext and
decoded AAD after authentication and the AAD policy check.

```elixir
{:ok, first} = RequestSeal.Custody.Local.generate({:jwe, "A256KW"}, [])
{:ok, second} = RequestSeal.Custody.Local.generate({:jwe, "A256KW"}, [])

{:ok, sealed} =
  RequestSeal.JOSE.JWE.encrypt_json(
    [{"alg", "A256KW"}, {"enc", "A128GCM"}],
    "artifact manifest",
    [%{key: first}, %{key: second}],
    serialization: :general,
    aad: "manifest version 3"
  )

policy = %{
  algorithms: ["A256KW"],
  encryption: ["A128GCM"],
  max_plaintext: 1_024,
  timeout: 5_000,
  resolve_timeout: 1_000,
  unwrap_timeout: 1_000,
  protected: %{expected: %{}, permitted: []},
  key_resolver: fn _ -> {:ok, %{algorithm: "A256KW", key: second}} end
}

options = [serialization: :general, recipient: 1, aad: {:exact, "manifest version 3"}]
{:ok, opened} = RequestSeal.JOSE.JWE.decrypt_json(sealed, policy, options)

changed =
  sealed
  |> :json.decode()
  |> Map.put("aad", Base.url_encode64("manifest version 4", padding: false))
  |> :json.encode()
  |> IO.iodata_to_binary()

{:error, %{reason: :decryption_failed}} =
  RequestSeal.JOSE.JWE.decrypt_json(changed, policy, options)

:ok = RequestSeal.Custody.release(first)
:ok = RequestSeal.Custody.release(second)
```

The default `key_management: :protected` requires a protected `alg`. To open
a peer envelope that uses an unprotected `alg`, set
`key_management: :pinned_unprotected` and choose `recipient_algorithm` from
your existing allowlist. The resolver receives the protected header and the
configured algorithm. Unprotected labels do not select the recipient.
