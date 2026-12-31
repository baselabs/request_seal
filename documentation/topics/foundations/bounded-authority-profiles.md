<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Bounded Authority profile wire contracts

Use this reference to implement a client or verifier for the Bounded Authority
request, response, and service profiles. These profiles use
[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) for HTTP signatures,
[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) for content digests, and
[RFC 8941](https://www.rfc-editor.org/rfc/rfc8941.html) for Structured Fields.

## Shared encoding and trust

Each message carries exactly one `Signature-Input` header and one `Signature`
header. Both must have the profile's sole member label. The input member uses
a canonical inner list with the component identifiers in the orders below.
The signature member has no parameters and carries one 64-byte Ed25519
signature in padded standard Base64, enclosed in colons. Sign the RFC 9421
base with Ed25519. Join the base lines using LF with no final newline.

Each covered body has a `Content-Digest` header in the exact form
`sha-256=:<padded standard Base64>:`. The decoded digest is 32 bytes and
must re-encode to the same characters. Compute it on the retained body
bytes, including the empty string for reads. Header names are
case-insensitive. The component identifiers use the lowercase spelling shown
below. Fields owned by a profile occur in headers, with one occurrence per
required or present optional field.

Requests use origin form. Set `@target-uri` to the configured canonical HTTPS
origin plus the raw path and query. The origin is at most 512 bytes and has
a lowercase host or canonical bracketed IPv6 address. Include the decimal
port only when it differs from 443. The origin has no userinfo, path, query,
fragment, percent escapes, whitespace or control characters. Preserve an
empty query marker when the exact request target is available.

`created` and `expires` are Unix seconds encoded as unsigned decimal
integers from 0 to 9,999,999,999 with no leading zeros. The expiry comes
1 to 300 seconds after creation. The verifier checks all three inequalities:

```text
created <= now + skew
now < expires + skew
now - skew <= created + 300
```

A verifier accepts trusted clock seconds from
0 to 253,402,300,799 or a closed interval within those bounds. It uses the
upper endpoint of an interval. The configured skew is 0 to 86,400 seconds.
A signer uses an integer clock, a default lifetime of 60 seconds and, for
requests, a default nonce of 24 base64url characters from
18 random bytes.

A nonce is 1 to 128 ASCII bytes from `A-Z a-z 0-9 . _ ~ -`. A key identifier
is 1 to 128 ASCII bytes from the alphabet listed for the profile. The
verifier resolves it synchronously to a trusted Ed25519 public key and a
1 to 256-byte principal. Policy selects whether to permit the published
RFC 9421 test keys. A resolver may supply a credential identifier of 1 to
256 bytes and a purpose atom. If supplied, the purpose must match the one
required by the policy. The response policy requires an unpurposed key.
Resolved key identifiers, purposes, and principals are local trust inputs.

Unless stated otherwise, the profile limits each of its field values to
1 to 4,096 bytes. The request target and message also obey
`RequestSeal.Message` limits. Signing takes a caller-owned Ed25519 key handle.
It accepts optional `issued_for` and `deny` keys in the spec. The specified
purpose must equal the handle's purpose. Verification returns attributed
identity and covered facts with `authorization: :not_evaluated`.

## Authority request

Use label and tag `ba-authority`. The ordered parameters are
`created`, `expires`, `nonce`, `keyid`, `alg="ed25519"`, and
`tag="ba-authority"`. Nonce and key identifier are Structured Field strings.
The key identifier alphabet is `A-Z a-z 0-9 . _ : @ / -`.

An empty-body GET uses this ordered list:

```text
("@method" "@target-uri" "bounded-authority-version" "bounded-authority-installation" "content-digest")
```

POST and PATCH use this list, followed by `"ba-grant" "ba-proof"` inside
the list if either is present. Both fields of the pair must be present.

```text
("@method" "@target-uri" "content-type" "content-digest" "bounded-authority-version" "bounded-authority-installation" "idempotency-key")
```

| Field | Value |
| --- | --- |
| Bounded-Authority-Version | Calendar date in `YYYY-MM-DD` form, optionally followed by a dot and a positive decimal integer with no leading zeros. At most 65,536 bytes. |
| Bounded-Authority-Installation | Lowercase hexadecimal UUID in 8-4-4-4-12 form, a dot, then a positive decimal epoch of at most 18 digits with no leading zeros. |
| Content-Type | One nonempty field on POST and PATCH. Its bytes also obey HTTP field and signature-base rules. |
| Idempotency-Key | Required on POST and PATCH. 1 to 255 printable ASCII bytes, with spaces only in the interior. |
| BA-Grant and BA-Proof | Optional on POST and PATCH. Each value is three nonempty unpadded base64url-alphabet segments separated by dots, at most 65,536 bytes. |

GET refuses idempotency, grant and proof headers. The version, installation,
idempotency, grant, proof, digest and signature fields cannot appear in
trailers. Mutations also refuse Content-Type in trailers. The signer
appends the profile fields and digest to an unsigned message.

The request stamp is `{:baselabs, :authority}`. It includes the installation
string, `kind: :read | :mutation` and `grant: true | false`. Treat a grant and
its proof as opaque values for the application's separate authorization step.

## Authority response

Use label and tag `ba-authority-response`. The ordered parameters are
`created`, `expires`, `keyid`, `alg="ed25519"`, and
`tag="ba-authority-response"`. Use the authority request key identifier
alphabet. There is no response nonce.

Start the component list with these identifiers:

```text
"@status" "content-type" "content-digest" "bounded-authority-version" "request-id" "bounded-authority-provenance"
```

Append `"location"` if present, then `"retry-after"` if present. End
the list with the following related-request components, in order:

```text
"@method";req "@target-uri";req "content-digest";req "signature";req;key="ba-authority"
```

The response requires a retained, nonempty body and one Content-Type
(up to 65,536 bytes). Its related request is the retained request with
a matching body digest and exactly one canonical `ba-authority` signature
and input member. The response covers the request's actual Signature
member, so two requests with the same method, URI and digest can still
have distinct response bindings. Verify the request separately on receipt.

The version has the request grammar. Request-Id is `req_` followed by
exactly 26 lowercase base32 characters (`a-z` and `2-7`). Location is
`/api/operations/` followed by one or more `A-Z a-z 0-9 . _ ~ -` bytes,
up to 2,048 bytes total. Retry-After is an unsigned decimal delay in
seconds, from 0 to 9,999,999,999 with no leading zeros.

Bounded-Authority-Provenance is a canonical RFC 8941 dictionary of at most
512 bytes with exactly these ordered string members and no parameters:

| Member | Value |
| --- | --- |
| `operation` | 1 to 128 bytes matching `[a-z][a-z0-9_]*(\.[a-z0-9_]+)*` |
| `tenant`, `consumer_identity`, `consumer_credential` | Lowercase hexadecimal UUIDs in 8-4-4-4-12 form, for 36 bytes each |
| `build` | 40 lowercase hexadecimal digits |
| `contract` | `current-v` followed by three nonempty decimal digit groups separated by dots, at most 64 bytes total |

The response forbids any of its covered fields and either signature field
in trailers. The related request forbids digest and signature fields in
trailers. The response stamp is `{:baselabs, :authority_response}` with
the status and the six provenance values. Response replay is
`:not_required`.

## Service request

Use label and tag `ba-management`. The ordered parameters are
`created`, `expires`, `nonce`, `keyid`, `alg="ed25519"`, and
`tag="ba-management"`. Use the shared nonce grammar and key identifier
alphabet `A-Z a-z 0-9 . _ ~ : -`.

```text
("@method" "@target-uri" "content-digest")
```

GET requires an empty body and no idempotency key. POST appends
`"idempotency-key"` to the list and requires exactly one header occurrence
with the same grammar as a nonce. Content-Type has no profile rule.
The digest, idempotency and signature fields cannot occur in trailers.
The signer may reuse an existing canonical Content-Digest if it matches
the body. It appends the idempotency key for a POST and both signature
fields. The stamp is `{:baselabs, :service}` with `kind: :read | :mutation`.

## Verification refusals

Each entry in the table has layer `:profile` unless specified. Only
`:invalid_header` supplies a detail. Its detail is the field name as a
snake_case atom.

| Reason | Condition |
| --- | --- |
| `:method_not_permitted` | Request method outside the profile's read and mutation sets |
| `:target_mismatch` | Request uses a different origin or target form |
| `:origin_mismatch` | Plug's selected origin differs from the policy before verification |
| `:unexpected_label` | Paired members have a different label, or signing would add a second signature under another label |
| `:invalid_signature_params` | Input contains a different component or parameter order, set, value, or wire spelling |
| `:invalid_header` | Required profile field missing, repeated, malformed or too long, an owned field in trailers, or an existing field the signer owns |
| `:window_exceeded` | Expiry precedes or equals creation, or the window exceeds 300 seconds |
| `:body_not_empty`, `:body_required` | A read has body bytes, or an authority response has an empty body |
| `:idempotency_key_required`, `:unexpected_idempotency_key`, `:invalid_idempotency_key` | A mutation lacks a key, a read carries one, or its bytes fail the profile grammar |
| `:unexpected_grant`, `:incomplete_grant` | An authority read carries either field, or a mutation supplies only one of the pair |
| `:invalid_keyid`, `:invalid_nonce` | Signing values fail the profile grammar |
| `:invalid_related_request` | A response has no retained related request with a single `ba-authority` signature and input member |
| `:test_key_rejected` | The resolver returned a published test key and policy rejects it |

A second dictionary member returns `:limit` at `:input`. Duplicate or
unpaired members and invalid Structured Fields use the core `:fields`
reasons. Signing an already used label returns `:label_in_use` at
`:fields`. A signing clock outside the wire range returns `:invalid_clock`
at `:freshness`. Changed signed content or related-request bytes can
return `:invalid_signature` at `:crypto`. A canonical digest that
disagrees with the retained body returns `:digest_mismatch` at `:content`
when the digest check is reached. See the [error reference](../security/errors.md)
for core input, key, cryptography, freshness and replay errors.

## Plug targets and replay

Plug reconstructs the target from the trusted origin, path and query
available on the connection. It reconstructs both `/x?` and `/x` as
`/x`, so a signature for `/x?` is refused and one for `/x` can verify
when the request is sent as `/x?`. A changed nonempty query changes
the signature base. Use an exact retained request outside Plug when an
empty query marker must be authenticated.

Configure [replay protection](../security/replay-protection.md) on the
request policy to claim a nonce or operation after verification. Scoped
operation identifiers must be drawn from the read component list, with
no duplicates. For credential scope the resolver must supply a credential
identifier. Plug requires verification to spend the claim before it
admits the request.
