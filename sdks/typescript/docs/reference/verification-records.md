# Verification records

`VerificationRecord` keeps the evidence of one accepted public-key signature in version 1 canonical
JSON. This page lists its functions, members, and limits. The [guide](../guides/verification-records.md)
has a complete program and explains what a record proves.

## Functions

Every function except `isVerificationRecord` is asynchronous and returns a Result.

| Function | Result |
| --- | --- |
| `fromVerification(verification, {directory?})` | A frozen, branded record, or `not_accepted`. |
| `encode(record)` | The record's exact bytes, after its digest and signature are checked again. |
| `decode(bytes)` | The record, or `invalid_record`. |
| `reverify(recordOrBytes)` | `true`, after the same checks as `decode`. |
| `digest(object)` | The unpadded Base64url SHA-256 of an object in [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) canonical JSON. |
| `isVerificationRecord(value)` | Whether this library made the record. |

`fromVerification` takes the Verification itself, made with `capture: true` by `verify`,
`Profile.verifyLabel`, or `WebBotAuth.verify` (one entry of `signatures`). A copy, a result without
capture, and a whole Web Bot Auth envelope return `not_accepted`.

`directory` is a branded discovery `Resolution` for the same key. An agent principal already supplies
these facts, so a given Resolution must agree with them. A held-key principal refuses one.

## Members

The bytes hold one object with `digest` and `record`. `digest` is the digest of `record`.

| Member of `record` | Value |
| --- | --- |
| `version` | `1` |
| `outcome` | `"accepted"` |
| `algorithm` | The HTTP algorithm, or `["jws", name]` for a JOSE selection. |
| `base` | The exact signature base, in Base64url. |
| `signature` | The signature, in Base64url. |
| `covered` | The covered component identifiers, in order. |
| `key` | The public JWK members with any restrictions. A PSS-only RSA key has `spki` and its restrictions. |
| `thumbprint` | The [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) SHA-256 thumbprint of `key`. |
| `profile` | The profile name, its `revision`, and any extension members. Without a `revision`, it is the stamp's `source`, or `"RFC9421"`. |
| `directory` | `{fetched_at, origin}` of the key's source, or null. |

## Checks and limits

`decode` accepts only the bytes that `encode` produces. Another member order, spacing, number
spelling, or Base64url spelling, a duplicate or unknown member, and a record that fails one of these
checks return `invalid_record` without further detail:

- The digest matches `record`, and the thumbprint matches `key`.
- `covered` matches the components in `base`, and an `alg` parameter there matches `algorithm`.
- The profile and directory facts are well formed.
- The key permits the algorithm, and the signature verifies over `base`.

| Input | Limit |
| --- | --- |
| Encoded record | 2,097,152 bytes |
| Signature base | 1,048,576 bytes |
| Signature | 1,024 bytes |
| PSS-only key, as DER | 16,384 bytes |
| Nesting, containers | 8 levels, 1,024 containers |
| Members of an object, entries of an array | 16, 256 |

`digest` takes a plain object of null, booleans, safe integers, well-formed strings, arrays, and plain
objects, at most 32 levels deep. It refuses any other value, such as `undefined`, a fraction, or a
class instance, with `invalid_record`. A digest alone does not verify a signature.
