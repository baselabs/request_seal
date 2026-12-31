# 0041: Bind key use to purpose and signing admission

Status: Accepted

## Context

[RFC 9421 Section 3.2.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-3.2.1)
leaves application requirements to the caller. A valid signature can
authenticate bytes while using a key assigned to a different purpose.
[NIST SP 800-57 Part 1 Rev. 5 Section 5.2](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
describes limiting a key's purpose.

## Decision

Retain each key's exact algorithm and trusted purpose in custody. The handle
exposes the operation family and purpose for selection. Built-in custodians
verify the binding before key use. The facade reads the retained algorithm
and purpose through `binding/2` when available, or `signing_assignment/2`
otherwise, including for requests with omitted purpose. Either interface
supports signing and verification within the custodian. Assigned verification
requires `verify/5`. Without `verify/5`, an assignment-aware custodian can
verify only an unassigned reference through the public key and assignment
returned together by `binding/2`. Providers with neither assignment interface
retain legacy behavior for unassigned operations.
SSH custody retains its assignment and socket path in a sensitive process
and controls socket operations from there. A binding read reports held public
facts and an RFC 7638 thumbprint when public material exists. SSH binding reads
confirm current agent membership. SSH construction proves possession with the
same fresh challenge form as `Custody.confirm/3`. Confirmation compares
thumbprints, then signs the ASCII domain `request-seal custody confirmation v1`,
a zero byte, and 32 random bytes. Verifying its proof uses the held public
material without changing ordinary JWK restrictions. Gated keys refuse the
challenge.

An assigned signing key
requires the matching purpose and protocol for both operations. An omitted
or nil purpose works for an unassigned key. Assigned keys accept canonical
HTTP bases or compact JWS signing inputs according to their retained family.
Raw use refuses. An assigned JWS key cannot sign or verify an HTTP message,
including verification through a public key with a trusted JWS assignment.
Existing unassigned custody continues to support raw use and explicitly
selected JWS algorithms in HTTP. Gated keys require a valid HTTP base for
both operations even with no purpose. For HTTP public keys, the policy purpose
must equal the resolver's trusted assignment. Purposes stay outside the wire
format.
Accept-Signature takes the purpose from the trusted chooser, and Web Bot Auth
takes it from the caller's signing specification. Dedicated MAC handles
require the matching purpose even when nil. The MAC itself covers the same
framed bytes regardless of the purpose.

Local HTTP signing may require approval inside the sensitive key process.
An existing HTTP signing handle can be wrapped for the same approval. The
wrapper reads the retained binding and, for SSH, live membership before
admission. Keeping the inner handle permits direct use of the key.
A gate validates the typed HTTP Inner List, derived values, component
applicability and field serialization before extracting any parameter value.
Direct assigned HTTP operations and the base builder share the component and
wire rules. The gate compares canonical covered components, tag, algorithm,
optional key ID, and the approved digest, nonce, and time window. A declared
SHA-256 of the signing bytes must match before admission.

The commitment hashes `request-seal signing-commitment` followed by one
length-prefixed field per covered line. Each line contains the length-prefixed
identifier and value. The replay key hashes `request-seal signing-gate` followed
by the length-prefixed decision. All prefixes are unsigned 32-bit big-endian
byte counts.

The gate consumes the decision under the operation deadline before signing.
The claim worker monitors the
holder that calls it, the original signing caller, and the creator of the key.
Their lifetimes also bound admission and recording. Key use and result
delivery require a live creator. The signature must still be current before and
after recording. Committed claims survive every subsequent failure.

A supervised Local owner can reserve a generated Ed25519 key per operation
ID and digest. The same ID and digest reuse the same live handle. Releasing
the key keeps the ID occupied until owner restart. A capacity limits retained
IDs, including released ones.

## Alternatives

Sender-supplied key identifiers cannot establish issuance purpose. Assigning
approval after signing allows a denied request to reach the key. Keeping a
separate ungated capability to the same key operation undermines enforcement.

## Consequences

The caller owns purpose assignments, admission policy, the claim boundary,
clock and recording. A guarded key operation starts no background service.
An external signer can consume an admission and bind its work to the returned
base digest and exclusive expiry.

SSH handles expire when their creator exits or the holder is released.
Rebuild in-memory key handles and holders during upgrade. An HTTP policy
with the exact previous shape continues to select unassigned keys.
