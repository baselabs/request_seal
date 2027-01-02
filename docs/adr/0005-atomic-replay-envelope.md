# 0005: Claim replay atomically for the complete authenticated envelope

Status: Accepted

## Context

Nonce checking performed as a read followed by a write admits races. Claiming too early lets unauthenticated input poison a nonce; claiming each nested signature separately can make one valid nested envelope reject itself. A library cannot require a database or process, yet profiles such as Web Bot Auth may require real replay protection.

## Decision

An optional replay port atomically claims a caller-supplied commitment over one
validated signature's covered identifier and caller-defined security scope.
Profile, syntax, cryptography, digest, freshness, and trust checks precede commitment and storage.
Required missing/ambiguous input, callback/store failure, cancellation, or deadline fails closed.

## Consequences

Verification has a deliberate external commit point. A caller that retries after an indeterminate store outcome must treat the result as indeterminate, not automatically replay. Backends carry explicit operational guarantees and real concurrency evidence.

### Selected-signature scope

For single-label verification, one claim covers the selected signature's
authenticated components and parameters. Labels do not enter identity.
A Web Bot Auth replay policy with a caller-supplied commitment accepts one selected
signature. A library-built replay policy can submit a shared claim for the selected signatures
when they agree on the replay identity and scope.
[RFC 9421 Section 7.2.2](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.2)
defines the nonce boundary. [ADR 0043](0043-quorum-replay-commitment.md)
defines the composite claim for `RequestSeal.verify_quorum/3`.
