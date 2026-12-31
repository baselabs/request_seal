# 0011: Keep application replay identity and public-source provenance explicit

Status: Accepted

## Context

[RFC 9421 Section 7.2.2](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.2)
describes nonce-based replay considerations without defining every application's security
scope. A reusable library must preserve this caller boundary. Provider profiles and
examples need traceable public requirements.

## Decision

The caller declares the security scope of every replay claim. RequestSeal validates the
selected profile first, then derives one commitment from that scope and the authenticated
nonce or operation, and submits it to one atomic claim. A missing scope, a missing
identifier or a store failure rejects. RequestSeal never guesses a scope from the wire key
ID or the signature label. [ADR 0005](0005-atomic-replay-envelope.md) defines
timing, cancellation, and store behavior.

HMAC key-equivalence identity is an opaque nonsecret value supplied by the trusted
custodian. RequestSeal never derives it. Existing distinct-key policy and redaction
requirements in ADRs 0004 and 0006 continue to apply.

Every public profile, corpus case, notebook, and integration example derives from a
cited public standard or public provider document. The Bounded Authority profiles
derive their encoding from the cited standards and document their own wire choices
in the [profile reference](../../documentation/topics/foundations/bounded-authority-profiles.md).

### Verification scope

`RequestSeal.verify/3` selects one signature label. [ADR 0043](0043-quorum-replay-commitment.md)
defines public quorum verification and the use of opaque HMAC equivalence
identity when counting independent signers.
