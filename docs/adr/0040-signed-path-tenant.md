# 0040: Bind tenant context to the signed path

Status: Accepted

## Context

[RFC 9421 Section 2.2.6](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.2.6)
covers the case-sensitive path bytes. Router parameters alone do not establish
that a tenant selector was covered by the verified signature.

## Decision

After Plug verification, require unparameterized `@path` or the two Bounded
Authority request profiles' unparameterized `@target-uri` with a checked origin.
Check that the captured path and Plug's segment split agree. Match the path in its original
spelling using unreserved ASCII. Refuse percent escapes, empty segments and
dot segments. Tenant captures use lowercase tokens or lowercase UUID text.
[RFC 3986 Section 2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2)
defines percent encoding and unreserved characters.

Reject competing headers in the captured fields and the current connection.
Recursively inspect query and parsed body maps and lists. Nested unfetched
values and opaque structs make inspection indeterminate. A multipart upload
is an opaque leaf whose parameter name still participates in inspection.
Inspect every captured query parameter name independently using Plug's
decoding rules. Scalar replacement and list finalization can erase named
entries from the merged query map.
A nonempty body requires a configured parser that fully consumes the captured
bytes before Scope runs. Inspect raw form names and JSON object members before
their decoders can merge them away. Refuse other body formats because the
finalized parameters cannot establish which names were present.
The principal lookup runs within a finite deadline
and must return exactly the selected tenant.

Pass the resulting tenant to the existing Ash scope construction. The resource's
multitenancy strategy and policies decide which data operations may proceed.
Tenant agreement supplies context. Signer attribution remains a separate
property of the selected verification profile or trusted configuration.

## Alternatives

Reading merged parameters would allow query or body fields to compete with the
path. A tenant selected solely by the principal could silently override a
different authenticated path.

## Consequences

Apply the plug after Verify and any relevant body parsers. The binding is
specific to one connection and fails closed when repeated or deverified.
Connections in flight from the preceding pipeline retain their capture and
verification fields. Reading their state initializes the absent scope to nil.
