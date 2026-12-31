# 0045: Validate pinned certificate paths at a supplied time

Status: Accepted

## Context

An application can receive a leaf key in an X.509 certificate and hold its
own trust anchor. Historical verification needs to evaluate the path at the
time associated with the request.

## Decision

`RequestSeal.PublicKey.from_certificate_chain/3` accepts a bounded DER
path, a pinned DER trust anchor, and a Unix evaluation time. It checks path
signatures, CA constraints, and the intersection of certificate validity
windows. Both endpoints are inclusive under [RFC 5280 section 4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5).
The caller can also pin the leaf's typed public material. The result carries
the leaf key and its [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)
thumbprint.

The library checks the signature algorithm against the issuer key before
OTP path validation. It evaluates all validity windows against the supplied
time before OTP evaluates the other path requirements. A certificate that
carries name constraints is refused because this API does not evaluate names.

## Consequences

Applications supply trust anchors and establish revocation, identity, and
purpose separately. Returned evidence reports revocation as `:not_checked`.
