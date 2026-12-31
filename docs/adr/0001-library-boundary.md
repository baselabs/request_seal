# 0001: Keep the standards library independent of transports

Status: Accepted

## Context

HTTP signatures depend on lossless message fields, exact canonical bytes,
and explicit policy. A transport library can normalize the same fields
before RequestSeal receives them.

## Decision

The core defines its own HTTP message model, signature bases, Structured
Fields schemas, digests, profiles and verification results. It also provides
compact JOSE over OTP `:crypto` and `:public_key`. The core requires no
framework, network, key store or separate JOSE runtime.

## Consequences

Adapters preserve available transport facts in the message model. Callers
provide policy and custody. See [supported standards](../../documentation/topics/foundations/standards.md)
for the covered operations and revisions.

The TypeScript package shares the corpus format and supported wire behavior
while using its own runtime code and pins. For the selected corpus and
reciprocal peer, see [ADR 0022](0022-typescript-conformance-contract.md).
