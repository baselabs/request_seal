# 0025: Select one signature for single-label verification

Status: Accepted

## Context

An HTTP message can carry several signatures with different purposes. A
single-label caller needs to choose the signature that matches its policy.

## Decision

`RequestSeal.verify/3` verifies the selected label under the supplied policy.
For a joint verdict, the caller passes an explicit `RequestSeal.Quorum` policy
to `RequestSeal.verify_quorum/3`. [ADR 0043](0043-quorum-replay-commitment.md)
defines the quorum's independent signer and replay semantics.

## Consequences

Separate single-label calls produce independent verification and replay
results. Select quorum verification when the application requires one
verdict and one replay claim for the operation.
