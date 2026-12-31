<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# 0051: Bounded Authority request and response signatures

Status: Accepted

## Context

A client needs to verify that a Bounded Authority response answers the exact
request it sent. Two distinct requests can have the same method, target and
body digest.

## Decision

The `ba-authority` profile covers the request's version and installation
along with its method, target and digest. Mutations cover content type,
idempotency key and, when present, the grant and proof pair.

The `ba-authority-response` profile covers status, the selected response
fields and provenance, and the related request's method, target, digest and
`ba-authority` Signature dictionary member. Binding that member distinguishes
requests with the same method, target and digest but different signed values.

Both profiles use the ordered encoding in the
[wire reference](../../documentation/topics/foundations/bounded-authority-profiles.md).
The response provenance dictionary uses canonical RFC 8941 serialization.

## Consequences

The client retains the signed request until it verifies the response. The
service checks the installation and authorizes the requested action using
its own trust policy.
