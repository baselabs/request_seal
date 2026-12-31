<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# 0050: Bounded Authority service signatures

Status: Accepted

## Context

A client calling Bounded Authority management endpoints needs one signature
shape for reads and mutations. RFC 9421 defines how to sign the selected
components. The application needs explicit origin, principal, replay and
idempotency rules.

## Decision

`RequestSeal.Service` uses the `ba-management` label and tag, Ed25519 and
the fixed component and parameter order in the
[wire reference](../../documentation/topics/foundations/bounded-authority-profiles.md#service-request).
GET requires an empty body. POST covers an idempotency key. Both sign the
method, target URI and digest. The signer can reuse a matching digest.

The policy chooses the trusted HTTPS origin, key resolver, clock and replay
scope. Plug admits the profile only when the captured origin equals the
policy origin. Verification spends configured replay before Plug admits the
request.

## Consequences

The verified principal and the signed idempotency key are inputs to an
application reservation or authorization decision. An exact checked digest
and origin are available before either decision.
