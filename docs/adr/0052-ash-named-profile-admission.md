<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# 0052: Explicit Ash admission for named profiles

Status: Accepted

## Context

A successful signature verification supplies facts for Ash policies. A
namespaced stamp identifies the selected verifier's profile, so the caller
must choose which named verification results its binding accepts.

## Decision

`RequestSeal.Ash.scope/2` admits the core RFC 9421 and Web Bot Auth profiles.
A named stamp must have a well-formed bounded shape and appear in the
binding's list of up to 16 `{package, kind}` atom pairs. A pending replay
claim must be spent before scope creation.

`RequestSeal.Plug.Scope.ash_scope/2` passes the profile list through with the
bound tenant. The configured principal lookup must agree exactly with the
signed path's tenant.

## Consequences

The application can include Bounded Authority verifications in its
[scope mapping](../../documentation/how-to/ash.md). Ash applies action
policies with the mapped actor and tenant.
