# 0023: Keep the public compatibility boundary explicit

Status: Accepted

## Context

Consumers build integrations against public modules and implement library
behaviors such as `RequestSeal.Profile` in separate packages.

## Decision

RequestSeal uses semantic versioning for the public contract. Public behaviors
and the profile extension contract are stable within an Elixir major release.
Breaking changes to that contract require a new major release.

## Consequences

The [compatibility page](../../documentation/topics/foundations/compatibility.md)
defines the stable surface. The [upgrade guide](../../documentation/how-to/upgrading-to-2.0.md)
describes the changes required for an existing integration.
