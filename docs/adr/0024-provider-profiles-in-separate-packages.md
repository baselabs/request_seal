# 0024: Package provider-specific profiles

Status: Accepted

## Context

`RequestSeal.Profile` lets a package add a header contract, a key directory, a default
component set or a replay rule on top of generic RFC 9421 verification. A profile's
package owns its wire rules, public reference and test data.

## Decision

1. RequestSeal ships profiles defined by open standards and the Bounded Authority
   profiles, whose wire contract this repository defines and documents.
2. Profiles for other providers live in their own packages built on `RequestSeal.Profile`
   and the public behaviors.
3. `RequestSeal.Profile` is under the compatibility promise, so a separate profile package
   can depend on a stable major.

## Consequences

Profile extension changes are breaking for dependent provider packages and require a major release.
