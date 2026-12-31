# 0006: Return layered verification facts and bounded safe diagnostics

Status: Accepted

## Context

A Boolean `valid?` collapses cryptographic verification, profile conformance, body integrity, freshness, replay, key provenance, identity, and authorization. This encourages callers to grant authority after a mathematically valid signature. Detailed errors can leak bodies, signature bases, tokens, keys, sensitive URLs, or attacker-controlled high-cardinality values.

## Decision

Return layered verification facts only after every required policy check succeeds.
Authorization is always `:not_evaluated`; no partial principal escapes on failure.
Errors and telemetry use bounded classifications without sensitive or attacker-controlled text.

## Consequences

The result type is richer and compatibility-sensitive. Callers can make explicit decisions without parsing strings. Safe defaults reduce diagnostic detail, so authorized troubleshooting uses controlled opt-in views rather than globally verbose logging.

### Result boundary

Single-label results record algorithm, ordered coverage and parameters, content,
freshness, replay, and profile. Generic results are unattributed; Web Bot Auth
records caller-trusted association and provenance in its principal.
Generic resolution adds neither discovery provenance nor HMAC identity facts.
Default inspection omits principals and signature metadata.
`RequestSeal.Error` values are nonretryable and retain a random correlation token,
without callback text. Error reasons and layers are documented public contracts.
HMAC identity remains an opaque custodian-supplied value outside generic results.

### Telemetry boundary

`RequestSeal.Telemetry` lists supported events, bounded measurements and
low-cardinality metadata.
