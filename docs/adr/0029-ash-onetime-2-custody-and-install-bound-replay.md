# 0029: Bind durable replay to a caller-owned AshOnetime install

Status: Accepted

## Context

A host can run several AshOnetime installs without sharing their replay
state. Replay claims need to use the install the host selects for its repo and
schema.

## Decision

`RequestSeal.Replay.AshOnetime.store/2` requires the repo, `:install` and
`:partition`, with optional `:prefix`. The host creates and supervises the
install. `RequestSeal.AshOnetime.Custody` implements `AshOnetime.KeyCustody`
over RequestSeal key handles. Replay errors remain nonretryable.

## Consequences

A replay claim commits independently of the application's effect. See the
[replay protection guide](../../documentation/topics/security/replay-protection.md)
for using an install and spending a nonce in the application's transaction.
