# Replay protection

Required replay is an explicit Policy choice: `{identifier: "nonce", namespace,
commitment, store, timeoutMs}` with bounded freshness. Verification authenticates
all required layers before calling commitment once and claiming once by default.
Commitment receives frozen `{identifier, algorithm, keyid, tag, created, expires,
profile}` without the signature label. Return `Result<Uint8Array>` with 1 to 256
bytes. Namespace also contains 1 to 256 bytes. A namespace must use one freshness
bound; duplicate claims never extend retention. The caller defines security scope
and uniqueness. For interoperability, independently encode the same exact UTF-8
identifier and SHA-256 it in both languages, with identical namespace bytes. This
recipe suits only callers whose authenticated identifier defines their entire
uniqueness scope; include additional authenticated facts when their scope needs them.

## Spend a claim after checking the request

Set `spend: "caller"` in the replay policy to derive a `ReplayPending` in
`verification.replay` without calling the store. This works with `verify` and
`WebBotAuth.verify`. Use `isReplayPending` to recognize the result. After your
request checks pass, await `Replay.spend(verification.replay)`.

Spending rechecks signed freshness using one sample of the configured clock
and returns the same receipt as verification-time spending. Concurrent spends
use the same atomic store claim and the duplicate receives `replayed`. The
pending value is local to the verifier and its claim bytes are omitted from
serialized verification facts. The Fetch and Node HTTP verification adapters
require verification-time spending when replay protection is enabled.

Replay reasons: `Claim.create` returns `replay/invalid_claim` for bad bytes or
retention; `Replay.retainUntil`, `Replay.sweep`, and `createMemoryStore` return
`replay/invalid_options`, and `Replay.retainUntil` returns `core/replay.retention_exceeded`
when the end is past 253,402,300,799; `createReplayStore`, the PostgreSQL `createStore`, and `ddl` return
`replay/invalid_store` for a malformed port or table name; stores return `store_unavailable`, `store_indeterminate`, `store_timeout`,
`store_failed`, or `store_full`. During verification, a commitment that throws or
returns anything but 1 to 256 bytes is `core/replay.commitment_failed`, a repeat is
`core/replay.replayed`, and store errors become `core/replay.store_unavailable`,
`store_indeterminate`, `store_timeout`, or `store_failed`. The [error vocabulary](error-parity.md) lists all of them.

The library passes the profile to commitment but does not prefix the namespace
or commitment output. This matches the reference: a nonce-only commitment in a
shared namespace collides across generic verification and Web Bot Auth. Separate
profiles with distinct caller namespaces or encode the whole stamp inside the
commitment, including every extension metadata key and value. Name and revision
alone omit metadata that can define an extension's security scope. For a scope
defined by authenticated nonces, this recipe
works with both verification paths and separates equal nonces in the same namespace:

```js
// Profile-aware commitment; import ok from @request-seal/core.
const commitment = async (facts) => {
  const encoded = JSON.stringify([
    facts.profile,
    facts.identifier,
  ]);
  return ok(new Uint8Array(await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(encoded),
  )));
};
```

Extension stamps already have one key order for equal stamps: keys are inserted in
UTF-16 code-unit order, and as for every JavaScript object, array-index keys are
listed first in ascending order. Zero is normalized and tuples are frozen. Preserve
that order in the encoding. Cross-language verifiers must agree on the same
whole-stamp encoding, including boolean and null handling; this recipe uses JSON
values from the authenticated stamp, rather than the conversion in
`serializeVerification`.

Include stable authenticated key and agent identities in that encoding when they
define the caller's uniqueness scope. Use the same encoding and namespace for
every verifier of that scope. A profile-aware claim still rejects repeats within
its own profile. Required Web Bot Auth replay accepts exactly one selected signature and omits its
uncovered label; multiple selected signatures return `unexpected_signature` at
`policy` after verification, before commitment or storage. Nested envelopes require
`replay: "not_required"`. See [Web Bot Auth](web-bot-auth.md) for the facts.

`Claim.create({namespace, key, retainUntil})` returns a frozen, privately branded
claim with copied byte getters. Retention is integer Unix seconds from
−9,223,372,036,854,775,808 through 253,402,300,799, matching the reference claim
domain. Use safe integer numbers or bigint for exact ends outside the safe number
range. Negative ends are valid already-expired claims. `Replay.retainUntil({created, expires, maxAge, skew})` computes
`min(expires + skew, created + maxAge + skew + 1)` over present bounds. All four keys are
required; pass `null` for an absent `expires` or `maxAge`, and at least one must be
present. `maxAge` is positive, `skew` is 0 through 86,400, and a `maxAge` needs a
`created`. Anything else returns `replay/invalid_options`. Expiration
is exclusive; max age includes its final second. An end above the maximum rejects
with `core/replay.retention_exceeded` before commitment or storage.

`Replay.claim(store, claim, context)` returns `Result<"claimed" | "already_claimed">`.
`Replay.sweep(store, now, context)` returns the removed count; `now` is an integer
from 0 through 253,402,300,799. Caller ports must have exactly the own keys
`claim`, `sweep`, and optional visible ASCII `identity` (1 to 256 bytes); extra own keys
reject with `invalid_store`. Prototype methods must be bound explicitly into an
object with those own keys. `Replay.store(port)` snapshots these choices into a
branded store. Claims produced by `verify` carry safe-integer numbers. A
bigint end arrives only from a direct `Claim.create`; the ReplayStore type remains
`number | bigint`. A callback may return `{ok: false, error: "unavailable" | "indeterminate" |
"timeout" | "full" | "failure"}`; claim and sweep map these to `store_unavailable`,
`store_indeterminate`, `store_timeout`, `store_full`, and `store_failed`. Library replay errors remain
accepted; all other error values map to `store_failed`. Required verification
preserves unavailable, indeterminate, and timeout; full and other store failures become
`core/replay.store_failed`. All these errors are nonretryable.

Claim callbacks can also return `late_replay`, `maintenance_undeclared`,
`install_mismatch`, `maintenance_unverified`, or `maintenance_overdue`. Direct
claims and pairs preserve these reasons from a store with a separate admission
or maintenance policy.

`Replay.pair(destination, retiring)` returns an atomic replay port for a store
transition. A claim must be new in both stores under one deadline. The destination
keeps its claim when the retiring store refuses. A lost destination acknowledgement
leaves the result indeterminate unless the retiring store reports a duplicate.
Sweep results add their removal counts. A store whose cleanup is delegated can
return `{ok: false, error: "externally_managed"}` from `sweep`. It contributes zero
deletions. Two such stores return `replay/externally_managed`.

Successful Verification carries a frozen `{store, retainUntil}` receipt with no
namespace or key. Receipts have no public constructor. `isReplayReceipt` checks
receipt shape and provenance within this library; binding to the authenticated
result is through the Verification brand, not the receipt's own brand.
Verification normalizes only the serialized store label to `"store"`.
The replay deadline is capped by the caller's Context, stricter than the
reference's independent timeout.

`createMemoryStore({maxEntries})` accepts 1 to 10,000,000 entries. It protects one
isolate, uses byte identity rather than array identity, and starts no timers.
Claims never evict. Every successful sweep advances the lifetime cutoff, even
when the removal count is zero. Claims ending at or before this cutoff fail.
Loss of the isolate loses its claims and cutoff.

## PostgreSQL

Import `{createStore, ddl, ddlIndex, cutoffDdl}` from `@request-seal/core/replay-postgres`.
`ddl(table)` initializes a shared replay table with its reserved cutoff. Table names
start with a lowercase ASCII letter, contain lowercase letters, digits, or
underscores, and occupy 1 to 63 bytes. The caller owns the database and connections.
`createStore({table, query})` snapshots an autocommit query function:
`query(sql, params: readonly string[], {signal, remainingMs}) => Promise<number>`.
Return the number of rows affected or selected. One row inserted means `claimed`.
After zero rows inserted, a read yields `already_claimed` only if that claim row
exists. Otherwise the claim fails. SQL decodes hexadecimal namespace and key
parameters and casts decimal retention to bigint. Conflicts preserve original retention.

Configure the caller-owned [pg pool](https://node-postgres.com/apis/pool) with
server lock and statement timeouts through the `options` connection setting:

```js
import {Pool} from 'pg';
const pool = new Pool({connectionString, options: '-c lock_timeout=1000 -c statement_timeout=4000'});
const query = async (text, params, {remainingMs}) => (await pool.query({text, values: [...params], query_timeout: Math.max(1, Math.ceil(remainingMs))})).rowCount;
```

With an existing [postgres.js client](https://github.com/porsager/postgres#unsafe-queries):

```js
const query = async (text, params, {signal}) => { const pending = sql.unsafe(text, [...params]); const cancel = () => { void pending.cancel(); }; signal.addEventListener('abort', cancel, {once: true}); try { if (signal.aborted) cancel(); return (await pending).count; } finally { signal.removeEventListener('abort', cancel); } };
```

With an existing [Neon HTTP client](https://github.com/neondatabase/serverless/blob/main/CONFIG.md):

```js
const query = async (text, params, {signal}) => (await sql.query(text, [...params], {fullResults: true, fetchOptions: {signal}})).rowCount;
```

The library passes the Context signal to query and bounds settlement even when a
driver cannot cancel work. pg query timeouts bound the driver's wait; they do not
promise server cancellation. Use autocommit, never a surrounding caller transaction.
A timed-out claim may still commit. Required verification must fail closed
when a claim times out or its result is indeterminate. The sender signs a new
request to retry.

Error diagnostics vary per driver. The adapter reports `store_unavailable` for
`ECONNREFUSED` and `ENOTFOUND`, and for `EHOSTUNREACH` or `ENETUNREACH` from the
connect syscall. These results confirm that the call wrote nothing. A lost query
result reports `store_indeterminate`. A driver read timeout without an error code
before the Context deadline also reports `store_indeterminate`. An expired
deadline, `AbortError`, `ABORT_ERR`, `ETIMEDOUT`, or SQLSTATE `57014` reports
`store_timeout`. Other server rejections, including `55P03`, report
`store_failed`. All these errors are nonretryable and contain only bounded reasons.

`ddlIndex(table)` indexes retention for claims only. `cutoffDdl(table, sweptThrough)`
accepts an integer from 0 through 253,402,300,799 and migrates an existing table.
See the [migration steps](../guides/replay-protection.md#migrate-an-existing-postgresql-table)
and the [live PostgreSQL exchange](reciprocity.md#shared-replay-table).

A caller abort during the replay stage reports nonretryable `store_timeout`, since
the claim may already have committed. An abort during an earlier verification stage
reports the retryable `custody/deadline_exceeded` deadline.
