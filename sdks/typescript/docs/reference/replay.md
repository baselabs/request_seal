# Replay protection

Look up the replay policy forms, key bytes, retention, stores, and refusals. The
[replay guide](../guides/replay-protection.md) shows complete programs.

Required replay needs bounded freshness: `requireExpires: true` or a `maxAge`. Verification
authenticates every required layer, builds one key, and claims it once by default. The key is
either built by the library or returned by your `commitment` callback. A policy holds one form.

## Library keys

`{scope, identifier, namespace, store, timeoutMs, encoding?, spend?, retainUntil?}` selects a
library key. RequestSeal for Elixir 2.0.0 builds the same bytes from the same facts, so services
in both languages can share one table. The policy must be a plain object with own data
properties: an accessor, an inherited member, or an unknown member returns `invalid_policy`.

| Member | Values |
| --- | --- |
| `scope` | `"key"`: the key that verified the signature. `"principal"` or `"credential"`: the trusted identity your resolver returns. |
| `identifier` | `"nonce"`, or `{operation: [...]}` with 1 to 64 distinct canonical component identifiers such as `'"@method"'`. The policy's `components` must include each one. `"signature"` and `"signature-input"` are refused in every form. |
| `namespace` | 1 to 256 bytes that name the trust boundary. |
| `store`, `timeoutMs` | The claim store, and 1 to 300,000 milliseconds for the key and the claim together. |
| `encoding` | `"digest"` (default) or `"framed"`. |
| `spend` | `"verification"` (default) or `"caller"`. |
| `retainUntil` | A fixed exclusive retention end, 1 to 253,402,300,799 Unix seconds. |

A nonce holds 1 to 1,024 bytes. An operation identity is the ordered list of components with the
values that the signature covers, so another order is another operation. A covered body needs its
digest field in the operation and a required content check.

### Signer scope

`"key"` identifies a public key by its RFC 7638 members and a symmetric handle by the identity its
custodian states. A handle with an asymmetric key must export its public key, and that key must
verify the same signature. A symmetric handle with an unknown identity has no key scope, so it
returns `ambiguous_replay_scope`.

When the policy has a [`keyIdentitySalt`](sign-and-verify.md#key-identity-salt), a symmetric handle is
identified by the 32-byte tag `HMAC-SHA256(secret, "request-seal key-identity v1" || LP(salt))`. Two
salts never give the same key scope, and neither do a salted and an unsalted identity. Before you add
or change a salt, follow the steps to [change the key form](#change-the-key-form). A custodian without
the salted operation has an unknown identity.

`"principal"` and `"credential"` come from the [resolver answer](sign-and-verify.md#trusted-key-facts).
Strings are encoded as UTF-8, the encoding of Elixir string literals. Web Bot Auth takes the
principal from the verified agent identifier or the held key's thumbprint, and the credential from
the held-key answer.

### Quorum claims

[`verifyQuorum`](../guides/quorum.md) spends one library claim for all its signatures. Its `replay`
policy has the members above, with two differences:

- `scope` is `"namespace"`, or `"principals"` for the principals of all configured slots. An optional
  slot counts even when nobody signs for it.
- `identifier` names a value that every signature that passes a slot policy must share. A
  difference, or a nonce that all of them lack, returns `replay_identity_mismatch`. Every slot policy
  must require the operation components, with one schema for each `sf` or `key` field.

Every slot needs bounded freshness. The claim is kept to the latest policy bound among the signatures on
that message. Another set of signers can have a later bound, so a sweep can remove the claim while their
signatures are still valid, and they can then claim the same operation again. Set `retainUntil`
to a time after which no signer signs the operation whenever signer sets can differ.

A pending claim rereads every slot clock when it is spent and rechecks every signature's times.

### Key bytes

`LP(x)` is the byte length of `x` as a four-byte big-endian integer, followed by `x`.

```text
digest = SHA-256("request-seal replay v1" || LP(profile) || LP(scope) || LP(identity))
framed = "request-seal replay framed v1" || LP(namespace) || LP(profile) || LP(scope) || LP(identity)
```

| Part | Digest | Framed |
| --- | --- | --- |
| RFC 9421 profile | `rfc9421` | The same |
| Web Bot Auth profile | `web_bot_auth/` and the revision | `web_bot_auth`, `LP(revision)` |
| Extension profile | `package/name`, then `/` and `revision` when it is a string | `extension`, `LP(package)`, `LP(name)`, `LP(member kind)`, `LP(member revision)` |
| Public key scope | `key`, `LP("public")`, `LP(RFC 7638 thumbprint)` | `key`, `LP("public")`, `LP(SPKI DER)` |
| Symmetric key scope | `key`, `LP("symmetric")`, `LP(identity)` | The same |
| Symmetric key scope with a salt | `key`, `LP("symmetric")`, `LP(salt)`, `LP(tag)` | The same |
| Principal scope | `principal`, `LP(principal)` | The same |
| Credential scope | `credential`, `LP(purpose)`, `LP(credential)` | The same |
| Namespace scope of a quorum or `Replay.key` | `namespace` | The same |
| Principals scope of a quorum | `principals`, then `LP(principal)` for each slot, sorted by bytes with repeats kept | The same |
| Nonce identity | `nonce`, `LP(nonce)` | The same |
| Operation identity | `operation`, then `LP(identifier ": " value)` for each component | `operation`, then `LP(identifier)`, `LP(value)` for each component |

An absent purpose is the byte `00`; a purpose is `01` followed by its name. A framed member is `00`
when absent or null, `01` and the name for a boolean, `02` and the bytes for a string, and `03` and
the decimal digits for an integer. A digest key holds 32 bytes and does not contain the namespace,
which the store holds beside it. A framed key holds at most 1,536 bytes; a longer one returns
`core/replay.limit`.

### Extension profiles shared with Elixir

A string `kind` or `revision` in a TypeScript stamp equals an Elixir binary. Elixir treats an atom
differently: a framed key tags it as a name, and a digest key leaves it out. An extension that
stores `revision: :v1` there therefore builds another key than `revision: "v1"` here. Use binaries
for both members in an Elixir extension that shares a table.

The digest form reads only a string `revision`. Stamps that differ in an integer revision or in
`kind` share one digest key; use the framed form to separate them.

### Build a key without a claim

`Replay.key(message, verification, scope, identifier, {encoding?, namespace?, fieldSchemas?})`
returns the key bytes for a message you verified. It verifies nothing and claims nothing. `scope`
is `{principal}`, `{credential, purpose?}`, or `"namespace"`. The last one needs the framed
encoding and a namespace. A digest key takes no `namespace`.

Pass the same `fieldSchemas` as the policy. Malformed arguments return `core/input.invalid_options`.
An unusable scope value returns `ambiguous_replay_scope`, and an absent nonce or component returns
`missing_replay_identifier`, both at `replay`.

### Retention of library keys

A library key is kept to the policy bound, because a sender can sign one operation again with a
later expiration. The end is `created + maxAge + skew + 1`; Web Bot Auth also applies
`created + maxLifetime + skew` and keeps the earlier one. A policy with neither bound keeps the claim
until 253,402,300,799, so sweeps never remove it. Set `maxAge` or `retainUntil` to let claims expire.

`retainUntil` replaces that end. A signature that stays valid past it returns `retention_exceeded`
before any store call.

### Change the key form

Use one key form in a namespace: one encoding, or one callback recipe. The forms never match each
other, so a request spent under one form is new under another. To change the form, scope, or
namespace, stop every verifier that uses the old one, then wait until its last claim has reached its
retention end before you admit requests again. For a callback key that is at most
`maxAge + skew + 1` seconds, or the latest accepted `expires` plus `skew` without a `maxAge`.

## Caller keys

`{identifier: "nonce", namespace, commitment, store, timeoutMs, spend?}` calls your function for
the key. Use it to keep an existing table's keys or to build a key the library does not define.
Commitment receives frozen `{identifier, algorithm, keyid, tag, created, expires, profile}` without
the signature label. Return `Result<Uint8Array>` with 1 to 256 bytes.

The caller defines security scope and uniqueness. A namespace must use one freshness bound:
duplicate claims never extend retention. A caller key is kept until its signature ends.

## Claim a key in your own profile

`Replay.claimDerived(settings, facts, retainUntil, context?)` returns a `Promise<Result<ReplayReceipt>>`.
Authenticate the message and check freshness first. Pass its authenticated signer and nonce in
`facts`. A nonce alone lets one signer block another.

| Setting | Accepted value |
| --- | --- |
| `namespace` | `Uint8Array` of 1 to 256 bytes, copied on entry |
| `commitment` | `(facts, context) => Result<Uint8Array> \| Promise<Result<Uint8Array>>`, with 1 to 256 key bytes on success |
| `store` | Atomic replay store |
| `timeoutMs` | Integer from 1 to 300,000 milliseconds for the commitment and store together |

Use these four own data properties. The commitment receives `facts` unchanged. An optional branded
parent `context` can shorten the deadline or cancel the operation. `retainUntil` is an exclusive
Unix second from `Number.MIN_SAFE_INTEGER` through 253,402,300,799. Negative and other past safe
integers pass input validation. The store applies its sweep cutoff independently of wall time.
`Claim.create` also accepts `bigint` for raw claims.

Invalid inputs return `core/input.invalid_options`. A rejected or malformed commitment returns
`core/replay.commitment_failed`. A missed deadline returns `core/replay.store_timeout`. A duplicate
returns `core/replay.replayed`. Store failures use the same replay reasons as built-in verification.
See the [runnable example](../guides/replay-protection.md#claim-a-key-in-your-own-profile).

## Spend a claim after checking the request

Set `spend: "caller"` in the replay policy to derive a `ReplayPending` in
`verification.replay` without calling the store. This works with `verify` and
`WebBotAuth.verify`. Use `isReplayPending` to recognize the result. After your
request checks pass, await `Replay.spend(verification.replay)`.

Spending reads the configured clock once more and rechecks every signed time at
the upper bound of that reading. It returns the same receipt as verification-time
spending, and the retention end does not depend on the clock. Concurrent spends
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
returns unusable bytes is `core/replay.commitment_failed`, a repeat is
`core/replay.replayed`, and store errors become `core/replay` reasons. The [error vocabulary](error-parity.md) lists all of them.

The library passes the profile to commitment but does not prefix the namespace
or commitment output. Library keys include the profile without this step. This matches the reference: a nonce-only commitment in a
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
its own profile. With a callback, Web Bot Auth accepts exactly one selected signature and omits its
uncovered label; multiple selected signatures return `unexpected_signature` at
`policy` after verification, before commitment or storage. See [Web Bot Auth](web-bot-auth.md) for the facts.

`Claim.create({namespace, key, retainUntil})` returns a frozen, privately branded
claim with copied byte getters. A key holds 1 to 256 bytes. A longer key, up to 1,536 bytes, must
be a complete framed library key that carries the claim's own namespace; anything else returns
`invalid_claim`. Retention is integer Unix seconds from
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
preserves unavailable, indeterminate, timeout, and the refusals below; full and other store failures
become `core/replay.store_failed`. All these errors are nonretryable.

Claim callbacks can also return `late_replay`, `maintenance_undeclared`,
`install_mismatch`, `maintenance_unverified`, or `maintenance_overdue`. Direct
claims, pairs, and verification preserve these reasons from a store with a separate
admission or maintenance policy.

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
deadline, `AbortError`, `ABORT_ERR`, `ETIMEDOUT`, or SQLSTATE `57014` or `55P03`
(a `lock_timeout`) reports `store_timeout`. Other server rejections report
`store_failed`. All these errors are nonretryable and contain only bounded reasons.

`ddlIndex(table)` indexes retention for claims only. `cutoffDdl(table, sweptThrough)`
accepts an integer from 0 through 253,402,300,799 and migrates an existing table.
See the [migration steps](../guides/replay-protection.md#migrate-an-existing-postgresql-table)
and the [live PostgreSQL exchange](reciprocity.md#shared-replay-table).

A caller abort during the replay stage reports nonretryable `store_timeout`, since
the claim may already have committed. An abort during an earlier verification stage
reports the retryable `custody/deadline_exceeded` deadline.

## Bounded Authority request claims

The service and authority verifiers support key, principal, and credential scopes
and caller commitments. The commitment sees the profile, nonce as `identifier`,
key ID, principal, creation and expiry times, and the credential ID and purpose
when provided. An operation identity can use only components common to the
profile's read shape. Library retention uses the profile's 300-second lifetime.
Framed keys encode the built-in request profile's `kind` as an Elixir atom.
The same caller-supplied extension stamp encodes its own string metadata as a binary.

`Replay.key` uses the verified profile and can derive its key without spending
another claim. A pending claim checks the policy clock again when it is spent.
