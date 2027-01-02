<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Reject repeated signed requests

Use this page to decide how your verifier rejects repeated signed requests and retains claims. It
covers commitments, store choices, sweeps, and store migration.

The example builds a verifier that accepts each signed nonce once, rejects duplicates, and reclaims
expired claims. Install RequestSeal; the example defines its own key, request, and policy and uses a local ETS
store. This local example applies
[RFC 9421 Section 7.2.2](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.2) with one trusted
key in one namespace.

## Prepare a signed request

Generate an example Ed25519 key. In your application, reuse a long-lived key handle and configure trust in its public key independently.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
{:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
signer = handle
```

Build the request from its exact body bytes:

```elixir
{:ok, message} =
  RequestSeal.Message.request(
    "POST",
    "https://api.example.com/webhooks",
    [],
    ~s({"event":"created"})
  )
```

Select the trusted key, required coverage, freshness, body integrity, and replay rules:

```elixir
{:ok, policy} =
  RequestSeal.Policy.new(%{
    algorithms: ["ed25519"],
    components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
    key_resolver: fn
      %{keyid: "demo-key"} ->
        {:ok, %{algorithm: "ed25519", key: key, replay_scope: {:principal, thumbprint}}}
      _ -> :error
    end,
    freshness: %{
      clock: fn -> System.system_time(:second) end,
      max_age: 60,
      skew: 5,
      require_expires: true
    },
    content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
    replay: :not_required
  })
```

Sign the request with a fresh nonce and a 60-second validity window:

```elixir
signing = %{
  label: "sig",
  algorithm: "ed25519",
  components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
  expires_in: 60,
  keyid: "demo-key",
  digest: ["sha-256"]
}

{:ok, signed} = RequestSeal.sign(message, signing, handle)
```

## 1. Start a store and require a nonce

```elixir
{:ok, replay_pid} = RequestSeal.Replay.ETS.start_link(max_entries: 10_000)

replay = %{
  identifier: :nonce,
  namespace: "demo-api",
  scope: :principal,
  store: RequestSeal.Replay.ETS.store(replay_pid),
  timeout: 5_000
}

{:ok, replay_policy} = RequestSeal.Policy.new(%{Map.from_struct(policy) | replay: replay})
{:ok, accepted} = RequestSeal.verify(signed, replay_policy, label: "sig")
```

The accepted verification carries a replay receipt. A duplicate verification rejects:

```elixir
RequestSeal.verify(signed, replay_policy, label: "sig")
# => {:error, %RequestSeal.Error{reason: :replayed, ...}}
```

The namespace names this verifier's trust boundary. The resolver supplies a trusted principal, and
RequestSeal commits to it and the signed nonce after verification. Choose a stable application
principal if a rotated key should share the same nonce history.

## Spend a claim after checking the request

Set `spend: :caller` in the replay map to derive the claim without contacting the store. RFC 9421,
Web Bot Auth, and quorum verification return a `RequestSeal.Replay.Pending` in `verification.replay`.
Once your request checks pass, call `RequestSeal.Replay.spend(verification.replay)`.

Spending samples each distinct trusted clock once and checks the signed freshness windows at the
largest upper endpoint. For a quorum, the pending claim retains every qualifying candidate's window. A successful spend returns the same
receipt as verification-time spending. Competing spends use the same atomic store claim and the
duplicate receives `:replayed`. Keep the pending value in trusted caller code.

Plug, Req, Finch, Ash scope binding, and AshHooks require replay to be spent
during verification when replay protection is enabled. Call the core verifier
directly to use caller spend.

## 2. Sweep at the exclusive retention end

```elixir
retain_until = accepted.replay.retain_until
RequestSeal.Replay.ETS.sweep(replay_pid, retain_until - 1)
# => {:ok, 0}
```

At the retention boundary, the expired claim can be removed:

```elixir
RequestSeal.Replay.ETS.sweep(replay_pid, retain_until)
# => {:ok, 1}
```

Use a trusted clock consistent with verification. Multi-node operators sweep at the current time
minus the maximum internode skew. Use one freshness bound per namespace. Duplicates keep the
first claim's retention end, and RequestSeal schedules no sweeps.

Each successful sweep raises the store's cutoff, including when it removes zero entries. An older
sweep never lowers it. ETS and Postgrex atomically refuse claims whose retention ends at or before
their cutoff, even if verification started earlier. Those adapters return `{:error, :failure}`
and the public API returns `:store_failed`. AshOnetime uses its proof cleanup deadline and reports
`:late_replay` when the native bound refuses the claim.

## Move replay claims to a new store

Use `RequestSeal.Replay.Pair.store/2` while moving live claims to a destination that can see every
attempt at the same claim. For a distributed verifier, use a shared durable destination such as
PostgreSQL or AshOnetime. Every verifier that may receive a claim, including after routing changes or
restarts, must see entries already written at the destination until their retention ends.

Independent node-local ETS destinations cannot satisfy this: after cutover a retry routed to another node
could find an empty destination there. The pair refuses an ETS destination when the retiring adapter is
anything other than ETS. The two-ETS example applies to one verifier whose state remains live.

Put the destination first and use the returned handle as the policy's `store`.

```elixir
alias RequestSeal.Replay.{ETS, Pair}
{:ok, destination} = ETS.start_link(max_entries: 100)
{:ok, retiring} = ETS.start_link(max_entries: 100)
{:ok, store} = Pair.store(ETS.store(destination), ETS.store(retiring))
```

Keep the namespace, key encoding, commitment inputs and freshness rules consistent during the move. Start the
retention clock when the last retiring-only verifier has finished its last claim. Wait through the
longest retention of any claim it could have written, including skew and the exclusive endpoint, before
switching any verifier to destination only. When a policy admits arbitrarily distant expiry, use the
greatest possible retention endpoint or first establish a finite bound and wait for previous claims to
expire.

Finish draining paired verifiers before stopping the retiring store. A node-local store contributes its
existing local history, so keep it alive across the switch to paired operation.

A claim succeeds after two new writes. A retirement-side refusal leaves the destination entry spent.
An indeterminate destination still consults the retiring store under the shared deadline. A known
duplicate returns `:already_claimed`. Other retiring outcomes leave the result indeterminate. If the
destination writes and the retiring store is unavailable, verification returns `:store_indeterminate`.
Budget the timeout for both operations and continue sweeping both stores.

The shared deadline covers both adapters and synchronous telemetry, even on direct pair calls. A blocked
adapter, blocked event handler, or late reply reports timeout. Direct calls require an integer deadline
and an owner PID. A completed write stays spent. `RequestSeal.Replay.Pair.sweep/3` handles stores whose
cleanup is external. The receipt names the pair during migration. When an adapter returns within the
shared budget, the `[:request_seal, :replay, :pair]` event identifies its position without logging claim
data.

## Claim a key in your own profile

Authenticate the message and check freshness before calling `RequestSeal.Replay.claim_derived/3`.
Give your commitment callback the authenticated signer and the signed nonce. A key based only on
the nonce lets one signer block another. Use a namespace for the profile and its freshness rules.

This program signs and verifies a request under [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html),
then claims the signer and nonce in ETS.

```elixir
alias RequestSeal.{Custody, Message, Policy, PublicKey, Replay}

{:ok, profile_handle} = Custody.Local.generate("ed25519", [])
{:ok, profile_pid} = Replay.ETS.start_link(max_entries: 100)

try do
  {:ok, trusted_key} = Custody.public_key(profile_handle)
  {:ok, signer_id} = PublicKey.thumbprint(trusted_key)
  components = ~s[("@method" "@authority" "@path")]

  {:ok, profile_policy} =
    Policy.new(%{
      algorithms: ["ed25519"],
      components: components,
      key_resolver: fn
        %{keyid: "sender"} -> {:ok, %{algorithm: "ed25519", key: trusted_key}}
        _ -> :error
      end,
      freshness: %{
        clock: fn -> System.system_time(:second) end,
        max_age: 60,
        skew: 0,
        require_expires: true
      },
      content: :not_required,
      replay: :not_required
    })

  {:ok, request} = Message.request("GET", "https://api.example.com/jobs", [], "")

  spec = %{
    label: "sig",
    algorithm: "ed25519",
    components: components,
    keyid: "sender",
    expires_in: 60
  }

  {:ok, profile_signed} = RequestSeal.sign(request, spec, profile_handle)
  {:ok, verified} = RequestSeal.verify(profile_signed, profile_policy, label: "sig")
  {:ok, nonce} = Map.fetch(verified.signature.parameters, "nonce")
  {:ok, end_at} = Replay.retain_until(verified.freshness)

  claim_settings = %{
    namespace: "custom-jobs-profile",
    commitment: fn %{signer: signer, nonce: nonce} ->
      framed = <<byte_size(signer)::32, signer::binary, nonce::binary>>
      {:ok, :crypto.hash(:sha256, framed)}
    end,
    store: Replay.ETS.store(profile_pid),
    timeout: 1_000
  }

  facts = %{signer: signer_id, nonce: nonce}
  {:ok, receipt} = Replay.claim_derived(claim_settings, facts, end_at)

  {:error, %RequestSeal.Error{reason: :replayed}} =
    Replay.claim_derived(claim_settings, facts, end_at)

  receipt
after
  :ok = GenServer.stop(profile_pid)
  :ok = Custody.Local.release(profile_handle)
end
```

The callback and store share one deadline. Retention is an exclusive Unix second from
-9,223,372,036,854,775,808 through 253,402,300,799. Input validation accepts past ends,
including negative ends. The store applies its sweep cutoff independently of wall time.

## Choose local or persistent storage

Supervise `RequestSeal.Replay.ETS` with an explicit `max_entries:` capacity (1 to 10,000,000) in
your application. It serializes claims and sweeps and refuses claims at or before the greatest
successful sweep cutoff, including after sweeps that remove zero entries. A late claim returns
`:store_failed`. The local owner keeps the claims and cutoff in memory. Before writing a queued
claim, ETS checks that the calling process and applicable local lifetime owners are still alive. A
committed claim remains spent after cancellation.

For durable replay, use `RequestSeal.Replay.AshOnetime`. See [compatibility](../foundations/compatibility.md#supported-dependencies)
for the dependency range. Install the database schema and supervise an `AshOnetime.Install` after the
repo and its Oban instance, if used. Follow the [AshOnetime operations guide](https://hexdocs.pm/ash_onetime/operations.html)
to declare and schedule maintenance. For an existing RequestSeal store, follow the
[upgrade guide](../../how-to/upgrading-to-2.0.md#migrate-replay-stores).

Given your running `repo`, supervised `install` module, and its schema `prefix` (`nil` selects
`"public"`):

```elixir
durable_store = RequestSeal.Replay.AshOnetime.store(repo,
  install: install, partition: "demo-api", prefix: prefix)
durable_replay = %{replay | store: durable_store}
{:ok, durable_policy} = RequestSeal.Policy.new(%{Map.from_struct(policy) | replay: durable_replay})
{:ok, durable_signed} = RequestSeal.sign(message, signing, handle)
{:ok, durable_accepted} =
  RequestSeal.verify(durable_signed, durable_policy, label: "sig")
```

Each claim commits in its own READ COMMITTED repo transaction under the remaining deadline. Direct
adapter calls from an enclosing repo transaction fail. Namespace and commitment bytes are base64url
encoded. AshOnetime owns nonce uniqueness, the cleanup margin, and the persisted cleanup bound.
A proof whose cleanup deadline is at or before that bound cannot create a new claim. Duplicate
claims never extend retention. A timeout can leave a committed nonce.

Keep `max_age` fixed for an operation. Raising it can extend a proof's cleanup deadline and readmit
a proof whose claim was already swept. Before raising it, drain the old policy and wait a full
retention period under the proposed window after the last old proof. For operation and quorum
policies that use an explicit retention end, keep that end fixed as well.

`RequestSeal.Replay.AshOnetime.sweep/3` returns `{:error, :externally_managed}`. Schedule
`AshOnetime.Oban.MaintenanceWorker` on `:ash_onetime_maintenance` or run
`mix ash_onetime.maintain --install MyApp.Onetime` with an external scheduler. For atomic nonce
spending with an application effect, verify with replay explicitly `:not_required` and call
`AshOnetime.Transaction.nonce/2` with `install:` and the schema inside the effect transaction.

The Postgrex-only adapter remains available. For PostgreSQL, add `:postgrex` (`>= 0.23.1 and < 0.24.0`),
start the Postgrex application and your connection, execute the SQL returned by
`RequestSeal.Replay.Postgres.ddl("signature_replay")` and
`RequestSeal.Replay.Postgres.ddl_index("signature_replay")`, and select
`RequestSeal.Replay.Postgres.store(connection, table: "signature_replay")`. The adapter starts no
database or pool.

Table names are explicit lowercase ASCII identifiers; namespace/key columns form a primary key, and the
index keeps caller-scheduled `sweep/3` deletes from scanning the whole table (`ddl_index/1` accepts names
of at most 46 bytes so its derived index identifier fits PostgreSQL's 63-byte limit). Persistence follows
your database configuration. See [replay-store testing](../../../CONTRIBUTING.md#replay-stores) for
actual database, concurrency, and restart checks.

Claims and sweeps lock a reserved cutoff row in the same table. For an existing table, quiesce all
writers and sweepers and run `RequestSeal.Replay.Postgres.cutoff_ddl(table, last_cutoff)`. Supply a
trusted upper bound on all previous sweeps, including empty sweeps. Admission stays closed when the bound
is unknown. Existing retention indexes can be reused. Use a connection or pool process for Postgrex. The
adapter refuses checked-out transaction handles so its successful results confirm a committed
transaction.

Web Bot Auth supports library-built replay and a single-signature callback policy. Its callback
receives the signing agent as `agent` in place of `tag`. The [Web Bot Auth
guide](../../tutorials/web-bot-auth.md) shows the callback form.

## Errors

`:missing_replay_identifier` means the policy has no usable authenticated replay identifier. `:replayed`
means a prior claim exists. `:commitment_failed` means your function failed or returned an invalid
result. `:store_unavailable`, `:store_indeterminate`, `:store_timeout`, and `:store_failed` reject
authentication, including full stores. A single deadline covers commitment and atomic storage; caller
cancellation stops work but cannot undo a committed claim. `:store_unavailable` confirms that the call
stored nothing.

AshOnetime reports `:late_replay` when the nonce window has ended or the cleanup bound refuses it.
The install and maintenance reasons are `:maintenance_undeclared`, `:install_mismatch`,
`:maintenance_unverified`, and `:maintenance_overdue`. Verification and caller spending return
these reasons at layer `:replay` in `RequestSeal.Error`. Direct claims return them in
`RequestSeal.Replay.Error`.

An indeterminate or timed-out claim may have committed. No replay error permits automatic retry. The
sender signs a new request to retry. `:retention_exceeded` rejects before the claim when a signature
window extends past the configured retention end, or when the derived retention end exceeds
253,402,300,799. `RequestSeal.Policy.new/1` returns `:invalid_policy` when required replay lacks bounded
freshness (`require_expires: true` or a `max_age`).

The [errors guide](errors.md) reproduces `:replayed` and `:missing_replay_identifier`.

Module docs: `RequestSeal.Policy`, `RequestSeal.Replay`, `RequestSeal.Replay.ETS`,
`RequestSeal.Replay.AshOnetime`, `RequestSeal.Replay.Postgres`, `RequestSeal.Replay.Store`,
`RequestSeal.Replay.Receipt`, `RequestSeal.Error`.

## Library-built nonce and operation commitments

Supply `:identifier`, `:scope`, `:namespace`, `:store` and `:timeout` in the replay map.
Choose `:nonce` for a fresh RFC 9421 attempt or
`{:operation, [~s["@method"], ~s["@target-uri"], ...]}` for single-use operation semantics.
Operation identifiers must be in the policy's required coverage. Include the covered values that
identify the operation and require verified content for a body. Signature and Signature-Input
fields are excluded from operation identity, including parameterized forms.

In generic verification, the trusted resolver supplies `replay_scope: {:principal, id}` for
`scope: :principal`. For `scope: :credential`, supply the stable `:credential_id` and optional
`:issued_for` binding or the matching `replay_scope: {:credential, purpose, id}`. Use
`scope: :key` to follow verified key material. Symmetric handles use an opaque identity or a
tag computed under the policy's `:key_identity_salt`.

Web Bot Auth principal scope uses the authenticated agent identifier or the held key's thumbprint.
A held-key resolver can supply `:credential_id` with optional `:issued_for` for credential scope.
Every selected signature must agree on both scope and replay identity. A quorum uses all configured
principals, including repeats, when selecting principal scope.

The default `encoding: :digest` stores a 32-byte SHA-256 key. Integer revisions of the same
extension profile share a digest key. Use `encoding: :framed` to store the typed namespace,
profile, scope and identity bytes. Framed keys are limited to 1,536 bytes. Use one encoding per
namespace and let existing claims age out before switching. `RequestSeal.Replay.key/5` derives the
same key for a verified message when its scope, identifier and encoding options match the policy.

Library-built policies retain claims through the policy's acceptance window even when the first
signature expires early. A max-age policy uses the signed creation time, max age and skew. Web Bot
Auth also bounds retention by its maximum signature lifetime. For a generic policy with only a
signed expiry, no window bounds the claim, so ordinary sweeps never remove it. AshOnetime keeps such
a claim for its longest supported period, about 68 years. Set `max_age` or `:retain_until` to let
claims expire. Choose a fixed `:retain_until` when one operation must remain single use throughout an application-defined window.
Verification refuses signatures that could remain valid after that fixed end.

A callback policy receives authenticated facts and returns 1 to 256 key bytes. Its retention ends
at the first rejected second of that signature. Use nonce replay with
[stored-response recovery](idempotency.md) when a fresh retry should retrieve a prior response.
