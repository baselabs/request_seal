<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Webhook key custody with ash_hooks

Use RequestSeal's custodian to seal decoded [Standard Webhooks](https://www.standardwebhooks.com/)
and sender keys in a host-owned Ash resource. The host owns the schema,
key-encryption keys (KEKs), and lifecycle jobs. ash_hooks issues opaque key
references and controls their lifecycle. See the [dependency requirements](../topics/foundations/compatibility.md#supported-dependencies)
and the [ash_hooks key custody guide](https://hexdocs.pm/ash_hooks/key-custody.html).

## Define the custody store

Use a dedicated resource with the same primary repository for reads and writes.
The data layer must support transactions, upserts, and row locks. For the
PostgreSQL store below, add AshPostgres to the host. The extension stores the
canonical tenant from ash_hooks when it reserves a reference.

```elixir
defmodule MyApp.Webhooks.KeyCustody do
  use Ash.Resource,
    domain: MyApp.Webhooks,
    data_layer: AshPostgres.DataLayer,
    extensions: [RequestSeal.AshHooks.Custody]

  postgres do
    table "webhook_key_custody"
    repo MyApp.Repo
  end

  multitenancy do
    strategy :attribute
    attribute :custody_tenant
  end

  custody do
    tenant_setting "app.tenant"
  end
end
```

Omit `multitenancy` for a store without Ash tenant scoping. A tenant-scoped
Ash store requires `strategy :attribute`, `attribute :custody_tenant`, and
the default `parse_attribute` so Ash uses the canonical tenant bytes as
provided. Keep the generated binary attribute and its PostgreSQL `bytea`
column.

With `tenant_setting` configured, RequestSeal sets the PostgreSQL setting on the
transaction's connection before accessing rows, including on reads. The option
requires AshPostgres and a two-part lowercase name such as `app.tenant`. An
owner whose canonical tenant is `nil` needs a custody store without Ash
multitenancy. With a tenant setting, RequestSeal represents that owner's
tenant as an empty string. Call all operations on a store with
`tenant_setting` outside enclosing transactions.

For a tenant-only store, give the runtime role `SELECT`, `INSERT`, and `UPDATE`
privileges and a tenant policy. The runtime role must have neither table
ownership nor `BYPASSRLS` nor superuser privileges. This policy expects nonempty
canonical tenant text and protects rows when the setting is absent or empty.

```sql
ALTER TABLE webhook_key_custody ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_key_custody FORCE ROW LEVEL SECURITY;

CREATE POLICY webhook_key_custody_tenant ON webhook_key_custody
  TO webhook_runtime
  USING (custody_tenant = convert_to(NULLIF(current_setting('app.tenant', true), ''), 'UTF8'))
  WITH CHECK (custody_tenant = convert_to(NULLIF(current_setting('app.tenant', true), ''), 'UTF8'));
```

Register the resource in the Ash domain, then generate and apply its migration.
Keep the globally unique `ref` primary key, the global `custody_nonce`
identity on `(kek_id, nonce)`, and the `custody_tenant_ref` identity on
`(custody_tenant, ref)` with `NULLS NOT DISTINCT`.

Keep the custody table separate from the `AshHooks.KeyRegistry` table. The
custody store's internal actions use system access and enforce tenant binding
inside the custodian. Keep direct store actions out of user-facing interfaces.
Destroy clears the sealed material and leaves the reference and tenant on a
permanent tombstone. Keep these tombstones when archiving or restoring the
database. Database backups and transaction logs keep old sealed rows.
Apply your retention and KEK retirement policies to both.

## Connect the keyring and endpoint

Mount a host-owned keyring directory read-only. Write the active ID to
`current`, optionally with one final newline. Put each 32-byte raw KEK in
its own file named with its ID. IDs use 1 to 128 ASCII letters, digits,
`.`, `_` or `-`. The names `current`, `.` and `..` are reserved.

The directory keyring validates every entry on every call, including when
fetching a retiring key by ID. It accepts regular files and the Kubernetes
projected-volume layout. On a projected volume, it retries if `..data`
switches generations during the read. A defect in the active generation or
continued movement after three attempts makes the ring unavailable.
Use a stable mount path and replace its contents atomically. Each KEK gets
a fresh ID.

```elixir
defmodule MyApp.Webhooks.Custodian do
  use RequestSeal.AshHooks.Custody.Custodian,
    store: MyApp.Webhooks.KeyCustody,
    keyring:
      {RequestSeal.AshHooks.Custody.Keyring.Directory,
       Application.fetch_env!(:my_app, :webhook_keyring_directory)}
end
```

Set `:webhook_keyring_directory` to the read-only mount path in your application
configuration. For another host-owned secret store, pass a module implementing
`RequestSeal.AshHooks.Custody.Keyring` as the `keyring` option.

In the host endpoint resource using `AshHooks.Endpoint`, configure the
custodian and a host resource using `AshHooks.KeyRegistry`. The endpoint and
registry below both use the integer `tenant_id` attribute. ash_hooks passes
its canonical decimal text to the custody store.

```elixir
defmodule MyApp.Webhooks.KeyRegistry do
  use Ash.Resource,
    domain: MyApp.Webhooks,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshHooks.KeyRegistry]

  postgres do
    table "webhook_key_registry"
    repo MyApp.Repo
  end

  attributes do
    attribute :tenant_id, :integer, allow_nil?: false
  end

  multitenancy do
    strategy :attribute
    attribute :tenant_id
  end
end

defmodule MyApp.Webhooks.Endpoint do
  use Ash.Resource,
    domain: MyApp.Webhooks,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshHooks.Endpoint]

  postgres do
    table "webhook_endpoints"
    repo MyApp.Repo
  end

  attributes do
    attribute :tenant_id, :integer, allow_nil?: false
  end

  multitenancy do
    strategy :attribute
    attribute :tenant_id
  end

  actions do
    defaults [:read, :create, :update]
    default_accept :*
  end

  endpoint do
    key_lifecycle :on
    custodian MyApp.Webhooks.Custodian
    key_registry MyApp.Webhooks.KeyRegistry
  end
end
```

Register the endpoint and registry in the domain and migrate them as
described by ash_hooks. Issue and roll keys through
`AshHooks.Endpoint.create_with_key/3` and `AshHooks.Endpoint.roll_secret/2`.
Deliver generated disclosures securely when ash_hooks returns them.
The custodian's mutation callbacks run outside enclosing transactions so
`:ok` reflects a committed change.

For inbound custody, configure the custodian and registry on the host's
`AshHooks.InboundSource` resource. Use `AshHooks.InboundSource.create_source/3`
with `kind:` and `material:` to import a sender-issued key. Decode the
sender's documented encoding before passing `material:`. Keys of kind
`{:sender_hmac, digest}` can verify inbound signatures only.

Schedule previous-key expiry for endpoints and inbound sources, and registry
disposal for every tenant. Use the same canonical tenant for custody operations
and maintenance. For example, ash_hooks converts an integer tenant of
`42` to `"42"`, so a maintenance job passes `"42"` to the custodian.
See [ash_hooks key custody and lifecycle](https://hexdocs.pm/ash_hooks/key-custody.html)
for the sweep calls and lifecycle policies.

On ash_hooks 4.x, pass the caller's actor or scope to lifecycle and registry
operations. The 4.x-only `AshHooks.Errors.Invalid.RolledUnderneath` reports a
stale owner generation. After `AshHooks.Errors.Unknown.CommitUnknown`, also
specific to 4.x, reconcile the owner and registry before retrying or disclosing
a key. See the
[ash_hooks upgrade guide](https://hexdocs.pm/ash_hooks/upgrading.html#upgrade-4-0).

## Rotate the KEK

1. Add the new key under a fresh ID and make it current across every
   custodian instance. Keep the prior key available by ID and let any writes
   that already selected it finish before scanning.
2. From an authorized maintenance job, call
   `MyApp.Webhooks.Custodian.reseal_tenant(canonical_tenant, limit)` with a
   limit from 1 through 500. The result is
   `{:ok, %{resealed: count, remaining: :none | :some}}`. Repeat while
   `remaining` is `:some`. Pass the canonical text from ash_hooks, or `nil`
   for a non-multitenant owner using a store without Ash multitenancy. Use
   `reseal/2` for one reference.
3. Each reseal authenticates the envelope and updates the KEK ID, nonce,
   and ciphertext in a separate locked transaction. Webhook signatures stay
   the same. Prior records may already be committed when a batch returns
   `:unavailable` or `:indeterminate`. Inspect the KEK IDs for the affected
   records to determine which commits took effect. Resume the batch with
   the same current key and the old keys still available.
4. Recheck for old KEK IDs and let in-flight operations that read old rows
   finish before retiring an old KEK. A reference hidden by tenant scoping
   returns `:unknown_ref` to reads and individual reseals. A globally occupied
   reference cannot be reserved under a second tenant.

The custodian uses [AES-256-GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
with a fresh 96-bit nonce and a 128-bit tag. The host must limit each KEK to
2³² sealing invocations across all instances, including retries. Each seal
authenticates the record version, reference, canonical tenant, and kind. Decrypted material and
KEK bytes are used for the operation in memory. The BEAM manages memory
reclamation, so control access to VM dumps, tracing, and host diagnostics.
