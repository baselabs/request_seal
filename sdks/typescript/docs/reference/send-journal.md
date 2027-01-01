# Send journal

Look up the inputs, limits, outcomes and store rules of `Journal`. The [guide](../guides/send-journal.md) has a complete program. The [error reference](errors.md#journal) lists each refusal.

Every operation returns a `Result`. An outcome such as `not_found` is a value inside `ok`.

## Entries

`Journal.entry(message, options)` captures an origin-form request with a retained body of at most 1 MiB. It leaves signature fields out.

| Option | Values |
| --- | --- |
| `namespace`, `operationKey` | 1 to 256 bytes. Strings are UTF-8. |
| `retainUntil` | The exclusive end of the entry in Unix seconds, after `now`. |
| `now` | Unix seconds. The default is the system clock. |
| `signer` | `{keyid, thumbprint}` with one or both members. Every attempt must match it. |
| `credentialFields` | At most 64 lowercase names, added to `authorization`, `cookie` and `proxy-authorization`. |

A credential field is refused. A present `Content-Digest` or `Content-Length` must match the body, and a present `Idempotency-Key` must equal `operationKey`. A method has at most 64 bytes, and an entry has at most 256 fields with room for a signature.

The entry's `digest` covers the method, target, operation key, ordered fields, body and signer pin.

## Operations

| Operation | Values inside `ok` |
| --- | --- |
| `record(store, entry, context)` | `recorded`, `already_recorded` for the same digest, `conflict` for another one |
| `load(store, namespace, operationKey, context)` | The entry with its attempts, or `not_found` |
| `sent(store, entry, signed, {now?, credentialFields?}, context)` | The attempt number, or `not_found` |
| `outcome(store, entry, number, outcome, context)` | `classified`, `already_classified`, `not_found` |
| `reissue(store, namespace, operationKey, options, context)` | The signed message, or `not_found` |
| `sweep(store, now, context)` | The number of entries removed |
| `forget(store, namespace, operationKey, context)` | `forgotten`, also when no entry exists |

### Attempts

`sent` accepts a signed request with the entry's method, target, body and field values. A transport can reorder fields or change the case of their names. The attempt stores a digest of the signed request without its credential fields, and the time.

Use a send adapter's `onSigned` hook to record the Message it is about to send.
Translate a numeric attempt from `Journal.sent` to `ok(true)`. A `not_found` result
means the attempt was never recorded. See the [adapter callback contract](adapters.md#approve-a-signed-request-before-delivery).

An entry holds at most 64 attempts. After an `answered` attempt, `sent` and `reissue` return `already_answered`. The first classification of an attempt is kept. An entry that was removed and recorded again with another request returns `not_found` for the old one.

### Reissue

`reissue` calls `sign` once with the rebuilt request and its `attach` fields. It accepts the result only when:

- the method, target, body and recorded fields are unchanged and in order;
- there is one signature with `created`, a later `expires` and a `nonce`;
- the signature covers `"@method"`, `"@target-uri"`, `"content-digest"`, `"idempotency-key"` and each field that the signer appended;
- the signer matches the entry's pin.

| Option | Values |
| --- | --- |
| `sign` | `(message) => Result<Message>`, or a Promise of it. |
| `attach` | At most 64 credential `[name, value]` pairs. |
| `credentialFields` | More credential names that `attach` can use. |
| `signerKey` | `{algorithm, key}`, required for a thumbprint pin. |
| `rotation` | A pin with the same members and other values, for this attempt. |
| `fieldSchemas` | Custom Structured Fields schemas. |

The Context limits the load and not the signer. RequestSeal cannot tell whether a nonce was used before, so draw it at random. `sign` does this by default.

## What load checks

`load` computes the digest again from the stored request. A changed request, key or pin, or a row that cannot be decoded, returns `journal_corrupt`.

The digest does not cover the attempts or `retainUntil`. Someone who can write to the table can change those without detection, for example to remove an `answered` attempt. Someone who can write the digest can also replace the whole request. Limit write access to the table.

## Stores

| | Memory | PostgreSQL |
| --- | --- | --- |
| Create | `createJournalMemoryStore({maxEntries})` | `createStore({query, table})` from `@request-seal/core/journal-postgres` |
| Scope | One process; entries end with it | Every process that uses the table, also with RequestSeal for Elixir 2.0.0 |
| Full | `store_full` above `maxEntries`; it never evicts | Your database's limits |

`ddl(table)` and `ddlIndex(table)` return the SQL for the table and its retention index. A table name has 1 to 46 lowercase letters, digits and underscores, and starts with a letter. The [query contract](stored-responses.md#postgresql-queries) is the same as for stored responses.

Each store call runs under the Context's deadline. A result that arrives later is discarded and reported as `store_timeout`, and the change may have been saved. Load the entry to see.

Your own store is an object with the methods `record`, `load`, `sent`, `outcome`, `sweep` and optionally `forget`. Each method is one atomic transition. The `JournalStore` type documents each value. `forget` on a store without that method returns `invalid_store`.

## Output safety

Read the request and its attempts from the entry's members. JSON, inspection and errors show no body, field, key or digest. The journal emits no telemetry events of its own.
