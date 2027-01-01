# Stored responses

Look up the inputs, limits, states and store rules of `Idempotency`. The [guide](../guides/stored-responses.md) has a complete program. The [error reference](errors.md#idempotency) lists each refusal.

Every operation returns a `Result`. An outcome such as `in_progress` is a value inside `ok`.

## Records

`Idempotency.prepare(message, policy, label, options)` verifies a request and returns a record. It checks the options, policy, message, key and digest first, so a malformed request does not spend its nonce. The policy must:

- require nonce replay, with the default `spend: "verification"`;
- require a content digest in the headers;
- require plain coverage of `"@method"`, `"@target-uri"`, `"content-digest"` and the key field.

`Idempotency.facts(message, verification, options)` returns the same record for a verification you already have. Pass the exact message that you verified. Your code then owns the replay check.

| Option | Values |
| --- | --- |
| `namespace`, `principal` | Trusted values of 1 to 256 bytes. Strings are UTF-8. |
| `retention` | Seconds to keep the row, at least the lease. |
| `lease` | 1 to 300 seconds. The default is 30. |
| `now` | Unix seconds. The default is the system clock. |
| `field` | The lowercase name of the key field. The default is `idempotency-key`. |
| `fieldSchemas` | For `facts` only: the custom Structured Fields schemas of your policy. |
| `context` | For `prepare` only: the Context of the verification. |

The key is the field value as sent, including its quotes: 1 to 256 bytes without outer spaces or tabs. The request needs exactly one key field and one `Content-Digest` field, and a retained body of at most 1 MiB.

The fingerprint is a framed SHA-256 over the method, target URI, `Content-Digest` value and body. The nonce, signature, key ID and all other fields are outside it.

## Reservations

`Idempotency.reserve(store, record, context)` returns one state.

| State | Meaning |
| --- | --- |
| `reserved` | The caller holds the lease. `reservation` completes it. |
| `stored` | `response` has the stored `status`, `headers` and `body`. |
| `in_progress` | Another reservation is live. |
| `conflict` | The row has another fingerprint. This lasts until the row is removed. |
| `expired` | The requested lease can no longer begin. Prepare a new record. |

A reservation carries a random 16-byte token. When a lease ends without a response, the next matching record gets a new token and the old one stops working.

## Responses

`Idempotency.store(store, reservation, response, {allowHeaders}, context)` returns `stored` or `not_reserved`. Only the current reservation completes, once, before its lease and its retention end. The store reads its clock after it holds the row.

| Part | Rule |
| --- | --- |
| `status` | 200 to 599, except 206, 304, 401 and 407. A 204 or 205 has an empty body. |
| `headers` | At most 64 pairs with lowercase names of at most 256 bytes and values of at most 4,096 bytes. |
| `body` | The whole body, at most 1 MiB. |
| `allowHeaders` | At most 64 lowercase names. Other headers are dropped. |

Strings in a response are ByteStrings: one UTF-16 unit for each byte. Encode other text as UTF-8 bytes first.

These headers are never stored: `authentication-info`, `authorization`, `connection`, `content-digest`, `content-length`, `cookie`, `date`, `keep-alive`, `proxy-authenticate`, `proxy-authentication-info`, `proxy-authorization`, `proxy-connection`, `repr-digest`, `set-cookie`, `set-cookie2`, `signature`, `signature-input`, `te`, `trailer`, `transfer-encoding`, `upgrade`, `www-authenticate`, and every name that `connection` lists.

## Stores

`Idempotency.sweep(store, now, context)` removes rows whose retention ends at or before `now` and returns their count.

| | Memory | PostgreSQL |
| --- | --- | --- |
| Create | `createIdempotencyMemoryStore({maxEntries, clock?})` | `createStore({query, table})` from `@request-seal/core/idempotency-postgres` |
| Scope | One process | Every process that uses the table, also with RequestSeal for Elixir 2.0.0 |
| Lease | Ends at the record's own lease end | Starts on the database clock for the record's lease duration, and never passes the retention end |
| `expired` | The record is ahead of the clock, or its lease or retention has ended | The retention has ended |
| Sweep cutoff | Refused when it is ahead of the clock | Any valid time |
| Full | `store_full` above `maxEntries`; it never evicts | Your database's limits |

The memory clock never moves backward: the store uses its latest reading.

Each store call runs under the Context's deadline. A result that arrives later is discarded and reported as `store_timeout`, and the change may have been saved.

## PostgreSQL queries

`query(sql, params, {signal, remainingMs})` runs one statement and returns `{rowCount, rows}`. The [pg](https://node-postgres.com/apis/result) result object has this shape. Both PostgreSQL stores on this page and for the [send journal](send-journal.md) use the same contract.

- Run each statement in READ COMMITTED autocommit. Never use a connection inside your own transaction.
- `params` are strings. Bytes cross as hexadecimal text and numbers as decimal text, so type parsers do not change them.
- `rows` are objects keyed by column name. An unexpected shape returns `store_failed`.
- Pass the database error through. The store reads only its `code`, `name`, `syscall` and `severity`, and [classifies it](replay.md#postgresql) like the replay store.

The replay store's `query` returns only a count, so give each store its own function.

`ddl(table)` and `ddlIndex(table)` return the SQL for the table and its retention index. A table name has 1 to 46 lowercase letters, digits and underscores, and starts with a letter.

## Your own store

Pass an object with exactly the methods `reserve`, `store` and `sweep`. Each method is one atomic transition and returns `{ok: true, value}` or `{ok: false, error}`, where `error` is `unavailable`, `indeterminate`, `timeout`, `full` or `failure`. The `IdempotencyStore` type documents each value.

A store that returns `{state: "reserved"}` without a token gets the original record back at completion. It must then decide by itself whether that holder is still current.

## Output safety

Read the data of a stored response from its members. JSON and inspection show only its status. For a record they show only its two ends, and for a reservation nothing. Errors and [telemetry](telemetry.md) carry no key, token, digest or body.
