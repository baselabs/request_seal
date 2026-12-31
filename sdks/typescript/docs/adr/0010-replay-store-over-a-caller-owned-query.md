# 0010: Run the PostgreSQL replay store over a caller-provided query

Status: Accepted

## Context

Replay protection needs one atomic claim per nonce in a shared store. Bundling a PostgreSQL
client would break the zero-dependency rule ([0002](0002-zero-runtime-dependencies-and-webcrypto.md))
and would make the library own pools, transactions and connection lifetimes that applications
already manage.

## Decision

1. `@request-seal/core/replay-postgres` takes a caller-provided, READ COMMITTED
   autocommit `Query`. It returns the number of rows affected or selected.
2. A claim locks the cutoff row with `FOR SHARE` in the source of an
   `INSERT ... ON CONFLICT DO NOTHING`. PostgreSQL re-evaluates the predicate after
   a wait on a concurrent update. One inserted row establishes a claim. After zero
   inserted rows, an independent read distinguishes an existing claim from refusal.
   The read cannot grant a claim. [READ COMMITTED][isolation]
3. Abort and timeout codes map to `store_timeout`. A known connection setup
   failure maps to `store_unavailable`; a definite server refusal maps to
   `store_failed`. A lost query result maps to `store_indeterminate`.
   Backend diagnostics never escape.
4. A sweep updates the cutoff with `GREATEST` and passes it to `DELETE` through
   a data-modifying CTE. These steps use one statement snapshot. A claim committed
   while the cutoff update waits may survive until the next sweep. The new cutoff
   still bars its readmission. A zero-delete sweep checks that a valid cutoff was
   reached. [Data-modifying statements in `WITH`][cte]

## Consequences

The application chooses the driver and pool and passes the query function.
The cutoff layout allows TypeScript and Elixir 2.0.0 to share a table. Existing tables
need the [cutoff migration](../guides/replay-protection.md#migrate-an-existing-postgresql-table).

[isolation]: https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED
[cte]: https://www.postgresql.org/docs/current/queries-with.html#QUERIES-WITH-MODIFYING
