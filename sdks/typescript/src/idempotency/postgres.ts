import {snapshotOptions} from '../brand.ts';
import * as subtle from '../crypto/subtle.ts';
import {idempotencyError} from '../errors/types.ts';
import {DATABASE_CLOCK, hexBytes, indexedTable, retentionIndex, statements, textInteger, type Query} from '../postgres.ts';
import {hex, validSeconds} from '../replay/claim.ts';
import {err, ok, type Result} from '../result.ts';
import {ownedBytes} from '../stored-state.ts';
import {refused, stored} from '../store-port.ts';
import {isIdempotencyRecord, isIdempotencyReservation, type IdempotencyRecord} from './record.ts';
import {answered, completion, TOKEN_BYTES, type IdempotencyStore} from './store.ts';

export type {Query, QueryResult, QueryRow} from '../postgres.ts';

/** Return the SQL that creates an idempotency table. Names have 1 to 46 lowercase letters, digits and underscores. */
export function ddl(table: unknown): Result<string> {
  return indexedTable(table) ? ok(`CREATE TABLE "${table}" (
  namespace bytea NOT NULL,
  principal bytea NOT NULL,
  key bytea NOT NULL,
  fingerprint bytea NOT NULL,
  retain_until bigint NOT NULL,
  in_progress_until bigint NOT NULL,
  response bytea,
  reservation_token bytea CHECK (octet_length(reservation_token) = 16),
  PRIMARY KEY (namespace, principal, key)
)
`) : err(idempotencyError('invalid_store'));
}
/** Return the SQL that indexes the retention end for sweeps. */
export function ddlIndex(table: unknown): Result<string> {
  return indexedTable(table) ? ok(retentionIndex(table)) : err(idempotencyError('invalid_store'));
}

const identity = "namespace = decode($1,'hex') AND principal = decode($2,'hex') AND key = decode($3,'hex')";
const rowKey = ({namespace, principal, key}: IdempotencyRecord) => [hex(namespace), hex(principal), hex(key)] as const;

/**
 * Keep reservations and responses in a caller-owned PostgreSQL table.
 *
 * The database clock starts and ends each lease. The library opens no connection or transaction:
 * `query` runs one statement in READ COMMITTED autocommit and returns its row count and rows.
 * RequestSeal for Elixir 2.0.0 can use the same table at the same time.
 *
 * @param options - `{query, table}`, with a table created from {@link ddl} and {@link ddlIndex}.
 * @returns `ok(store)`, or `idempotency/invalid_store`.
 */
export function createStore(options: unknown): Result<IdempotencyStore> {
  const r = snapshotOptions(options, ['query', 'table']);
  if (!r.ok || typeof r.value.query !== 'function' || !indexedTable(r.value.table)) return err(idempotencyError('invalid_store'));
  const run = statements(r.value.query as Query), table = `"${r.value.table}"`;
  // ON CONFLICT DO UPDATE reads the clock in its WHERE after it holds the row. An INSERT computed its
  // lease before it waited for another transaction on this key, so RETURNING reads the clock again.
  // https://www.postgresql.org/docs/current/sql-insert.html#SQL-ON-CONFLICT
  const admit = `INSERT INTO ${table} AS held
  (namespace, principal, key, fingerprint, retain_until, in_progress_until, reservation_token)
SELECT decode($1,'hex'), decode($2,'hex'), decode($3,'hex'), decode($4,'hex'),
  $5::bigint, LEAST(clock.now + $6::bigint, $5::bigint), decode($7,'hex')
FROM (SELECT ${DATABASE_CLOCK} AS now) AS clock
WHERE $5::bigint > clock.now
ON CONFLICT (namespace, principal, key) DO UPDATE
SET in_progress_until = LEAST(${DATABASE_CLOCK} + $6::bigint, EXCLUDED.retain_until),
  retain_until = GREATEST(held.retain_until, EXCLUDED.retain_until),
  reservation_token = EXCLUDED.reservation_token
WHERE held.fingerprint = EXCLUDED.fingerprint AND held.response IS NULL
  AND held.in_progress_until <= ${DATABASE_CLOCK} AND EXCLUDED.retain_until > ${DATABASE_CLOCK}
RETURNING held.in_progress_until::text AS lease_end, ${DATABASE_CLOCK}::text AS now`;
  const current = `SELECT clock.now::text AS now, encode(held.fingerprint,'hex') AS fingerprint,
  encode(held.response,'hex') AS response, held.in_progress_until::text AS lease_end
FROM (SELECT ${DATABASE_CLOCK} AS now) AS clock
LEFT JOIN (
  SELECT fingerprint, response, in_progress_until FROM ${table} WHERE ${identity}
) AS held ON true`;
  const discard = `DELETE FROM ${table} WHERE ${identity}
  AND reservation_token = decode($4,'hex') AND response IS NULL AND retain_until <= ${DATABASE_CLOCK}`;
  // The CTE locks the row first. The outer query judges its columns and the clock after that wait. A plain
  // conditional UPDATE does not evaluate its WHERE again when the lock holder changed nothing.
  // https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED
  const complete = `WITH locked AS MATERIALIZED (
  SELECT namespace, principal, key, fingerprint, reservation_token, response IS NULL AS pending,
    in_progress_until, retain_until
  FROM ${table} WHERE ${identity} FOR UPDATE
)
UPDATE ${table} AS held SET response = decode($6,'hex'), reservation_token = NULL
FROM locked
WHERE held.namespace = locked.namespace AND held.principal = locked.principal AND held.key = locked.key
  AND locked.fingerprint = decode($4,'hex') AND locked.reservation_token = decode($5,'hex') AND locked.pending
  AND locked.in_progress_until > ${DATABASE_CLOCK} AND locked.retain_until > ${DATABASE_CLOCK}`;
  const remove = `DELETE FROM ${table} WHERE retain_until <= $1::bigint`;
  return ok(Object.freeze({
    reserve: async (record, context) => {
      if (!isIdempotencyRecord(record)) return refused('failure');
      const key = rowKey(record), fingerprint = hex(record.fingerprint), {retainUntil} = record;
      const duration = record.inProgressUntil - record.now;
      // Each pass is one atomic statement. The context's deadline ends the loop.
      for (;;) {
        const token = subtle.random(new Uint8Array(TOKEN_BYTES));
        const written = await run(admit, [...key, fingerprint, retainUntil.toString(), duration.toString(), hex(token)], context, ['lease_end', 'now']);
        if (!written.ok) return written;
        if (written.row) {
          const leaseEnd = textInteger(written.row.lease_end), now = textInteger(written.row.now);
          if (leaseEnd === undefined || now === undefined) return refused('failure');
          if (retainUntil <= now) {
            const discarded = await run(discard, [...key, hex(token)], context);
            return discarded.ok ? answered({state: 'expired'}) : discarded;
          }
          if (leaseEnd <= now) continue;
          return answered({state: 'reserved', token});
        }
        const found = await run(current, key, context, ['now', 'fingerprint', 'response', 'lease_end']);
        if (!found.ok) return found;
        const row = found.row, now = textInteger(row?.now ?? null);
        if (!row || now === undefined) return refused('failure');
        if (row.fingerprint !== null) {
          const leaseEnd = textInteger(row.lease_end);
          if (leaseEnd === undefined) return refused('failure');
          if (row.fingerprint !== fingerprint) return answered({state: 'conflict'});
          if (row.response !== null) {
            const response = hexBytes(row.response);
            return response ? answered({state: 'stored', response}) : refused('failure');
          }
          if (leaseEnd > now) return answered({state: 'in_progress'});
        }
        if (retainUntil <= now) return answered({state: 'expired'});
        // The row was swept, or its lease ended, after the first statement.
      }
    },
    store: async (reservation, input, context) => {
      if (isIdempotencyRecord(reservation)) return completion('not_reserved');
      const response = ownedBytes(input, Number.MAX_SAFE_INTEGER);
      if (!isIdempotencyReservation(reservation) || !response) return refused('failure');
      const {record, token} = reservation;
      const written = await run(complete, [...rowKey(record), hex(record.fingerprint), hex(token), hex(response)], context);
      if (!written.ok) return written;
      if (written.count > 1) return refused('failure');
      return completion(written.count === 1 ? 'stored' : 'not_reserved');
    },
    sweep: async (cutoff, context) => {
      if (!validSeconds(cutoff)) return refused('failure');
      const removed = await run(remove, [cutoff.toString()], context);
      return removed.ok ? stored(removed.count) : removed;
    },
  } satisfies IdempotencyStore));
}
