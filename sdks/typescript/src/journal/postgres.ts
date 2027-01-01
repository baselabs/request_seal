import {snapshotOptions} from '../brand.ts';
import type {Context} from '../context.ts';
import {journalError} from '../errors/types.ts';
import {hexBytes, indexedTable, retentionIndex, statements, textInteger, type Query} from '../postgres.ts';
import {hex, validSeconds} from '../replay/claim.ts';
import {identifierBytes} from '../replay/commitment.ts';
import {err, ok, type Result} from '../result.ts';
import {refused, stored, type StoreFailure, type StoreResult} from '../store-port.ts';
import {appendAttempt, attemptNumber, classifyAttempt, decodeAttempts, decodeContents, encodeAttempts, encodeContents, isJournalEntry, isOutcome, type JournalAttempt, type JournalEntry} from './entry.ts';
import type {JournalKey, JournalReference, JournalStore} from './store.ts';

export type {Query, QueryResult, QueryRow} from '../postgres.ts';

/** Return the SQL that creates a journal table. Names have 1 to 46 lowercase letters, digits and underscores. */
export function ddl(table: unknown): Result<string> {
  return indexedTable(table) ? ok(`CREATE TABLE "${table}" (
  namespace bytea NOT NULL,
  operation_key bytea NOT NULL,
  digest bytea NOT NULL,
  entry bytea NOT NULL,
  attempts bytea NOT NULL,
  retain_until bigint NOT NULL,
  PRIMARY KEY (namespace, operation_key)
)
`) : err(journalError('invalid_store'));
}
/** Return the SQL that indexes the retention end for sweeps. */
export function ddlIndex(table: unknown): Result<string> {
  return indexedTable(table) ? ok(retentionIndex(table)) : err(journalError('invalid_store'));
}

const identity = "namespace = decode($1,'hex') AND operation_key = decode($2,'hex')";
const validKey = (key: JournalKey) => identifierBytes(key.namespace) !== undefined && identifierBytes(key.operationKey) !== undefined;
const rowKey = ({namespace, operationKey}: JournalKey) => [hex(namespace), hex(operationKey)] as const;
/** One change of an entry's attempts: the new list, or the answer that needs no write. */
type Change<T, E extends string> = Readonly<{attempts: readonly JournalAttempt[]; value: T}> | StoreResult<T, E>;

/**
 * Keep journal entries in a caller-owned PostgreSQL table.
 *
 * The library opens no connection or transaction: `query` runs one statement in READ COMMITTED
 * autocommit and returns its row count and rows. RequestSeal for Elixir 2.0.0 can use the same
 * table at the same time.
 *
 * @param options - `{query, table}`, with a table created from {@link ddl} and {@link ddlIndex}.
 * @returns `ok(store)`, or `journal/invalid_store`.
 */
export function createStore(options: unknown): Result<JournalStore> {
  const r = snapshotOptions(options, ['query', 'table']);
  if (!r.ok || typeof r.value.query !== 'function' || !indexedTable(r.value.table)) return err(journalError('invalid_store'));
  const run = statements(r.value.query as Query), table = `"${r.value.table}"`;
  const insert = `INSERT INTO ${table} (namespace, operation_key, digest, entry, attempts, retain_until)
VALUES (decode($1,'hex'), decode($2,'hex'), decode($3,'hex'), decode($4,'hex'), decode($5,'hex'), $6::bigint)
ON CONFLICT (namespace, operation_key) DO NOTHING`;
  const digestOf = `SELECT encode(digest,'hex') AS digest FROM ${table} WHERE ${identity}`;
  const entryOf = `SELECT encode(digest,'hex') AS digest, encode(entry,'hex') AS entry,
  encode(attempts,'hex') AS attempts, retain_until::text AS retain_until
FROM ${table} WHERE ${identity}`;
  const attemptsOf = `SELECT encode(digest,'hex') AS digest, encode(attempts,'hex') AS attempts FROM ${table} WHERE ${identity}`;
  // After a wait for another writer, READ COMMITTED evaluates this WHERE against the row that writer
  // committed, so a change to the attempts makes the update match nothing.
  // https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED
  const replace = `UPDATE ${table} SET attempts = decode($5,'hex')
WHERE ${identity} AND digest = decode($3,'hex') AND attempts = decode($4,'hex')`;
  const expire = `DELETE FROM ${table} WHERE retain_until <= $1::bigint`;
  const remove = `DELETE FROM ${table} WHERE ${identity}`;

  const update = async <T, E extends string>(reference: JournalReference, context: Context, change: (attempts: readonly JournalAttempt[]) => Change<T, E>): Promise<StoreResult<T | 'not_found', StoreFailure | E>> => {
    const key = rowKey(reference), digest = hex(reference.digest);
    // The context's deadline ends the loop.
    for (;;) {
      const found = await run(attemptsOf, key, context, ['digest', 'attempts']);
      if (!found.ok) return found;
      if (found.row?.digest !== digest) return stored('not_found');
      const before = found.row.attempts, bytes = hexBytes(before), attempts = bytes && decodeAttempts(bytes);
      if (before === null || !attempts) return refused('failure');
      const next = change(attempts);
      if ('ok' in next) return next;
      const written = await run(replace, [...key, digest, before, hex(encodeAttempts(next.attempts))], context);
      if (!written.ok) return written;
      if (written.count === 1) return stored(next.value);
      if (written.count !== 0) return refused('failure');
    }
  };
  return ok(Object.freeze({
    record: async (entry, context) => {
      if (!isJournalEntry(entry) || entry.attempts.length > 0) return refused('failure');
      const key = rowKey(entry), digest = hex(entry.digest);
      const row = [...key, digest, hex(encodeContents(entry)), hex(encodeAttempts([])), entry.retainUntil.toString()];
      // The context's deadline ends the loop.
      for (;;) {
        const written = await run(insert, row, context);
        if (!written.ok) return written;
        if (written.count === 1) return stored('recorded' as const);
        if (written.count !== 0) return refused('failure');
        // A later statement has a new snapshot, which sees the row that won.
        const found = await run(digestOf, key, context, ['digest']);
        if (!found.ok) return found;
        if (found.row) return stored(found.row.digest === digest ? 'already_recorded' as const : 'conflict' as const);
      }
    },
    load: async (key, context) => {
      if (!validKey(key)) return refused('failure');
      const found = await run(entryOf, rowKey(key), context, ['digest', 'entry', 'attempts', 'retain_until']);
      if (!found.ok) return found;
      if (!found.row) return stored('not_found' as const);
      const digest = hexBytes(found.row.digest), entry = hexBytes(found.row.entry), history = hexBytes(found.row.attempts);
      if (!digest || !entry || !history) return refused('failure');
      const contents = decodeContents(entry), attempts = decodeAttempts(history), retainUntil = textInteger(found.row.retain_until);
      if (!contents || !attempts || retainUntil === undefined) return stored('corrupt' as const);
      return stored<JournalEntry>({...contents, namespace: key.namespace, operationKey: key.operationKey, digest, attempts, retainUntil});
    },
    sent: async (reference, {digest, sentAt}, context) => {
      if (!validKey(reference) || digest.length !== 32 || !validSeconds(sentAt)) return refused('failure');
      return update<number, 'already_answered' | 'full'>(reference, context, attempts => {
        const next = appendAttempt(attempts, digest, sentAt);
        return typeof next === 'string' ? refused(next) : {attempts: next, value: next.length};
      });
    },
    outcome: async (reference, number, value, context) => {
      if (!validKey(reference) || !attemptNumber(number) || !isOutcome(value)) return refused('failure');
      return update<'classified' | 'already_classified' | 'not_found', never>(reference, context, attempts => {
        const next = classifyAttempt(attempts, number, value);
        return typeof next === 'string' ? stored(next) : {attempts: next, value: 'classified'};
      });
    },
    sweep: async (cutoff, context) => {
      if (!validSeconds(cutoff)) return refused('failure');
      const removed = await run(expire, [cutoff.toString()], context);
      return removed.ok ? stored(removed.count) : removed;
    },
    forget: async (key, context) => {
      if (!validKey(key)) return refused('failure');
      const removed = await run(remove, rowKey(key), context);
      return removed.ok ? stored('forgotten' as const) : removed;
    },
  } satisfies JournalStore));
}
