import { snapshotOptions } from '../brand.ts';
import { remainingMs, type Context } from '../context.ts';
import { CLOCK_MAX_SECONDS } from '../constants.ts';
import { replayError, type ReplayError } from '../errors/types.ts';
import { ok, err, type Result } from '../result.ts';
import type { ReplayStore } from '../replay-port.ts';
import { claimRow, isReplayClaim, validSeconds } from './claim.ts';
import { registerStore, storeOperation } from './store.ts';
/** Caller-owned READ COMMITTED autocommit query returning the affected or selected row count. */
export type Query = (sql: string, params: readonly string[], context: Readonly<{signal: AbortSignal; remainingMs: number}>) => Promise<number>;
const tableName = (value: unknown): value is string => typeof value === 'string' && value.length >= 1 && value.length <= 63 && /^[a-z][a-z0-9_]*$/.test(value);
const sentinel = "namespace = ''::bytea AND key = ''::bytea";
const cutoffRange = `retain_until BETWEEN -1 AND ${CLOCK_MAX_SECONDS}`;
/** Create the shared replay table and initialize its cutoff in one statement. */
export function ddl(table: unknown): Result<string> {
  if (!tableName(table)) return err(replayError('invalid_store'));
  return ok(`DO $replay$
BEGIN
  CREATE TABLE "${table}" (
    namespace bytea NOT NULL, key bytea NOT NULL, retain_until bigint NOT NULL,
    PRIMARY KEY (namespace, key), CHECK ((namespace = ''::bytea) = (key = ''::bytea))
  );
  INSERT INTO "${table}" VALUES (''::bytea, ''::bytea, -1);
END;
$replay$`);
}
/** Validate a table name and return the retention-sweep index SQL: without it the sweep's DELETE is a growing full-table scan. The name is bounded to 46 bytes so the derived index identifier fits PostgreSQL's 63-byte limit. */
export function ddlIndex(table: unknown): Result<string> {
  return tableName(table) && table.length <= 46
    ? ok(`CREATE INDEX "${table}_retain_until_idx" ON "${table}" (retain_until) WHERE namespace <> ''::bytea`)
    : err(replayError('invalid_store'));
}
/** Initialize an existing table after stopping all claim writers and sweepers. */
export function cutoffDdl(table: unknown, sweptThrough: unknown): Result<string> {
  if (!tableName(table) || !validSeconds(sweptThrough)) return err(replayError('invalid_store'));
  return ok(`INSERT INTO "${table}" AS replay (namespace, key, retain_until)
VALUES (''::bytea, ''::bytea, ${sweptThrough})
ON CONFLICT (namespace, key) DO UPDATE
  SET retain_until = GREATEST(replay.retain_until, EXCLUDED.retain_until)`);
}
function failure(error: unknown, context: Context): ReplayError {
  if (remainingMs(context) <= 0) return replayError('store_timeout');
  try {
    if (error !== null && typeof error === 'object') {
      const code: unknown = Reflect.get(error, 'code'), name: unknown = Reflect.get(error, 'name');
      if (name === 'AbortError' || code === 'ABORT_ERR' || code === 'ETIMEDOUT' || code === '57014') return replayError('store_timeout');
      if (typeof code === 'string') {
        const syscall: unknown = Reflect.get(error, 'syscall');
        if (code === 'ECONNREFUSED' || code === 'ENOTFOUND' ||
            (syscall === 'connect' && ['EHOSTUNREACH', 'ENETUNREACH'].includes(code))) return replayError('store_unavailable');
        if (typeof Reflect.get(error, 'severity') === 'string' &&
            /^[0-9A-Z]{5}$/.test(code) && !code.startsWith('08') &&
            !['57P01', '57P02', '57P03', '53300'].includes(code)) return replayError('store_failed');
      }
    }
  } catch { /* Backend diagnostics never escape. */ }
  // The caller-owned query may have reached its autocommit point.
  return replayError('store_indeterminate');
}
/** No database, pool, transaction, or timer starts here. Late commits remain indeterminate. */
export function createStore(options: unknown): Result<ReplayStore> {
  try {
    const r = snapshotOptions(options, ['query', 'table']);
    if (!r.ok || typeof r.value.query !== 'function' || !tableName(r.value.table)) return err(replayError('invalid_store'));
    const query = r.value.query as Query, table = `"${r.value.table}"`;
    const execute = async (sql: string, params: readonly string[], context: Context): Promise<Result<number>> => {
      try {
        const remaining = remainingMs(context);
        if (remaining <= 0) return err(replayError('store_timeout'));
        const count = await query(sql, params, Object.freeze({signal: context.signal, remainingMs: remaining}));
        return typeof count === 'number' && Number.isSafeInteger(count) && count >= 0 ? ok(count) : err(replayError('store_failed'));
      } catch (e) {return err(failure(e, context));}
    };
    // READ COMMITTED rechecks a waiting FOR SHARE against the committed cutoff row.
    // https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED
    const insert = `INSERT INTO ${table} (namespace, key, retain_until)
SELECT decode($1,'hex'), decode($2,'hex'), $3::bigint FROM ${table}
WHERE ${sentinel} AND ${cutoffRange} AND (retain_until = -1 OR retain_until < $3::bigint)
FOR SHARE
ON CONFLICT (namespace, key) DO NOTHING`;
    const claimExists = `SELECT 1 FROM ${table} WHERE namespace = decode($1,'hex') AND key = decode($2,'hex')`;
    // A modifying CTE and DELETE share a snapshot. A claim committed while
    // the UPDATE waited can survive this DELETE, but the cutoff bars readmission.
    // https://www.postgresql.org/docs/current/queries-with.html#QUERIES-WITH-MODIFYING
    const remove = `WITH cutoff AS (
  UPDATE ${table} SET retain_until = GREATEST(retain_until, $1::bigint)
  WHERE ${sentinel} AND ${cutoffRange}
  RETURNING retain_until
)
DELETE FROM ${table} AS claim USING cutoff
WHERE claim.namespace <> ''::bytea AND claim.retain_until <= cutoff.retain_until`;
    const cutoffExists = `SELECT 1 FROM ${table} WHERE ${sentinel} AND ${cutoffRange} AND retain_until >= $1::bigint`;
    return registerStore({
      identity: 'postgres',
      claim: (input, context) => {
        if (!isReplayClaim(input)) return err(replayError('invalid_claim'));
        const row = claimRow(input);
        if (!row.ok) return row;
        return storeOperation(context, async c => {
          const count = await execute(insert, row.value, c);
          if (!count.ok) return count;
          if (count.value === 1) return ok('claimed' as const);
          if (count.value !== 0) return err(replayError('store_failed'));
          const present = await execute(claimExists, Object.freeze(row.value.slice(0, 2)), c);
          return present.ok && present.value === 1 ? ok('already_claimed' as const) : err(replayError('store_failed'));
        });
      },
      sweep: (now, context) => {
        if (!validSeconds(now)) return err(replayError('invalid_options'));
        return storeOperation(context, async c => {
          const params = Object.freeze([now.toString()]);
          const count = await execute(remove, params, c);
          if (!count.ok || count.value > 0) return count;
          const present = await execute(cutoffExists, params, c);
          return present.ok && present.value === 1 ? count : err(replayError('store_failed'));
        });
      },
    } satisfies ReplayStore, 'postgres', {source: query, table});
  } catch {return err(replayError('invalid_store'));}
}
