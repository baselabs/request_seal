import {snapshotOptions} from './brand.ts';
import {remainingMs, type Context} from './context.ts';
import {refused, type StoreFailure} from './store-port.ts';

/** One result row: its column names with their text values. */
export type QueryRow = Readonly<Record<string, unknown>>;
/** The affected or selected row count of one statement, with the rows it returned. */
export type QueryResult = Readonly<{rowCount: number; rows: readonly QueryRow[]}>;
/** Caller-owned READ COMMITTED autocommit query returning one statement's row count and rows. */
export type Query = (sql: string, params: readonly string[], context: Readonly<{signal: AbortSignal; remainingMs: number}>) => Promise<QueryResult>;

/** Classify a failed caller query. Only the bounded reason leaves this function. */
export function queryFailure(error: unknown, context: Context): Exclude<StoreFailure, 'full'> {
  if (remainingMs(context) <= 0) return 'timeout';
  try {
    if (error !== null && typeof error === 'object') {
      const code: unknown = Reflect.get(error, 'code'), name: unknown = Reflect.get(error, 'name');
      if (name === 'AbortError' || code === 'ABORT_ERR' || code === 'ETIMEDOUT') return 'timeout';
      // The server canceled the statement (57014) or stopped its lock wait (55P03).
      if (code === '57014' || code === '55P03') return 'timeout';
      if (typeof code === 'string') {
        const syscall: unknown = Reflect.get(error, 'syscall');
        if (code === 'ECONNREFUSED' || code === 'ENOTFOUND' ||
            (syscall === 'connect' && ['EHOSTUNREACH', 'ENETUNREACH'].includes(code))) return 'unavailable';
        if (typeof Reflect.get(error, 'severity') === 'string' &&
            /^[0-9A-Z]{5}$/.test(code) && !code.startsWith('08') &&
            !['57P01', '57P02', '57P03', '53300'].includes(code)) return 'failure';
      }
    }
  } catch { /* Backend diagnostics never escape. */ }
  // The caller-owned query may have reached its autocommit point.
  return 'indeterminate';
}

/** A table whose derived retention index name fits PostgreSQL's 63-byte limit. */
export const indexedTable = (value: unknown): value is string =>
  typeof value === 'string' && value.length <= 46 && /^[a-z][a-z0-9_]*$/.test(value);
export const retentionIndex = (table: string): string =>
  `CREATE INDEX "${table}_retain_until_idx" ON "${table}" (retain_until)`;
/** The database clock in whole Unix seconds. */
export const DATABASE_CLOCK = 'floor(extract(epoch from clock_timestamp()))::bigint';

type Row<K extends string> = Readonly<Record<K, string | null>>;
type Rows<K extends string> = Readonly<{ok: true; count: number; row: Row<K> | undefined}>;
type StatementFailure = Readonly<{ok: false; error: Exclude<StoreFailure, 'full'>}>;
/** Run one statement that returns at most one row with exactly the named text columns. */
export type Statement = <K extends string = never>(sql: string, params: readonly string[], context: Context, columns?: readonly K[]) => Promise<Rows<K> | StatementFailure>;

function textRow<K extends string>(input: unknown, columns: readonly K[]): Row<K> | undefined {
  const row = snapshotOptions(input, columns);
  if (!row.ok) return undefined;
  const values = row.value;
  return columns.every(name => values[name] === null || typeof values[name] === 'string') ? values as unknown as Row<K> : undefined;
}
/** Bind a caller's query to the store contract: bounded failures and checked row shapes. */
export function statements(query: Query): Statement {
  return async <K extends string = never>(sql: string, params: readonly string[], context: Context, columns: readonly K[] = []) => {
    try {
      const remaining = remainingMs(context);
      if (remaining <= 0) return refused('timeout');
      const answer: unknown = await query(sql, Object.freeze([...params]), Object.freeze({signal: context.signal, remainingMs: remaining}));
      if (typeof answer !== 'object' || answer === null) return refused('failure');
      // A driver's own result object can have more members than these two.
      const {rowCount: count, rows} = answer as Readonly<Partial<Record<keyof QueryResult, unknown>>>;
      if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0 || !Array.isArray(rows)) return refused('failure');
      if (columns.length === 0) return rows.length === 0 ? Object.freeze({ok: true as const, count, row: undefined}) : refused('failure');
      if (rows.length !== count || count > 1) return refused('failure');
      if (count === 0) return Object.freeze({ok: true as const, count, row: undefined});
      const row = textRow(rows[0], columns);
      return row ? Object.freeze({ok: true as const, count, row}) : refused('failure');
    } catch (error) {return refused(queryFailure(error, context));}
  };
}
const digit = (code: number) => code <= 57 ? code - 48 : code - 87;
/** Bytes of an `encode(column, 'hex')` value. */
export function hexBytes(value: string | null): Uint8Array<ArrayBuffer> | undefined {
  if (value === null || value.length % 2 !== 0 || !/^[0-9a-f]*$/.test(value)) return undefined;
  const bytes = new Uint8Array(value.length / 2);
  for (let at = 0; at < bytes.length; at++) bytes[at] = digit(value.charCodeAt(at * 2)) * 16 + digit(value.charCodeAt(at * 2 + 1));
  return bytes;
}
/** A PostgreSQL bigint sent as text, when JavaScript holds it exactly. */
export function textInteger(value: string | null): number | undefined {
  const number = value !== null && /^(?:0|-?[1-9][0-9]{0,15})$/.test(value) ? Number(value) : NaN;
  return Number.isSafeInteger(number) ? number : undefined;
}
