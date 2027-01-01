import type {Query} from '../../src/replay/postgres.ts';
import type {Query as RowQuery} from '../../src/postgres.ts';
export interface Connection {
  query(sql: string, params?: readonly unknown[]): Promise<{rowCount: number; rows: Record<string, any>[]} >;
  release(): void;
  end(): Promise<void>;
}
export interface Pool {
  query(sql: string, params?: readonly unknown[]): Promise<{rowCount: number; rows: Record<string, any>[]} >;
  connect(): Promise<Connection>;
  end(): Promise<void>;
}
export function pool(url: string): Pool;
export function query(pool: Pool, observe?: (sql: string, params: readonly string[], context: {signal: AbortSignal; remainingMs: number}) => void): Query;
/** Return the row count and rows of one statement. `observe` can wait before the statement runs. */
export function rowQuery(pool: Pick<Pool, 'query'>, observe?: (sql: string, params: readonly string[], context: {signal: AbortSignal; remainingMs: number}) => unknown): RowQuery;
