import {setTimeout as delay} from 'node:timers/promises';
import type {Pool} from '../../interop/replay/pg.mjs';

/** Skip without a database, except in CI, where the database is required. */
export const url = process.env.REQUESTSEAL_REPLAY_PG_URL;
export const live = {timeout: 30000, skip: !url && process.env.CI === undefined ? 'REQUESTSEAL_REPLAY_PG_URL is unset' : false};

/** Wait until a statement with this text waits for a lock, and return its backend. */
export async function waitingOnLock(pool: Pool, text: string): Promise<number> {
  const deadline = performance.now() + 5000;
  while (performance.now() < deadline) {
    const result = await pool.query("SELECT pid FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND strpos(query, $1) > 0", [text]);
    if (typeof result.rows[0]?.pid === 'number') return result.rows[0].pid;
    await delay(10);
  }
  throw new Error('Expected a live PostgreSQL lock waiter');
}
/** The database clock in Unix seconds. */
export async function databaseClock(pool: Pool): Promise<number> {
  return Number((await pool.query('SELECT floor(extract(epoch from clock_timestamp()))::bigint::text AS now')).rows[0]?.now);
}
/** Wait until the database clock reaches a second that is at most a few seconds away. */
export async function untilClock(pool: Pool, second: number): Promise<void> {
  const deadline = performance.now() + 10000;
  while (await databaseClock(pool) < second) {
    if (performance.now() > deadline) throw new Error('The database clock did not reach the lease end');
    await delay(25);
  }
}
/** Run `during` while another session holds what `statement` locked, then commit that session. */
export async function whileHeld<T>(pool: Pool, statement: string, params: readonly unknown[], during: () => Promise<T>, end: 'COMMIT' | 'ROLLBACK' = 'COMMIT'): Promise<T> {
  const holder = await pool.connect();
  try {
    await holder.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await holder.query(statement, params);
    const result = await during();
    await holder.query(end);
    return result;
  } finally {try {await holder.query('ROLLBACK');} finally {holder.release();}}
}
