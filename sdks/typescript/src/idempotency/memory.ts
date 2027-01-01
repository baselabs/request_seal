import {snapshotOptions} from '../brand.ts';
import {remainingMs, type Context} from '../context.ts';
import * as subtle from '../crypto/subtle.ts';
import {systemClock} from '../discovery/support.ts';
import {idempotencyError} from '../errors/types.ts';
import {hex, validSeconds} from '../replay/claim.ts';
import {sameBytes} from '../replay/frame.ts';
import {err, ok, type Result} from '../result.ts';
import {ownedBytes} from '../stored-state.ts';
import {refused, stored, type StoreResult} from '../store-port.ts';
import {isIdempotencyRecord, isIdempotencyReservation, type IdempotencyRecord} from './record.ts';
import {decodeResponse} from './response.ts';
import {answered, completion, TOKEN_BYTES, type IdempotencyAdmission, type IdempotencyStore} from './store.ts';

type Row = Readonly<{
  fingerprint: Uint8Array;
  retainUntil: number;
  leaseEnd: number;
  value: Readonly<{token: Uint8Array}> | Readonly<{response: Uint8Array}>;
}>;
const rowKey = ({namespace, principal, key}: IdempotencyRecord) => [namespace, principal, key].map(hex).join(':');

/**
 * Keep reservations and responses in this process only. Each transition runs without a pause between its
 * check and its write. State ends with the process, and no other process sees it.
 *
 * @param options - `{maxEntries, clock?}`. `maxEntries` is 1 to 10,000,000; a full store refuses new
 *   records and never evicts one. `clock` returns trusted Unix seconds, or a Promise of them, and
 *   defaults to the system clock. The store uses its latest reading when the clock moves backward.
 * @returns `ok(store)`, or `idempotency/invalid_options`.
 */
export function createIdempotencyMemoryStore(options: unknown): Result<IdempotencyStore> {
  const r = snapshotOptions(options, ['maxEntries', 'clock']);
  if (!r.ok) return err(idempotencyError('invalid_options'));
  const {maxEntries} = r.value, clock: unknown = Object.hasOwn(r.value, 'clock') ? r.value.clock : systemClock;
  if (typeof maxEntries !== 'number' || !Number.isInteger(maxEntries) || maxEntries < 1 || maxEntries > 10_000_000 || typeof clock !== 'function')
    return err(idempotencyError('invalid_options'));
  const rows = new Map<string, Row>();
  let latest = 0;
  // Only the clock can wait. The change itself runs in one turn of the event loop.
  const transition = async <T>(context: Context, change: (now: number) => StoreResult<T>): Promise<StoreResult<T>> => {
    if (remainingMs(context) <= 0) return refused('timeout');
    let reading: unknown;
    try {reading = await clock();} catch {return refused('failure');}
    if (!validSeconds(reading)) return refused('failure');
    latest = Math.max(latest, reading);
    return remainingMs(context) > 0 ? change(latest) : refused('timeout');
  };
  const reserve = (record: IdempotencyRecord, now: number): StoreResult<IdempotencyAdmission> => {
    if (record.now > now || record.inProgressUntil <= now || record.retainUntil <= now) return answered({state: 'expired'});
    const id = rowKey(record), fingerprint = record.fingerprint;
    let row = rows.get(id);
    if (row && row.retainUntil <= now) {
      rows.delete(id);
      row = undefined;
    }
    if (row) {
      if (!sameBytes(row.fingerprint, fingerprint)) return answered({state: 'conflict'});
      if ('response' in row.value) return answered({state: 'stored', response: new Uint8Array(row.value.response)});
      if (row.leaseEnd > now) return answered({state: 'in_progress'});
    } else if (rows.size >= maxEntries) return refused('full');
    const token = subtle.random(new Uint8Array(TOKEN_BYTES));
    const retainUntil = Math.max(row?.retainUntil ?? 0, record.retainUntil);
    rows.set(id, {fingerprint, retainUntil, leaseEnd: record.inProgressUntil, value: {token}});
    return answered({state: 'reserved', token: new Uint8Array(token)});
  };
  return ok(Object.freeze({
    reserve: async (record, context) =>
      isIdempotencyRecord(record) ? transition(context, now => reserve(record, now)) : refused('failure'),
    store: async (reservation, input, context) => {
      if (isIdempotencyRecord(reservation)) return completion('not_reserved');
      const response = ownedBytes(input, Number.MAX_SAFE_INTEGER);
      if (!isIdempotencyReservation(reservation) || !response || typeof decodeResponse(response) === 'string') return refused('failure');
      const {record, token} = reservation;
      return transition<'stored' | 'not_reserved'>(context, now => {
        const id = rowKey(record), row = rows.get(id);
        if (!row || !('token' in row.value) || now >= row.retainUntil || now >= row.leaseEnd ||
          !sameBytes(row.value.token, token) || !sameBytes(row.fingerprint, record.fingerprint)) return completion('not_reserved');
        rows.set(id, {...row, value: {response}});
        return completion('stored');
      });
    },
    sweep: async (cutoff, context) => validSeconds(cutoff)
      ? transition<number>(context, now => {
        if (cutoff > now) return refused('failure');
        let removed = 0;
        for (const [id, row] of rows) if (row.retainUntil <= cutoff) {
          rows.delete(id);
          removed++;
        }
        return stored(removed);
      })
      : refused('failure'),
  } satisfies IdempotencyStore));
}
