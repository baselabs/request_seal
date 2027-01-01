import {snapshotData, snapshotOptions} from '../brand.ts';
import type {Context} from '../context.ts';
import {ownedBytes} from '../stored-state.ts';
import {stored, type StoreFailure, type StoreResult} from '../store-port.ts';
import type {IdempotencyRecord, IdempotencyReservation} from './record.ts';

/** What a store answers to a reservation attempt. */
export type IdempotencyAdmission =
  | Readonly<{
      state: 'reserved';
      /** The 16-byte completion token. A store without one receives the original record at completion. */
      token?: Uint8Array;
    }>
  | Readonly<{
      state: 'stored';
      /** The response bytes the store received at completion, unchanged. */
      response: Uint8Array;
    }>
  | Readonly<{state: 'in_progress' | 'conflict' | 'expired'}>;
/** A caller-owned store of reservations and completed responses. Each method is one atomic transition. */
export type IdempotencyStore = Readonly<{
  /** Admit the record, or report the live row at its namespace, principal and key. */
  reserve: (record: IdempotencyRecord, context: Context) => StoreResult<IdempotencyAdmission> | Promise<StoreResult<IdempotencyAdmission>>;
  /** Keep the response bytes when the reservation is still current. */
  store: (reservation: IdempotencyReservation | IdempotencyRecord, response: Uint8Array, context: Context) => StoreResult<'stored' | 'not_reserved'> | Promise<StoreResult<'stored' | 'not_reserved'>>;
  /** Remove rows whose retention ends at or before the cutoff and return their count. */
  sweep: (now: number, context: Context) => StoreResult<number> | Promise<StoreResult<number>>;
}>;

export const TOKEN_BYTES = 16;
export const answered = (value: IdempotencyAdmission): StoreResult<IdempotencyAdmission> => stored(value);
export const completion = (value: 'stored' | 'not_reserved'): StoreResult<'stored' | 'not_reserved'> => stored(value);
export const failures: readonly StoreFailure[] = Object.freeze(['unavailable', 'indeterminate', 'timeout', 'full', 'failure']);

/** Read a store's own methods once and bind them to the caller's object. */
export function idempotencyStore(input: unknown): IdempotencyStore | undefined {
  const r = snapshotOptions(input, ['reserve', 'store', 'sweep']);
  if (!r.ok) return undefined;
  const {reserve, store, sweep} = r.value;
  if (typeof reserve !== 'function' || typeof store !== 'function' || typeof sweep !== 'function') return undefined;
  return {reserve: reserve.bind(input), store: store.bind(input), sweep: sweep.bind(input)};
}
/** Copy a declared admission, or return undefined. */
export function admission(input: unknown): IdempotencyAdmission | undefined {
  const r = snapshotData(input, ['state', 'token', 'response']);
  if (!r.ok) return undefined;
  const {state, token, response} = r.value, members = Object.keys(r.value).length;
  switch (state) {
    case 'reserved': {
      if (members === 1) return {state};
      const bytes = members === 2 ? ownedBytes(token, TOKEN_BYTES) : undefined;
      return bytes?.length === TOKEN_BYTES ? {state, token: bytes} : undefined;
    }
    case 'stored': {
      const bytes = members === 2 ? ownedBytes(response, Number.MAX_SAFE_INTEGER) : undefined;
      return bytes && {state, response: bytes};
    }
    case 'in_progress':
    case 'conflict':
    case 'expired':
      return members === 1 ? {state} : undefined;
    default:
      return undefined;
  }
}
