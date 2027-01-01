import {viewed} from '../brand.ts';

/** The scoped fingerprint of one verified request, with exclusive lease and retention ends in Unix seconds. */
export type IdempotencyRecord = Readonly<{
  /** The operation namespace: 1 to 256 bytes. */
  namespace: Uint8Array;
  /** The authenticated principal: 1 to 256 bytes. */
  principal: Uint8Array;
  /** The key field's value as sent: 1 to 256 bytes. */
  key: Uint8Array;
  /** The SHA-256 fingerprint of the method, target URI, `Content-Digest` value and body. */
  fingerprint: Uint8Array;
  /** When the record was prepared. */
  now: number;
  /** When the requested lease ends. */
  inProgressUntil: number;
  /** When the stored row may be swept. */
  retainUntil: number;
}>;
/** The current reservation of a record. Its token lets one holder complete it once. */
export type IdempotencyReservation = Readonly<{
  record: IdempotencyRecord;
  /** The 16-byte completion token. Store adapters compare it; applications do not need it. */
  token: Uint8Array;
}>;

const records = new WeakSet<object>();
const reservations = new WeakSet<object>();
/** Check the private brand of a record from `Idempotency.prepare` or `Idempotency.facts`. */
export function isIdempotencyRecord(value: unknown): value is IdempotencyRecord {
  return typeof value === 'object' && value !== null && records.has(value);
}
/** Check the private brand of a reservation from `Idempotency.reserve`. */
export function isIdempotencyReservation(value: unknown): value is IdempotencyReservation {
  return typeof value === 'object' && value !== null && reservations.has(value);
}
/** Own validated record bytes and times. */
export function createRecord(input: IdempotencyRecord): IdempotencyRecord {
  const {now, inProgressUntil, retainUntil} = input;
  const namespace = new Uint8Array(input.namespace), principal = new Uint8Array(input.principal);
  const key = new Uint8Array(input.key), fingerprint = new Uint8Array(input.fingerprint);
  const record = viewed({
    get namespace() {return new Uint8Array(namespace);},
    get principal() {return new Uint8Array(principal);},
    get key() {return new Uint8Array(key);},
    get fingerprint() {return new Uint8Array(fingerprint);},
    now,
    inProgressUntil,
    retainUntil,
  }, () => Object.freeze({inProgressUntil, retainUntil}));
  records.add(record);
  return record;
}
/** Own the token that a store issued for a record. */
export function createReservation(record: IdempotencyRecord, issued: Uint8Array): IdempotencyReservation {
  const token = new Uint8Array(issued);
  const reservation = viewed({record, get token() {return new Uint8Array(token);}}, () => Object.freeze({}));
  reservations.add(reservation);
  return reservation;
}
