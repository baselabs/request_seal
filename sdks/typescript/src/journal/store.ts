import {snapshotOptions} from '../brand.ts';
import type {Context} from '../context.ts';
import type {StoreFailure, StoreResult} from '../store-port.ts';
import type {JournalEntry, JournalOutcome} from './entry.ts';

/** The scoped operation key of one entry. */
export type JournalKey = Readonly<{namespace: Uint8Array; operationKey: Uint8Array}>;
/** An operation key with the digest that the stored entry must have. */
export type JournalReference = Readonly<{namespace: Uint8Array; operationKey: Uint8Array; digest: Uint8Array}>;
/** A caller-owned store of journal entries. Each method is one atomic transition. */
export type JournalStore = Readonly<{
  /** Insert the entry, or compare its digest with the entry at its key. */
  record: (entry: JournalEntry, context: Context) =>
    StoreResult<'recorded' | 'already_recorded' | 'conflict'> | Promise<StoreResult<'recorded' | 'already_recorded' | 'conflict'>>;
  /** Return the entry with its attempts, or `"corrupt"` when the stored row cannot be decoded. */
  load: (key: JournalKey, context: Context) =>
    StoreResult<JournalEntry | 'corrupt' | 'not_found'> | Promise<StoreResult<JournalEntry | 'corrupt' | 'not_found'>>;
  /** Append a send to the entry with this digest and return its number, 1 to 64. Refuse after an answered attempt. */
  sent: (reference: JournalReference, attempt: Readonly<{digest: Uint8Array; sentAt: number}>, context: Context) =>
    StoreResult<number | 'not_found', StoreFailure | 'already_answered'> | Promise<StoreResult<number | 'not_found', StoreFailure | 'already_answered'>>;
  /** Classify an attempt once. */
  outcome: (reference: JournalReference, number: number, outcome: JournalOutcome, context: Context) =>
    StoreResult<'classified' | 'already_classified' | 'not_found'> | Promise<StoreResult<'classified' | 'already_classified' | 'not_found'>>;
  /** Remove entries whose retention ends at or before the cutoff and return their count. */
  sweep: (now: number, context: Context) => StoreResult<number> | Promise<StoreResult<number>>;
  /** Remove one entry and its attempts. An absent entry also counts as forgotten. */
  forget?: (key: JournalKey, context: Context) => StoreResult<'forgotten'> | Promise<StoreResult<'forgotten'>>;
}>;

/** Read a store's own methods once and bind them to the caller's object. */
export function journalStore(input: unknown): JournalStore | undefined {
  const r = snapshotOptions(input, ['record', 'load', 'sent', 'outcome', 'sweep', 'forget']);
  if (!r.ok) return undefined;
  const {record, load, sent, outcome, sweep, forget} = r.value;
  if (typeof record !== 'function' || typeof load !== 'function' || typeof sent !== 'function' ||
    typeof outcome !== 'function' || typeof sweep !== 'function' || forget !== undefined && typeof forget !== 'function') return undefined;
  return {
    record: record.bind(input), load: load.bind(input), sent: sent.bind(input), outcome: outcome.bind(input), sweep: sweep.bind(input),
    ...(forget ? {forget: forget.bind(input)} : {}),
  };
}
