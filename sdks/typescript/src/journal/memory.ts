import {snapshotOptions} from '../brand.ts';
import {remainingMs, type Context} from '../context.ts';
import {journalError} from '../errors/types.ts';
import {hex, validSeconds} from '../replay/claim.ts';
import {identifierBytes} from '../replay/commitment.ts';
import {sameBytes} from '../replay/frame.ts';
import {err, ok, type Result} from '../result.ts';
import {refused, stored, type StoreFailure, type StoreResult} from '../store-port.ts';
import {appendAttempt, attemptNumber, classifyAttempt, createEntry, isJournalEntry, isOutcome, type JournalEntry} from './entry.ts';
import type {JournalKey, JournalReference, JournalStore} from './store.ts';

const validKey = (key: JournalKey) => identifierBytes(key.namespace) !== undefined && identifierBytes(key.operationKey) !== undefined;
const rowKey = ({namespace, operationKey}: JournalKey) => hex(namespace) + ':' + hex(operationKey);

/**
 * Keep journal entries in this process only. Each transition runs without a pause between its check and
 * its write. The entries end with the process, so a restarted client cannot load them.
 *
 * @param options - `{maxEntries}`, 1 to 10,000,000. A full store refuses new entries and never evicts one.
 * @returns `ok(store)`, or `journal/invalid_options`.
 */
export function createJournalMemoryStore(options: unknown): Result<JournalStore> {
  const r = snapshotOptions(options, ['maxEntries']);
  if (!r.ok) return err(journalError('invalid_options'));
  const {maxEntries} = r.value;
  if (typeof maxEntries !== 'number' || !Number.isInteger(maxEntries) || maxEntries < 1 || maxEntries > 10_000_000)
    return err(journalError('invalid_options'));
  const rows = new Map<string, JournalEntry>();
  const transition = <T, E extends string = StoreFailure>(context: Context, valid: boolean, change: () => StoreResult<T, E>): StoreResult<T, E | 'timeout' | 'failure'> => {
    if (remainingMs(context) <= 0) return refused('timeout');
    return valid ? change() : refused('failure');
  };
  const current = (reference: JournalReference): JournalEntry | undefined => {
    const entry = rows.get(rowKey(reference));
    return entry && sameBytes(entry.digest, reference.digest) ? entry : undefined;
  };
  return ok(Object.freeze({
    record: (entry, context) => transition<'recorded' | 'already_recorded' | 'conflict'>(context, isJournalEntry(entry) && entry.attempts.length === 0, () => {
      const id = rowKey(entry), present = rows.get(id);
      if (present) return stored(sameBytes(present.digest, entry.digest) ? 'already_recorded' : 'conflict');
      if (rows.size >= maxEntries) return refused('full');
      rows.set(id, entry);
      return stored('recorded');
    }),
    load: (key, context) => transition<JournalEntry | 'not_found'>(context, validKey(key), () => stored(rows.get(rowKey(key)) ?? 'not_found')),
    sent: (reference, {digest, sentAt}, context) => transition<number | 'not_found', StoreFailure | 'already_answered'>(context, validKey(reference) && digest.length === 32 && validSeconds(sentAt), () => {
      const entry = current(reference);
      if (!entry) return stored('not_found');
      const attempts = appendAttempt(entry.attempts, digest, sentAt);
      if (typeof attempts === 'string') return refused(attempts);
      rows.set(rowKey(reference), createEntry({...entry, attempts}));
      return stored(attempts.length);
    }),
    outcome: (reference, number, value, context) => transition<'classified' | 'already_classified' | 'not_found'>(context, validKey(reference) && attemptNumber(number) && isOutcome(value), () => {
      const entry = current(reference);
      if (!entry) return stored('not_found');
      const attempts = classifyAttempt(entry.attempts, number, value);
      if (typeof attempts === 'string') return stored(attempts);
      rows.set(rowKey(reference), createEntry({...entry, attempts}));
      return stored('classified');
    }),
    sweep: (cutoff, context) => transition<number>(context, validSeconds(cutoff), () => {
      let removed = 0;
      for (const [id, entry] of rows) if (entry.retainUntil <= cutoff) {
        rows.delete(id);
        removed++;
      }
      return stored(removed);
    }),
    forget: (key, context) => transition<'forgotten'>(context, validKey(key), () => {
      rows.delete(rowKey(key));
      return stored('forgotten');
    }),
  } satisfies JournalStore));
}
