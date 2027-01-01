import {snapshotOptions} from './brand.ts';
import {run, type Context} from './context.ts';
import {ok} from './result.ts';

/** Store callback failures. Unavailable means no write was sent. Indeterminate and timeout can mean it committed. */
export type StoreFailure = 'unavailable' | 'indeterminate' | 'timeout' | 'full' | 'failure';
/** A store callback's outcome: its value, or one reason from a closed vocabulary. */
export type StoreResult<T, E extends string = StoreFailure> =
  | Readonly<{ok: true; value: T}>
  | Readonly<{ok: false; error: E}>;

/** The public reason of each store failure. */
export const storeReasons = Object.freeze({
  unavailable: 'store_unavailable',
  indeterminate: 'store_indeterminate',
  timeout: 'store_timeout',
  full: 'store_full',
  failure: 'store_failed',
} as const satisfies Record<StoreFailure, string>);

export const stored = <T>(value: T): Readonly<{ok: true; value: T}> => Object.freeze({ok: true, value});
export const refused = <E extends string>(error: E): Readonly<{ok: false; error: E}> => Object.freeze({ok: false, error});

/**
 * Run one store call under the caller's deadline. `accept` copies a declared value and returns
 * undefined for any other. An undeclared answer or a throw is a failure, and a late result is a timeout.
 */
export async function callStore<T, E extends string>(
  context: Context,
  call: (context: Context) => unknown,
  accept: (value: unknown) => T | undefined,
  failures: readonly E[],
): Promise<StoreResult<T, E | 'failure' | 'timeout'>> {
  const result = await run<StoreResult<T, E | 'failure'>>(context, async current => {
    const answer = snapshotOptions(await call(current), ['ok', 'value', 'error']);
    if (!answer.ok || Object.keys(answer.value).length !== 2) return ok(refused('failure'));
    const {ok: succeeded, value, error} = answer.value;
    if (succeeded === true && Object.hasOwn(answer.value, 'value')) {
      const accepted = accept(value);
      return ok(accepted === undefined ? refused('failure') : stored(accepted));
    }
    const declared = succeeded === false ? failures.find(reason => reason === error) : undefined;
    return ok(refused(declared ?? 'failure'));
  });
  if (result.ok) return result.value;
  return refused(result.error.reason === 'deadline_exceeded' ? 'timeout' : 'failure');
}
