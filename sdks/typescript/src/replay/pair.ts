import {remainingMs, type Context} from '../context.ts';
import {replayError} from '../errors/types.ts';
import type {ReplayStore} from '../replay-port.ts';
import {ok, err, type Result} from '../result.ts';
import {emitReplayPair, monotonicMs} from '../telemetry.ts';
import {isReplayClaim, validSeconds} from './claim.ts';
import {claim, createReplayStore, distinctPair, registerStore, storeOperation, sweep} from './store.ts';

const claimRefusals = new Set([
  'late_replay', 'maintenance_undeclared', 'install_mismatch', 'maintenance_unverified', 'maintenance_overdue',
]);
const storeFailures = new Set(['store_unavailable', 'store_indeterminate', 'store_timeout', 'store_full', 'store_failed']);

async function invoke<T>(operation: 'claim' | 'sweep', position: 'destination' | 'retiring', context: Context, call: () => Promise<Result<T>>): Promise<Result<T>> {
  if (remainingMs(context) <= 0) return err(replayError('store_timeout'));
  const started = monotonicMs();
  let result = await call();
  if (!result.ok) {
    const {reason} = result.error;
    if (!storeFailures.has(reason) && !(operation === 'claim' ? claimRefusals.has(reason) : reason === 'externally_managed')) {
      result = err(replayError('store_failed'));
    }
  }
  const value: unknown = result.ok ? result.value : undefined;
  const outcome = !result.ok ? 'error' : value === 'claimed' || value === 'already_claimed' ? value : 'ok';
  emitReplayPair(operation, position, monotonicMs() - started, outcome, result.ok ? undefined : result.error);
  return result;
}

function sweepResult(destination: Result<number>, retiring: Result<number>): Result<number> {
  if (destination.ok && retiring.ok) {
    const count = destination.value + retiring.value;
    return Number.isSafeInteger(count) ? ok(count) : err(replayError('store_failed'));
  }
  if (!destination.ok && destination.error.reason === 'externally_managed') return retiring;
  if (!retiring.ok && ['externally_managed', 'store_indeterminate'].includes(retiring.error.reason)) {
    return retiring.error.reason === 'externally_managed' ? destination : retiring;
  }
  return destination.ok ? retiring : destination;
}

/** Reserve in the destination and then the retiring store under one deadline. */
export function pair(destination: unknown, retiring: unknown): Result<ReplayStore> {
  if (destination === retiring) return err(replayError('invalid_store'));
  const left = createReplayStore(destination), right = createReplayStore(retiring);
  if (!left.ok || !right.ok || !distinctPair(left.value, right.value)) return err(replayError('invalid_store'));
  return registerStore({
    identity: 'pair',
    claim: (input, context) => {
      if (!isReplayClaim(input)) return err(replayError('invalid_claim'));
      return storeOperation(context, async c => {
        const first = await invoke('claim', 'destination', c, () => claim(left.value, input, c));
        if (first.ok ? first.value !== 'claimed' : first.error.reason !== 'store_indeterminate') return first;
        const second = await invoke('claim', 'retiring', c, () => claim(right.value, input, c));
        if (!first.ok) return second.ok && second.value === 'already_claimed' ? second : first;
        return !second.ok && second.error.reason === 'store_unavailable' ? err(replayError('store_indeterminate')) : second;
      });
    },
    sweep: (now, context) => {
      if (!validSeconds(now)) return err(replayError('invalid_options'));
      return storeOperation(context, async c => {
        const first = await invoke('sweep', 'destination', c, () => sweep(left.value, now, c));
        const second = await invoke('sweep', 'retiring', c, () => sweep(right.value, now, c));
        return sweepResult(first, second);
      });
    },
  } satisfies ReplayStore, 'pair');
}
