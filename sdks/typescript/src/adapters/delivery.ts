import type { Result } from '../result.ts';
import { snapshotData, snapshotList } from '../brand.ts';
import type { Adapter } from './support.ts';
export type DeliveryOutcome = 'answered' | 'refused' | 'unknown';
export type DeliveryState = { outcome: DeliveryOutcome; transports: number; status?: number };
// Keep only the conclusion and status, keyed by the actual returned Result. No runtime error,
// caller bytes, address, message or stack survives this boundary.
const deliveries = {
  fetch: new WeakMap<object, number | 'refused'>(),
  'node-http': new WeakMap<object, number | 'refused'>(),
};
export function recordDelivery<T>(adapter: Adapter, result: Result<T>, state: DeliveryState): Result<T> {
  let outcome = state.outcome;
  if (!result.ok) {
    if (result.error.kind === 'adapter' && result.error.stage === 'verify') outcome = 'unknown';
    else if (outcome !== 'refused' || state.transports > 1) outcome = 'unknown';
  }
  if (outcome === 'refused') deliveries[adapter].set(result, outcome);
  if (outcome === 'answered' && state.status !== undefined) deliveries[adapter].set(result, state.status);
  return result;
}
export function classifyDelivery(adapter: Adapter, result: unknown, options: unknown): DeliveryOutcome {
  if (result === null || typeof result !== 'object') return 'unknown';
  const parsed = snapshotData(options, ['unknownStatuses']);
  if (!parsed.ok) return 'unknown';
  const statuses = Object.hasOwn(parsed.value, 'unknownStatuses')
    ? snapshotList(parsed.value.unknownStatuses, 500)
    : [];
  if (!statuses || statuses.some(status =>
    typeof status !== 'number' || !Number.isInteger(status) || status < 100 || status > 599
  ) || new Set(statuses).size !== statuses.length) return 'unknown';
  const evidence = deliveries[adapter].get(result);
  if (evidence === undefined || statuses.includes(evidence)) return 'unknown';
  return evidence === 'refused' ? 'refused' : 'answered';
}
export function recordStatus(state: DeliveryState, status: number): void {
  state.status = status;
  state.outcome = Number.isInteger(status) && status >= 100 && status <= 599 && status !== 502 && status !== 504
    ? 'answered' : 'unknown';
}
function own(value: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && 'value' in descriptor ? descriptor.value : undefined;
}
function unsent(error: unknown, depth: number): boolean {
  if (!error || typeof error !== 'object' || depth === 0) return false;
  // Node net.js lookupAndConnect/afterConnect reports getaddrinfo/connect as
  // syscall, before the HTTP write queue can flush. Codes alone (ECONNRESET,
  // ETIMEDOUT, TLS alerts) prove no phase: https://nodejs.org/api/errors.html#errorsystemcall
  const syscall = own(error, 'syscall');
  if (syscall === 'getaddrinfo' || syscall === 'connect') return true;
  const errors = own(error, 'errors');
  if (Array.isArray(errors)) {
    return errors.length > 0 && errors.length <= 16 &&
      errors.every(e => unsent(e, depth - 1));
  }
  return unsent(own(error, 'cause'), depth - 1);
}
export function transportOutcome(error: unknown, transports: number, ipIdentityError: Error | undefined): DeliveryOutcome {
  if (transports !== 1) return 'unknown';
  // The exact error we returned to the Node TLS handshake proves that its IP
  // check failed before the socket could write the HTTP request.
  if (ipIdentityError !== undefined && error === ipIdentityError) return 'refused';
  try { return unsent(error, 4) ? 'refused' : 'unknown'; }
  catch { return 'unknown'; }
}
