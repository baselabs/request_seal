import { err, ok, type Result } from "./result.ts";
import { coreError, isRequestSealError, ruleId } from "./errors/types.ts";

/** The versioned event names (v1), mirroring the reference telemetry contract. */
export type TelemetryEventName =
  | "verify"
  | "verifyQuorum"
  | "webBotAuthVerify"
  | "replayClaim"
  | "custodySign"
  | "replayPair"
  | "idempotencyReserve"
  | "idempotencyStore"
  | "joseContentAuthentication"
  | "custodyUnwrap"
  | "custodyWrap"
  | "joseDecryptMany";
/** What an event reports: the operation's outcome within a closed vocabulary. */
export type TelemetryOutcome = "ok" | "error" | "claimed" | "already_claimed" |
  "reserved" | "stored" | "in_progress" | "conflict" | "expired" | "not_reserved";
/** One bounded, low-cardinality observation of a RequestSeal operation. Narrow on `event` before you read another member. */
export type TelemetryEvent = Readonly<{
  outcome: TelemetryOutcome;
  reason: string | null;
  layer: string | null;
  detail: string | null;
  durationMs: number;
}> & (Readonly<{event: Exclude<TelemetryEventName, "replayPair" | "joseContentAuthentication" | "custodyUnwrap" | "custodyWrap" | "joseDecryptMany">}> |
  Readonly<{event: "replayPair"; operation: "claim" | "sweep"; position: "destination" | "retiring"}>) |
  Readonly<{event: "joseContentAuthentication"; outcome: "ok" | "failed"}> |
  Readonly<{event: "custodyUnwrap"; durationMs: number; items: number}> |
  Readonly<{event: "custodyWrap"; durationMs: number; outcome: "ok" | "failed"}> |
  Readonly<{event: "joseDecryptMany"; count: number; groups: number; failed: number; deadlineExceeded: number}>;
/** A caller-owned subscriber; handlers own storage and aggregation. */
export type TelemetrySubscriber = (event: TelemetryEvent) => void;
/** A caller-owned attachment; `detach` stops delivery and is idempotent. */
export type TelemetryHandle = Readonly<{
  /** Stop delivering events to this attachment; calling it again does nothing. */
  detach(): void;
}>;
const names: readonly TelemetryEventName[] = Object.freeze([
  "verify",
  "verifyQuorum",
  "webBotAuthVerify",
  "replayClaim",
  "custodySign",
  "replayPair",
  "idempotencyReserve",
  "idempotencyStore",
  "joseContentAuthentication",
  "custodyUnwrap",
  "custodyWrap",
  "joseDecryptMany",
]);
const MAX_SUBSCRIBERS = 16;
const handles = new WeakSet<object>();
let subscribers: readonly TelemetrySubscriber[] = Object.freeze([]);
// A captured monotonic clock: replacing the global later cannot change a duration.
const now = performance.now.bind(performance);
/** The events that report one operation's outcome and nothing more. */
type OperationEvent = Exclude<TelemetryEventName, "replayPair" | "joseContentAuthentication" | "custodyUnwrap" | "custodyWrap" | "joseDecryptMany">;
/**
 * Emit one event to every attached subscriber. Telemetry is an optional path:
 * a throwing subscriber degrades silently and never fails the operation it
 * observes. Payloads carry closed vocabulary and omit labels, key IDs,
 * URLs, principals, nonces, bytes, or exception text.
 */
export function emit(
  event: OperationEvent,
  durationMs: number,
  outcome: TelemetryOutcome,
  error?: unknown,
): void {
  deliver({event}, durationMs, outcome, error);
}
export function emitReplayPair(operation: 'claim' | 'sweep', position: 'destination' | 'retiring', durationMs: number, outcome: TelemetryOutcome, error?: unknown): void {
  deliver({event: 'replayPair', operation, position}, durationMs, outcome, error);
}
/** Report that content decryption ran, and whether it authenticated. */
export function emitContentAuthentication(outcome: 'ok' | 'failed'): void {
  publish({event: 'joseContentAuthentication', outcome});
}
/** Report one custody call for `items` keys. It has no outcome: that would tell a wrong key from a forged tag. */
export function emitUnwrap(durationMs: number, items = 1): void {
  publish({event: 'custodyUnwrap', durationMs, items});
}
/** The counts of one batch decryption: its items, its key handles, and the items that failed. */
export type BatchCounts = Readonly<{count: number; groups: number; failed: number; deadlineExceeded: number}>;
/** Report one batch decryption after every event of its items. */
export function emitDecryptMany({count, groups, failed, deadlineExceeded}: BatchCounts): void {
  publish({event: 'joseDecryptMany', count, groups, failed, deadlineExceeded});
}
/** Report one wrap and whether custody gave a wrapped key. */
export function emitWrap(durationMs: number, succeeded: boolean): void {
  publish({event: 'custodyWrap', durationMs, outcome: succeeded ? 'ok' : 'failed'});
}
type EventPosition = Pick<Extract<TelemetryEvent, {event: 'replayPair'}>, 'event' | 'operation' | 'position'>;
function deliver(event: {event: OperationEvent} | EventPosition, durationMs: number, outcome: TelemetryOutcome, error: unknown): void {
  if (subscribers.length === 0) return;
  publish({
    ...event,
    outcome,
    reason: isRequestSealError(error) ? ruleId(error) : null,
    layer: isRequestSealError(error) && "layer" in error ? error.layer : null,
    detail: isRequestSealError(error) && "detail" in error && typeof error.detail === "string" ? error.detail : null,
    durationMs,
  });
}
function publish(event: TelemetryEvent): void {
  const payload = Object.freeze(event);
  for (const subscriber of subscribers) {
    try {
      subscriber(payload);
    } catch {
      // Degrade: a defective observer is not the observed operation's failure.
    }
  }
}
/** Measure an operation and emit its stop event with the result's metadata. */
export async function span<T>(
  event: OperationEvent,
  work: () => Promise<T>,
  outcome: (result: T) => TelemetryOutcome,
  errorOf: (result: T) => unknown,
): Promise<T> {
  const start = now();
  const result = await work();
  emit(event, now() - start, outcome(result), errorOf(result));
  return result;
}
/** The captured monotonic clock used for event durations, in milliseconds. */
export function monotonicMs(): number { return now(); }

/** Attach a telemetry subscriber; at most sixteen run at once. */
export function attach(input: unknown): Result<TelemetryHandle> {
  if (typeof input !== "function")
    return err(coreError("invalid_options", "input"));
  if (subscribers.length >= MAX_SUBSCRIBERS)
    return err(coreError("invalid_options", "input"));
  const subscriber = input as TelemetrySubscriber;
  subscribers = Object.freeze([...subscribers, subscriber]);
  let live = true;
  const handle = Object.freeze({
    detach(): void {
      if (!live) return;
      live = false;
      // Remove exactly one occurrence: two attachments of one function are
      // independently detachable, mirroring the reference's handler ids.
      const index = subscribers.indexOf(subscriber);
      if (index >= 0)
        subscribers = Object.freeze(
          subscribers.slice(0, index).concat(subscribers.slice(index + 1)),
        );
    },
  });
  handles.add(handle);
  return ok(handle);
}
/** The v1 event names, as documented in the observability reference. */
export const Telemetry = Object.freeze({
  /** The v1 event names. */
  events(): readonly TelemetryEventName[] {
    return names;
  },
  /** Attach a telemetry subscriber; the handle's `detach` stops delivery. */
  attach,
  /** Check the private brand of a telemetry attachment handle. */
  isHandle(value: unknown): value is TelemetryHandle {
    return !!value && typeof value === "object" && handles.has(value);
  },
});
