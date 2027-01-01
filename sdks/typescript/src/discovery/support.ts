import { snapshotOptions, deepFreeze, inspection } from "../brand.ts";
import { discoveryError, isRequestSealError, type DiscoveryError } from "../errors/types.ts";
import type { Reason } from "../errors/parity.ts";
import { readInterval, type Interval } from "../freshness.ts";
import { err, type Result } from "../result.ts";
export function ensure(
  value: unknown,
  reason: Reason<"discovery">,
): asserts value {
  if (!value) throw discoveryError(reason);
}
export function unwrap<T>(r: Result<T>, reason: Reason<"discovery">): T {
  if (!r.ok) throw discoveryError(reason);
  return r.value;
}
export function failure<T>(
  error: unknown,
  fallback: Reason<"discovery"> = "invalid_response",
): Result<T> {
  return err(
    isRequestSealError(error) && error.kind === "discovery"
      ? error
      : discoveryError(fallback),
  );
}
export function options<K extends string>(
  input: unknown,
  keys: readonly K[],
  reason: Reason<"discovery"> = "invalid_options",
) {
  return unwrap(snapshotOptions(input, keys), reason);
}
export function list(
  input: unknown,
  max: number,
  min = 0,
  reason: Reason<"discovery"> = "invalid_options",
): readonly unknown[] {
  ensure(Array.isArray(input), reason);
  const size = input.length;
  ensure(Number.isSafeInteger(size) && size >= min && size <= max, reason);
  const owned = unwrap(deepFreeze(input), reason);
  ensure(owned.length >= min && owned.length <= max, reason);
  for (let i = 0; i < owned.length; i++)
    ensure(Object.hasOwn(owned, i), reason);
  return owned;
}
/** Read a caller's time: one second or `[lower, upper]`. */
export function interval(value: unknown): Interval {
  const at = readInterval(value);
  ensure(at, "invalid_options");
  return at;
}
export function clockValue(clock: unknown): Interval {
  ensure(typeof clock === "function", "invalid_options");
  try {
    return interval(clock());
  } catch {
    throw discoveryError("invalid_options");
  }
}
export const systemClock = () => Math.floor(Date.now() / 1000);
export function inspectable<T extends object>(value: T, facts: object): T {
  const inspect = () => Object.freeze({ ...facts });
  Object.defineProperties(value, {
    toJSON: { value: inspect },
    ...inspection(inspect),
  });
  return Object.freeze(value);
}

export function sslError(error: unknown): DiscoveryError {
  const code = error && typeof error === "object" && "code" in error ? error.code : null;
  const connectFailure = typeof code === "string" &&
    ["ECONNREFUSED", "ENETUNREACH", "EHOSTUNREACH", "ECONNRESET", "EPIPE", "EADDRNOTAVAIL"].includes(code.toUpperCase());
  return discoveryError(connectFailure ? "connect_failed" : "tls_failed");
}
