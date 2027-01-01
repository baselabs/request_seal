import { validSeconds } from "./replay/claim.ts";
import { coreError } from "./errors/types.ts";
import { err, ok, type Result } from "./result.ts";
import type { FreshnessFacts } from "./verification.ts";

/**
 * One reading of a verification clock in Unix seconds: an exact second, or the inclusive
 * bounds `[lower, upper]` that contain the true time when the clock has a known error.
 */
export type ClockReading = number | readonly [lower: number, upper: number];
/** A validated reading. An exact second has equal bounds. */
export type Interval = readonly [lower: number, upper: number];
export type FreshnessWindow = Omit<FreshnessFacts, "now" | "checked">;

/** Copy a reading, or return undefined. Only plain data elements are read, so no accessor runs. */
export function readInterval(value: unknown): Interval | undefined {
  if (validSeconds(value)) return Object.freeze([value, value] as const);
  try {
    if (!Array.isArray(value) || value.length !== 2) return undefined;
    const lower: unknown = Object.getOwnPropertyDescriptor(value, 0)?.value,
      upper: unknown = Object.getOwnPropertyDescriptor(value, 1)?.value;
    return validSeconds(lower) && validSeconds(upper) && lower <= upper
      ? Object.freeze([lower, upper] as const)
      : undefined;
  } catch {
    return undefined;
  }
}

export function readClock(clock: () => unknown): Result<Interval> {
  try {
    const now = readInterval(clock());
    if (now) return ok(now);
  } catch {
    // Clock exceptions carry no caller details.
  }
  return err(coreError("invalid_clock", "freshness"));
}

/** Read each distinct clock once. The interval contains every reading. */
export function readClocks(clocks: readonly (() => unknown)[]): Result<Interval> {
  let lower = Infinity, upper = -Infinity;
  for (const clock of new Set(clocks)) {
    const now = readClock(clock);
    if (!now.ok) return now;
    lower = Math.min(lower, now.value[0]);
    upper = Math.max(upper, now.value[1]);
  }
  return upper >= 0 ? ok(Object.freeze([lower, upper] as const)) : err(coreError("invalid_clock", "freshness"));
}

/** Every bound uses the upper endpoint, so a wider interval never extends acceptance. */
export function checkFreshness(
  window: FreshnessWindow,
  [, now]: Interval,
  requireExpires = false,
): Result<FreshnessFacts> {
  const { created, expires, maxAge, skew } = window;
  const earliest = Math.max(now - skew, created ?? now - skew);

  if (maxAge !== null && created === null)
    return err(coreError("missing_created", "freshness"));
  if (requireExpires && expires === null)
    return err(coreError("missing_expires", "freshness"));
  if (created !== null && created > now + skew)
    return err(coreError("created_in_future", "freshness"));
  if (expires !== null && expires <= earliest)
    return err(coreError("expired", "freshness"));
  if (maxAge !== null && created !== null && earliest > created + maxAge)
    return err(coreError("too_old", "freshness"));

  const checked = created !== null || expires !== null;
  return ok(Object.freeze({ now, created, expires, maxAge, skew, checked }));
}
