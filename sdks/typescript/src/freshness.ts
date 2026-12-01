import { validSeconds } from "./replay/claim.ts";
import { coreError } from "./errors/types.ts";
import { err, ok, type Result } from "./result.ts";
import type { FreshnessFacts } from "./verification.ts";

export type FreshnessWindow = Omit<FreshnessFacts, "now">;

export function readClock(clock: () => number): Result<number> {
  try {
    const now = clock();
    if (validSeconds(now)) return ok(now);
  } catch {
    // Clock exceptions carry no caller details.
  }
  return err(coreError("invalid_clock", "freshness"));
}

export function checkFreshness(
  window: FreshnessWindow,
  now: number,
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

  return ok(Object.freeze({ now, created, expires, maxAge, skew }));
}
