import { snapshotOptions } from "../brand.ts";
import { withDeadline, releaseContext, remainingMs, run, type Context } from "../context.ts";
import { coreError } from "../errors/types.ts";
import { readClock, checkFreshness, type FreshnessWindow } from "../freshness.ts";
import type { ReplayPolicy } from "../policy.ts";
import type { ReplayClaim, ReplayPending, ReplayReceipt, ReplayStore } from "../replay-port.ts";
import { err, ok, type Result } from "../result.ts";
import { emit, monotonicMs } from "../telemetry.ts";
import { boundedReplayBytes, createClaim } from "./claim.ts";
import { createReceipt } from "./receipt.ts";
import { claim as submitClaim } from "./store.ts";

type ReplaySettings = Omit<ReplayPolicy, "commitment">;
type PendingSettings = Readonly<{
  store: ReplayStore;
  timeoutMs: number;
  clock: () => number;
  freshness: FreshnessWindow;
}>;
const pendingClaims = new WeakMap<ReplayPending, PendingSettings>();

/** Check the private brand of a pending claim returned by verification. */
export function isReplayPending(value: unknown): value is ReplayPending {
  return typeof value === "object" && value !== null && pendingClaims.has(value as ReplayPending);
}

function pending(claim: ReplayClaim, retainUntil: number, settings: PendingSettings): ReplayPending {
  const value = { status: "pending" as const, retainUntil, get claim() { return claim; } };
  Object.defineProperty(value, "claim", { enumerable: false });
  Object.freeze(value);
  pendingClaims.set(value, settings);
  return value;
}

/** Recheck signed freshness and atomically spend the exact claim returned by verification. */
export async function spend(value: unknown): Promise<Result<ReplayReceipt>> {
  if (!isReplayPending(value)) return err(coreError("invalid_options", "input"));
  const {store, clock, freshness, timeoutMs} = pendingClaims.get(value)!;
  return claimEvent(() =>
    runReplay(timeoutMs, undefined, async c => {
      const now = readClock(clock);
      if (!now.ok) return now;
      const fresh = checkFreshness(freshness, now.value);
      if (!fresh.ok) return fresh;
      return submit(store, value.claim, value.retainUntil, c);
    })
  );
}

/** Shared derivation and store boundary for authenticated profile facts. */
export async function completeReplay<F>(
  facts: F,
  retainUntil: number,
  policy: ReplaySettings & {
    commitment: (facts: F, context: Context) => Result<Uint8Array> | Promise<Result<Uint8Array>>;
  },
  context: Context,
  clock: () => number,
  freshness: FreshnessWindow,
): Promise<ReplayReceipt | ReplayPending> {
  const derive = async (c: Context): Promise<Result<ReplayClaim>> => {
    if (remainingMs(c) <= 0) return err(coreError("store_timeout", "replay"));
    try {
      const raw = await policy.commitment(facts, c);
      const result = snapshotOptions(raw, ["ok", "value", "error"]);
      if (!result.ok || Object.keys(result.value).length !== 2 ||
          result.value.ok !== true || !boundedReplayBytes(result.value.value))
        return err(coreError("commitment_failed", "replay"));
      if (remainingMs(c) <= 0) return err(coreError("store_timeout", "replay"));
      const claim = createClaim({namespace: policy.namespace, key: result.value.value, retainUntil});
      if (claim.ok) return claim;
    } catch {
      // A caller commitment failure exposes no callback details.
    }
    return err(coreError("commitment_failed", "replay"));
  };

  if (policy.spend === "caller") {
    const claim = await runReplay(policy.timeoutMs, context, derive);
    if (!claim.ok) throw claim.error;
    return pending(claim.value, retainUntil, {
      store: policy.store, timeoutMs: policy.timeoutMs, clock, freshness,
    });
  }

  const receipt = await claimEvent(() =>
    runReplay(policy.timeoutMs, context, async c => {
      const claim = await derive(c);
      if (!claim.ok) return claim;
      return submit(policy.store, claim.value, retainUntil, c);
    })
  );
  if (!receipt.ok) throw receipt.error;
  return receipt.value;
}

async function runReplay<T>(
  timeoutMs: number,
  parent: Context | undefined,
  operation: (context: Context) => Promise<Result<T>>,
): Promise<Result<T>> {
  const context = withDeadline(parent ? { parent, timeoutMs } : { timeoutMs });
  if (!context.ok) return err(coreError("store_timeout", "replay"));
  try {
    const result = await run(context.value, operation);
    if (!result.ok && result.error.kind === "custody")
      return err(coreError("store_timeout", "replay"));
    return result;
  } finally {
    releaseContext(context.value);
  }
}

async function submit(
  store: ReplayStore,
  claim: ReplayClaim,
  retainUntil: number,
  context: Context,
): Promise<Result<ReplayReceipt>> {
  if (remainingMs(context) <= 0) return err(coreError("store_timeout", "replay"));
  try {
    const result = await submitClaim(store, claim, context);
    if (!result.ok) {
      const reason = result.error.reason;
      if (result.error.kind === "replay" &&
          (reason === "store_indeterminate" || reason === "store_timeout" || reason === "store_unavailable"))
        return err(coreError(reason, "replay"));
      return err(coreError("store_failed", "replay"));
    }
    if (result.value === "already_claimed") return err(coreError("replayed", "replay"));
    if (result.value === "claimed") return createReceipt({store: store.identity ?? "caller", retainUntil});
    return err(coreError("store_failed", "replay"));
  } catch {
    return err(coreError("store_failed", "replay"));
  }
}

async function claimEvent(operation: () => Promise<Result<ReplayReceipt>>): Promise<Result<ReplayReceipt>> {
  const start = monotonicMs();
  const result = await operation();
  const elapsed = monotonicMs() - start;
  if (result.ok) emit("replayClaim", elapsed, "claimed");
  else emit("replayClaim", elapsed, result.error.reason === "replayed" ? "already_claimed" : "error", result.error);
  return result;
}
