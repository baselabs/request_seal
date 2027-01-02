import { claim, sweep, createReplayStore } from './store.ts';
import { retainUntil, claimRow } from './claim.ts';
import { claimDerived, spend } from './verification.ts';
import { pair } from './pair.ts';
import { key } from './key.ts';
export { Claim, createClaim, isReplayClaim } from './claim.ts';
export { isReplayReceipt } from './receipt.ts';
export { isReplayPending } from './verification.ts';
export { createReplayStore, isReplayStore } from './store.ts';
/** Atomic claim, expiration sweep, and retention helper operations. */
export const Replay = Object.freeze({
  /** Atomically reserve the claim or report that it was already claimed. */
  claim,
  /** Derive and atomically claim a replay key from already authenticated facts. */
  claimDerived,
  /** Recheck freshness and atomically spend the claim returned by verification. */
  spend,
  /** Remove expired replay claims and return the removal count. */
  sweep,
  /** Compose a destination and retiring replay store. */
  pair,
  /** Build the library replay key of a verified message without claiming it. */
  key,
  /** Compute the retention deadline from validated freshness facts. */
  retainUntil,
  /** Encode a branded claim as namespace, key, and retention database values. */
  row: claimRow,
  /** Validate and brand a caller-owned atomic replay store. */
  store: createReplayStore});
