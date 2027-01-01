import { ok, type Result } from "../result.ts";
import { snapshotData, snapshotOptions } from "../brand.ts";
import { isKeySet, algorithmList, validators } from "./body.ts";
import { isDiscoverySource, type DiscoverySource } from "./source.ts";
import { isDiscoveryCache, resolveOnClock, type DiscoveryCache } from "./cache.ts";
import { fromSnapshot } from "./snapshot.ts";
import { type Resolution } from "./body.ts";
import { ensure, unwrap, failure, clockValue, interval } from "./support.ts";
import { checkAddress } from "./address.ts";
import { isPinnedKeySet, pinned } from "./pinned.ts";
/** A discovery-backed signature key resolver. @inline */
export type KeyResolver = (
  request: unknown,
) => Promise<
  Result<
    Readonly<{ algorithm: Resolution["algorithm"]; key: Resolution["key"] }>
  >
>;
/** Create a resolver over a branded key set, pinned history, or caller-owned discovery cache. */
function resolver(input: unknown, opts: unknown): Result<KeyResolver> {
  try {
    const historical = isPinnedKeySet(input) ? input : undefined;
    const set = isKeySet(input) ? input : undefined;
    const names: readonly ("algorithms" | "at" | "clock" | "fetch")[] = historical
      ? ["algorithms", "at"]
      : set ? ["algorithms", "clock"] : ["algorithms", "clock", "fetch"];
    const read = historical ? snapshotData : snapshotOptions;
    const a = unwrap(read(opts, names), "invalid_options");
    const allowed = algorithmList(a.algorithms);
    const at = historical ? interval(a.at) : undefined;
    // An explicit clock, usually the policy's freshness clock; system time otherwise.
    const clock = a.clock;
    ensure(clock === undefined || typeof clock === "function", "invalid_options");
    const fetch = Object.hasOwn(a, "fetch") ? a.fetch : true;
    ensure(typeof fetch === "boolean", "invalid_options");
    let cache: DiscoveryCache | undefined,
      source: DiscoverySource | undefined;
    if (!historical && !set) {
      const tuple = unwrap(
        snapshotOptions(input, ["cache", "source"]),
        "invalid_options",
      );
      ensure(
        isDiscoveryCache(tuple.cache) && isDiscoverySource(tuple.source),
        "invalid_options",
      );
      cache = tuple.cache;
      source = tuple.source;
    }
    const fn: KeyResolver = async (request) => {
      try {
        ensure(
          request &&
            typeof request === "object" &&
            Object.hasOwn(request, "keyid"),
          "unknown_key",
        );
        const kid = (request as { keyid: unknown }).keyid;
        // A clock decides key freshness only: a throwing or invalid clock is
        // invalid_options on both paths, and a cache still fetches and stores on its own clock.
        const cacheOptions = { algorithms: allowed, fetch };
        const result = historical
          ? historical.keyAt(kid, at, { algorithms: allowed })
          : set
            ? await set.lookup(kid, allowed, clock === undefined ? undefined : clockValue(clock))
            : clock === undefined
              ? await cache!.resolve(source!, kid, cacheOptions)
              : await resolveOnClock(cache!, source!, kid, cacheOptions, clock);
        return result.ok
          ? ok(
              Object.freeze({
                algorithm: result.value.algorithm,
                key: result.value.key,
              }),
            )
          : result;
      } catch (e) {
        return failure(e, "unknown_key");
      }
    };
    return ok(Object.freeze(fn));
  } catch (e) {
    return failure(e, "invalid_options");
  }
}
const Resolver = Object.freeze(Object.assign(resolver, {
  /** Parse a caller-supplied discovery snapshot without fetching it. */
  fromSnapshot }));
/** Snapshot resolution and explicit discovery operations. */
export const Discovery = Object.freeze({
  /** Check a literal address under the discovery address policy. */
  checkAddress,
  /** Build a caller-pinned history for offline verification. */
  pinned,
  /** Return the ETag and freshness fields of a reusable representation. */
  validators,
  /**
   * Resolve against a key set, a cache, or pinned history with the supplied `algorithms`.
   * Pinned history requires `at`, a Unix second or inclusive interval. Other resolvers
   * accept a `clock` function. A cache uses its own clock for fetching and storing.
   * Set `fetch: false` to restrict a cache resolver to keys already cached.
   */
  resolver: Resolver });
export { DiscoverySource, isDiscoverySource, directoryId } from "./source.ts";
export {
  isKeySet,
  isResolution,
  type KeySet,
  type NotModified,
  type Resolution,
} from "./body.ts";
export {
  createCache,
  isDiscoveryCache,
  type DiscoveryCache,
  type DiscoveryFetch,
} from "./cache.ts";
export type { Headers } from "./snapshot.ts";
export type { DiscoveryValidators } from "./headers.ts";
export { isPinnedKeySet, isPinnedResolution, type PinnedKeySet, type PinnedResolution } from "./pinned.ts";
