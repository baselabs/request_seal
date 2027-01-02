import { ok, err, type Result } from "../result.ts";
import { snapshotData } from "../brand.ts";
import { discoveryError } from "../errors/types.ts";
import {
  withDeadline,
  run,
  isContext,
  remainingMs,
  type Context,
} from "../context.ts";
import {
  isDiscoverySource,
  sourceIdentity,
  keyIdValid,
  type DiscoverySource,
} from "./source.ts";
import { thumbprintId } from "../deny_set.ts";
import {
  algorithmList,
  expired,
  isKeySet,
  keySet,
  lookup,
  resolution,
  setFacts,
  validators as storedValidators,
  type KeySet,
  type NotModified,
  type Resolution,
} from "./body.ts";
import { parseAddress } from "./address.ts";
import { expiry, freshnessHeaders, readFreshness, type DiscoveryValidators } from "./headers.ts";
import { validSeconds } from "../replay/claim.ts";
import type { ClockReading } from "../freshness.ts";
import { algorithms } from "../crypto/algorithm.ts";
import {
  ensure,
  unwrap,
  failure,
  options,
  clockValue,
  systemClock,
  inspectable,
} from "./support.ts";
/** A caller-owned discovery transport callback. With `validators`, an unchanged source answers 304 and the callback returns a `NotModified` outcome instead of a key set (RFC 9111 Section 4.3.4). */
export type DiscoveryFetch = (
  source: DiscoverySource,
  options: {
    clock: () => ClockReading;
    context: Context;
    validators: DiscoveryValidators | null;
  },
) => Promise<Result<KeySet | NotModified>>;
/** A caller-owned bounded cache of discovery key sets and failures. */
export type DiscoveryCache = Readonly<{
  /** Refresh a source from an explicit snapshot or configured fetch callback. */
  refresh: (source: unknown, snapshot?: unknown) => Promise<Result<KeySet>>;
  /** Resolve an eligible key through the bounded discovery cache. */
  resolve: (
    source: unknown,
    keyId: unknown,
    options?: unknown,
  ) => Promise<Result<Resolution>>;
  /** Remove a key by thumbprint from a cached source. */
  remove: (source: unknown, thumbprint: unknown) => Result<true>;
  /** Invalidate a source's cached key set. */
  invalidate: (source: unknown) => Result<true>;
  /** Close this capability and release its retained state. */
  close: () => Result<true>;
}>;
const caches = new WeakSet<object>();
type DecidedResolve = (s: unknown, kid: unknown, input: unknown, decision?: unknown, singleIssuer?: boolean) => Promise<Result<Resolution>>;
const decided = new WeakMap<object, DecidedResolve>();
/**
 * Internal to the resolver bridge, not exported from the package: resolve with the
 * cache's own clock for fetching, storing, negative caching, and entry freshness, and
 * decide the key's freshness on `decision`.
 */
export function resolveOnClock(cache: DiscoveryCache, s: unknown, kid: unknown, input: unknown, decision: unknown): Promise<Result<Resolution>> {
  return decided.get(cache)!(s, kid, input, decision);
}
/** Internal JWT lookup over a JWKS enrolled for one issuer. */
export function resolveIssuerKeys(cache: DiscoveryCache, source: DiscoverySource, kid: string, options: unknown): Promise<Result<Resolution>> {
  return decided.get(cache)!(source, kid, options, undefined, true);
}
/** Check the private brand of a discovery cache. */
export function isDiscoveryCache(v: unknown): v is DiscoveryCache {
  return !!v && typeof v === "object" && caches.has(v);
}
type Enrollment = {
  source: DiscoverySource;
  set?: KeySet;
  fetchedAtHighWater?: number;
  failureUntil?: number;
  removed: Set<string>;
  generation: number;
};
type Flight = {
  controller: AbortController;
  work: Promise<Result<KeySet>>;
  waiters: number;
};
/** Validate cache options and create a branded discovery cache. */
export function createCache(input: unknown = {}): Result<DiscoveryCache> {
  try {
    const a = options(input, ["clock", "maxSources", "maxInFlight", "fetch"]);
    const clock = Object.hasOwn(a, "clock") ? a.clock : systemClock;
    clockValue(clock);
    const clockFn = clock as () => ClockReading;
    const maxSources = Object.hasOwn(a, "maxSources") ? a.maxSources : 64,
      maxInFlight = Object.hasOwn(a, "maxInFlight") ? a.maxInFlight : 8;
    ensure(
      Number.isSafeInteger(maxSources) &&
        (maxSources as number) >= 1 &&
        (maxSources as number) <= 4096 &&
        Number.isSafeInteger(maxInFlight) &&
        (maxInFlight as number) >= 1 &&
        (maxInFlight as number) <= 256,
      "invalid_options",
    );
    ensure(
      !Object.hasOwn(a, "fetch") || typeof a.fetch === "function",
      "invalid_options",
    );
    const fetcher = a.fetch as DiscoveryFetch | undefined;
    const enrolled = new Map<string, Enrollment>(),
      flights = new Map<string, Flight>();
    let closed = false,
      waiters = 0;
    function enroll(s: unknown): Enrollment {
      ensure(!closed, "source_unavailable");
      ensure(isDiscoverySource(s), "invalid_source");
      const id = sourceIdentity(s);
      let e = enrolled.get(id);
      if (!e) {
        ensure(enrolled.size < (maxSources as number), "cache_overloaded");
        e = { source: s, removed: new Set(), generation: 0 };
        enrolled.set(id, e);
      }
      return e;
    }
    function filter(set: KeySet, e: Enrollment): KeySet {
      const facts = setFacts(set);
      // A removed key proves nothing, so its directory signature takes the whole set with it.
      const unproven = facts.proofs.some((proof) => e.removed.has(proof.signer));
      const kept = (entry: Resolution) => !unproven && !e.removed.has(entry.thumbprint);
      const keys = Object.create(null) as Record<string, Resolution>;
      for (const [kid, key] of Object.entries(set.keys)) if (kept(key)) keys[kid] = key;
      const candidates = new Map<string, readonly Resolution[]>();
      for (const [kid, entries] of facts.candidates) {
        const rest = entries.filter(kept);
        if (rest.length) candidates.set(kid, rest);
      }
      return keySet({ ...set, keys: Object.freeze(keys) }, { ...facts, candidates });
    }
    function revalidate(
      value: unknown,
      current: KeySet,
      validators: DiscoveryValidators | null,
    ): KeySet {
      const a = unwrap(snapshotData(value, ["notModified", "etag", "fetchedAt", "expiresAt", "freshness", "address"]), "source_unavailable");
      const { fetchedAt, expiresAt } = a;
      ensure(
        a.notModified === true && validators !== null && a.etag === validators.etag &&
          validSeconds(fetchedAt) &&
          typeof expiresAt === "number" && Number.isSafeInteger(expiresAt) && expiresAt >= 0,
        "source_unavailable",
      );
      const fields = readFreshness(a.freshness);
      // A custom transport supplies expiry, including its request delay. Validate the
      // merged HTTP fields here without replacing that transport's time calculation.
      ensure(expiresAt <= expiry(fields, current.source, [fetchedAt, fetchedAt]), "source_unavailable");
      const reported = a.address === null || !Object.hasOwn(a, "address")
        ? null
        : parseAddress(a.address)?.canonical;
      ensure(reported !== undefined, "source_unavailable");
      const address = current.source.addressOrder === "lowest" ? reported : null;
      const oldFacts = setFacts(current);
      const candidates = new Map<string, readonly Resolution[]>();
      const keys = Object.create(null) as Record<string, Resolution>;
      for (const [id, key] of Object.entries(current.keys))
        keys[id] = resolution({ ...key, address });
      for (const [id, entries] of oldFacts.candidates)
        candidates.set(id, entries.map((entry) => resolution({ ...entry, address })));
      const facts = { ...oldFacts, candidates, freshness: freshnessHeaders(fields) };
      return keySet({
        ...current,
        address,
        fetchedAt,
        expiresAt: Math.min(expiresAt, ...facts.proofs.map((proof) => proof.expires)),
        keys: Object.freeze(keys),
      }, facts);
    }
    function store(
      e: Enrollment,
      result: Result<KeySet | NotModified>,
      clock: () => ClockReading,
      snapshot = false,
      validators: DiscoveryValidators | null = null,
    ): Result<KeySet> {
      const [lower, upper] = clockValue(clock);
      if (result.ok && !isKeySet(result.value)) {
        try {
          ensure(e.set, "source_unavailable");
          result = ok(revalidate(result.value, e.set, validators));
        } catch {
          result = err(discoveryError("source_unavailable"));
        }
      }
      if (result.ok) {
        ensure(
          isKeySet(result.value) &&
            sourceIdentity(result.value.source) === sourceIdentity(e.source),
          "source_unavailable",
        );
        ensure(setFacts(result.value).fetchedLower <= upper, snapshot ? "invalid_options" : "source_unavailable");
        if (snapshot) ensure(
          (e.fetchedAtHighWater === undefined || result.value.fetchedAt >= e.fetchedAtHighWater), "invalid_options");
        // Freshness may be discarded, but successful observation of a rotation persists.
        e.fetchedAtHighWater = Math.max(e.fetchedAtHighWater ?? result.value.fetchedAt, result.value.fetchedAt);
        const set = filter(result.value, e);
        delete e.failureUntil;
        if (set.expiresAt > Math.max(upper, set.fetchedAt)) e.set = set;
        else delete e.set;
        return ok(set);
      }
      if (e.source.type !== "cimd" && e.source.negativeTtl > 0)
        e.failureUntil = lower + e.source.negativeTtl;
      else delete e.failureUntil;
      return result;
    }
    async function load(
      e: Enrollment,
      clock: () => ClockReading,
      context?: Context,
    ): Promise<Result<KeySet>> {
      const id = sourceIdentity(e.source);
      let flight = flights.get(id);
      ensure(waiters < (maxInFlight as number) * 32, "cache_overloaded");
      if (!flight) {
        ensure(flights.size < (maxInFlight as number), "cache_overloaded");
        ensure(fetcher, "source_unavailable");
        const controller = new AbortController();
        const c = unwrap(
          withDeadline({
            timeoutMs: e.source.timeoutMs,
            signal: controller.signal,
          }),
          "invalid_options",
        );
        const generation = e.generation;
        // A stored validator makes the revalidation conditional: an unchanged
        // source answers 304 and its key set stays put. A CIMD document is not
        // the key set itself. A 304 on a CIMD document leaves the nested JWKS
        // unchecked, so CIMD sources always revalidate unconditionally.
        let validators: DiscoveryValidators | null = null;
        const stored = e.set;
        if (stored && stored.etag !== null && e.source.type !== "cimd") {
          const [, upper] = clockValue(clock);
          // A 304 keeps the stored keys, so it can only renew a set whose
          // every key is still inside its own expiry; any dead key forces a
          // full fetch.
          const published = [...setFacts(stored).candidates.values()].flat();
          const alive =
            published.length > 0 && published.every((key) => upper < key.expiresAt);
          if (alive) validators = storedValidators(stored);
        }
        flight = {
          controller,
          waiters: 0,
          work: Promise.resolve().then(async () => {
            let result: Result<KeySet | NotModified>;
            try {
              const r = await run(c, () =>
                fetcher(e.source, {
                  clock,
                  context: c,
                  validators,
                }),
              );
              result =
                !r.ok && r.error.kind !== "discovery"
                  ? err(
                      discoveryError(
                        r.error.reason === "deadline_exceeded"
                          ? "deadline_exceeded"
                          : "source_unavailable",
                      ),
                    )
                  : r;
              if (
                closed ||
                generation !== e.generation ||
                controller.signal.aborted
              )
                return err(discoveryError("source_unavailable"));
              return store(e, result, clock, false, validators);
            } catch (error) {
              return failure(error, "source_unavailable");
            } finally {
              if (flights.get(id) === flight) flights.delete(id);
            }
          }),
        };
        flights.set(id, flight);
      }
      const active = flight;
      active.waiters++;
      waiters++;
      const c =
        context ??
        unwrap(
          withDeadline({ timeoutMs: e.source.timeoutMs }),
          "invalid_options",
        );
      try {
        const r = await run(c, () => active.work);
        return !r.ok && r.error.kind === "custody"
          ? err(
              discoveryError(
                r.error.reason === "deadline_exceeded"
                  ? "deadline_exceeded"
                  : "source_unavailable",
              ),
            )
          : r;
      } finally {
        active.waiters--;
        waiters--;
        if (active.waiters === 0 && flights.get(id) === active) {
          active.controller.abort();
          flights.delete(id);
        }
      }
    }
    async function resolveWith(s: unknown, kid: unknown, input: unknown, decision?: unknown, singleIssuer = false): Promise<Result<Resolution>> {
        try {
          ensure(!closed, "source_unavailable");
          ensure(isDiscoverySource(s), "invalid_source");
          const a = options(input, ["algorithms", "clock", "context", "timeoutMs", "fetch"]);
          const fetch = Object.hasOwn(a, "fetch") ? a.fetch : true;
          ensure(typeof fetch === "boolean", "invalid_options");
          const choices = algorithmList(
            Object.hasOwn(a, "algorithms")
              ? a.algorithms
              : unwrap(algorithms(), "invalid_options"),
          );
          ensure(keyIdValid(s, kid), "unknown_key");
          ensure(s.keyId === "directory" || !s.revoked.includes(kid), "revoked_key");
          // With a decision clock (the resolver bridge), the cache's own clock fetches, stores,
          // and judges entry freshness; the decision clock judges only the key returned.
          const selectedClock = decision === undefined && Object.hasOwn(a, "clock") ? a.clock : clockFn;
          const now = clockValue(selectedClock);
          const decisionNow = decision === undefined ? now : clockValue(decision);
          ensure(
            !Object.hasOwn(a, "context") || isContext(a.context),
            "invalid_options",
          );
          let context = a.context as Context | undefined;
          const timeout = Object.hasOwn(a, "timeoutMs") ? a.timeoutMs : s.timeoutMs;
          ensure(typeof timeout === "number" && Number.isSafeInteger(timeout) && timeout >= 1 && timeout <= 300000, "invalid_options");
          ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
          const e = fetch ? enroll(s) : enrolled.get(sourceIdentity(s));
          ensure(e, "not_cached");
          ensure(e.source.keyId === "directory" ||
            (!e.removed.has(kid) && !e.source.revoked.includes(kid)), "revoked_key");
          const [lower, upper] = now;
          if (e.set && upper < e.set.expiresAt && !expired(e.set, kid, lower)) {
            ensure(!singleIssuer || !setFacts(e.set).issuerRestricted, "invalid_key_set");
            return await lookup(e.set, kid, choices, decisionNow);
          }
          ensure(fetch, "not_cached");
          ensure(
            e.failureUntil === undefined || upper >= e.failureUntil,
            "source_unavailable",
          );
          if (Object.hasOwn(a, "timeoutMs"))
            context = unwrap(
              withDeadline({
                timeoutMs: Math.min(timeout, s.timeoutMs),
                ...(context ? { parent: context } : {}),
              }),
              "invalid_options",
            );
          const fetched = await load(e, selectedClock as () => ClockReading, context);
          if (!fetched.ok) return fetched;
          ensure(
            e.source.keyId === "directory" || !e.removed.has(kid),
            "revoked_key",
          );
          ensure(!singleIssuer || !setFacts(fetched.value).issuerRestricted, "invalid_key_set");
          return await lookup(
            filter(fetched.value, e),
            kid,
            choices,
            clockValue(decision === undefined ? selectedClock : decision),
            fetched.value.expiresAt <= fetched.value.fetchedAt,
          );
        } catch (e) {
          return failure(e, "source_unavailable");
        }
    }
    const out: DiscoveryCache = {
      async refresh(s, snapshot) {
        try {
          const e = enroll(s);
          if (snapshot !== undefined) {
            ensure(isKeySet(snapshot), "invalid_options");
            ensure(!flights.has(sourceIdentity(e.source)), "cache_overloaded");
            return store(e, ok(snapshot), clockFn, true);
          }
          return await load(e, clockFn);
        } catch (e) {
          return failure(e, "source_unavailable");
        }
      },
      resolve(s, kid, input = {}) {
        return resolveWith(s, kid, input);
      },
      remove(s, kid) {
        try {
          const e = enroll(s);
          ensure(thumbprintId(kid), "unknown_key");
          ensure(e.removed.has(kid) || e.removed.size < 256, "limit");
          e.removed.add(kid);
          if (e.set) e.set = filter(e.set, e);
          return ok(true);
        } catch (e) {
          return failure(e, "source_unavailable");
        }
      },
      invalidate(s) {
        try {
          const e = enroll(s);
          e.generation++;
          delete e.set;
          delete e.failureUntil;
          const id = sourceIdentity(e.source);
          flights.get(id)?.controller.abort();
          flights.delete(id);
          return ok(true);
        } catch (e) {
          return failure(e, "source_unavailable");
        }
      },
      close() {
        closed = true;
        for (const flight of flights.values()) flight.controller.abort();
        flights.clear();
        enrolled.clear();
        return ok(true);
      },
    };
    caches.add(out);
    decided.set(out, resolveWith);
    return ok(inspectable(out, { kind: "DiscoveryCache" }));
  } catch (e) {
    return failure(e, "invalid_options");
  }
}
