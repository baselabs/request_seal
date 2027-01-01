import { snapshotData, snapshotList } from "../brand.ts";
import type { SigningAlgorithm } from "../crypto/algorithm.ts";
import { isPublicKey, recordKey, type PublicKey } from "../public_key.ts";
import { validSeconds } from "../replay/claim.ts";
import { ok, type Result } from "../result.ts";
import { algorithmList } from "./body.ts";
import { validDirectoryId } from "./source.ts";
import { ensure, failure, inspectable, interval, unwrap } from "./support.ts";

/** A historical key and the inclusive start and exclusive end of its validity. */
export type PinnedResolution = Readonly<{
  /** Public key, including its restrictions. */
  key: PublicKey;
  /** Caller-assigned identifier. */
  keyId: string;
  /** RFC 7638 public key thumbprint. */
  thumbprint: string;
  /** The first permitted algorithm the key supports. */
  algorithm: SigningAlgorithm;
  /** First valid Unix second. */
  validFrom: number;
  /** First invalid Unix second, or no upper bound. */
  validBefore: number | "unbounded";
}>;

/** An immutable, caller-pinned history of public keys for offline lookup. */
export type PinnedKeySet = Readonly<{
  /** Resolve a key at a Unix second or inclusive interval with an ordered algorithm allowlist. */
  keyAt: (id: unknown, at: unknown, options: unknown) => Result<PinnedResolution>;
}>;

const pinnedSets = new WeakSet<object>();
const pinnedResolutions = new WeakSet<object>();
const entryFields = ["id", "key", "validFrom", "validBefore"] as const;
const maxEntries = 4096;

/** Check the private brand of a caller-pinned key set. */
export function isPinnedKeySet(value: unknown): value is PinnedKeySet {
  return !!value && typeof value === "object" && pinnedSets.has(value);
}

/** Check the private brand of a historical key resolution. */
export function isPinnedResolution(value: unknown): value is PinnedResolution {
  return !!value && typeof value === "object" && pinnedResolutions.has(value);
}

/** Copy and validate 1 to 4,096 historical public keys before resolving any thumbprints. */
export async function pinned(entries: unknown): Promise<Result<PinnedKeySet>> {
  try {
    ensure(Array.isArray(entries) && entries.length > 0, "invalid_key_set");
    ensure(entries.length <= maxEntries, "limit");
    const owned = snapshotList(entries, maxEntries);
    ensure(owned && owned.length > 0, "invalid_key_set");
    const ids = new Set<string>();
    const input = owned.map((entry): Omit<PinnedResolution, "algorithm" | "thumbprint"> => {
      const data = unwrap(snapshotData(entry, entryFields), "invalid_key_set");
      const { id, key, validFrom, validBefore } = data;
      ensure(
        validDirectoryId(id) && isPublicKey(key) && validSeconds(validFrom) &&
          (validBefore === "unbounded" || validSeconds(validBefore) && validBefore > validFrom),
        "invalid_key_set",
      );
      ensure(!ids.has(id), "invalid_key_set");
      ids.add(id);
      return { keyId: id, key, validFrom, validBefore };
    });
    const keys = new Map<string, Omit<PinnedResolution, "algorithm">>();
    const thumbprints = new Set<string>();
    for (const entry of input) {
      const thumbprint = unwrap(await entry.key.thumbprint(), "invalid_key_set");
      ensure(!thumbprints.has(thumbprint), "invalid_key_set");
      thumbprints.add(thumbprint);
      keys.set(entry.keyId, { ...entry, thumbprint });
    }
    const set: PinnedKeySet = {
      keyAt(id, at, options) {
        try {
          const opts = unwrap(snapshotData(options, ["algorithms", "embedded"]), "invalid_options");
          const [lower, upper] = interval(at);
          const allowed = algorithmList(opts.algorithms);
          ensure(!Object.hasOwn(opts, "embedded") || isPublicKey(opts.embedded), "invalid_options");
          ensure(validDirectoryId(id), "unknown_key");
          const entry = keys.get(id);
          ensure(entry, "unknown_key");
          const { key, validFrom, validBefore } = entry;
          ensure(validFrom <= lower && (validBefore === "unbounded" || upper < validBefore), "key_not_valid_at");
          const algorithm = allowed.find((value) => key.bind(value).ok);
          ensure(algorithm, "unknown_key");
          const embedded = opts.embedded;
          // recordKey uses fixed member order and preserves PSS-only and JWK restrictions.
          ensure(
            !isPublicKey(embedded) || JSON.stringify(recordKey(embedded)) === JSON.stringify(recordKey(key)),
            "embedded_key_mismatch",
          );
          const resolution: PinnedResolution = { ...entry, algorithm };
          pinnedResolutions.add(resolution);
          return ok(inspectable(resolution, { kind: "PinnedResolution", algorithm, validFrom, validBefore }));
        } catch (error) {
          return failure(error, "invalid_options");
        }
      },
    };
    pinnedSets.add(set);
    return ok(inspectable(set, { kind: "PinnedKeySet" }));
  } catch (error) {
    return failure(error, "invalid_key_set");
  }
}
