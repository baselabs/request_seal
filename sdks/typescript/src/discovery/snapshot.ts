import { remainingMs, type Context } from "../context.ts";
import { ok, type Result } from "../result.ts";
import {
  createSource,
  sourceOrigin,
  sourceUrl,
  type DiscoverySource,
} from "./source.ts";
import {
  bodyDocument,
  bodyKeys,
  keySet,
  resolution,
  revision,
  validKeys,
  type KeySet,
  type Resolution,
} from "./body.ts";
import type { Interval } from "../freshness.ts";
import { fields, expiry, freshnessHeaders, header, mediaType, responseEtag, type Headers } from "./headers.ts";
import { possessionProof } from "./proof.ts";
import { ensure, unwrap, failure, interval } from "./support.ts";
import { decodeBody } from "./gzip.ts";
/** Caller owns fetching/address policy; a snapshot never starts a connection. `fetchedAt` is a second or `[lower, upper]`. */
export async function fromSnapshot(
  config: unknown,
  bodyBytes: unknown,
  fetchedAt: unknown,
  headers: unknown = [],
): Promise<Result<KeySet>> {
  try {
    const source = unwrap(createSource(config), "invalid_source");
    ensure(bodyBytes instanceof Uint8Array, "invalid_response");
    ensure(bodyBytes.length <= source.maxBytes, "limit");
    const at = interval(fetchedAt);
    const encoded = new Uint8Array(bodyBytes);
    const fs = fields(headers);
    mediaType(fs, source.type);
    const decoded = await decodeBody(
      encoded,
      header(fs, "content-encoding"),
      source.type === "cimd"
        ? Math.min(source.maxDecodedBytes, 5120)
        : source.maxDecodedBytes,
    );
    return await fromResource(
      source,
      decoded,
      encoded,
      at,
      fs,
      source.location,
    );
  } catch (e) {
    return failure(e);
  }
}
export async function fromResource(
  source: DiscoverySource,
  decoded: Uint8Array,
  encoded: Uint8Array,
  at: Interval,
  fs: ReturnType<typeof fields>,
  location: string,
  outerExpiry?: number,
  nested = false,
  context?: Context,
  requestedAt = at[0],
  address: string | null = null,
  redirected = false,
): Promise<Result<KeySet>> {
  try {
    ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
    const bodySource =
      source.type === "cimd" && nested
        ? unwrap(
            createSource({ ...source, type: "jwks_uri", location }),
            "invalid_source",
          )
        : source;
    let doc = bodyDocument(decoded, bodySource);
    if (source.type === "cimd" && !nested) {
      ensure(doc.client_id === source.location, "client_id_mismatch");
      ensure(
        !(Object.hasOwn(doc, "jwks") && Object.hasOwn(doc, "jwks_uri")),
        "ambiguous_key_source",
      );
      ensure(!Object.hasOwn(doc, "jwks_uri"), "source_unavailable");
      ensure(
        doc.jwks && typeof doc.jwks === "object" && !Array.isArray(doc.jwks),
        "invalid_key_set",
      );
      doc = doc.jwks as Record<string, unknown>;
    }
    const parsed = await bodyKeys(doc, source, at, location, context);
    ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
    const proven =
      source.type === "directory"
        ? await possessionProof(source, parsed, location, fs, encoded, at, context)
        : { proof: "not_applicable" as const, proofs: [] };
    ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
    const proofSigners = Object.freeze([...new Set(proven.proofs.map((proof) => proof.signer))].sort());
    const candidates = new Map<string, readonly Resolution[]>();
    for (const [id, entries] of parsed)
      candidates.set(id, entries.map((entry) => resolution({ ...entry, address, proof: proven.proof, proofSigners })));
    const facts = {
      candidates,
      proofs: proven.proofs,
      fetchedLower: at[0],
      finalUrl: sourceUrl(location).href,
      redirected,
      issuerRestricted: source.type === "jwks_uri" && Array.isArray(doc.keys) &&
        doc.keys.some((key: object) => Object.hasOwn(key, "issuer")),
      freshness: freshnessHeaders(fs),
    };
    const keys = validKeys(facts, source, at);
    const expiresAt = Math.min(
      expiry(fs, source, at, requestedAt),
      outerExpiry ?? Infinity,
      ...proven.proofs.map((proof) => proof.expires),
    );
    const bodyRevision = await revision(decoded);
    ensure(!context || remainingMs(context) > 0, "deadline_exceeded");
    return ok(
      keySet({
        source,
        origin: sourceOrigin(sourceUrl(location)),
        address,
        keys,
        fetchedAt: at[1],
        expiresAt,
        revision: bodyRevision,
        proof: proven.proof,
        etag: responseEtag(fs),
      }, facts),
    );
  } catch (e) {
    return failure(e);
  }
}
export type { Headers };
