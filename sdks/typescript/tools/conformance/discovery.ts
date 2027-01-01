import {
  Discovery,
  DiscoverySource,
  decodeBase64Url,
  ok,
} from "../../src/index.ts";
import type { Surface, SurfaceResult } from "./loader.ts";
import {decoded} from './wire.ts';
function record(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}
const invalid = (): SurfaceResult => ({
  ok: false,
  loaderReason: "invalid_manifest",
});
export const discoveryBody: Surface = async (m, r) => {
  try {
    const i = m.inputs;
    if (
      !Object.keys(i).every((k) =>
        ["body", "kind", "limits", "location", "keyid", "lookups", "expires_at", "legacy"].includes(k),
      ) ||
      !["jwks", "directory", "cimd"].includes(i.kind as string) ||
      !record(i.limits) ||
      typeof i.location !== "string"
    )
      return invalid();
    const now: unknown = decoded(m.now, r);
    let body: Uint8Array;
    if (record(i.body) && Object.keys(i.body).join(",") === "b64") {
      const decoded = decodeBase64Url(i.body.b64);
      if (!decoded.ok) return invalid();
      body = decoded.value;
    } else if (
      record(i.body) &&
      Object.keys(i.body).join(",") === "file" &&
      typeof i.body.file === "string"
    ) {
      const bytes = r.read(i.body.file);
      if (!bytes.ok) return invalid();
      body = bytes.value;
    } else if (record(i.body) && Object.keys(i.body).join(",") === "ref") {
      const ref = r.reference(i.body);
      if (!ref.ok || typeof ref.value !== "string") return invalid();
      body = new TextEncoder().encode(ref.value);
    } else return invalid();
    const mapping: Record<string, string> = {
      max_bytes: "maxBytes",
      max_decoded_bytes: "maxDecodedBytes",
      max_keys: "maxKeys",
    };
    const limits: Record<string, number> = Object.create(null);
    for (const [key, n] of Object.entries(i.limits)) {
      if (
        !Object.hasOwn(mapping, key) ||
        !record(n) ||
        Object.keys(n).join(",") !== "int" ||
        typeof n.int !== "string" ||
        !/^-?(0|[1-9][0-9]*)$/.test(n.int)
      )
        return invalid();
      const value = Number(n.int);
      if (!Number.isSafeInteger(value)) return invalid();
      limits[mapping[key]!] = value;
    }
    const source = DiscoverySource.create({
      type: i.kind === "jwks" ? "jwks_uri" : i.kind,
      location: i.location,
      requireSignedDirectory: false,
      limits,
    });
    if (!source.ok) return source;
    const media = i.kind === "directory" ? "application/http-message-signatures-directory+json" : "application/json";
    const headers = [["content-type", media]];
    if (i.lookups !== undefined) {
      const expiresAt: unknown = decoded(i.expires_at, r);
      if (!Array.isArray(i.lookups) || typeof i.keyid !== 'string' || i.legacy !== false ||
        typeof now !== 'number' || typeof expiresAt !== 'number' || expiresAt <= now) return invalid();
      headers.push(['cache-control', `max-age=${expiresAt - now}`]);
    }
    const set = await Discovery.resolver.fromSnapshot(source.value, body, now, headers);
    if (!set.ok) return set;
    if (!Array.isArray(i.lookups)) {
      return ok({facts: {keys: Object.values(set.value.keys).map(key => key.thumbprint).sort()}});
    }
    const found = [];
    for (const clock of i.lookups) {
      const result = await set.value.lookup(i.keyid, ['ed25519'], decoded(clock, r));
      if (!result.ok && result.error.reason !== 'unknown_key') return result;
      found.push(result.ok);
    }
    return ok({facts: {found}});
  } catch {
    return invalid();
  }
};
