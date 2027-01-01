import {
  FieldOccurrence,
  type FieldOccurrence as Field,
} from "../message/index.ts";
import { ensure, unwrap, list } from "./support.ts";
import type { DiscoverySource } from "./source.ts";
import type { Interval } from "../freshness.ts";
/** Ordered discovery response header names and string or byte values. */
export type Headers = readonly (readonly [string, string | Uint8Array])[];
/** The ETag and HTTP fields used to revalidate a single representation. */
export type DiscoveryValidators = Readonly<{
  /** An RFC 9110 entity tag of at most 512 wire bytes. */
  etag: string;
  /** The response's Cache-Control, Date, Expires, and Age fields. */
  freshness: Headers;
}>;
const freshnessNames = new Set(["cache-control", "date", "expires", "age"]);

/** Validate an entity tag represented as an HTTP byte string (RFC 9110 Section 8.8.3). */
export function validEtag(input: unknown): input is string {
  return typeof input === "string" && input.length <= 512 &&
    /^(?:W\/)?"[\x21\x23-\x7e\x80-\xff]*"$/.test(input);
}

/** An absent, malformed, or ambiguous ETag provides no validator. */
export function responseEtag(fs: readonly Field[]): string | null {
  const tags = values(fs, "etag");
  const [tag] = tags;
  return tags.length === 1 && validEtag(tag) ? tag : null;
}

/** Store only freshness fields, using immutable HTTP byte strings. */
export function freshnessHeaders(fs: readonly Field[]): Headers {
  return Object.freeze(freshnessFields(fs).map((field) =>
    Object.freeze([field.name.toLowerCase(), String.fromCharCode(...field.value)] as const)));
}

/** The fields used to calculate the representation's HTTP freshness. */
export function freshnessFields(fs: readonly Field[]): readonly Field[] {
  return fs.filter((field) => freshnessNames.has(field.name.toLowerCase()));
}

/** Snapshot and validate the freshness portion supplied by a caller. */
export function readFreshness(input: unknown): readonly Field[] {
  const fs = fields(input);
  ensure(fs.every((field) => freshnessNames.has(field.name.toLowerCase())), "invalid_response");
  return fs;
}

/** Replace every stored occurrence of a name updated by the 304. */
export function mergeFreshness(stored: readonly Field[], update: readonly Field[]): readonly Field[] {
  const names = new Set(update.map((field) => field.name.toLowerCase()));
  return [...stored.filter((field) => !names.has(field.name.toLowerCase())), ...update];
}
/** RFC 9110 Section 5.6.3: HTTP optional whitespace is only SP / HTAB. */
export function trimOws(value: string): string {
  return value.replace(/^[ \t]+|[ \t]+$/g, "");
}
export function fields(headers: unknown): readonly Field[] {
  let total = 0;
  return Object.freeze(
    Array.from(list(headers, 16384, 0, "invalid_response"), (p) => {
      ensure(Array.isArray(p) && p.length === 2, "invalid_response");
      const name = p[0],
        value = p[1];
      const f = unwrap(
        FieldOccurrence.create({
          name,
          value,
          section: "headers",
          provenance: "http1",
        }),
        "invalid_response",
      );
      total += f.name.length + f.value.length + 4;
      ensure(total <= 16384, "limit");
      return f;
    }),
  );
}
export function values(fs: readonly Field[], name: string): string[] {
  return fs
    .filter((f) => f.name.toLowerCase() === name)
    .map((f) => trimOws(String.fromCharCode(...f.value)));
}
export function header(fs: readonly Field[], name: string): string | null {
  const all = values(fs, name);
  ensure(all.length <= 1, "invalid_response");
  return all[0] ?? null;
}
export function httpDate(input: string | null, now: number): number | null {
  if (input === null) return null;
  let parts =
    /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) ([A-Z][a-z]{2}) ([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT$/
      .exec(input)
      ?.slice(1);
  if (!parts) {
    parts =
      /^(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), ([0-9]{2})-([A-Z][a-z]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT$/
        .exec(input)
        ?.slice(1);
    if (parts) {
      const current = new Date(now * 1000).getUTCFullYear();
      let year = Math.floor(current / 100) * 100 + Number(parts[2]);
      if (year > current + 50) year -= 100;
      parts[2] = String(year);
    } else {
      const p =
        /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2}) ( [0-9]|[0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})$/.exec(
          input,
        );
      if (p) parts = [trimOws(p[2]!), p[1]!, p[6]!, p[3]!, p[4]!, p[5]!];
    }
  }
  if (!parts) return null;
  const [day, month, year, hour, minute, second] = parts;
  const m = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ].indexOf(month!);
  const d = Number(day),
    y = Number(year),
    h = Number(hour),
    min = Number(minute),
    s = Number(second);
  if (m < 0 || d < 1 || d > 31 || h > 23 || min > 59 || s > 59) return null;
  const date = new Date(0);
  date.setUTCFullYear(y, m, d);
  date.setUTCHours(h, min, s, 0);
  return date.getUTCFullYear() === y &&
    date.getUTCMonth() === m &&
    date.getUTCDate() === d
    ? date.getTime() / 1000
    : null;
}
/** End of HTTP freshness. Ages count from the earliest possible request and response times. */
export function expiry(
  fs: readonly Field[],
  source: DiscoverySource,
  at: Interval,
  requestedAt = at[0],
): number {
  return expiryFromControls(fs, source, at, values(fs, "cache-control").flatMap(directives), requestedAt);
}
/** Split a Cache-Control list at commas outside quoted arguments (RFC 9110 Section 5.6.4). */
function directives(field: string): string[] {
  const parts: string[] = [];
  let start = 0, quoted = false;
  for (let i = 0; i < field.length; i++) {
    const character = field[i];
    if (quoted && character === "\\") i++;
    else if (character === '"') quoted = !quoted;
    else if (character === "," && !quoted) {
      parts.push(trimOws(field.slice(start, i)));
      start = i + 1;
    }
  }
  ensure(!quoted, "invalid_response");
  parts.push(trimOws(field.slice(start)));
  return parts;
}
function expiryFromControls(
  fs: readonly Field[],
  source: DiscoverySource,
  [lower, upper]: Interval,
  controls: readonly string[],
  requestedAt: number,
): number {
  const ages = controls.flatMap((control) => {
    const equals = control.indexOf("=");
    if (trimOws(equals < 0 ? control : control.slice(0, equals)).toLowerCase() !== "max-age")
      return [];
    const value = equals < 0 ? "" : trimOws(control.slice(equals + 1));
    return [value.startsWith('"') && value.endsWith('"')
      ? value.slice(1, -1).replace(/\\(.)/g, "$1")
      : value];
  });
  ensure(ages.length <= 1, "invalid_response");
  const date = httpDate(header(fs, "date"), upper), base = date ?? upper;
  let ttl = source.minTtl;
  if (ages.length) {
    ensure(/^[0-9]{1,10}$/.test(ages[0]!), "invalid_response");
    ttl = Number(ages[0]);
  } else {
    const expires = header(fs, "expires");
    if (expires !== null)
      ttl = Math.max((httpDate(expires, upper) ?? base) - base, 0);
  }
  const age = header(fs, "age") ?? "0";
  ensure(/^[0-9]{1,10}$/.test(age), "invalid_response");
  // RFC 9111 Sections 5.2.2.3 and 5.2.2.4: no-store and no-cache also arrive
  // qualified, as in no-cache="content-type" (and the RFC 7234 quoted form whose
  // member can itself contain commas). Match the directive name before any "=",
  // so every spelling still forces revalidation.
  const revalidate = controls.some((v) => {
    const name = trimOws(v.split("=", 1)[0]!).toLowerCase();
    return name === "no-store" || name === "no-cache";
  });
  const lifetime = revalidate ? 0 : Math.min(ttl, source.maxTtl);
  // RFC 9111 Section 4.2.3: corrected_age_value includes response_delay, so it counts from the request.
  const corrected = Math.min(lower, requestedAt) + lifetime - Number(age);
  const apparent = Math.min(lower, date ?? lower) + lifetime;
  return Math.max(Math.min(corrected, apparent), lower);
}
export function mediaType(
  fs: readonly Field[],
  type: DiscoverySource["type"],
): void {
  const media = header(fs, "content-type");
  ensure(media !== null, "unexpected_media_type");
  const allowed =
    type === "directory"
      ? ["application/http-message-signatures-directory+json"]
      : type === "cimd"
        ? ["application/json"]
        : ["application/json", "application/jwk-set+json"];
  ensure(
    allowed.includes(trimOws(media.split(";")[0]!).toLowerCase()),
    "unexpected_media_type",
  );
}
