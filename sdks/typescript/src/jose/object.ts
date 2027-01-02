import { snapshotOptions } from "../brand.ts";
import { JOSE_MAX_PLAINTEXT_BYTES } from "../constants.ts";
import { boundedBinary } from "../crypto/primitive.ts";
import type { JsonNode, JsonObject } from "../json.ts";
import type { Result } from "../result.ts";
import { need, object, safe } from "./header.ts";
/** A decoded JSON value. Every number is a safe integer, and every array is frozen. */
export type JoseValue = null | boolean | number | string | readonly JoseValue[] | JoseObject;
/** A frozen JSON object without a prototype, so every member name is ordinary data. */
export type JoseObject = {readonly [name: string]: JoseValue};
function valueOf(node: JsonNode): JoseValue {
  if (node === null || typeof node !== "object") return node;
  // The parser admits only integers in the safe range. BigInt reads `-0` as zero.
  if (node.kind === "number") return Number(BigInt(node.lexeme));
  return node.kind === "array" ? Object.freeze(node.items.map(item => valueOf(item))) : objectOf(node);
}
function objectOf({pairs}: JsonObject): JoseObject {
  const members = Object.create(null) as Record<string, JoseValue>;
  for (const [name, member] of pairs) members[name] = valueOf(member);
  return Object.freeze(members);
}
/** Decode owned bytes of at most `maximum` under the header's bounds. */
export function decodeObject(bytes: Uint8Array<ArrayBuffer>, maximum: number, maxArrayLength?: number): JoseObject {
  return objectOf(object(bytes, maximum, maxArrayLength));
}
/**
 * Decode one bounded JSON object, such as the payload of a verified token. It authenticates nothing.
 *
 * `options` is exactly `{max_bytes}`, from 1 to 1,048,576. Objects and arrays hold at most 64 entries
 * in four levels, strings and names at most 16,384 UTF-8 bytes, and integers stay within
 * 999,999,999,999,999 of zero. Floats and a repeated member at any depth are refused. The result is
 * deeply frozen and its objects have no prototype.
 */
export function decodeJoseObject(bytes: unknown, options: unknown): Result<JoseObject> {
  return safe(() => {
    const opts = snapshotOptions(options, ["max_bytes"]);
    need(opts.ok, "invalid_options");
    const maximum = opts.value.max_bytes;
    need(typeof maximum === "number" && Number.isInteger(maximum) && maximum >= 1 && maximum <= JOSE_MAX_PLAINTEXT_BYTES, "invalid_options");
    need(bytes instanceof Uint8Array, "invalid_header");
    need(boundedBinary(bytes, maximum), "limit");
    return decodeObject(new Uint8Array(bytes), maximum);
  });
}
