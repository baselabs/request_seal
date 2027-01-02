import { JSON_LIMITS, JOSE_MAX_COMPACT_BYTES } from "../constants.ts";
import { binaryByteLength } from "../crypto/primitive.ts";
import { decodeEnvelope, type JsonNode, type JsonObject } from "../json.ts";
import { encodeUtf8 } from "../runtime.ts";
import { fail, need } from "./header.ts";

export function utf8Size(input: string, max: number): number {
  need(input.length <= max, "limit");
  let count = 0;
  for (const character of input) {
    const cp = character.codePointAt(0)!;
    count += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    need(count <= max, "limit");
  }
  return count;
}

type InputReason = "invalid_serialization" | "invalid_header";

export function binary(input: unknown, max: number, reason: InputReason = "invalid_serialization"): Uint8Array<ArrayBuffer> {
  need(input instanceof Uint8Array, reason);
  need(binaryByteLength(input) <= max, "limit");
  return new Uint8Array(input);
}

export function wireBytes(input: unknown, max: number, reason: InputReason = "invalid_serialization"): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string") return binary(input, max, reason);
  utf8Size(input, max);
  need(input.isWellFormed(), reason);
  return encodeUtf8(input);
}

export function objectNode(value: JsonNode | undefined): value is JsonObject {
  return value !== null && typeof value === "object" && value.kind === "object";
}

export function read(input: Uint8Array<ArrayBuffer>): JsonObject {
  const decoded = decodeEnvelope(input, JOSE_MAX_COMPACT_BYTES);
  if (!decoded.ok) {
    const { reason } = decoded.error;
    fail(reason === "limit" || reason === "duplicate_member" ? reason : "invalid_serialization");
  }
  const value = decoded.value.node;
  need(objectNode(value), "invalid_serialization");
  return value;
}

function ignored(value: JsonNode): void {
  if (typeof value === "string") utf8Size(value, JSON_LIMITS.maxStringBytes);
  else if (value !== null && typeof value === "object") {
    if (value.kind === "array") value.items.forEach(ignored);
    if (value.kind === "object") value.pairs.forEach(([, member]) => ignored(member));
  }
}

export function extensions(object: JsonObject, known: readonly string[]): void {
  for (const [name, value] of object.pairs) if (!known.includes(name)) ignored(value);
}
