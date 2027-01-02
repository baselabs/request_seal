import { snapshotData } from "../brand.ts";
import { decodeBase64Url } from "../bytes.ts";
import { JSON_LIMITS, JOSE_MAX_COMPACT_BYTES } from "../constants.ts";
import type { JsonNode } from "../json.ts";
import { binary, extensions, objectNode, read, utf8Size } from "./envelope.ts";
import { admitHeader, headerValue, need, object, take, unprotectedHeader, type Header } from "./header.ts";

export type Serialization = "flattened" | "general";
export type Placement = "protected" | "pinnedUnprotected";
export type AadPolicy = "absent" | "present" | Uint8Array<ArrayBuffer>;
export type JsonOptions = Readonly<{
  serialization: Serialization;
  placement: Placement;
  recipient: number;
  algorithm: string | null;
  aad: AadPolicy;
}>;

const ROOT = ["protected", "unprotected", "aad", "iv", "ciphertext", "tag"];
const ROW = ["header", "encrypted_key"];
const PARAMETERS = ["iv", "tag", "epk", "apu", "apv"];
const ECDH = ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"];
export const MAX_RECIPIENTS = 32;

export function serialization(value: unknown): Serialization {
  need(value === "flattened" || value === "general", "invalid_options");
  return value;
}

export function placement(options: Readonly<{keyManagement?: unknown}>): Placement {
  const value = Object.hasOwn(options, "keyManagement") ? options.keyManagement : "protected";
  need(value === "protected" || value === "pinnedUnprotected", "invalid_options");
  return value;
}

export function aadBytes(value: unknown): Uint8Array<ArrayBuffer> {
  need(value instanceof Uint8Array, "invalid_options");
  const copied = binary(value, JSON_LIMITS.maxBytes);
  need(copied.length > 0, "invalid_options");
  return copied;
}

export function openOptions(options: unknown) {
  const captured = snapshotData(options, ["serialization", "keyManagement", "recipientAlgorithm", "recipient", "aad", "context"]);
  need(captured.ok, "invalid_options");
  const opts = captured.value, form = serialization(opts.serialization), mode = placement(opts);
  const index = opts.recipient;
  if (form === "general") {
    need(typeof index === "number" && Number.isInteger(index) && index >= 0 && index < MAX_RECIPIENTS, "invalid_options");
  } else need(!Object.hasOwn(opts, "recipient"), "invalid_options");
  const algorithm = opts.recipientAlgorithm;
  if (mode === "pinnedUnprotected") need(typeof algorithm === "string", "invalid_options");
  else need(!Object.hasOwn(opts, "recipientAlgorithm"), "invalid_options");
  let aad: AadPolicy = "absent";
  if (Object.hasOwn(opts, "aad")) {
    if (opts.aad === "absent" || opts.aad === "present") aad = opts.aad;
    else {
      const exact = snapshotData(opts.aad, ["exact"]);
      need(exact.ok, "invalid_options");
      aad = aadBytes(exact.value.exact);
    }
  }
  const format: JsonOptions = {serialization: form, placement: mode, algorithm: mode === "protected" ? null : algorithm as string,
    recipient: form === "flattened" ? 0 : index as number, aad};
  return {format, contextOptions: Object.hasOwn(opts, "context") ? {context: opts.context} : {}};
}

function has(header: Header, name: string): boolean {
  return header.some(([key]) => key === name);
}

export function checkShared(h: Header, shared: Header, mode: Placement): void {
  need(!shared.some(([name]) => has(h, name)), "duplicate_member");
  need(!has(shared, "enc") && !PARAMETERS.some(name => has(shared, name)), "unsupported_header");
  if (mode === "protected") need(!has(shared, "alg"), "unsupported_header");
}

export function recipientHeader(h: Header, shared: Header, row: Header, mode: Placement, count: number): string {
  need(!row.some(([name]) => has(h, name) || has(shared, name)), "duplicate_member");
  need(!has(row, "enc"), "unsupported_header");
  if (mode === "protected") need(!["alg", ...PARAMETERS].some(name => has(row, name)), "unsupported_header");
  const alg = headerValue(h, "alg") ?? headerValue(shared, "alg") ?? headerValue(row, "alg");
  need(typeof alg === "string", "invalid_header");
  need(count === 1 || (alg !== "dir" && alg !== "ECDH-ES"), "algorithm_not_permitted");
  const allowed = ECDH.includes(alg) ? ["epk", "apu", "apv"] : alg === "A128GCMKW" || alg === "A256GCMKW" ? ["iv", "tag"] : [];
  need(!PARAMETERS.some(name => !allowed.includes(name) && (has(h, name) || has(row, name))), "unsupported_header");
  return alg;
}

function optionalHeader(value: JsonNode | undefined): Header {
  if (value === undefined) return [];
  need(objectNode(value), "invalid_header");
  need(value.pairs.length > 0, "invalid_serialization");
  return unprotectedHeader(value);
}

function segment(value: JsonNode | undefined, max: number): string {
  need(typeof value === "string", "invalid_serialization");
  utf8Size(value, max);
  return value;
}

export function associatedData(protectedPart: string, aad: string | undefined): string {
  return aad === undefined ? protectedPart : protectedPart + "." + aad;
}

export function admitEnvelope(wire: Uint8Array<ArrayBuffer>, format: JsonOptions, maximum: number, encryption: readonly string[]) {
  const root = read(wire), members = new Map(root.pairs);
  let rows;
  if (format.serialization === "general") {
    need(!ROW.some(name => members.has(name)), "invalid_serialization");
    const list = members.get("recipients");
    need(list !== null && typeof list === "object" && list.kind === "array" && list.items.length > 0, "invalid_serialization");
    need(list.items.length <= MAX_RECIPIENTS, "limit");
    extensions(root, [...ROOT, "recipients"]);
    rows = list.items.map(row => {
      need(objectNode(row), "invalid_serialization");
      extensions(row, ROW);
      return new Map(row.pairs);
    });
  } else {
    need(!members.has("recipients"), "invalid_serialization");
    extensions(root, [...ROOT, ...ROW]);
    rows = [members];
  }
  const protectedPart = segment(members.get("protected"), 21_846);
  const {pairs: h} = object(take(decodeBase64Url(protectedPart)), JSON_LIMITS.maxBytes);
  admitHeader(h, "refuse", "unprotected");
  const enc = headerValue(h, "enc");
  if (typeof enc === "string") need(encryption.includes(enc), "algorithm_not_permitted");
  const shared = optionalHeader(members.get("unprotected"));
  checkShared(h, shared, format.placement);
  const recipients = rows.map(row => {
    const header = optionalHeader(row.get("header"));
    const alg = recipientHeader(h, shared, header, format.placement, rows.length);
    const encoded = row.has("encrypted_key") ? segment(row.get("encrypted_key"), 1366) : undefined;
    need(encoded !== "", "invalid_serialization");
    return {alg, header, ek: encoded === undefined ? new Uint8Array() : take(decodeBase64Url(encoded))};
  });
  need(typeof enc === "string", "invalid_header");
  const iv = take(decodeBase64Url(segment(members.get("iv"), JOSE_MAX_COMPACT_BYTES)));
  need(iv.length === 12, "invalid_iv");
  const tag = take(decodeBase64Url(segment(members.get("tag"), JOSE_MAX_COMPACT_BYTES)));
  need(tag.length === 16, "invalid_tag");
  const ciphertext = take(decodeBase64Url(segment(members.get("ciphertext"), Math.ceil(maximum * 4 / 3))));
  need(ciphertext.length <= maximum, "limit");
  const aadPart = members.has("aad") ? segment(members.get("aad"), 21_846) : undefined;
  need(aadPart !== "", "invalid_serialization");
  const aad = aadPart === undefined ? null : take(decodeBase64Url(aadPart));
  return {h, enc, shared, row: recipients[format.recipient], protectedPart, iv, tag, ciphertext, aad,
    additionalData: associatedData(protectedPart, aadPart)};
}

export function aadMatches(actual: Uint8Array<ArrayBuffer> | null, expected: AadPolicy): boolean {
  if (expected === "absent") return actual === null;
  if (expected === "present") return actual !== null;
  return actual !== null && actual.length === expected.length && actual.every((byte, i) => byte === expected[i]);
}
