import {decodeJson, type JsonLimits, type JsonNode} from './json.ts';
import {boundedText} from './signature-fields.ts';

const MAX_DIGEST_DEPTH = 32;
export type Data = Readonly<Record<string, unknown>>;

function ensure(value: unknown): asserts value {
  if (!value) throw new TypeError('Invalid record JSON');
}

export function isObject(value: unknown): value is Data {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
/** The own enumerable data property, or a refusal for an accessor, a hole, or a hidden member. */
function member(value: object, name: string | symbol): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  ensure(typeof name === 'string' && descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
  return descriptor.value;
}
/** RFC 8785 text. An unsupported value refuses; nothing is coerced. */
export function canonical(value: unknown, depth = 0): string {
  ensure(depth <= MAX_DIGEST_DEPTH);
  if (value === null || typeof value === 'boolean') return String(value);
  if (typeof value === 'number') {
    ensure(Number.isSafeInteger(value));
    return String(value); // Negative zero becomes "0", as RFC 8785 Section 3.2.2.3 requires.
  }
  if (typeof value === 'string') {
    ensure(boundedText(value, Infinity));
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    ensure(Object.getPrototypeOf(value) === Array.prototype);
    const length: number = value.length;
    // Every own key is an index or `length`, so a sparse or extended array refuses.
    ensure(Reflect.ownKeys(value).length === length + 1);
    const items: string[] = [];
    for (let i = 0; i < length; i++) items.push(canonical(member(value, String(i)), depth + 1));
    return '[' + items.join(',') + ']';
  }
  ensure(isObject(value));
  const names = Reflect.ownKeys(value);
  ensure(names.every((name) => typeof name === 'string'));
  // The default order compares UTF-16 code units, as RFC 8785 Section 3.2.3 requires.
  const members = (names as string[]).sort().map((name) =>
    canonical(name, depth + 1) + ':' + canonical(member(value, name), depth + 1));
  return '{' + members.join(',') + '}';
}
/** Nesting and container counts, before the JSON decoder allocates anything for them. */
function bounded(bytes: Uint8Array, maxDepth: number, maxContainers: number): boolean {
  let depth = 0, containers = 0, quoted = false;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i]!;
    if (quoted && byte === 0x5c) i++;
    else if (byte === 0x22) quoted = !quoted;
    else if (!quoted && (byte === 0x7b || byte === 0x5b)) {
      if (depth++ >= maxDepth || containers++ >= maxContainers) return false;
    } else if (!quoted && (byte === 0x7d || byte === 0x5d)) {
      if (depth-- <= 0) return false;
    }
  }
  return depth === 0 && !quoted;
}
/** Plain values of a decoded tree. Only integers are numbers in a record. */
function plain(node: JsonNode): unknown {
  if (node === null || typeof node !== 'object') return node;
  if (node.kind === 'number') {
    ensure(node.lexeme.length <= 17 && /^-?[0-9]+$/.test(node.lexeme));
    return Number(node.lexeme);
  }
  if (node.kind === 'array') return Object.freeze(node.items.map(plain));
  const out = Object.create(null) as Record<string, unknown>;
  for (const [name, value] of node.pairs) out[name] = plain(value);
  return Object.freeze(out);
}

/** Decode bounded JSON with safe integer values and unique object members. */
export function decodeRecordJson(
  bytes: Uint8Array,
  {maxBytes, maxDepth, maxContainers, maxMembers, maxArrayLength}: Omit<JsonLimits, 'maxStringBytes'> & {maxContainers: number},
): unknown {
  ensure(bounded(bytes, maxDepth, maxContainers));
  const decoded = decodeJson(bytes, {
    maxBytes, maxDepth, maxMembers, maxArrayLength, maxStringBytes: maxBytes,
    rejectDuplicates: true, acceptNoncharacters: true,
  });
  ensure(decoded.ok);
  return plain(decoded.value.node);
}
