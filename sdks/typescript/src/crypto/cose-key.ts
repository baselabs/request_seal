import {encodeBase64Url} from '../bytes.ts';
import {concat} from '../custody/der.ts';
import {component, type Jwk} from '../custody/jwk.ts';
import {expandPoint, isPointCurve} from './curve.ts';
import {boundedBinary} from './primitive.ts';

type Kind = 'P-256' | 'P-384' | 'Ed25519' | 'X25519' | 'RSA';
type Operation = 'verify' | 'encrypt';
type Field = number | boolean | Uint8Array | readonly number[];
type Entry = readonly [number, Field];
// RFC 9052 Section 7, RFC 9053 Sections 7.1–7.2, RFC 8230 Section 4, and RFC 9864.
// The first identifier in each row is the one used on export.
const algorithms: readonly (readonly [readonly [number, ...number[]], string, Kind, Operation])[] = [
  [[-9, -7], 'ES256', 'P-256', 'verify'],
  [[-51, -35], 'ES384', 'P-384', 'verify'],
  [[-8], 'EdDSA', 'Ed25519', 'verify'],
  [[-19], 'Ed25519', 'Ed25519', 'verify'],
  [[-257], 'RS256', 'RSA', 'verify'],
  [[-37], 'PS256', 'RSA', 'verify'],
  [[-38], 'PS384', 'RSA', 'verify'],
  [[-39], 'PS512', 'RSA', 'verify'],
  [[-40], 'RSA-OAEP', 'RSA', 'encrypt'],
  [[-41], 'RSA-OAEP-256', 'RSA', 'encrypt'],
];

function requireKey(value: unknown): asserts value {
  if (!value) throw new TypeError();
}

class Reader {
  #offset = 0;
  #bytes: Uint8Array;
  constructor(bytes: Uint8Array) { this.#bytes = bytes; }
  #byte(): number {
    const value = this.#bytes[this.#offset++];
    requireKey(value !== undefined);
    return value;
  }
  #argument(major: number): number {
    const head = this.#byte(), info = head & 31;
    requireKey(head >> 5 === major && info <= 25);
    if (info < 24) return info;
    const length = info === 24 ? this.#byte() : this.#byte() * 256 + this.#byte();
    requireKey(length >= (info === 24 ? 24 : 256));
    return length;
  }
  #integer(): number {
    const major = this.#bytes[this.#offset]! >> 5;
    requireKey(major === 0 || major === 1);
    const n = this.#argument(major);
    return major === 0 ? n : -1 - n;
  }
  #value(label: number): Field {
    const first = this.#bytes[this.#offset];
    if (label === 1 || label === 3 || (label === -1 && first !== undefined && first < 0x20))
      return this.#integer();
    if (label === 4) {
      const count = this.#argument(4);
      requireKey(count >= 1 && count <= 3);
      return Array.from({length: count}, () => this.#integer());
    }
    if (label === -3 && (first === 0xf4 || first === 0xf5)) return this.#byte() === 0xf5;
    const length = this.#argument(2), begin = this.#offset;
    this.#offset += length;
    requireKey((label !== 2 || length <= 64) && this.#offset <= this.#bytes.length);
    return this.#bytes.subarray(begin, this.#offset);
  }
  fields(): ReadonlyMap<number, Field> {
    const count = this.#argument(5);
    requireKey(count >= 1 && count <= 7);
    const fields = new Map<number, Field>();
    let last = -1;
    for (let i = 0; i < count; i++) {
      // The admitted labels have one-byte encodings. RFC 8949 Section 4.2.1 orders those bytes.
      const head = this.#byte();
      requireKey(head > last && [1, 2, 3, 4, 0x20, 0x21, 0x22].includes(head));
      const label = head < 0x20 ? head : 31 - head;
      fields.set(label, this.#value(label));
      last = head;
    }
    requireKey(this.#offset === this.#bytes.length);
    return fields;
  }
}

function operationsFit(kind: Kind, required: Operation | undefined, ops: unknown): boolean {
  if (ops === undefined) return true;
  if (!Array.isArray(ops) || ops.length === 0) return false;
  return ops.every(op => (required === undefined || required === op) &&
    (op === 'verify' ? kind !== 'X25519' : op === 'encrypt' && kind === 'RSA'));
}

function decodeOperations(ids: Field | undefined): Operation[] | undefined {
  if (ids === undefined) return undefined;
  requireKey(Array.isArray(ids) && new Set(ids).size === ids.length);
  return ids.map(id => {
    requireKey(id === 2 || id === 3);
    return id === 2 ? 'verify' : 'encrypt';
  });
}

function material(fields: ReadonlyMap<number, Field>): {kind: Kind; jwk: Record<string, unknown>} {
  const kty = fields.get(1), first = fields.get(-1), x = fields.get(-2), last = fields.get(-3);
  requireKey(x instanceof Uint8Array);
  if (kty === 2) {
    requireKey(first === 1 || first === 2);
    const crv = first === 1 ? 'P-256' : 'P-384';
    const width = crv === 'P-256' ? 32 : 48;
    requireKey(x.length === width);
    const y = typeof last === 'boolean' ? expandPoint(crv, last ? 3 : 2, x) : last;
    requireKey(y instanceof Uint8Array && y.length === width);
    return {kind: crv, jwk: {kty: 'EC', crv, x: encodeBase64Url(x), y: encodeBase64Url(y)}};
  }
  requireKey(last === undefined);
  if (kty === 1) {
    requireKey((first === 4 || first === 6) && x.length === 32);
    const crv = first === 4 ? 'X25519' : 'Ed25519';
    return {kind: crv, jwk: {kty: 'OKP', crv, x: encodeBase64Url(x)}};
  }
  requireKey(kty === 3 && first instanceof Uint8Array && first.length >= 256 &&
    first.length <= 1024 && x.length >= 1 && x.length <= 4 && first[0] !== 0 && x[0] !== 0);
  return {kind: 'RSA', jwk: {kty: 'RSA', n: encodeBase64Url(first), e: encodeBase64Url(x)}};
}

export function decodeCoseKey(input: unknown): Jwk {
  requireKey(boundedBinary(input, 2048));
  const fields = new Reader(new Uint8Array(input)).fields();
  const {kind, jwk} = material(fields);
  const id = fields.get(3);
  const algorithm = algorithms.find(([ids, , type]) => type === kind && typeof id === 'number' && ids.includes(id));
  requireKey(id === undefined || algorithm !== undefined);
  const ops = decodeOperations(fields.get(4));
  requireKey(operationsFit(kind, algorithm?.[3], ops));
  if (algorithm) jwk.alg = algorithm[1];
  if (ops) jwk.key_ops = ops;
  return jwk;
}

function head(major: number, n: number): Uint8Array<ArrayBuffer> {
  return new Uint8Array(n < 24 ? [major * 32 + n] : n < 256
    ? [major * 32 + 24, n] : [major * 32 + 25, n >> 8, n & 255]);
}
function integer(n: number): Uint8Array<ArrayBuffer> {
  return n < 0 ? head(1, -1 - n) : head(0, n);
}
function encodeField([label, value]: Entry): Uint8Array<ArrayBuffer> {
  const key = integer(label);
  if (typeof value === 'number') return concat(key, integer(value));
  if (value instanceof Uint8Array) return concat(key, head(2, value.length), value);
  if (Array.isArray(value)) return concat(key, head(4, value.length), ...value.map(integer));
  throw new TypeError();
}

function exportMaterial(jwk: Jwk): {kind: Kind; kty: number; coordinates: Entry[]} | undefined {
  const {kty, crv} = jwk;
  if (kty === 'EC' && isPointCurve(crv)) {
    return {kind: crv, kty: 2, coordinates: [
      [-1, crv === 'P-256' ? 1 : 2], [-2, component(jwk.x)], [-3, component(jwk.y)],
    ]};
  }
  if (kty === 'OKP' && (crv === 'X25519' || crv === 'Ed25519')) {
    return {kind: crv, kty: 1, coordinates: [[-1, crv === 'X25519' ? 4 : 6], [-2, component(jwk.x)]]};
  }
  if (kty === 'RSA') {
    return {kind: 'RSA', kty: 3, coordinates: [[-1, component(jwk.n, true)], [-2, component(jwk.e, true)]]};
  }
  return undefined;
}

export function encodeCoseKey(jwk: Jwk): Uint8Array<ArrayBuffer> | undefined {
  const key = exportMaterial(jwk);
  if (!key) return undefined;
  const {alg, key_ops: ops, use} = jwk;
  const algorithm = algorithms.find(([, name, kind]) => kind === key.kind && name === alg);
  if ((alg !== undefined && !algorithm) || !operationsFit(key.kind, algorithm?.[3], ops)) return undefined;
  if (use !== undefined && (!Array.isArray(ops) || ops.length !== 1 ||
    (use === 'sig' ? ops[0] !== 'verify' : ops[0] !== 'encrypt'))) return undefined;

  const entries: Entry[] = [[1, key.kty]];
  if (algorithm) entries.push([3, algorithm[0][0]]);
  if (Array.isArray(ops)) entries.push([4, ops.map(op => op === 'verify' ? 2 : 3)]);
  entries.push(...key.coordinates);
  return concat(head(5, entries.length), ...entries.map(encodeField));
}
