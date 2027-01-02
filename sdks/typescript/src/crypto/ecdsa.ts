import {unsigned} from '../bytes.ts';
import {CURVE_ORDERS} from './algorithm.ts';

export function validScalars(curve: string, r: Uint8Array, s: Uint8Array): boolean {
  const order = CURVE_ORDERS[curve]!;
  const first = unsigned(r);
  const second = unsigned(s);
  return first > 0n && first < order && second > 0n && second < order;
}

function readInteger(bytes: Uint8Array, offset: number, width: number) {
  const length = bytes[offset + 1] ?? 0;
  const start = offset + 2;
  const end = start + length;
  if (bytes[offset] !== 0x02 || length === 0 || length > width + 1 || end > bytes.length)
    return undefined;
  const first = bytes[start]!;
  if (first >= 0x80 || (first === 0 && length > 1 && bytes[start + 1]! < 0x80))
    return undefined;
  const magnitude = bytes.subarray(first === 0 && length > 1 ? start + 1 : start, end);
  if (magnitude.length > width) return undefined;
  return {magnitude, end};
}

export function derToP1363(curve: string, bytes: Uint8Array, width: number): Uint8Array<ArrayBuffer> | undefined {
  if (bytes.length < 8 || bytes[0] !== 0x30 || bytes[1] !== bytes.length - 2) return undefined;
  const r = readInteger(bytes, 2, width);
  if (r === undefined) return undefined;
  const s = readInteger(bytes, r.end, width);
  if (s === undefined || s.end !== bytes.length || !validScalars(curve, r.magnitude, s.magnitude))
    return undefined;
  const fixed = new Uint8Array(2 * width);
  fixed.set(r.magnitude, width - r.magnitude.length);
  fixed.set(s.magnitude, 2 * width - s.magnitude.length);
  return fixed;
}

function writeInteger(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  let start = 0;
  while (bytes[start] === 0) start++;
  const pad = bytes[start]! >= 0x80 ? 1 : 0;
  const length = bytes.length - start + pad;
  const integer = new Uint8Array(2 + length);
  integer.set([0x02, length]);
  integer.set(bytes.subarray(start), 2 + pad);
  return integer;
}

export function p1363ToDer(curve: string, bytes: Uint8Array, width: number): Uint8Array<ArrayBuffer> | undefined {
  if (bytes.length !== 2 * width) return undefined;
  const r = bytes.subarray(0, width);
  const s = bytes.subarray(width);
  if (!validScalars(curve, r, s)) return undefined;
  const first = writeInteger(r);
  const second = writeInteger(s);
  const length = first.length + second.length;
  const der = new Uint8Array(2 + length);
  der.set([0x30, length]);
  der.set(first, 2);
  der.set(second, 2 + first.length);
  return der;
}
