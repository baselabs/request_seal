import {byteString} from './bytes.ts';
import {MESSAGE_MAX_FIELD_BYTES} from './constants.ts';
import {FieldOccurrence} from './message/index.ts';
import {prefixed, type Reader} from './replay/frame.ts';
import {encodeUtf8} from './runtime.ts';
import {byteText} from './signature-base/index.ts';

/** Largest request or response body that a stored row keeps. */
export const STORED_BODY_MAX_BYTES = 1_048_576;
/** An HTTP field: its name, and its value with one UTF-16 unit for each byte. */
export type TextField = readonly [name: string, value: string];

const lengthOf = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint16Array.prototype), 'length')!.get!;
/** Copy bytes of at most `max` length. */
export function ownedBytes(value: unknown, max: number): Uint8Array<ArrayBuffer> | undefined {
  if (!(value instanceof Uint8Array)) return undefined;
  const length: number = Reflect.apply(lengthOf, value, []);
  if (length > max) return undefined;
  const bytes = new Uint8Array(value);
  return bytes.length <= max ? bytes : undefined;
}
/** Copy a ByteString or bytes of at most `max` length. */
export function httpBytes(value: unknown, max: number): Uint8Array<ArrayBuffer> | undefined {
  if (typeof value !== 'string') return ownedBytes(value, max);
  const bytes = value.length <= max ? byteString(value) : undefined;
  return bytes?.ok ? bytes.value : undefined;
}
/** The bytes of text that this library already validated as a ByteString. */
export function textBytes(value: string): Uint8Array<ArrayBuffer> {
  const bytes = byteString(value);
  if (!bytes.ok) throw new TypeError('Expected a ByteString');
  return bytes.value;
}
/** Validate one HTTP field by the Message rules. */
export function httpField(name: unknown, value: unknown, max = MESSAGE_MAX_FIELD_BYTES): TextField | undefined {
  const bytes = httpBytes(value, max);
  const field = bytes && typeof name === 'string' ? FieldOccurrence.create({name, value: bytes, section: 'headers'}) : undefined;
  return bytes && field?.ok ? Object.freeze([field.value.name, byteText(bytes)] as const) : undefined;
}
export const framedFields = (fields: readonly TextField[]): Uint8Array[] =>
  fields.flatMap(([name, value]) => [prefixed(textBytes(name)), prefixed(textBytes(value))]);
/** A length-prefixed decimal integer. */
export const framedInteger = (value: number): Uint8Array => prefixed(encodeUtf8(value.toString()));
/** Read a canonical nonnegative decimal of at most `digits` digits. */
export function readInteger(reader: Reader, digits: number): number | undefined {
  const bytes = reader.next(digits);
  const text = bytes ? byteText(bytes) : '';
  return /^(?:0|[1-9][0-9]*)$/.test(text) ? Number(text) : undefined;
}
/** Read one framed field without validating its contents. */
export function readField(reader: Reader, maxName: number, maxValue: number): TextField | undefined {
  const name = reader.next(maxName);
  if (!name) return undefined;
  const value = reader.next(maxValue);
  return value ? [byteText(name), byteText(value)] : undefined;
}
