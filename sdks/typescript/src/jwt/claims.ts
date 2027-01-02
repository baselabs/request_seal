import {snapshotList} from '../brand.ts';
import {isRequestSealError} from '../errors/types.ts';
import {fail, need} from '../jose/header.ts';
import {decodeObject, type JoseObject, type JoseValue} from '../jose/object.ts';
import {absoluteUri} from '../message/index.ts';
import {encodeUtf8} from '../runtime.ts';
import type {IdJagBindings} from './id-jag.ts';
import {window, type JwtTimePolicy} from './time.ts';

const MAX_BYTES = 32_768;
const MAX_STRING = 16_384;
const MAX_ARRAY = 256;
const MAX_MEMBERS = 64;
const MAX_INTEGER = 999_999_999_999_999;

type Rule = 'required' | 'not_required';
type Expected = Readonly<{mode: string; value: string}>;
type Rules = Readonly<{
  issuer: string;
  audience: 'absent' | Expected;
  subject: Rule | Expected;
  jti: Rule;
  time: JwtTimePolicy;
  bindings: IdJagBindings | null;
}>;

/** Check a nonempty, bounded UTF-8 string. */
export function text(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.length >= 1 && value.length <= max &&
    value.isWellFormed() && encodeUtf8(value).length <= max;
}

/** Check bounded RFC 7519 StringOrURI syntax without rewriting. */
export function identifier(value: unknown): value is string {
  return text(value, 1024) && (!value.includes(':') || absoluteUri(value));
}

/** Decode one authenticated JWT claims object under the JWT bounds. */
export function decodeClaims(bytes: Uint8Array<ArrayBuffer>): JoseObject {
  try {
    return decodeObject(bytes, MAX_BYTES, MAX_ARRAY);
  } catch (e) {
    if (isRequestSealError(e) && e.kind === 'jose' && (e.reason === 'limit' || e.reason === 'duplicate_member')) throw e;
    fail('invalid_claims');
  }
}

function audienceShape(value: unknown): value is string | readonly string[] {
  return identifier(value) || (Array.isArray(value) && value.length >= 1 && value.length <= 16 &&
    value.every(identifier) && new Set(value).size === value.length);
}

function checked<T>(claims: JoseObject, name: string, mode: Rule, fits: (value: unknown) => value is T): T | undefined {
  if (!Object.hasOwn(claims, name)) {
    need(mode !== 'required', 'missing_claim');
    return undefined;
  }
  const value = claims[name];
  need(fits(value), 'invalid_claims');
  return value;
}

function tenant(claims: JoseObject, name: string, rule: IdJagBindings['recipientTenant']): void {
  if (rule === 'absent') {
    need(!Object.hasOwn(claims, name), 'tenant_mismatch');
    return;
  }
  const value = checked(claims, name, rule.mode === 'exact' ? 'required' : 'not_required',
    (item): item is string => text(item, 256));
  need(value === undefined || value === rule.value, 'tenant_mismatch');
}

/** Check registered claims and return the temporal window for evaluation. */
export function validate(claims: JoseObject, rules: Rules): ReturnType<typeof window> {
  need(!Object.hasOwn(claims, 'cnf'), 'unsupported_claim');
  need(checked(claims, 'iss', 'required', identifier) === rules.issuer, 'issuer_mismatch');
  const {audience, subject} = rules;
  if (audience === 'absent') {
    need(!Object.hasOwn(claims, 'aud'), 'audience_mismatch');
  } else {
    const value = checked(claims, 'aud', 'required', audienceShape);
    const values = typeof value === 'string' ? [value] : value!;
    need(values.includes(audience.value) && (audience.mode === 'member' || values.length === 1), 'audience_mismatch');
  }
  if (typeof subject === 'string') checked(claims, 'sub', subject, identifier);
  else need(checked(claims, 'sub', 'required', identifier) === subject.value, 'subject_mismatch');
  checked(claims, 'jti', rules.jti, (value): value is string => text(value, 256));
  if (rules.bindings !== null) {
    const {clientId, issuerTenant, recipientTenant} = rules.bindings;
    need(checked(claims, 'client_id', 'required', (item): item is string => text(item, 1024)) === clientId,
      'client_mismatch');
    tenant(claims, 'tenant', issuerTenant);
    tenant(claims, 'aud_tenant', recipientTenant);
  }
  return window(claims, rules.time);
}

/** Walk once, carrying the remaining wire budget while building the owned claims and JSON. */
export function encodeClaims(input: unknown, scalarAudience: boolean): Readonly<{claims: JoseObject; bytes: Uint8Array<ArrayBuffer>}> {
  let left = MAX_BYTES;
  const parts: string[] = [];
  const charge = (count: number) => {
    need(count <= left, 'limit');
    left -= count;
  };
  const punctuation = (value: string) => {
    charge(value.length);
    parts.push(value);
  };
  const string = (value: string) => {
    need(value.length <= MAX_STRING, 'limit');
    need(value.isWellFormed(), 'invalid_claims');
    const raw = encodeUtf8(value);
    need(raw.length <= MAX_STRING, 'limit');
    let width = raw.length + 2;
    for (const c of raw) {
      if (c === 34 || c === 92 || c === 8 || c === 9 || c === 10 || c === 12 || c === 13) width++;
      else if (c < 32) width += 5;
    }
    charge(width);
    parts.push(JSON.stringify(value));
    return value;
  };
  const node = (value: unknown, depth: number): JoseValue => {
    if (typeof value === 'string') return string(value);
    if (typeof value === 'number') {
      need(Number.isInteger(value), 'invalid_claims');
      need(Math.abs(value) <= MAX_INTEGER, 'limit');
      punctuation(String(value));
      return value;
    }
    if (value === null || typeof value === 'boolean') {
      punctuation(String(value));
      return value;
    }
    need(value !== null && typeof value === 'object', 'invalid_claims');
    need(depth < 4, 'limit');
    if (Array.isArray(value)) {
      need(value.length <= MAX_ARRAY, 'limit');
      const items = snapshotList(value, MAX_ARRAY);
      need(items, 'invalid_claims');
      punctuation('[');
      const copied = items.map((item, index) => {
        if (index !== 0) punctuation(',');
        return node(item, depth + 1);
      });
      punctuation(']');
      return Object.freeze(copied);
    }
    const prototype = Object.getPrototypeOf(value);
    need(prototype === null || prototype === Object.prototype, 'invalid_claims');
    const checkAudience = scalarAudience && depth === 0;
    const audience = checkAudience ? Object.getOwnPropertyDescriptor(value, 'aud') : undefined;
    need(!audience || !Object.hasOwn(audience, 'value') || !Array.isArray(audience.value), 'audience_mismatch');
    const names = Reflect.ownKeys(value);
    need(names.length <= MAX_MEMBERS, 'limit');
    const copied = Object.create(null) as Record<string, JoseValue>;
    punctuation('{');
    for (const [index, name] of names.entries()) {
      const descriptor = checkAudience && name === 'aud' ? audience : Object.getOwnPropertyDescriptor(value, name);
      need(typeof name === 'string' && descriptor && Object.hasOwn(descriptor, 'value'), 'invalid_claims');
      if (index !== 0) punctuation(',');
      string(name);
      punctuation(':');
      copied[name] = node(descriptor.value, depth + 1);
    }
    punctuation('}');
    return Object.freeze(copied);
  };

  need(input !== null && typeof input === 'object' && !Array.isArray(input), 'invalid_claims');
  const claims = node(input, 0) as JoseObject;
  return {claims, bytes: encodeUtf8(parts.join(''))};
}
