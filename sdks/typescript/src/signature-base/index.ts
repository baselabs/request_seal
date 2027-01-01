import {encodeUtf8} from '../runtime.ts';
import {
  parse,
  serialize,
  sourceWire,
  createSchema,
  type Schema,
  type InnerList,
  type Value,
  type Parameters,
  type Item,
  type Bare,
  type FieldType,
  type Member,
} from '../structured-fields/index.ts';
import {
  validateMessage,
  isMessage,
  token,
  uriBytes,
  authority as validAuthority,
  type Message,
  type FieldOccurrence,
} from '../message/index.ts';
import { snapshotOptions } from '../brand.ts';
import { byteString, decodeBase64, encodeBase64 } from '../bytes.ts';
import {
  SIGNATURE_BASE_MAX_BYTES,
  SIGNATURE_BASE_MAX_COMPONENTS,
  MESSAGE_MAX_OCCURRENCES,
  MESSAGE_MAX_TARGET_BYTES,
  MESSAGE_MAX_AUTHORITY_BYTES,
  MESSAGE_MAX_FIELD_BYTES,
  MESSAGE_MAX_FIELDS_BYTES,
  MESSAGE_MAX_SCHEME_BYTES,
} from '../constants.ts';
import { signatureBaseError, isRequestSealError } from '../errors/types.ts';
import type { Reason } from '../errors/parity.ts';
import { err, ok, type Result } from '../result.ts';
const derived = new Set([
  '@method',
  '@target-uri',
  '@authority',
  '@scheme',
  '@request-target',
  '@path',
  '@query',
  '@query-param',
  '@status',
]);
const signatureSchema: Schema = sf(createSchema({
  revision: 'rfc8941',
  type: 'list',
  itemTypes: Object.freeze(['string'] as const),
  parameterTypes: Object.freeze([
    'integer',
    'decimal',
    'string',
    'token',
    'bytes',
    'boolean',
  ] as const),
  innerLists: true,
}), 'invalid_signature_parameters');
function fail(reason: Reason<'signature_base'>): never {
  throw signatureBaseError(reason);
}
function ensure(v: unknown, reason: Reason<'signature_base'>): asserts v {
  if (!v) fail(reason);
}
function sf<T>(result: Result<T>, reason: Reason<'signature_base'>): T {
  if (!result.ok) fail(result.error.reason === 'limit' ? 'limit' : reason);
  return result.value;
}
/** One UTF-16 unit for each byte, the inverse of byteString. */
export const byteText = (b: Uint8Array): string => {
  const out: string[] = [];
  for (let i = 0; i < b.length; i += 8192)
    out.push(String.fromCharCode(...b.subarray(i, i + 8192)));
  return out.join('');
};
const text = byteText;
// The shared TypedArray getter also works when Uint8Array allocations are instrumented.
const typedArrayLength = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint16Array.prototype), 'length',
)!.get!;
function canonical(value: Value, schema: Schema, reason: Reason<'signature_base'>): string {
  return text(sf(serialize(value, { schema }), reason));
}
function fieldName(s: unknown): s is string {
  return token(s) && s === s.toLowerCase();
}
function origin(m: Message): [string, string] {
  if (m.targetForm === 'absolute') {
    const p = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?]+)/.exec(m.rawTarget!)!;
    return [p[1]!, p[2]!];
  }
  ensure(m.scheme !== null && m.authority !== null, 'unavailable_origin');
  return [m.scheme, m.authority];
}
function pathQuery(m: Message): [string, string | null] {
  const tail =
    m.targetForm === 'origin'
      ? m.rawTarget!
      : m.targetForm === 'absolute'
        ? m.rawTarget!.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?]+/, '')
        : '';
  const i = tail.indexOf('?');
  return i < 0 ? [tail, null] : [tail.slice(0, i), tail.slice(i + 1)];
}
function decodeQuery(s: string): string {
  ensure(uriBytes(s), 'invalid_query_encoding');
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return fail('invalid_query_encoding');
  }
}
function encodeQuery(s: string): string {
  return Array.from(encodeUtf8(s), (b) =>
    /[A-Za-z0-9*._-]/.test(String.fromCharCode(b))
      ? String.fromCharCode(b)
      : '%' + b.toString(16).toUpperCase().padStart(2, '0'),
  ).join('');
}
function trim(b: Uint8Array): Uint8Array {
  let start = 0,
    end = b.length;
  while (start < end && (b[start] === 32 || b[start] === 9)) start++;
  while (end > start && (b[end - 1] === 32 || b[end - 1] === 9)) end--;
  return b.subarray(start, end);
}
/** Ordered canonical component identifiers and their untrusted printable values. */
export type SignatureBaseParts = Readonly<{
  components: readonly (readonly [string, string])[];
  signatureParams: string;
}>;
/** A structurally valid signature base, including its parsed parameterized inner list. */
export type ParsedSignatureBase = SignatureBaseParts & Readonly<{ innerList: InnerList }>;
function identity(component: Item): string {
  return JSON.stringify([
    component.value,
    [...component.parameters].sort(([x], [y]) => x < y ? -1 : x > y ? 1 : 0),
  ]);
}
function validateComponent(name: string, parameters: Parameters, params: ReadonlyMap<string, Bare>): void {
  const allowed = derived.has(name)
    ? name === '@query-param'
      ? ['req', 'name']
      : ['req']
    : ['sf', 'key', 'bs', 'tr', 'req'];
  for (const [key, bare] of parameters)
    ensure(
      allowed.includes(key) &&
        ((bare.kind === 'boolean' &&
          bare.value === true &&
          ['sf', 'bs', 'tr', 'req'].includes(key)) ||
          (bare.kind === 'string' && ['key', 'name'].includes(key))),
      'invalid_component_parameters',
    );
  ensure(name !== '@query-param' || params.has('name'), 'invalid_component_parameters');
  ensure(
    !(params.has('bs') && (params.has('sf') || params.has('key'))),
    'incompatible_parameters',
  );
}
function validateMetadata(parameters: Parameters): void {
  for (const [name, bare] of parameters) {
    if (name === 'created' || name === 'expires')
      ensure(bare.kind === 'integer', 'invalid_signature_parameters');
    if (['nonce', 'alg', 'keyid', 'tag'].includes(name))
      ensure(bare.kind === 'string', 'invalid_signature_parameters');
  }
}
function requestValue(source: Message, name: string): string {
  if (name === '@method') return source.method!;
  if (name === '@request-target') return source.rawTarget!;
  if (name === '@path') return pathQuery(source)[0] || '/';
  if (name === '@query') return '?' + (pathQuery(source)[1] ?? '');
  const [scheme, authority] = origin(source);
  if (name === '@scheme') return scheme.toLowerCase();
  if (name === '@target-uri')
    return source.targetForm === 'absolute'
      ? source.rawTarget!
      : scheme +
          '://' +
          authority +
          (source.targetForm === 'origin' ? source.rawTarget! : '');
  const match = /^(\[[^\]]+\]|[^:]+)(?::([0-9]+))?$/.exec(authority)!;
  const port = match[2],
    defaultPort =
      scheme.toLowerCase() === 'https' ? 443 : scheme.toLowerCase() === 'http' ? 80 : null;
  return (
    match[1]!.toLowerCase() +
    (port !== undefined && Number(port) !== defaultPort ? ':' + port : '')
  );
}
function queryIndex(raw: string): Map<string, string[]> {
  const index = new Map<string, string[]>();
  for (const entry of raw.split('&')) {
    if (entry === '') continue;
    const pos = entry.indexOf('=');
    const key = encodeQuery(decodeQuery(pos < 0 ? entry : entry.slice(0, pos)));
    const value = pos < 0 ? '' : entry.slice(pos + 1);
    const values = index.get(key);
    if (values) values.push(value);
    else index.set(key, [value]);
  }
  return index;
}
function rebuild(parts: SignatureBaseParts): string {
  return parts.components.map(([id, value]) => id + ': ' + value + '\n').join('') +
    '"@signature-params": ' + parts.signatureParams;
}
/** Build RFC 9421 bytes using the same derivation and bounds as components. */
export function build(input: unknown, parameters: unknown, options: unknown = {}): Result<Uint8Array> {
  const built = buildWithComponents(input, parameters, options);
  return built.ok ? ok(built.value.bytes) : built;
}
/** Internal: the base bytes and the derived values they were built from. */
export function buildWithComponents(input: unknown, parameters: unknown, options: unknown = {}): Result<Readonly<{bytes: Uint8Array; components: SignatureBaseParts['components']}>> {
  const parts = components(input, parameters, options);
  if (!parts.ok) return parts;
  const bytes = byteString(rebuild(parts.value));
  return bytes.ok ? ok({bytes: bytes.value, components: parts.value.components}) : err(signatureBaseError('non_ascii'));
}
/** Inspect build's ordered values and canonical parameters without authenticating them. */
export function components(
  input: unknown,
  parameters: unknown,
  options: unknown = {},
): Result<SignatureBaseParts> {
  try {
    ensure(isMessage(input), 'invalid_message');
    const validated = validateMessage(input);
    ensure(validated.ok && isMessage(validated.value), 'invalid_message');
    const m = validated.value;
    const attrs = snapshotOptions(options, ['fieldSchemas', 'maxComponents', 'maxBytes']);
    ensure(attrs.ok, 'invalid_options');
    const a = attrs.value;
    const maxComponents = Object.hasOwn(a, 'maxComponents')
        ? a.maxComponents
        : SIGNATURE_BASE_MAX_COMPONENTS,
      maxBytes = Object.hasOwn(a, 'maxBytes') ? a.maxBytes : SIGNATURE_BASE_MAX_BYTES;
    ensure(
      typeof maxComponents === 'number' &&
        Number.isSafeInteger(maxComponents) &&
        maxComponents > 0 &&
        maxComponents <= SIGNATURE_BASE_MAX_COMPONENTS &&
        typeof maxBytes === 'number' &&
        Number.isSafeInteger(maxBytes) &&
        maxBytes > 0 &&
        maxBytes <= SIGNATURE_BASE_MAX_BYTES,
      'invalid_options',
    );
    const supplied = Object.hasOwn(a, 'fieldSchemas') ? a.fieldSchemas : {};
    ensure(supplied && typeof supplied === 'object' && !Array.isArray(supplied), 'invalid_options');
    const keys = Reflect.ownKeys(supplied);
    ensure(keys.length <= MESSAGE_MAX_OCCURRENCES && keys.every(fieldName), 'invalid_options');
    const schemas = snapshotOptions(supplied, keys as string[]);
    ensure(schemas.ok, 'invalid_options');
    const fieldSchemas = new Map<string, Schema>();
    for (const k of keys as string[])
      fieldSchemas.set(k, sf(createSchema(schemas.value[k]), 'invalid_options'));
    let p: InnerList;
    if (typeof parameters === 'string' || parameters instanceof Uint8Array) {
      const parsed = sf(
        parse('list', parameters, { schema: signatureSchema }),
        'invalid_signature_parameters',
      );
      ensure(
        parsed.kind === 'list' &&
          parsed.value.length === 1 &&
          parsed.value[0]?.kind === 'inner_list',
        'invalid_signature_parameters',
      );
      p = parsed.value[0];
    } else {
      ensure(
        parameters &&
          typeof parameters === 'object',
        'invalid_signature_parameters',
      );
      p = parameters as InnerList;
    }
    const serialized = canonical(
      { kind: 'list', value: [p] },
      signatureSchema,
      'invalid_signature_parameters',
    );
    const snapshot = sf(
      parse('list', serialized, { schema: signatureSchema, mode: 'unique' }),
      'invalid_signature_parameters',
    );
    ensure(snapshot.kind === 'list' && snapshot.value.length === 1 && snapshot.value[0]?.kind === 'inner_list', 'invalid_signature_parameters');
    p = snapshot.value[0];
    validateMetadata(p.parameters);
    ensure(p.value.length <= maxComponents, 'limit');
    const seen = new Set<string>(),
      queries = new Map<Message, Map<string, string[]>>(),
      structured = new Map<Message, Map<string, Value>>(),
      sections = new Map<Message, Map<string, Map<string, FieldOccurrence[]>>>();
    function query(source: Message, name: string): string {
      ensure(encodeQuery(decodeQuery(name)) === name, 'noncanonical_query_name');
      let index = queries.get(source);
      if (!index) {
        index = queryIndex(pathQuery(source)[1] ?? '');
        queries.set(source, index);
      }
      const values = index.get(name);
      ensure(values && values.length > 0, 'missing_query_parameter');
      ensure(values.length === 1, 'ambiguous_query_parameter');
      return encodeQuery(decodeQuery(values[0]!));
    }
    function occurrences(
      source: Message,
      section: 'headers' | 'trailers',
      name: string,
    ): FieldOccurrence[] {
      let cache = sections.get(source);
      if (!cache) {
        cache = new Map();
        sections.set(source, cache);
      }
      let index = cache.get(section);
      if (!index) {
        const fs = section === 'headers' ? source.fields : source.trailers;
        ensure(Array.isArray(fs), 'unavailable_trailers');
        index = new Map();
        for (const f of fs as readonly FieldOccurrence[]) {
          const key = f.name.toLowerCase(),
            values = index.get(key);
          if (values) values.push(f);
          else index.set(key, [f]);
        }
        cache.set(section, index);
      }
      const selected = index.get(name);
      ensure(selected && selected.length > 0, 'missing_field');
      return selected;
    }
    function value(
      source: Message,
      name: string,
      params: Map<string, Parameters[number][1]>,
    ): string {
      if (derived.has(name)) {
        if (name === '@status') {
          ensure(source.kind === 'response', 'wrong_message_kind');
          return String(source.status);
        }
        ensure(source.kind === 'request', 'wrong_message_kind');
        if (name === '@method') return source.method!;
        if (name === '@query-param') {
          const n = params.get('name')!;
          ensure(n.kind === 'string', 'invalid_component_parameters');
          return query(source, n.value);
        }
        return requestValue(source, name);
      }
      const section = params.has('tr') ? 'trailers' : 'headers';
      const fs = occurrences(source, section, name);
      if (params.has('bs'))
        return fs.map((f) => ':' + encodeBase64(trim(f.value)) + ':').join(', ');
      const raw = fs.map((f) => text(trim(f.value))).join(', ');
      if (!params.has('sf') && !params.has('key')) return raw;
      const schema = fieldSchemas.get(name);
      ensure(schema, 'unknown_field_schema');
      ensure(!params.has('key') || schema.type === 'dictionary', 'invalid_field_schema');
      let cache = structured.get(source);
      if (!cache) {
        cache = new Map();
        structured.set(source, cache);
      }
      const key = section + ':' + name;
      let parsed = cache.get(key);
      if (!parsed) {
        parsed = sf(parse(schema.type, raw, { schema }), 'invalid_structured_field');
        cache.set(key, parsed);
      }
      if (params.has('key')) {
        const n = params.get('key')!;
        ensure(n.kind === 'string' && parsed.kind === 'dictionary', 'invalid_field_schema');
        const selected = parsed.value.find(([key]) => key === n.value);
        ensure(selected, 'missing_dictionary_key');
        return canonical(
          { kind: 'list', value: [selected[1]] },
          { ...schema, type: 'list' },
          'invalid_structured_field',
        );
      }
      return canonical(parsed, schema, 'invalid_structured_field');
    }
    const output: (readonly [string, string])[] = [];
    let size = 0;
    const emit = (line: string) => {
      size += line.length;
      ensure(size <= maxBytes, 'limit');
    };
    for (const component of p.value) {
      ensure(
        component.kind === 'item' && component.value.kind === 'string',
        'invalid_signature_parameters',
      );
      const name = component.value.value;
      ensure(
        derived.has(name) || fieldName(name),
        name.startsWith('@') ? 'unknown_component' : 'invalid_component',
      );
      const params = new Map(component.parameters);
      validateComponent(name, component.parameters, params);
      const key = identity(component);
      ensure(!seen.has(key), 'duplicate_component');
      seen.add(key);
      let source = m;
      if (params.has('req')) {
        ensure(m.kind === 'response', 'wrong_message_kind');
        ensure(m.relatedRequest, 'missing_request_context');
        source = m.relatedRequest;
      }
      const v = value(source, name, params);
      ensure(/^[\x09\x20-\x7e]*$/.test(v), 'non_ascii');
      const identifier = canonical(
        component,
        { ...signatureSchema, type: 'item' },
        'invalid_signature_parameters',
      );
      emit(identifier + ': ' + v + '\n');
      output.push(Object.freeze([identifier, v] as const));
    }
    const signatureParams = canonical(snapshot, signatureSchema, 'invalid_signature_parameters');
    emit('"@signature-params": ' + signatureParams);
    return ok(Object.freeze({ components: Object.freeze(output), signatureParams }));
  } catch (e) {
    return err(
      isRequestSealError(e) && e.kind === 'signature_base'
        ? (e as ReturnType<typeof signatureBaseError>)
        : signatureBaseError('invalid_signature_parameters'),
    );
  }
}

type Covered = Readonly<{name: string; params: ReadonlyMap<string, Bare>; wire: string}>;
const absolute = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?]+)(.*)$/;
const pathQueryWire = (wire: string) => uriBytes(wire) && !/[\[\]]/.test(wire);
const schemeWire = (wire: string) => wire.length <= MESSAGE_MAX_SCHEME_BYTES && /^[a-z][a-z0-9+.-]*$/.test(wire);
const plainOccurrence = (wire: string) => wire.length <= MESSAGE_MAX_FIELD_BYTES && !/^[ \t]|[ \t]$/.test(wire);

function absoluteWire(wire: string): RegExpExecArray | null {
  const match = absolute.exec(wire);
  return match && schemeWire(match[1]!.toLowerCase()) && validAuthority(match[2]) && pathQueryWire(match[3]!) ? match : null;
}
function querySource(wire: string, value: boolean): string {
  return wire.replace(/%[0-9A-F]{2}/g, escaped => {
    const char = String.fromCharCode(Number.parseInt(escaped.slice(1), 16));
    if (char === ' ') return '+';
    return "~:/?@!$'(),;".includes(char) || (value && char === '=') ? char : escaped;
  });
}
function canonicalComponent({name, params, wire}: Covered): boolean {
  switch (name) {
    case '@method': return token(wire);
    case '@status': return /^[1-5][0-9]{2}$/.test(wire);
    case '@scheme': return schemeWire(wire);
    case '@authority': return validAuthority(wire) && wire === wire.toLowerCase();
    case '@path': return wire.startsWith('/') && !wire.includes('?') && wire.length <= MESSAGE_MAX_TARGET_BYTES && pathQueryWire(wire);
    case '@query': return wire.startsWith('?') && wire.length < MESSAGE_MAX_TARGET_BYTES && pathQueryWire(wire);
    case '@query-param': {
      const name = params.get('name');
      return name?.kind === 'string' && encodeQuery(decodeQuery(name.value)) === name.value &&
        encodeQuery(decodeQuery(wire)) === wire &&
        2 + (name.value === '' || wire !== '' ? 1 : 0) + querySource(name.value, false).length + querySource(wire, true).length <= MESSAGE_MAX_TARGET_BYTES;
    }
    case '@target-uri': {
      const parts = absoluteWire(wire);
      return !!parts && wire.length <= MESSAGE_MAX_TARGET_BYTES + MESSAGE_MAX_SCHEME_BYTES + MESSAGE_MAX_AUTHORITY_BYTES + 3 &&
        (wire.length <= MESSAGE_MAX_TARGET_BYTES || parts[3]!.startsWith('/') && parts[3]!.length <= MESSAGE_MAX_TARGET_BYTES);
    }
    case '@request-target': return wire.length <= MESSAGE_MAX_TARGET_BYTES && uriBytes(wire) &&
      (wire === '*' || wire.startsWith('/') && pathQueryWire(wire) || !!absoluteWire(wire) || validAuthority(wire, true));
    default: return true;
  }
}

function requestWitness(covered: readonly Covered[]): boolean {
  if (!covered.length) return true;
  const values = new Map(covered.map(c => [c.name, c.wire]));
  const method = values.get('@method'), target = values.get('@request-target');
  const uri = values.get('@target-uri');
  const coveredAuthority = values.get('@authority');
  let scheme = values.get('@scheme') ?? 'x', authority = coveredAuthority ?? 'example.test';
  let candidates: string[];
  if (uri !== undefined) {
    const [, protocol, host, path] = absolute.exec(uri)!;
    scheme = protocol!;
    authority = host!;
    candidates = target !== undefined ? [target] : path!.startsWith('/') ? [uri, path!] : path === '' ? [uri, '*', authority] : [uri];
  } else if (target !== undefined) candidates = [target];
  else {
    const members = covered.flatMap(component => {
      const name = component.params.get('name');
      if (component.name !== '@query-param' || name?.kind !== 'string') return [];
      const member = querySource(name.value, false);
      return [name.value === '' || component.wire !== '' ? member + '=' + querySource(component.wire, true) : member];
    });
    const query = values.get('@query') ?? (members.length ? '?' + members.join('&') : '');
    const originTarget = (values.get('@path') ?? '/') + (query === '?' && !members.length ? '' : query);
    candidates = [originTarget, '*', authority, ...[':1', ':80', ':443'].map(port => authority + port)];
  }

  return candidates.some(rawTarget => {
    try {
      const absolute = absoluteWire(rawTarget);
      const targetForm = rawTarget === '*' ? 'asterisk' : rawTarget.startsWith('/') ? 'origin' : absolute ? 'absolute' : 'authority';
      let sourceScheme = absolute?.[1] ?? scheme;
      const sourceAuthority = absolute?.[2] ?? (targetForm === 'authority' ? rawTarget : authority);
      if (targetForm === 'authority' && !values.has('@scheme') && uri === undefined) {
        const port = /^(.*):([0-9]+)$/.exec(rawTarget);
        if (port?.[1]?.toLowerCase() === coveredAuthority && port) {
          if (Number(port[2]) === 80) sourceScheme = 'http';
          if (Number(port[2]) === 443) sourceScheme = 'https';
        }
      }
      const message = validateMessage({kind: 'request', rawTarget, targetForm,
        method: method ?? (targetForm === 'asterisk' ? 'OPTIONS' : targetForm === 'authority' ? 'CONNECT' : 'GET'),
        scheme: sourceScheme, authority: sourceAuthority, fields: [], trailers: 'unavailable', body: {state: 'unavailable'}, transport: {}});
      if (!message.ok) return false;
      let query: Map<string, string[]> | undefined;
      return covered.every(({name, params, wire}) => {
        if (name !== '@query-param') return requestValue(message.value, name) === wire;
        const parameter = params.get('name');
        if (parameter?.kind !== 'string') return false;
        query ??= queryIndex(pathQuery(message.value)[1] ?? '');
        const matches = query.get(parameter.value);
        return matches?.length === 1 && encodeQuery(decodeQuery(matches[0]!)) === wire;
      });
    } catch {return false;}
  });
}

function splitField(wire: string): string[] | undefined {
  const occurrences: string[] = [];
  for (let remaining = wire; occurrences.length < MESSAGE_MAX_OCCURRENCES;) {
    if (plainOccurrence(remaining)) return [...occurrences, remaining];
    if (/^[ \t]/.test(remaining)) return undefined;
    let at = remaining.lastIndexOf(', ', MESSAGE_MAX_FIELD_BYTES);
    while (at >= 0 && (/[ \t]/.test(remaining[at - 1] ?? '') || /[ \t]/.test(remaining[at + 2] ?? '')))
      at = at === 0 ? -1 : remaining.lastIndexOf(', ', at - 1);
    if (at < 0) return undefined;
    occurrences.push(remaining.slice(0, at));
    remaining = remaining.slice(at + 2);
  }
  return undefined;
}

type FieldFacts = {plain?: string; bytes?: string[]; structured?: string; keys: Map<string, string>};
const wireSchemas = new Map<FieldType, Schema>();
for (const type of ['item', 'list', 'dictionary'] as const) {
  wireSchemas.set(type, sf(createSchema({revision: 'rfc9651', type, innerLists: type !== 'item',
    itemTypes: ['integer', 'decimal', 'string', 'token', 'bytes', 'boolean', 'date', 'display_string']}), 'invalid_signature_parameters'));
}
function fieldFacts(components: readonly Covered[]): FieldFacts | undefined {
  const facts: FieldFacts = {keys: new Map()};
  let bytesWire: string | undefined;
  for (const {params, wire} of components) {
    const key = params.get('key');
    if (params.has('bs')) {
      if (bytesWire !== undefined) {if (bytesWire !== wire) return undefined; continue;}
      bytesWire = wire;
      const encoded = wire.split(', ');
      if (encoded.length > MESSAGE_MAX_OCCURRENCES) return undefined;
      facts.bytes = [];
      for (const item of encoded) {
        if (item.length < 2 || item[0] !== ':' || !item.endsWith(':')) return undefined;
        const parsed = decodeBase64(item.slice(1, -1));
        if (!parsed.ok || !parsed.value.every(byte => byte === 9 || (byte >= 32 && byte !== 127))) return undefined;
        const source = text(parsed.value);
        if (!plainOccurrence(source)) return undefined;
        facts.bytes.push(source);
      }
    } else if (key?.kind === 'string') {
      const prior = facts.keys.get(key.value);
      if (prior !== undefined && prior !== wire) return undefined;
      const parsedKey = parse('dictionary', key.value, {schema: wireSchemas.get('dictionary')!});
      if (!parsedKey.ok || parsedKey.value.kind !== 'dictionary' || parsedKey.value.value.length !== 1 || parsedKey.value.value[0]![0] !== key.value) return undefined;
      facts.keys.set(key.value, wire);
    } else {
      const representation = params.has('sf') ? 'structured' : 'plain';
      if (facts[representation] !== undefined && facts[representation] !== wire) return undefined;
      facts[representation] = wire;
    }
  }
  return facts;
}

function wireOf(value: Value): string | undefined {
  const wire = serialize(value, {schema: wireSchemas.get(value.kind === 'inner_list' ? 'list' : value.kind)!});
  return wire.ok ? text(wire.value) : undefined;
}
function fieldWitness(facts: FieldFacts, type: FieldType): string[] | undefined {
  const combined = facts.bytes?.join(', ') ?? facts.plain;
  if (facts.plain !== undefined && facts.plain !== combined) return undefined;
  const structured = facts.structured !== undefined || facts.keys.size > 0;
  if (!structured) return facts.bytes ?? splitField(combined!);
  const input = combined ?? facts.structured;
  let value: Value;
  if (input !== undefined) {
    const parsed = parse(type, input, {schema: wireSchemas.get(type)!});
    if (!parsed.ok) return undefined;
    value = parsed.value;
  } else {
    const entries: [string, Member][] = [];
    for (const [key, wire] of facts.keys) {
      const parsed = parse('list', wire, {schema: wireSchemas.get('list')!});
      if (!parsed.ok || parsed.value.kind !== 'list' || parsed.value.value.length !== 1) return undefined;
      entries.push([key, parsed.value.value[0]!]);
    }
    entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
    value = {kind: 'dictionary', value: entries};
  }
  if (facts.structured !== undefined && facts.structured !== wireOf(value)) return undefined;
  if (facts.keys.size) {
    if (value.kind !== 'dictionary') return undefined;
    for (const [key, expected] of facts.keys) {
      const member = value.value.find(([candidate]) => key === candidate)?.[1];
      if (!member || wireOf({kind: 'list', value: [member]}) !== expected) return undefined;
    }
  }
  if (combined === undefined) {
    const source = sourceWire(value, wireSchemas.get(type)!);
    return source.ok && source.value.length <= MESSAGE_MAX_FIELD_BYTES ? [text(source.value)] : undefined;
  }
  const occurrences = facts.bytes ?? splitField(combined);
  return occurrences?.every(plainOccurrence) ? occurrences : undefined;
}

function consistentCoverage(covered: Covered[]): boolean {
  const response = covered.some(c => c.name === '@status' || c.params.has('req'));
  const requests: [Covered[], Covered[]] = [[], []];
  const fields = new Map<string, Map<number, Covered[]>>();
  for (const component of covered) {
    const {name, params} = component;
    const related = params.has('req') ? 1 : 0;
    if (name === '@status') {if (related) return false; continue;}
    if (derived.has(name)) {
      if (response && !related) return false;
      requests[related].push(component);
    } else {
      const sections = fields.get(name) ?? new Map<number, Covered[]>();
      const section = related * 2 + Number(params.has('tr'));
      const entries = sections.get(section) ?? [];
      entries.push(component);
      sections.set(section, entries);
      fields.set(name, sections);
    }
  }
  if (!requests.every(requestWitness)) return false;
  const counts = [0, 0], bytes = [0, 0];
  for (const [name, sections] of fields) {
    const sources: {context: number; facts: FieldFacts}[] = [];
    for (const [section, entries] of sections) {
      const facts = fieldFacts(entries);
      if (!facts) return false;
      sources.push({context: Math.floor(section / 2), facts});
    }
    const types: FieldType[] = sources.some(source => source.facts.keys.size) ? ['dictionary'] : ['item', 'list', 'dictionary'];
    let matched = false;
    for (const type of types) {
      const occurrences = sources.map(({facts}) => fieldWitness(facts, type));
      if (occurrences.some(value => value === undefined)) continue;
      for (const [i, {context}] of sources.entries()) {
        const values = occurrences[i]!;
        counts[context] = counts[context]! + values.length;
        bytes[context] = bytes[context]! + values.reduce((sum, wire) => sum + name.length + wire.length, 0);
      }
      matched = true;
      break;
    }
    if (!matched) return false;
  }
  return counts.every(value => value <= MESSAGE_MAX_OCCURRENCES) && bytes.every(value => value <= MESSAGE_MAX_FIELDS_BYTES);
}

/**
 * Inspect canonical RFC 9421 Section 2.5 bytes (ByteString or Uint8Array), at most 1 MiB.
 * Checks wire grammar, component semantics, and compatible coverage without authenticating the source.
 * Oversized input returns limit and other parse refusals return malformed.
 */
export function parseSignatureBase(input: unknown): Result<ParsedSignatureBase> {
  try {
    ensure(typeof input === 'string' || input instanceof Uint8Array, 'malformed');
    const length: number = typeof input === 'string' ? input.length : typedArrayLength.call(input);
    if (length > SIGNATURE_BASE_MAX_BYTES) return err(signatureBaseError('limit'));
    const copied = byteString(input);
    ensure(copied.ok, 'malformed');
    const source = text(copied.value);
    ensure(/^[\x09\x0a\x20-\x7e]*$/.test(source), 'malformed');
    const lines = source.split('\n', SIGNATURE_BASE_MAX_COMPONENTS + 2);
    ensure(lines.length <= SIGNATURE_BASE_MAX_COMPONENTS + 1, 'malformed');
    const final = lines.pop()!;
    const prefix = '"@signature-params": ';
    ensure(final.startsWith(prefix), 'malformed');
    const signatureParams = final.slice(prefix.length);
    const parsed = parse('list', signatureParams, { schema: signatureSchema, mode: 'unique' });
    ensure(parsed.ok && parsed.value.kind === 'list' && parsed.value.value.length === 1 &&
      parsed.value.value[0]?.kind === 'inner_list', 'malformed');
    const innerList = parsed.value.value[0];
    validateMetadata(innerList.parameters);
    const nonce = innerList.parameters.find(([name]) => name === 'nonce')?.[1];
    ensure(nonce === undefined || nonce.kind === 'string' && nonce.value.length <= 1024, 'malformed');
    ensure(canonical(parsed.value, signatureSchema, 'malformed') === signatureParams, 'malformed');
    ensure(lines.length === innerList.value.length, 'malformed');
    const seen = new Set<string>();
    const pairs: (readonly [string, string])[] = [];
    const covered: Covered[] = [];
    for (let i = 0; i < innerList.value.length; i++) {
      const item = innerList.value[i]!;
      ensure(item.value.kind === 'string' && (derived.has(item.value.value) || fieldName(item.value.value)), 'malformed');
      const name = item.value.value, params = new Map(item.parameters);
      validateComponent(name, item.parameters, params);
      const key = identity(item);
      ensure(!seen.has(key), 'malformed');
      seen.add(key);
      const id = canonical(item, { ...signatureSchema, type: 'item' }, 'malformed');
      const line = lines[i]!;
      ensure(line.startsWith(id + ': '), 'malformed');
      const wire = line.slice(id.length + 2);
      const component = {name, params, wire};
      ensure(canonicalComponent(component), 'malformed');
      covered.push(component);
      pairs.push(Object.freeze([id, wire] as const));
    }
    ensure(consistentCoverage(covered), 'malformed');
    const parts = Object.freeze({ components: Object.freeze(pairs), signatureParams, innerList });
    ensure(rebuild(parts) === source, 'malformed');
    return ok(parts);
  } catch { return err(signatureBaseError('malformed')); }
}
/** RFC 9421 signature-base construction and structural inspection operations. */
export const SignatureBase = Object.freeze({
  /** Build signature-base bytes from a lossless message. */
  build,
  /** Inspect the same derived values and parameters as build. */
  components,
  /** Parse canonical bytes without authenticating their source. */
  parse: parseSignatureBase,
});
