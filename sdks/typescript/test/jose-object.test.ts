import test from 'node:test';
import assert from 'node:assert/strict';
import * as api from '../src/index.ts';
import {refused, value} from './support/custody.ts';
import {utf8} from './support/jose-tokens.ts';

const {decodeJoseObject} = api;
const plain = (object: api.JoseObject): unknown => JSON.parse(JSON.stringify(object));
const decode = (input: string, max_bytes = 1_048_576) => decodeJoseObject(utf8(input), {max_bytes});
const repeated = (count: number, member: (index: number) => string) => Array.from({length: count}, (_, index) => member(index)).join();

test('the RFC 8259 example object and every inclusive bound decode', () => {
  // RFC 8259 Section 13.
  const example = '{"Image":{"Width":800,"Height":600,"Title":"View from 15th Floor","Thumbnail":{"Url":"http://www.example.com/image/481989943","Height":125,"Width":100},"Animated":false,"IDs":[116,943,234,38793]}}';
  assert.deepEqual(plain(value(decode(example, example.length))), JSON.parse(example));
  for (const text of [
    '{}', '{"a":{"b":[{"c":null}]}}', `{${repeated(64, i => `"k${i}":true`)}}`, `{"a":[${repeated(64, () => 'false')}]}`,
    `{"${'k'.repeat(16_384)}":"${'x'.repeat(16_384)}"}`, '{"min":-999999999999999,"max":999999999999999}', '{"\\u00e9":"\u{1f600}"}',
  ]) assert.deepEqual(plain(value(decode(text, utf8(text).length))), JSON.parse(text));
  assert.deepEqual(plain(value(decode('{}' + ' '.repeat(1_048_574)))), {});
  assert.deepEqual(plain(value(decode('{}\t\r\n', 5))), {});
});

test('the options are exactly one required byte limit', () => {
  for (const options of [undefined, null, [], {}, {max_bytes: 0}, {max_bytes: 1_048_577}, {max_bytes: 1.5}, {max_bytes: '2'}, {max_bytes: 2n}, {max_bytes: null}, {max_bytes: 2, other: true}, {other: 2}])
    refused(decodeJoseObject(utf8('{}'), options), 'jose/input.invalid_options');
  refused(decode('{}', 1), 'jose/input.limit');
});

test('repeated members, malformed JSON and every exceeded bound refuse', () => {
  const bytes = (...codes: number[]) => new Uint8Array(codes);
  for (const [input, reason] of [
    ['{"a":1,"a":2}', 'duplicate_member'], ['{"a":{"x":1,"x":2}}', 'duplicate_member'], ['{"a":[{"x":1,"\\u0078":2}]}', 'duplicate_member'],
    ['{"__proto__":1,"__proto__":2}', 'duplicate_member'],
    ['{"a":1.0}', 'invalid_header'], ['{"a":1e1}', 'invalid_header'], ['{"a":1e9999}', 'invalid_header'], ['{"a":01}', 'invalid_header'],
    ['{"a":1000000000000000}', 'limit'], ['{"a":-1000000000000000}', 'limit'], ['{"a":[[[[]]]]}', 'limit'],
    [`{${repeated(65, i => `"k${i}":null`)}}`, 'limit'], [`{"a":[${repeated(65, () => 'null')}]}`, 'limit'],
    [`{"a":"${'x'.repeat(16_385)}"}`, 'limit'], [`{"${'k'.repeat(16_385)}":true}`, 'limit'], [' '.repeat(1_048_577), 'limit'],
    [bytes(123, 34, 255, 34, 58, 49, 125), 'invalid_header'], [bytes(123, 34, 97, 34, 58, 34, 255, 34, 125), 'invalid_header'], ['{"a":"\\uD800"}', 'invalid_header'],
    ...['[]', 'null', 'true', '1', '"text"', '', '{', '{}x', '{}\v', '{}{}'].map(input => [input, 'invalid_header'] as const),
  ] as const) refused(decodeJoseObject(typeof input === 'string' ? utf8(input) : input, {max_bytes: 1_048_576}), `jose/input.${reason}`, String(input).slice(0, 40));
  // Text is not bytes.
  for (const input of [null, undefined, '{}', {}, [123, 125], new ArrayBuffer(2), new DataView(new ArrayBuffer(2))]) refused(decodeJoseObject(input, {max_bytes: 10}), 'jose/input.invalid_header');
});

test('a decoded object is frozen data without a prototype', () => {
  const input = utf8('{"__proto__":{"polluted":true},"constructor":1,"zero":-0,"list":[{"a":1}]}'), object = value(decodeJoseObject(input, {max_bytes: 1000}));
  input.fill(0);
  assert.equal(Object.getPrototypeOf(object), null);
  assert.deepEqual(Object.keys(object), ['__proto__', 'constructor', 'zero', 'list']);
  assert.equal((object['__proto__'] as api.JoseObject).polluted, true);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.ok(Object.is(object.zero, 0));
  const list = object.list as readonly api.JoseObject[];
  for (const part of [object, object['__proto__'], list, list[0]]) assert.ok(Object.isFrozen(part));
  assert.equal(Object.getPrototypeOf(list[0]), null);
  assert.throws(() => {(object as Record<string, unknown>).added = 1;}, TypeError);
  assert.equal('toString' in object, false);
});
