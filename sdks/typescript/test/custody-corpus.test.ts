import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import * as api from '../src/index.ts';
import {baseOf, context, custodian, refused, text, value} from './support/custody.ts';

const source = (file: string) => readFileSync(new URL(file, new URL('../../../', import.meta.url)), 'utf8');
type Bytes = Readonly<{b64: string}>;
type Case<T> = Readonly<{inputs: T; expected: Readonly<{rule_id?: string; tag?: Bytes; commitment?: Bytes; signature?: Bytes}>}>;
const load = <T>(name: string): Case<T> => JSON.parse(source(`corpus/cases/custody/${name}.json`)) as Case<T>;
const bytes = ({b64}: Bytes) => value(api.decodeBase64Url(b64));

type Admission = Readonly<{approved: Bytes; identifiers: readonly string[]; method: string; url: string; now: {int: string}; not_after: {int: string}; signature_input: string; spent_key?: Bytes}>;
for (const name of ['admission-commitment', 'admission-commitment-mismatch', 'admission-commitment-zero-separator', 'admission-decision-spent'])
  test(`corpus case custody/${name}`, async () => {
    const {inputs, expected} = load<Admission>(name), now = Number(inputs.now.int), notAfter = Number(inputs.not_after.int), namespace = text('corpus');
    const request = value(await api.Message.request(inputs.method, inputs.url, [], '')), store = value(api.createMemoryStore({maxEntries: 2}));
    if (inputs.spent_key)
      assert.equal(value(await api.Replay.claim(store, value(api.createClaim({namespace, key: bytes(inputs.spent_key), retainUntil: notAfter + 1})), context())), 'claimed');
    const commitment = value(await api.Gate.commitment(request, `(${inputs.identifiers.join(' ')})`));
    if (expected.commitment) assert.deepEqual(commitment, bytes(expected.commitment));
    const result = await api.Gate.check(baseOf(request, inputs.signature_input), {
      algorithm: 'ed25519', port: () => ({ok: true, value: {decision: 'corpus', commitment: bytes(inputs.approved), notAfter}}), once: {store, namespace},
      requiredComponents: inputs.identifiers, maxLifetime: 30, clock: () => now, skew: 0, tag: 'corpus',
    }, context());
    if (expected.rule_id) refused(result, expected.rule_id);
    else value(result);
  });

type Mac = Readonly<{key: Bytes; label: string; fields: readonly Bytes[]}>;
for (const name of ['framed-mac-sha256', 'framed-mac-label', 'framed-mac-fields']) test(`corpus case custody/${name}`, async t => {
  const {inputs, expected} = load<Mac>(name), handle = value(await api.Custody.local('hmac-sha256', {hmac: bytes(inputs.key)}, {capabilities: ['mac']}));
  t.after(() => handle.release());
  const result = await handle.mac(inputs.label, inputs.fields.map(bytes), context());
  if (expected.rule_id) refused(result, expected.rule_id);
  else assert.deepEqual(value(result), bytes(expected.tag!));
});

type Purpose = Readonly<{issued_for: unknown; handle_purpose: string | null; operation: string; operation_family: string; required?: string | null; key_file: string; message: {ref: {file: string; pointer: string}}}>;
const member = (input: unknown, pointer: string): unknown =>
  pointer.split('/').slice(1).reduce<unknown>((current, part) => (current as Record<string, unknown>)[part], input);
// `purpose-family-mismatch` has no counterpart: a handle's protocol always comes from its algorithm.
for (const name of ['match', 'mismatch', 'omitted', 'explicit-null', 'unassigned', 'cross-protocol', 'raw', 'invalid', 'forged-handle']) test(`corpus case custody/purpose-${name}`, async t => {
  const {inputs, expected} = load<Purpose>(`purpose-${name}`);
  const made = await api.Custody.local('ed25519', source(`corpus/${inputs.key_file}`), {issuedFor: inputs.issued_for});
  if (name === 'invalid') {refused(made, expected.rule_id!); return;}
  const inner = value(made);
  t.after(() => inner.release());
  const handle = value(api.createKeyHandle('ed25519', custodian(() => inner, 'binding'), undefined, {issuedFor: inputs.handle_purpose}));
  assert.equal(handle.operationFamily, inputs.operation_family);
  const base = member(JSON.parse(source(`corpus/${inputs.message.ref.file}`)), inputs.message.ref.pointer);
  assert.ok(typeof base === 'string');
  const options = {operation: inputs.operation, ...(inputs.required === undefined ? {} : {issuedFor: inputs.required})};
  for (const signer of inputs.handle_purpose === inputs.issued_for ? [handle, inner] : [handle]) {
    const result = await signer.sign('ed25519', text(base), context(), options);
    if (expected.rule_id) refused(result, expected.rule_id);
    else assert.deepEqual(value(result), bytes(expected.signature!));
  }
});
