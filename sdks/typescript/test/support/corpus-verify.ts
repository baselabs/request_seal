import * as api from '../../src/index.ts';
import {value, type Cleanup} from './custody.ts';

/** Verification cases of the shared corpus, with the published RFC 9421 keys and messages. */
export type Bytes = Readonly<{b64: string}>;
type Wire = Readonly<{kind: string; method: string; raw_target: string; target_form: string; scheme: string; authority: string; fields: readonly (readonly [string, string])[]}>;
type VerifyCase = Readonly<{
  inputs: Readonly<{append_fields: readonly (readonly [string, Bytes])[]; label: string; message: Readonly<{ref: Readonly<{file: string; pointer: string}>}>}>;
  policy: Readonly<{key_resolver: Readonly<{key: string}>; deny?: readonly string[]}> & Readonly<Record<string, unknown>>;
  expected: Readonly<{rule_id?: string; bytes?: Bytes}>;
}>;
export const decoded = ({b64}: Bytes): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(b64, 'base64url'));

async function keyOf(t: Cleanup, source: (file: string) => string, name: string): Promise<api.PublicKey | api.KeyHandle> {
  if (name === 'hmac-sha256') {
    const handle = value(await api.Custody.local(name, {hmac: new Uint8Array(Buffer.from(source('corpus/sources/rfc9421/keys/hmac.txt').trim(), 'base64'))}));
    t.after(() => handle.release());
    return handle;
  }
  return value(await api.PublicKey.import(source(`corpus/sources/rfc9421/keys/${name === 'ed25519' ? 'ed25519' : 'rsa_pss'}_public.pem`), 'pem'));
}
/** Load one case. `source` reads a repository file, and `key` replaces the named key. */
export async function verifyCase(t: Cleanup, source: (file: string) => string, file: string, key?: api.PublicKey) {
  const {inputs, policy, expected} = JSON.parse(source(file)) as VerifyCase, {ref} = inputs.message;
  const wire = ref.pointer.split('/').slice(1).reduce<unknown>((current, part) => (current as Record<string, unknown>)[part], JSON.parse(source(`corpus/${ref.file}`))) as Wire;
  const fields = [...wire.fields, ...inputs.append_fields.map(([name, bytes]) => [name, decoded(bytes)] as const)];
  const message = value(api.Message.create({
    kind: wire.kind, method: wire.method, rawTarget: wire.raw_target, targetForm: wire.target_form, scheme: wire.scheme, authority: wire.authority, status: null,
    fields: fields.map(([name, content]) => value(api.FieldOccurrence.create({name, value: content, section: 'headers'}))), trailers: 'unavailable',
    body: value(api.Body.create({state: 'unavailable'})), relatedRequest: null, transport: value(api.TransportFacts.create({})),
  }));
  const {key_resolver: {key: name}, deny, ...rules} = policy, [algorithm] = rules.algorithms as readonly string[];
  const resolved = key ?? await keyOf(t, source, name);
  const configured = (changes: object = {}): api.Policy => value(api.Policy.create({
    ...rules, keyResolver: () => api.ok({algorithm, key: resolved}), ...(deny ? {deny: value(api.DenySet.create(deny))} : {}), ...changes,
  }));
  return {message, label: inputs.label, policy: configured, expected, key: resolved};
}
