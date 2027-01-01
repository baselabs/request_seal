import {snapshotData, snapshotList, snapshotOptions} from '../brand.ts';
import {SIGNATURE_MAX_BYTES} from '../constants.ts';
import {resolveAlgorithm, selection, type SigningAlgorithm} from '../crypto/algorithm.ts';
import {fieldName} from '../idempotency/response.ts';
import type {Message as HttpMessage} from '../message/index.ts';
import {fieldSchemas, Policy} from '../policy.ts';
import {isPublicKey, type PublicKey} from '../public_key.ts';
import {wireIdentifiers} from '../replay/frame.ts';
import {ok} from '../result.ts';
import {pairedDictionaries, parameters} from '../signature-fields.ts';
import {httpField, type TextField} from '../stored-state.ts';
import type {Bare, InnerList, Schema} from '../structured-fields/index.ts';
import {verify} from '../verify.ts';
import {signerPin, type JournalEntry, type JournalSigner} from './entry.ts';
import {credentialFields, digestMatches, keyMatches, lengthMatches, named, readRequest, sameRequest, signatureFields} from './request.ts';

const MAX_CREDENTIAL_NAMES = 64;
const MAX_ATTACHED_FIELDS = 64;
const required = ['"@method"', '"@target-uri"', '"content-digest"', '"idempotency-key"'];

/** The default credential names with the caller's additions, or undefined when a name is not allowed. */
export function credentialNames(input: unknown): readonly string[] | undefined {
  const names = snapshotList(input, MAX_CREDENTIAL_NAMES);
  return names?.every(fieldName) && !names.some(name => signatureFields.includes(name)) ? [...credentialFields, ...names] : undefined;
}

type SignerKey = Readonly<{algorithm: SigningAlgorithm; key: PublicKey}>;
export type Signing = Readonly<{
  sign: (request: HttpMessage) => unknown;
  attach: readonly TextField[];
  signerKey: SignerKey | undefined;
  rotation: JournalSigner | undefined;
  schemas: Readonly<Record<string, Schema>>;
}>;
function signerKey(input: unknown): SignerKey | undefined {
  const r = snapshotData(input, ['algorithm', 'key']);
  const algorithm = r.ok ? resolveAlgorithm(r.value.algorithm) : undefined;
  return r.ok && algorithm?.ok && isPublicKey(r.value.key) ? {algorithm: selection(algorithm.value) as SigningAlgorithm, key: r.value.key} : undefined;
}
/** Validate the choices of one reissue before anything is loaded. */
export function signingOptions(input: unknown): Signing | undefined {
  const r = snapshotData(input, ['sign', 'attach', 'credentialFields', 'signerKey', 'rotation', 'fieldSchemas']);
  if (!r.ok || typeof r.value.sign !== 'function') return undefined;
  const a = r.value, sign = r.value.sign as Signing['sign'];
  const credentials = credentialNames(Object.hasOwn(a, 'credentialFields') ? a.credentialFields : []);
  const pairs = snapshotList(Object.hasOwn(a, 'attach') ? a.attach : [], MAX_ATTACHED_FIELDS);
  const schemas = fieldSchemas(Object.hasOwn(a, 'fieldSchemas') ? a.fieldSchemas : {});
  const key = Object.hasOwn(a, 'signerKey') ? signerKey(a.signerKey) : undefined;
  const rotation = Object.hasOwn(a, 'rotation') ? signerPin(a.rotation) : undefined;
  if (!credentials || !pairs || !schemas.ok || Object.hasOwn(a, 'signerKey') && !key || Object.hasOwn(a, 'rotation') && !rotation) return undefined;
  const attach: TextField[] = [];
  for (const item of pairs) {
    const pair = snapshotList(item, 2), field = pair?.length === 2 ? httpField(pair[0], pair[1]) : undefined;
    if (!field || !named(field, credentials)) return undefined;
    attach.push(field);
  }
  return {sign, attach, signerKey: key, rotation, schemas: schemas.value};
}
/** The pin for this attempt. Undefined means the choices contradict the entry's pin. */
export function selectPin(pin: JournalSigner | null, {rotation, signerKey}: Signing): JournalSigner | null | undefined {
  if (!pin) return rotation ? undefined : null;
  if (rotation) {
    const members = (value: JournalSigner) => Object.keys(value).sort().join();
    if (members(rotation) !== members(pin) || rotation.keyid === pin.keyid && rotation.thumbprint === pin.thumbprint) return undefined;
  }
  const selected = rotation ?? pin;
  return selected.thumbprint !== undefined && !signerKey ? undefined : selected;
}

/** Call the signer once. A refusal, a throw or a foreign value is no signature. */
export async function callSigner(sign: Signing['sign'], request: HttpMessage): Promise<unknown> {
  try {
    const r = snapshotOptions(await sign(request), ['ok', 'value', 'error']);
    return r.ok && r.value.ok === true ? r.value.value : undefined;
  } catch {return undefined;}
}
type SignatureFacts = Readonly<{message: HttpMessage; label: string; params: Readonly<Record<string, Bare['value']>>}>;
function fresh({created, expires, nonce}: SignatureFacts['params']): boolean {
  return typeof created === 'number' && typeof expires === 'number' && created < expires &&
    typeof nonce === 'string' && nonce.length > 0 && nonce.length <= SIGNATURE_MAX_BYTES;
}
/**
 * Accept a signed request that keeps the entry's intent: the intended fields first and unchanged,
 * one fresh signature, and coverage of the required components and of every field the signer added.
 */
export async function acceptSigned(signed: unknown, entry: JournalEntry, intended: readonly TextField[]): Promise<SignatureFacts | undefined> {
  const request = readRequest(signed);
  if (!request || !sameRequest(request, entry)) return undefined;
  const {message, fields} = request;
  if (!intended.every(([name, value], i) => fields[i]?.[0] === name && fields[i]?.[1] === value)) return undefined;
  const added = fields.slice(intended.length).filter(field => !named(field, signatureFields));
  let selected: readonly [label: string, input: InnerList] | undefined;
  try {
    const [inputs] = pairedDictionaries(message, 16);
    selected = inputs.size === 1 ? [...inputs][0] : undefined;
  } catch {return undefined;}
  if (!selected) return undefined;
  const [label, input] = selected, covered = wireIdentifiers(input), params = parameters(input);
  if (!covered || !fresh(params) || !required.every(id => covered.includes(id)) ||
    !added.every(([name]) => covered.includes(`"${name.toLowerCase()}"`)) ||
    !keyMatches(fields, entry.operationKey, false) || !lengthMatches(fields, entry.body) ||
    !await digestMatches(message, fields, false)) return undefined;
  return {message, label, params};
}
/** Check the key ID, and check the public key by its thumbprint and a real verification. */
export async function pinMatches(pin: JournalSigner | null, {signerKey, schemas}: Signing, {message, label, params}: SignatureFacts): Promise<boolean> {
  if (pin?.keyid !== undefined && params.keyid !== pin.keyid) return false;
  if (pin?.thumbprint === undefined) return true;
  const print = await signerKey?.key.thumbprint();
  if (!signerKey || !print?.ok || print.value !== pin.thumbprint) return false;
  const policy = Policy.create({
    algorithms: [signerKey.algorithm], components: '()', keyResolver: () => ok(signerKey), freshness: 'not_evaluated',
    content: 'not_required', replay: 'not_required', fieldSchemas: schemas,
  });
  return policy.ok && (await verify(message, policy.value, {label})).ok;
}
