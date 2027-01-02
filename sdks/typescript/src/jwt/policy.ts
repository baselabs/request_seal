import {snapshotData, snapshotList, snapshotMembers, viewed} from '../brand.ts';
import {resolveJoseAlgorithm} from '../crypto/algorithm.ts';
import {isDenySet, type DenySet} from '../deny_set.ts';
import {joseError, isRequestSealError} from '../errors/types.ts';
import {need} from '../jose/header.ts';
import {isTimeout, JWS_ALGORITHMS} from '../jose/support.ts';
import {isAnyKeyHandle, type AnyKeyHandle} from '../key_handle.ts';
import {bindPublicKey, isPublicKey, type PublicKey} from '../public_key.ts';
import {validPurpose} from '../replay/frame.ts';
import {err, ok, type Result} from '../result.ts';
import {decodeUtf8} from '../runtime.ts';
import {identifier} from './claims.ts';
import {ID_JAG_TYPE, idJagBindings, type IdJagBindings} from './id-jag.ts';
import {discoverySource, type DiscoveryKeys} from './key-source.ts';
import {assertionIssuance, httpsIdentifier} from './oauth-assertion.ts';
import {replayPolicy, type ReplayPolicy} from './replay.ts';
import {timePolicy, type JwtTimePolicy} from './time.ts';

type Selection<M extends string> = Readonly<{mode: M; value: string}>;
type Audience = 'absent' | Selection<'member' | 'sole'>;
type Typ = 'absent' | Selection<'exact'>;
type Subject = 'required' | 'not_required' | Selection<'exact'>;
type RequiredChoice = 'required' | 'not_required';
type Entry = Readonly<{algorithm: string; key: PublicKey | AnyKeyHandle; purpose: string | null}>;
type Single = Readonly<{mode: 'single'; kid: string | null; entry: Entry}>;
type Keys = Single | Readonly<{mode: 'pinned'; entries: ReadonlyMap<string, Entry>}> | DiscoveryKeys;
type Signer = Readonly<{algorithm: string; handle: AnyKeyHandle; kid: string | null; purpose: string | null}>;
type Common = Readonly<{
  profile: JwtPolicy['profile'];
  issuer: string;
  audience: Audience;
  typ: Typ;
  algorithms: readonly string[];
  time: JwtTimePolicy;
  subject: Subject;
  jti: RequiredChoice;
  timeout: number;
  deny: DenySet | null;
  bindings: IdJagBindings | null;
}>;
type Verification = Common & Readonly<{keySource: Keys; replay: ReplayPolicy | null}>;
type Signing = Common & Readonly<{signer: Signer}>;

declare const verificationBrand: unique symbol;
declare const signingBrand: unique symbol;
/** A closed JWT verification policy. Create it with `JWT.policy`. */
export type JwtPolicy = Readonly<{
  profile: 'jwt' | 'rfc7523_client_authentication' | 'rfc7523_authorization_grant' | 'oauth_id_jag_06';
  [verificationBrand]: true;
}>;
/** A closed JWT issuance policy. Create it with `JWT.signingPolicy`. */
export type JwtSigningPolicy = Readonly<{profile: JwtPolicy['profile']; [signingBrand]: true}>;

const verification = new WeakMap<object, Verification>(), signing = new WeakMap<object, Signing>();
const COMMON = ['profile', 'issuer', 'audience', 'typ', 'algorithms', 'time', 'subject', 'jti', 'timeout', 'deny'] as const;
const PROFILE_FIELDS = {
  jwt: [],
  rfc7523_client_authentication: ['issuance', 'clientId'],
  rfc7523_authorization_grant: ['issuance', 'audienceKind'],
  oauth_id_jag_06: ['clientId', 'issuerTenant', 'recipientTenant'],
} as const;
type ProfileField = typeof PROFILE_FIELDS[keyof typeof PROFILE_FIELDS][number];
type Inputs = Readonly<Record<typeof COMMON[number], unknown> & Partial<Record<ProfileField, unknown>> & {
  profile: JwtPolicy['profile'];
}>;

function data<K extends string>(input: unknown, fields: readonly K[]): Readonly<Record<K, unknown>> {
  const r = snapshotData(input, fields);
  need(r.ok && fields.every(k => Object.hasOwn(r.value, k)), 'invalid_policy');
  return r.value as Readonly<Record<K, unknown>>;
}

function policyData<K extends 'keySource' | 'signer'>(input: unknown, key: K): Inputs & Readonly<Record<K, unknown>> {
  const result = snapshotData(input, [...COMMON, key, ...Object.values(PROFILE_FIELDS).flat()]);
  need(result.ok, 'invalid_policy');
  const {profile} = result.value;
  need(typeof profile === 'string' && Object.hasOwn(PROFILE_FIELDS, profile), 'invalid_policy');
  const fields = [...COMMON, key, ...PROFILE_FIELDS[profile as JwtPolicy['profile']]];
  need(Object.keys(result.value).length === fields.length &&
    fields.every(field => Object.hasOwn(result.value, field)), 'invalid_policy');
  return result.value as Inputs & Readonly<Record<K, unknown>>;
}

function choice<M extends string, T extends string>(
  input: unknown,
  modes: readonly M[],
  literals: readonly T[],
  fits: (value: unknown) => value is string,
): T | Selection<M> {
  if (literals.includes(input as T)) return input as T;
  const {mode, value} = data(input, ['mode', 'value']);
  need(modes.includes(mode as M) && fits(value), 'invalid_policy');
  return Object.freeze({mode: mode as M, value});
}

/** Check the protected direct key identifier. */
export function kid(input: unknown): input is string {
  return typeof input === 'string' && input.length >= 1 && input.length <= 256 && !/[^\x20-\x7e]/.test(input);
}

function type(input: unknown, profile: JwtPolicy['profile']): input is string {
  if (typeof input !== 'string' || input.length < 1 || input.length > 127) return false;
  const media = input.toLowerCase().replace(/^application\//, '');
  return /^[a-z0-9!#$%&'*+.^_`|~-]+$(?![\s\S])/.test(media) &&
    /^[\x21-\x7e]+$(?![\s\S])/.test(input) &&
    (media !== ID_JAG_TYPE || profile === 'oauth_id_jag_06') &&
    (media !== 'client-authentication+jwt' || profile === 'rfc7523_client_authentication');
}

function common(input: Inputs, jti: unknown = input.jti): Common {
  const {profile, issuer, timeout, deny} = input;
  const algorithms = snapshotList(input.algorithms, 8);
  need(identifier(issuer) && (jti === 'required' || jti === 'not_required') &&
    isTimeout(timeout) && (deny === 'none' || isDenySet(deny)) && algorithms !== undefined &&
    algorithms.length > 0 && new Set(algorithms).size === algorithms.length &&
    algorithms.every(value => typeof value === 'string' && JWS_ALGORITHMS.includes(value)) &&
    (!algorithms.includes('HS256') || algorithms.length === 1), 'invalid_policy');
  const base = {
    profile,
    issuer,
    audience: choice(input.audience, ['member', 'sole'], ['absent'], identifier),
    typ: choice(input.typ, ['exact'], ['absent'], (value): value is string => type(value, profile)),
    subject: choice(input.subject, ['exact'], ['required', 'not_required'], identifier),
    jti,
    timeout,
    deny: deny === 'none' ? null : deny,
    time: timePolicy(input.time),
    algorithms: algorithms as readonly string[],
  } satisfies Omit<Common, 'bindings'>;
  return {...base, bindings: profileBindings(input, base)};
}

function profileBindings(input: Inputs, base: Omit<Common, 'bindings'>): IdJagBindings | null {
  const {profile, issuer, audience, typ, subject, time, jti, algorithms} = base;
  if (profile === 'jwt') return null;
  need(audience !== 'absent' && audience.mode === 'sole' && subject !== 'not_required' &&
    time.exp === 'required', 'invalid_policy');
  if (profile === 'oauth_id_jag_06') {
    need(typ !== 'absent' && typ.value === ID_JAG_TYPE && httpsIdentifier(issuer, 'as_issuer') &&
      httpsIdentifier(audience.value, 'as_issuer') && !algorithms.includes('HS256') &&
      time.iat === 'required' && time.maxAge !== 'not_required' && jti === 'required', 'invalid_policy');
    return idJagBindings(input.clientId, input.issuerTenant, input.recipientTenant);
  }
  const exactSubject = typeof subject === 'string' ? null : subject.value;
  if (profile === 'rfc7523_client_authentication') {
    need(identifier(input.clientId) && exactSubject === input.clientId &&
      httpsIdentifier(audience.value, 'as_issuer'), 'invalid_policy');
  } else {
    const {audienceKind} = input;
    need((audienceKind === 'as_issuer' || audienceKind === 'token_endpoint') &&
      httpsIdentifier(audience.value, audienceKind), 'invalid_policy');
  }
  assertionIssuance(input.issuance, issuer, exactSubject);
  return null;
}

function keyId(input: unknown): string | null {
  if (input === 'absent') return null;
  const {mode, value} = data(input, ['mode', 'value']);
  need(mode === 'exact' && kid(value), 'invalid_policy');
  return value;
}

function assigned(input: unknown): string | null {
  if (input === 'unassigned') return null;
  const {mode, value} = data(input, ['mode', 'value']);
  need(mode === 'exact' && typeof value === 'string' && validPurpose(value), 'invalid_policy');
  return value;
}

function custody(handle: unknown, algorithm: string, purpose: string | null, capability: 'sign' | 'verify'): handle is AnyKeyHandle {
  if (!isAnyKeyHandle(handle) || !handle.capabilities.includes(capability) || handle.issuedFor !== purpose) return false;
  const spec = resolveJoseAlgorithm(handle.algorithm);
  return spec.ok && spec.value.id === 'jws:' + algorithm;
}

function entry(input: Readonly<Record<'key' | 'algorithm' | 'purpose', unknown>>, algorithms: readonly string[]): Entry {
  const {key, algorithm} = input, purpose = assigned(input.purpose);
  need(typeof algorithm === 'string' && algorithms.includes(algorithm), 'invalid_policy');
  const admitted = isPublicKey(key)
    ? purpose === null && bindPublicKey(key, {jws: algorithm}).ok
    : algorithms.length === 1 && custody(key, algorithm, purpose, 'verify');
  need(admitted && (isPublicKey(key) || isAnyKeyHandle(key)), 'invalid_policy');
  return Object.freeze({algorithm, key, purpose});
}

function keySource(input: unknown, algorithms: readonly string[]): Keys {
  const shape = snapshotData(input, ['mode', 'kid', 'key', 'algorithm', 'purpose', 'entries', 'cache', 'source', 'fetch']);
  need(shape.ok, 'invalid_policy');
  const fields = shape.value;
  if (fields.mode === 'single') {
    need(Object.keys(fields).length === 5 && ['kid', 'key', 'algorithm', 'purpose'].every(key => Object.hasOwn(fields, key)), 'invalid_policy');
    return Object.freeze({mode: 'single', kid: keyId(fields.kid), entry: entry({key: fields.key, algorithm: fields.algorithm, purpose: fields.purpose}, algorithms)});
  }
  if (fields.mode === 'discovery') return discoverySource(fields, algorithms);
  need(fields.mode === 'pinned' && Object.keys(fields).length === 2, 'invalid_policy');
  const entries = snapshotMembers(fields.entries, 32);
  need(entries && entries.length > 0, 'invalid_policy');
  const pins = new Map<string, Entry>(), identity = new Map<string, string>();
  for (const [id, raw] of entries) {
    need(kid(id), 'invalid_policy');
    const pin = entry(data(raw, ['key', 'algorithm', 'purpose']), algorithms);
    if (isPublicKey(pin.key)) {
      const material = pin.key.identityBytes();
      need(material.ok, 'invalid_policy');
      const name = decodeUtf8(material.value);
      need(!identity.has(name) || identity.get(name) === pin.algorithm, 'invalid_policy');
      identity.set(name, pin.algorithm);
    }
    pins.set(id, pin);
  }
  return Object.freeze({mode: 'pinned', entries: pins});
}

function signer(input: unknown, algorithms: readonly string[]): Signer {
  const fields = data(input, ['handle', 'algorithm', 'kid', 'purpose']);
  const {handle, algorithm} = fields, purpose = assigned(fields.purpose), id = keyId(fields.kid);
  need(typeof algorithm === 'string' && algorithms.length === 1 && algorithm === algorithms[0] &&
    custody(handle, algorithm, purpose, 'sign'), 'invalid_policy');
  return Object.freeze({handle, algorithm, kid: id, purpose});
}

/** Create a branded verification policy. */
export function makePolicy(input: unknown): Result<JwtPolicy> {
  return construct(() => {
    const attrs = policyData(input, 'keySource');
    const replay = replayPolicy(attrs.jti);
    const base = common(attrs, replay === null ? attrs.jti : 'required');
    need(replay === null || base.time.exp === 'required', 'invalid_policy');
    const parsed = Object.freeze({...base, replay, keySource: keySource(attrs.keySource, base.algorithms)});
    const result = viewed({profile: base.profile}, () => ({profile: base.profile})) as JwtPolicy;
    verification.set(result, parsed);
    return result;
  });
}

/** Create a branded issuance policy. */
export function makeSigningPolicy(input: unknown): Result<JwtSigningPolicy> {
  return construct(() => {
    const attrs = policyData(input, 'signer');
    const base = common(attrs);
    const parsed = Object.freeze({...base, signer: signer(attrs.signer, base.algorithms)});
    const result = viewed({profile: base.profile}, () => ({profile: base.profile})) as JwtSigningPolicy;
    signing.set(result, parsed);
    return result;
  });
}

function construct<T>(fn: () => T): Result<T> {
  try {
    return ok(fn());
  } catch (e) {
    return err(isRequestSealError(e) && e.kind === 'jose' ? e : joseError('invalid_policy', 'input'));
  }
}

/** Read the verified policy brand's owned settings. */
export function verificationPolicy(input: unknown): Verification {
  const parsed = typeof input === 'object' && input !== null ? verification.get(input) : undefined;
  need(parsed, 'invalid_policy');
  return parsed;
}

/** Read the signing policy brand's owned settings. */
export function signingPolicy(input: unknown): Signing {
  const parsed = typeof input === 'object' && input !== null ? signing.get(input) : undefined;
  need(parsed, 'invalid_policy');
  return parsed;
}

/** Select one enrolled key by the exact protected identifier. */
export function selectedKey({keySource: source}: Verification, id: string | null): Entry | undefined {
  if (source.mode === 'single') return source.kid === id ? source.entry : undefined;
  return source.mode === 'pinned' && id !== null ? source.entries.get(id) : undefined;
}
