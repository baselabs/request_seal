import {hasAtomKind} from '../bounded-authority/verification.ts';
import {snapshotData} from '../brand.ts';
import {encodeBase64Url} from '../bytes.ts';
import {KEY_IDENTITY_MAX_BYTES, PROFILE_MAX_VALUE_BYTES, SIGNATURE_MAX_BYTES} from '../constants.ts';
import * as subtle from '../crypto/subtle.ts';
import {concat, publicSpki} from '../custody/der.ts';
import type {Jwk} from '../custody/jwk.ts';
import {coreError} from '../errors/types.ts';
import {Fingerprint} from '../fingerprint.ts';
import {identitySalt, identityValue, KeyIdentity} from '../key_identity.ts';
import {ok, err, type Result} from '../result.ts';
import {decodeUtf8, encodeUtf8} from '../runtime.ts';
import {boundedText} from '../signature-fields.ts';
import type {Verification} from '../verification.ts';
import {compareBytes, FRAMED_DOMAIN, FRAMED_MAX_BYTES, operationComponents, prefixed, sameBytes, validPurpose} from './frame.ts';

const DIGEST_DOMAIN = 'request-seal replay v1';
const MAX_IDENTITY_BYTES = 1_048_576;
const MAX_OPERATION_COMPONENTS = 64;
const arrayLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint16Array.prototype), 'length')!.get!;

/** Trusted scope of one claim. Undefined values and identities cannot form a key. */
export type KeyScope =
  | Readonly<{kind: 'key'; identity: KeyIdentity | undefined}>
  | Readonly<{kind: 'principal'; value: Uint8Array | undefined}>
  | Readonly<{kind: 'principals'; values: readonly Uint8Array[]}>
  | Readonly<{kind: 'credential'; purpose: string | null | undefined; value: Uint8Array | undefined}>
  | Readonly<{kind: 'namespace'}>;
export type OperationLines = readonly (readonly [string, string])[];
/** Authenticated identity of one use. Null operation lines could not be derived. */
export type UseIdentity = Readonly<{nonce: unknown}> | Readonly<{operation: OperationLines | null}>;

const refused = (reason: 'ambiguous_replay_scope' | 'missing_replay_identifier' | 'limit') => err(coreError(reason, 'replay'));

/** Copy an identifier of 1 to 256 bytes. Strings are UTF-8, as Elixir string literals are. */
export function identifierBytes(value: unknown): Uint8Array | undefined {
  if (typeof value === 'string') {
    if (!boundedText(value, KEY_IDENTITY_MAX_BYTES)) return undefined;
    const bytes = encodeUtf8(value);
    return bytes.length >= 1 && bytes.length <= KEY_IDENTITY_MAX_BYTES ? bytes : undefined;
  }
  if (!(value instanceof Uint8Array)) return undefined;
  const length: number = Reflect.apply(arrayLength, value, []);
  return length >= 1 && length <= KEY_IDENTITY_MAX_BYTES ? new Uint8Array(value) : undefined;
}
/** Read `{principal}` or `{credential, purpose?}`. Null means the value has neither shape. */
export function parseScope(input: unknown): KeyScope | null {
  const r = snapshotData(input, ['principal', 'credential', 'purpose']);
  if (!r.ok) return null;
  const a = r.value, purpose: unknown = Object.hasOwn(a, 'purpose') ? a.purpose : null;
  if (Object.hasOwn(a, 'principal'))
    return Object.keys(a).length === 1 ? Object.freeze({kind: 'principal', value: identifierBytes(a.principal)}) : null;
  if (!Object.hasOwn(a, 'credential')) return null;
  return Object.freeze({kind: 'credential', purpose: validPurpose(purpose) ? purpose : undefined, value: identifierBytes(a.credential)});
}
/** Copy the identifiers of `{operation: [...]}` after the canonical checks. */
export function parseOperation(input: unknown): readonly string[] | null {
  const r = snapshotData(input, ['operation']);
  if (!r.ok || !Array.isArray(r.value.operation)) return null;
  const source: readonly unknown[] = r.value.operation;
  const count = source.length;
  if (count < 1 || count > MAX_OPERATION_COMPONENTS) return null;
  const ids: unknown[] = [];
  try {
    for (let i = 0; i < count; i++) ids.push(Object.getOwnPropertyDescriptor(source, i)?.value);
  } catch {return null;}
  if (!operationComponents(ids)) return null;
  const owned: readonly string[] = ids;
  return Object.freeze([...owned]);
}
/** Select each identifier's derived line in the declared order. */
export function operationLines(ids: readonly string[], components: OperationLines): OperationLines | null {
  const values = new Map(components);
  const lines: (readonly [string, string])[] = [];
  for (const id of ids) {
    const value = values.get(id);
    if (value === undefined) return null;
    lines.push([id, value]);
  }
  return lines;
}

function keyScope(kind: 'public' | 'symmetric', ...members: readonly Uint8Array[]): Uint8Array {
  return concat(encodeUtf8('key'), prefixed(encodeUtf8(kind)), ...members.map(prefixed));
}
/** Undefined marks a scope that cannot separate one signer from another. */
async function scopeBytes(scope: KeyScope | null, framed: boolean): Promise<Uint8Array | undefined> {
  switch (scope?.kind) {
    case 'key': {
      const {identity} = scope;
      const value = identity ? identityValue(identity) : undefined;
      if (!identity || !value) return undefined;
      if (identity.kind === 'symmetric') {
        const salt = identitySalt(identity);
        return salt ? keyScope('symmetric', salt, value) : keyScope('symmetric', value);
      }
      // A public identity holds the RFC 7638 members, so its digest is the thumbprint.
      if (!framed) return keyScope('public', encodeUtf8(encodeBase64Url(new Uint8Array(await subtle.digest('SHA-256', value)))));
      const der = publicSpki(JSON.parse(decodeUtf8(value)) as Jwk);
      return der.ok ? keyScope('public', der.value) : undefined;
    }
    case 'principal': return scope.value && concat(encodeUtf8('principal'), prefixed(scope.value));
    // A quorum's principals keep their repeats and are written in byte order.
    case 'principals': return concat(encodeUtf8('principals'), ...[...scope.values].sort(compareBytes).map(prefixed));
    case 'credential': {
      if (!scope.value || scope.purpose === undefined) return undefined;
      const purpose = scope.purpose === null ? Uint8Array.of(0) : concat(Uint8Array.of(1), encodeUtf8(scope.purpose));
      return concat(encodeUtf8('credential'), prefixed(purpose), prefixed(scope.value));
    }
    case 'namespace': return encodeUtf8('namespace');
    default: return undefined;
  }
}
function identityBytes(identity: UseIdentity, framed: boolean): Result<Uint8Array> {
  if ('nonce' in identity) {
    const nonce = typeof identity.nonce === 'string' ? encodeUtf8(identity.nonce) : new Uint8Array();
    return nonce.length >= 1 && nonce.length <= SIGNATURE_MAX_BYTES
      ? ok(concat(encodeUtf8('nonce'), prefixed(nonce)))
      : refused('missing_replay_identifier');
  }
  const lines = identity.operation, name = encodeUtf8('operation');
  if (!lines || lines.length < 1 || lines.length > MAX_OPERATION_COMPONENTS || !operationComponents(lines.map(([id]) => id)))
    return refused('missing_replay_identifier');
  const encoded = lines.map(([id, value]) => [encodeUtf8(id), encodeUtf8(value)] as const);
  const size = encoded.reduce((total, [id, value]) => total + id.length + value.length, name.length);
  if (size + 6 * lines.length > MAX_IDENTITY_BYTES) return refused('missing_replay_identifier');
  if (!framed) return ok(concat(name, ...encoded.map(([id, value]) => prefixed(concat(id, encodeUtf8(': '), value)))));
  if (size + 8 * lines.length > FRAMED_MAX_BYTES) return refused('limit');
  return ok(concat(name, ...encoded.flatMap(([id, value]) => [prefixed(id), prefixed(value)])));
}
type ProfileFacts = Verification['profile'];
function digestProfile(profile: ProfileFacts): Uint8Array {
  if (profile.name === 'rfc9421') return encodeUtf8('rfc9421');
  if (profile.name === 'web_bot_auth') return encodeUtf8('web_bot_auth/' + profile.revision);
  const base = profile.name.join('/'), revision: unknown = Reflect.get(profile, 'revision');
  return encodeUtf8(typeof revision === 'string' && encodeUtf8(revision).length <= PROFILE_MAX_VALUE_BYTES ? base + '/' + revision : base);
}
/** Elixir frames nil, atoms, binaries and integers apart; booleans are atoms there. */
function profileMember(value: unknown, atom = false): Uint8Array {
  if (value === null || value === undefined) return Uint8Array.of(0);
  const tag = atom || typeof value === 'boolean' ? 1 : typeof value === 'string' ? 2 : 3;
  return concat(Uint8Array.of(tag), encodeUtf8(String(value)));
}
function framedProfile(profile: ProfileFacts): Uint8Array {
  if (profile.name === 'rfc9421') return encodeUtf8('rfc9421');
  if (profile.name === 'web_bot_auth') return concat(encodeUtf8('web_bot_auth'), prefixed(encodeUtf8(profile.revision)));
  return concat(encodeUtf8('extension'), ...[
    encodeUtf8(profile.name[0]), encodeUtf8(profile.name[1]),
    profileMember(Reflect.get(profile, 'kind'), hasAtomKind(profile)), profileMember(Reflect.get(profile, 'revision')),
  ].map(prefixed));
}
/** Build the library replay key for authenticated facts. It verifies and claims nothing. */
export async function replayKey(
  profile: ProfileFacts,
  scope: KeyScope | null,
  identity: UseIdentity,
  encoding: 'digest' | 'framed',
  namespace: Uint8Array,
): Promise<Result<Uint8Array>> {
  const framed = encoding === 'framed';
  const selected = await scopeBytes(scope, framed);
  if (!selected) return refused('ambiguous_replay_scope');
  const use = identityBytes(identity, framed);
  if (!use.ok) return use;
  if (!framed) {
    const digest = await Fingerprint.digest(DIGEST_DOMAIN, [digestProfile(profile), selected, use.value]);
    return digest.ok ? digest : refused('ambiguous_replay_scope');
  }
  const key = concat(encodeUtf8(FRAMED_DOMAIN), ...[namespace, framedProfile(profile), selected, use.value].map(prefixed));
  return key.length <= FRAMED_MAX_BYTES ? ok(key) : refused('limit');
}
type KeySettings = Readonly<{encoding?: 'digest' | 'framed'; namespace: Uint8Array}>;
/** Defer the library key until the replay deadline runs. */
export function libraryKey(policy: KeySettings, profile: ProfileFacts, scope: KeyScope | null, identity: UseIdentity): () => Promise<Result<Uint8Array>> {
  return async () => {
    try {return await replayKey(profile, scope, identity, policy.encoding ?? 'digest', policy.namespace);}
    catch {return err(coreError('store_failed', 'replay'));}
  };
}
/** Whether two scopes name the same signer. Scopes without usable values never match, and neither do plural ones. */
export function sameScope(a: KeyScope | null, b: KeyScope | null): boolean {
  if (!a || !b || a.kind !== b.kind) return false;
  if (a.kind === 'namespace') return true;
  if (a.kind === 'key') {
    const same = b.kind === 'key' ? KeyIdentity.same(a.identity, b.identity) : undefined;
    return same !== undefined && same.ok && same.value;
  }
  if (a.kind === 'principals' || b.kind === 'key' || b.kind === 'namespace' || b.kind === 'principals') return false;
  if (!a.value || !b.value || !sameBytes(a.value, b.value)) return false;
  return a.kind !== 'credential' || b.kind === 'credential' && a.purpose !== undefined && a.purpose === b.purpose;
}
