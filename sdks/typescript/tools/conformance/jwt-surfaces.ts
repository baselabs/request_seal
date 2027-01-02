import {createHmac, createPublicKey, timingSafeEqual, verify as verifyBytes} from 'node:crypto';
import {
  Custody, DenySet, Discovery, DiscoverySource, JWT, PublicKey, createCache,
  createMemoryStore, createReplayStore, ok, type ReplayClaim,
} from '../../src/index.ts';
import type {AnyKeyHandle} from '../../src/key_handle.ts';
import {publicMetadata, type Jwk} from '../../src/custody/jwk.ts';
import type {JoseValue} from '../../src/jose/object.ts';
import {sourcePlain} from './wire.ts';
import type {CorpusCase, CorpusResources, SurfaceResult} from './loader.ts';

const invalid = {ok: false, loaderReason: 'invalid_manifest'} as const;

function bytes(input: unknown): Buffer {
  if (input && typeof input === 'object' && 'b64' in input && typeof input.b64 === 'string') {
    const decoded = Buffer.from(input.b64, 'base64url');
    if (decoded.toString('base64url') === input.b64) return decoded;
  }
  throw Error('Invalid byte tag');
}

function compact(input: unknown, resources: CorpusResources): string {
  if (!input || typeof input !== 'object') throw Error('Invalid compact fixture');
  if ('ref' in input) {
    const resolved = resources.reference(input);
    if (resolved.ok && typeof resolved.value === 'string') return resolved.value;
    throw Error('Invalid compact reference');
  }
  if ('protected' in input && 'payload' in input && 'signature' in input) {
    return [input.protected, input.payload, input.signature].map(part => bytes(part).toString('base64url')).join('.');
  }
  throw Error('Invalid compact fixture');
}

function integer(input: unknown): number {
  if (input && typeof input === 'object' && 'int' in input && typeof input.int === 'string' && /^\d+$/.test(input.int)) {
    const value = Number(input.int);
    if (Number.isSafeInteger(value)) return value;
  }
  throw Error('Invalid integer tag');
}

function exact(value: unknown): unknown {
  return value === 'absent' ? value : {mode: 'exact', value};
}

function tagged(value: JoseValue): unknown {
  if (typeof value === 'number') return {int: String(value)};
  if (Array.isArray(value)) return value.map(tagged);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([name, claim]) => [name, tagged(claim as JoseValue)]));
  }
  return value;
}

function policy(manifest: CorpusCase) {
  const attrs = manifest.policy;
  if (!attrs || !Array.isArray(attrs.algorithms) || attrs.algorithms.length !== 1) throw Error('Invalid JWT policy');
  const time = attrs.time as Record<string, unknown>;
  const clock = Array.isArray(time.clock) ? time.clock.map(integer) : integer(time.clock);
  const profile = attrs.profile;
  const extra = profile === 'rfc7523_client_authentication' ? {clientId: attrs.client_id, issuance: attrs.issuance}
    : profile === 'rfc7523_authorization_grant' ? {audienceKind: attrs.audience_kind, issuance: attrs.issuance}
    : profile === 'oauth_id_jag_06' ? {clientId: attrs.client_id, issuerTenant: attrs.issuer_tenant,
      recipientTenant: attrs.recipient_tenant} : {};
  const base = {
    ...extra, profile, issuer: attrs.issuer, audience: attrs.audience,
    typ: exact(attrs.typ), algorithms: attrs.algorithms,
    time: {
      clock: () => clock, maxClockWidth: integer(time.width), skew: integer(time.skew),
      exp: time.exp, nbf: time.nbf, iat: time.iat, maxFutureExp: integer(time.max_future_exp),
      maxAge: time.max_age === 'not_required' ? time.max_age : integer(time.max_age),
    },
    subject: attrs.subject, jti: attrs.jti, deny: attrs.deny, timeout: integer(attrs.timeout),
  };
  return {base, algorithm: attrs.algorithms[0] as string, kid: exact(attrs.kid)};
}

async function run(mode: 'sign' | 'verify' | 'replay', m: CorpusCase, resources: CorpusResources): Promise<SurfaceResult> {
  let handle: AnyKeyHandle | undefined;
  try {
    const {base, algorithm, kid} = policy(m);
    const material = resources.reference(m.inputs.key);
    if (!material.ok) return invalid;
    const jwk = sourcePlain(material.value) as Jwk;
    if (mode === 'verify' && m.policy?.discovery) {
      const key = await PublicKey.import(publicMetadata(jwk));
      return key.ok ? await discover(m, compact(m.inputs.compact, resources), base, key.value) : key;
    }
    if (algorithm === 'HS256' || (mode === 'sign' && ['RS256', 'Ed25519'].includes(algorithm))) {
      const local = algorithm === 'Ed25519' ? await Custody.ed25519.local(jwk) : await Custody.local({jws: algorithm}, jwk);
      if (!local.ok) return local;
      handle = local.value;
    }
    const fields = {algorithm, kid, purpose: 'unassigned'};
    if (mode === 'sign') {
      if (!handle) return invalid;
      const enrolled = JWT.signingPolicy({...base, signer: {...fields, handle}});
      if (!enrolled.ok) return enrolled;
      const issued = await JWT.sign(JSON.parse(bytes(m.inputs.claims).toString('utf8')), enrolled.value);
      if (!issued.ok) return issued;
      const [header, payload, signature] = issued.value.split('.');
      if (header === undefined || payload === undefined || signature === undefined) return invalid;
      const observed = Buffer.from(signature, 'base64url');
      return ok({facts: {
        header: JSON.parse(Buffer.from(header, 'base64url').toString('utf8')),
        claims: tagged(JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as JoseValue),
        valid_signature: signatureValid(algorithm, jwk, header + '.' + payload, observed),
      }});
    }
    const key = handle ? ok(handle) : await PublicKey.import(publicMetadata(jwk));
    if (!key.ok) return key;
    const token = compact(m.inputs.compact, resources);
    const direct = {...base, keySource: {mode: 'single', ...fields, key: key.value}};
    if (mode === 'replay') return await replay(m, token, direct);
    const enrolled = JWT.policy(direct);
    if (!enrolled.ok) return enrolled;
    return await verify(token, enrolled.value);
  } catch {
    return invalid;
  } finally {
    if (handle) await handle.release();
  }
}

function signatureValid(algorithm: string, jwk: Jwk, input: string, signature: Buffer): boolean {
  if (algorithm === 'HS256' && typeof jwk.k === 'string') {
    const expected = createHmac('sha256', Buffer.from(jwk.k, 'base64url')).update(input).digest();
    return signature.length === expected.length && timingSafeEqual(signature, expected);
  }
  if (algorithm === 'RS256' && typeof jwk.n === 'string' && typeof jwk.e === 'string') {
    const key = createPublicKey({key: {kty: 'RSA', n: jwk.n, e: jwk.e}, format: 'jwk'});
    return verifyBytes('sha256', Buffer.from(input), key, signature);
  }
  if (algorithm === 'Ed25519' && typeof jwk.x === 'string') {
    const key = createPublicKey({key: {kty: 'OKP', crv: 'Ed25519', x: jwk.x}, format: 'jwk'});
    return verifyBytes(null, Buffer.from(input), key, signature);
  }
  return false;
}

async function verify(token: string, enrolled: import('../../src/index.ts').JwtPolicy): Promise<SurfaceResult> {
  const verified = await JWT.verify(token, enrolled);
  if (!verified.ok) return verified;
  const result = verified.value;
  return ok({facts: {algorithm: result.algorithm, checked_at: {int: String(result.checkedAt)}, claims: tagged(result.claims),
    ...(result.profile === 'jwt' ? {} : {profile: result.profile})}});
}

async function replay(m: CorpusCase, token: string, base: ReturnType<typeof policy>['base']): Promise<SurfaceResult> {
  const inner = createMemoryStore({maxEntries: 1});
  if (!inner.ok) return inner;
  const committed: ReplayClaim[] = [];
  const store = createReplayStore({
    sweep: inner.value.sweep,
    async claim(claim: ReplayClaim, context: import('../../src/index.ts').Context) {
      const result = await inner.value.claim(claim, context);
      if (result.ok && result.value === 'claimed') committed.push(claim);
      return result;
    },
  });
  if (!store.ok) return store;
  const jti = {mode: 'claim', namespace: bytes(m.inputs.namespace), store: store.value};
  const enrolled = JWT.policy({...base, jti});
  if (!enrolled.ok) return enrolled;
  const first = await JWT.verify(token, enrolled.value);
  if (!first.ok) return first;
  const second = await JWT.verify(token, enrolled.value);
  if (second.ok || second.error.reason !== 'replayed' || committed.length !== 1) return invalid;
  const claim = committed[0]!;
  return ok({facts: {
    first: first.value.replay, second: second.error.reason,
    key: {b64: Buffer.from(claim.key).toString('base64url')}, retain_until: {int: String(claim.retainUntil)},
    ...(first.value.profile === 'jwt' ? {} : {profile: first.value.profile}),
  }});
}

async function discover(m: CorpusCase, token: string, base: ReturnType<typeof policy>['base'], key: PublicKey): Promise<SurfaceResult> {
  const opts = m.policy!.discovery as Record<string, unknown>;
  const at = integer(opts.snapshot_at), alias = opts.mode === 'alias' || opts.mode === 'alias-removed';
  const id = await key.thumbprint(), jwk = key.jwk();
  if (!id.ok) return id;
  if (!jwk.ok) return jwk;
  const source = DiscoverySource.create({
    type: 'jwks_uri', location: 'https://publisher.example/keys', keyId: alias ? 'directory' : 'thumbprint',
    revoked: opts.mode === 'revoked' ? [id.value] : [],
  });
  if (!source.ok) return source;
  const cache = createCache({clock: () => at});
  if (!cache.ok) return cache;
  try {
    if (opts.mode !== 'missing' && opts.mode !== 'revoked') {
      const key = {...jwk.value, kid: alias ? 'published' : id.value,
        ...(opts.mode === 'issuer-restricted' ? {issuer: 'other.example'} : {})};
      const body = new TextEncoder().encode(JSON.stringify({keys: [key]}));
      const snapshot = await Discovery.resolver.fromSnapshot(source.value, body, at, [
        ['content-type', 'application/jwk-set+json'], ['cache-control', 'max-age=30'],
      ]);
      if (!snapshot.ok) return snapshot;
      const warmed = await cache.value.refresh(source.value, snapshot.value);
      if (!warmed.ok) return warmed;
    }
    if (opts.mode === 'alias-removed') {
      const removed = cache.value.remove(source.value, id.value);
      if (!removed.ok) return removed;
    }
    const deny = DenySet.create([id.value]);
    if (!deny.ok) return deny;
    const enrolled = JWT.policy({
      ...base, deny: opts.mode === 'denied' ? deny.value : 'none',
      keySource: {mode: 'discovery', cache: cache.value, source: source.value, fetch: false},
    });
    return enrolled.ok ? await verify(token, enrolled.value) : enrolled;
  } finally {
    cache.value.close();
  }
}

export const jwtVerify = (m: CorpusCase, resources: CorpusResources): Promise<SurfaceResult> => run('verify', m, resources);
export const jwtSign = (m: CorpusCase, resources: CorpusResources): Promise<SurfaceResult> => run('sign', m, resources);
export const jwtReplay = (m: CorpusCase, resources: CorpusResources): Promise<SurfaceResult> => run('replay', m, resources);
