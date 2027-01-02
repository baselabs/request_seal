import {createHmac, timingSafeEqual} from 'node:crypto';
import {Custody, JWT, PublicKey, ok, type KeyHandle} from '../../src/index.ts';
import {publicMembers, type Jwk} from '../../src/custody/jwk.ts';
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
  const base = {
    profile: attrs.profile, issuer: attrs.issuer, audience: attrs.audience,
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

async function run(mode: 'sign' | 'verify', m: CorpusCase, resources: CorpusResources): Promise<SurfaceResult> {
  let handle: KeyHandle | undefined;
  try {
    const {base, algorithm, kid} = policy(m);
    const material = resources.reference(m.inputs.key);
    if (!material.ok) return invalid;
    const jwk = sourcePlain(material.value) as Jwk;
    if (algorithm === 'HS256') {
      const local = await Custody.local({jws: algorithm}, jwk);
      if (!local.ok) return local;
      handle = local.value;
    }
    const fields = {algorithm, kid, purpose: 'unassigned'};
    if (mode === 'sign') {
      if (!handle || typeof jwk.k !== 'string') return invalid;
      const enrolled = JWT.signingPolicy({...base, signer: {...fields, handle}});
      if (!enrolled.ok) return enrolled;
      const issued = await JWT.sign(JSON.parse(bytes(m.inputs.claims).toString('utf8')), enrolled.value);
      if (!issued.ok) return issued;
      const [header, payload, signature] = issued.value.split('.');
      if (header === undefined || payload === undefined || signature === undefined) return invalid;
      const observed = Buffer.from(signature, 'base64url');
      const expected = createHmac('sha256', Buffer.from(jwk.k, 'base64url')).update(header + '.' + payload).digest();
      return ok({facts: {
        header: JSON.parse(Buffer.from(header, 'base64url').toString('utf8')),
        claims: tagged(JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as JoseValue),
        valid_signature: observed.length === expected.length && timingSafeEqual(observed, expected),
      }});
    }
    const key = handle ? ok(handle) : await PublicKey.import(publicMembers(jwk));
    if (!key.ok) return key;
    const enrolled = JWT.policy({...base, keySource: {mode: 'single', ...fields, key: key.value}});
    if (!enrolled.ok) return enrolled;
    const verified = await JWT.verify(compact(m.inputs.compact, resources), enrolled.value);
    if (!verified.ok) return verified;
    const result = verified.value;
    return ok({facts: {algorithm: result.algorithm, checked_at: {int: String(result.checkedAt)}, claims: tagged(result.claims)}});
  } catch {
    return invalid;
  } finally {
    if (handle) await handle.release();
  }
}

export const jwtVerify = (m: CorpusCase, resources: CorpusResources): Promise<SurfaceResult> => run('verify', m, resources);
export const jwtSign = (m: CorpusCase, resources: CorpusResources): Promise<SurfaceResult> => run('sign', m, resources);
