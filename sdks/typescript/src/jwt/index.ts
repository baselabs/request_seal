import {denoInspection, snapshotData} from '../brand.ts';
import {releaseContext, type Context} from '../context.ts';
import {isRequestSealError, joseError} from '../errors/types.ts';
import type {JsonNode} from '../json.ts';
import {headerValue, need, type Header} from '../jose/header.ts';
import {signCompact, verifyCompact} from '../jose/jws.ts';
import type {JoseObject} from '../jose/object.ts';
import {alive, bounded, context, publicSafe} from '../jose/support.ts';
import {err, ok, type Result} from '../result.ts';
import {encodeUtf8} from '../runtime.ts';
import {decodeClaims, encodeClaims, validate} from './claims.ts';
import {
  kid,
  makePolicy,
  makeSigningPolicy,
  selectedKey,
  signingPolicy,
  verificationPolicy,
} from './policy.ts';
import {check} from './time.ts';

const bounds = [65_536, 2731, 43_691, 1366] as const;
const protectedMembers = Object.freeze({
  embedded: 'refuse' as const,
  expected: new Map<string, JsonNode>(),
  permitted: new Set(['typ', 'kid', 'x5t', 'x5t#S256']),
});

const token = Object.freeze({}), verified = new WeakSet<object>();

/** The facts and authenticated claims of a JWT accepted under an issuer policy. */
export class JwtVerification {
  /** The admitted claim profile. */
  readonly profile = 'jwt';
  /** The signature was verified with the enrolled key. */
  readonly crypto = 'valid';
  /** The policy did not request replay protection. */
  readonly replay = 'not_required';
  /** The calling application decides access. */
  readonly authorization = 'not_evaluated';
  /** The exact JWS algorithm of the verified signature. */
  readonly algorithm: string;
  /** The upper endpoint of the trusted clock sample in Unix seconds. */
  readonly checkedAt: number;
  #claims: JoseObject;

  constructor(t: object, algorithm: string, checkedAt: number, claims: JoseObject) {
    if (t !== token) throw new TypeError('Invalid JWT verification construction');
    this.algorithm = algorithm;
    this.checkedAt = checkedAt;
    this.#claims = claims;
    verified.add(this);
    Object.freeze(this);
  }

  /** Explicitly read the deeply frozen claims in their received JSON shape. */
  get claims(): JoseObject {
    return this.#claims;
  }

  /** Return the verification facts that are safe to serialize. */
  toJSON(): unknown {
    const {profile, crypto, replay, authorization, algorithm, checkedAt} = this;
    return Object.freeze({profile, crypto, replay, authorization, algorithm, checkedAt});
  }

  [Symbol.for('nodejs.util.inspect.custom')](): unknown {
    return this.toJSON();
  }

  [Symbol.for('Deno.customInspect')](render?: unknown): unknown {
    return denoInspection(render, this.toJSON());
  }
}

Object.freeze(JwtVerification.prototype);
Object.freeze(JwtVerification);

/** Check the private brand of a successful JWT verification. */
export function isJwtVerification(value: unknown): value is JwtVerification {
  return typeof value === 'object' && value !== null && verified.has(value);
}

function jwtContext(options: unknown, timeout: number) {
  const owned = snapshotData(options, ['context']);
  need(owned.ok, 'invalid_options');
  return context(owned.value, timeout);
}

function admit(header: Header, type: ReturnType<typeof verificationPolicy>['typ']): void {
  const receivedType = headerValue(header, 'typ');
  need(type === 'absent' ? receivedType === undefined : receivedType === type.value, 'protected_mismatch');
  const id = headerValue(header, 'kid');
  need(id === undefined || kid(id), 'invalid_header');
  for (const name of ['x5t', 'x5t#S256']) {
    const value = headerValue(header, name);
    if (value !== undefined) {
      need(typeof value === 'string', 'invalid_header');
      need(value.length <= 128 && encodeUtf8(value).length <= 128, 'limit');
    }
  }
}

/**
 * Run work under the deadline and return its result unchanged. `bounded` replaces each error that is not a JOSE
 * error, so the work's own result travels as a value and a clock refusal keeps its `core` reason.
 */
async function decided<T>(
  c: Context,
  work: () => Promise<Result<T>>,
  fallback: 'signer_failed' | 'invalid_signature',
): Promise<Result<T>> {
  const outcome = await bounded<Result<T>>(c, async () => ok(await work()), fallback);
  return outcome.ok ? outcome.value : outcome;
}

/** Verify a signed compact JWT under a policy selected by trusted application context. */
async function verify(input: unknown, policy: unknown, options: unknown = {}): Promise<Result<JwtVerification>> {
  return publicSafe(async () => {
    const p = verificationPolicy(policy), c = jwtContext(options, p.timeout);
    try {
      const compact = verifyCompact(
        input,
        {algorithms: p.algorithms, deny: p.deny, protected: protectedMembers},
        c,
        bounds,
        header => admit(header, p.typ),
        ({algorithm, header}) => {
          const id = headerValue(header, 'kid');
          const entry = selectedKey(p, typeof id === 'string' ? id : null);
          if (!entry) return err(joseError('unknown_key', 'key'));
          if (entry.algorithm !== algorithm) return err(joseError('algorithm_mismatch', 'key'));
          return ok({key: entry.key, purpose: entry.purpose});
        },
      );
      return await decided(c, async () => {
        const received = await compact;
        if (!received.ok) return received;
        alive(c);
        const bytes = received.value.payload;
        try {
          const claims = decodeClaims(bytes);
          const checked = check(validate(claims, p), p.time);
          if (!checked.ok) return checked;
          return ok(new JwtVerification(token, received.value.algorithm, checked.value, claims));
        } finally {
          bytes.fill(0);
        }
      }, 'invalid_signature');
    } finally {
      releaseContext(c);
    }
  });
}

/** Check a claims snapshot and sign it with an enrolled caller-owned handle. */
async function sign(input: unknown, policy: unknown, options: unknown = {}): Promise<Result<string>> {
  return publicSafe(async () => {
    const p = signingPolicy(policy), c = jwtContext(options, p.timeout);
    let bytes: Uint8Array<ArrayBuffer> | undefined;
    try {
      alive(c);
      const snapshot = encodeClaims(input);
      bytes = snapshot.bytes;
      return await decided(c, async () => {
        alive(c);
        const window = validate(snapshot.claims, p), first = check(window, p.time);
        if (!first.ok) return first;
        alive(c);
        const {algorithm, handle, kid: id, purpose} = p.signer;
        const header = [['alg', algorithm]];
        if (p.typ !== 'absent') header.push(['typ', p.typ.value]);
        if (id !== null) header.push(['kid', id]);
        const issued = await signCompact(header, snapshot.bytes, handle, c, purpose, p.deny, 1024);
        if (!issued.ok) return issued;
        const final = check(window, p.time);
        return final.ok ? issued : final;
      }, 'signer_failed');
    } catch (e) {
      return err(isRequestSealError(e) && e.kind === 'jose' ? e : joseError('signer_failed', 'crypto'));
    } finally {
      bytes?.fill(0);
      releaseContext(c);
    }
  });
}

/** Construct explicit issuer policies, verify signed JWTs, and issue signed JWTs. */
export const JWT = Object.freeze({
  /** Enroll the claims and key rules for verification under one issuer. */
  policy: makePolicy,
  /** Enroll the claims rules and caller-owned handle used for issuance. */
  signingPolicy: makeSigningPolicy,
  /** Verify the compact JWS and check the authenticated claims. */
  verify,
  /** Validate the claims before signing them into a compact JWT. */
  sign,
});
