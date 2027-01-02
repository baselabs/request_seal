import {snapshotData} from '../brand.ts';
import type {Context} from '../context.ts';
import {isDiscoveryCache, resolveIssuerKeys, type DiscoveryCache} from '../discovery/cache.ts';
import {isDiscoverySource, type DiscoverySource} from '../discovery/source.ts';
import {joseError} from '../errors/types.ts';
import {need} from '../jose/header.ts';
import {err, ok, type Result} from '../result.ts';
import {read, type JwtTimePolicy} from './time.ts';

export type DiscoveryKeys = Readonly<{mode: 'discovery'; cache: DiscoveryCache; source: DiscoverySource; fetch: boolean}>;
export type Validity = Readonly<{notBefore: number; expiresAt: number}>;

/** Admit one caller-configured JWKS and one asymmetric algorithm. */
export function discoverySource(input: unknown, algorithms: readonly string[]): DiscoveryKeys {
  const fields = snapshotData(input, ['mode', 'cache', 'source', 'fetch']);
  need(fields.ok, 'invalid_policy');
  const {mode, cache, source, fetch} = fields.value;
  need(mode === 'discovery' && isDiscoveryCache(cache) && isDiscoverySource(source) && source.type === 'jwks_uri' &&
    typeof fetch === 'boolean' && algorithms.length === 1 && algorithms[0] !== 'HS256' &&
    algorithms[0] !== 'Ed25519', 'invalid_policy');
  return Object.freeze({mode, cache, source, fetch});
}

/** Resolve the protected ID using the existing cache under the JWT deadline. */
export async function discover(entry: DiscoveryKeys, id: string | null, algorithm: string, time: JwtTimePolicy, c: Context) {
  if (id === null) return err(joseError('unknown_key', 'key'));
  const resolved = await resolveIssuerKeys(entry.cache, entry.source, id, {
    algorithms: [{jws: algorithm}], fetch: entry.fetch, context: c,
    clock: () => {
      const clock = read(time);
      return clock.ok ? clock.value : undefined;
    },
  });
  if (resolved.ok) return resolved;
  switch (resolved.error.reason) {
    case 'unknown_key': return err(joseError('unknown_key', 'key'));
    case 'revoked_key': return err(joseError('key_denied', 'key'));
    case 'deadline_exceeded': return err(joseError('deadline_exceeded', 'crypto'));
    default: return err(joseError('key_resolver_failed', 'key'));
  }
}

/** Check the resolved key at the same sample as the final claims check. */
export function checkKey(validity: Validity | undefined, [lower, upper]: readonly [number, number]): Result<number> {
  return validity === undefined || (validity.notBefore <= lower && upper < validity.expiresAt)
    ? ok(upper)
    : err(joseError('unknown_key', 'key'));
}
