import {snapshotData} from '../brand.ts';
import type {Context} from '../context.ts';
import {coreError, joseError} from '../errors/types.ts';
import {Fingerprint} from '../fingerprint.ts';
import {need} from '../jose/header.ts';
import {boundedReplayBytes, createClaim, retainUntil} from '../replay/claim.ts';
import {claim, isReplayStore, storeOperation} from '../replay/store.ts';
import type {ReplayClaim, ReplayStore} from '../replay-port.ts';
import {err, type Result} from '../result.ts';
import {encodeUtf8} from '../runtime.ts';

const domain = 'request-seal jwt replay v1';
const maxSkew = 300;

export type ReplayPolicy = Readonly<{namespace: Uint8Array; store: ReplayStore}>;

/** Snapshot the replay enrollment before verification can use it. */
export function replayPolicy(input: unknown): ReplayPolicy | null {
  if (input === 'not_required' || input === 'required') return null;
  const fields = snapshotData(input, ['mode', 'namespace', 'store']);
  need(fields.ok, 'invalid_policy');
  const {mode, namespace, store} = fields.value;
  need(mode === 'claim' && boundedReplayBytes(namespace) && isReplayStore(store), 'invalid_policy');
  const copy = new Uint8Array(namespace);
  need(boundedReplayBytes(copy), 'invalid_policy');
  return {namespace: copy, store};
}

/** Derive the exclusive hold and commitment before dispatching the claim. */
export async function prepare(policy: ReplayPolicy, issuer: string, jti: string, exp: number): Promise<Result<ReplayClaim>> {
  const retain = retainUntil({created: null, expires: exp, maxAge: null, skew: maxSkew});
  if (!retain.ok) return retain;
  const key = await Fingerprint.digest(domain, [encodeUtf8(issuer), encodeUtf8(jti)]);
  return key.ok
    ? createClaim({namespace: policy.namespace, key: key.value, retainUntil: retain.value})
    : err(joseError('invalid_signature', 'crypto'));
}

/** Keep the final sample under the replay deadline after dispatch. */
export function finish<T>(store: ReplayStore, request: ReplayClaim, c: Context, check: () => Result<T>): Promise<Result<T>> {
  return storeOperation(c, async () => {
    const spent = await claim(store, request, c);
    if (!spent.ok) return spent;
    return spent.value === 'claimed' ? check() : err(coreError('replayed', 'replay'));
  });
}
