import { Custody, JWS, PublicKey, encodeBase64Url, err, isRequestSealError, ok, type Result } from '../../src/index.ts';
import type { AnyKeyHandle } from '../../src/key_handle.ts';
import { publicMetadata, type Jwk } from '../../src/custody/jwk.ts';
import { decoded, resolve } from './wire.ts';
import type { CorpusResources, Surface } from './loader.ts';

function value<T>(result: Result<T>): T {
  if (!result.ok) throw result.error;
  return result.value;
}

function signer(row: unknown): {algorithm: string; key: unknown; protected?: unknown} {
  if (!row || typeof row !== 'object' || !('algorithm' in row) ||
    typeof row.algorithm !== 'string' || !('key' in row)) throw new Error('Invalid JWS fixture row');
  return row as {algorithm: string; key: unknown; protected?: unknown};
}

function bytes(input: unknown, resources: CorpusResources): Uint8Array<ArrayBuffer> {
  const result: unknown = decoded(input, resources);
  if (!(result instanceof Uint8Array)) throw new Error('Invalid JWS fixture bytes');
  return new Uint8Array(result);
}

export function jwsJsonSurface(mode: 'sign' | 'verify'): Surface {
  return async ({inputs, policy}, resources) => {
    const handles: AnyKeyHandle[] = [];
    try {
      const serialization = inputs.serialization;
      if (serialization !== 'flattened' && serialization !== 'general') throw new Error('Invalid JWS serialization fixture');
      async function local(algorithm: string, jwk: unknown) {
        const imported = algorithm === 'Ed25519' ? await Custody.ed25519.local(jwk) : await Custody.local({jws: algorithm}, jwk);
        const key = value<AnyKeyHandle>(imported);
        handles.push(key);
        return key;
      }
      if (mode === 'sign') {
        if (!Array.isArray(inputs.signers) || typeof inputs.detached !== 'boolean') throw new Error('Invalid JWS signer fixtures');
        const signers = [];
        for (const item of inputs.signers) {
          const row = signer(item);
          signers.push({key: await local(row.algorithm, resolve(row.key, resources)),
            protected: {json: bytes(row.protected, resources)}});
        }
        const signed = await JWS.signJson(bytes(inputs.payload, resources), signers, {serialization, detached: inputs.detached});
        return signed.ok ? ok({bytes: new TextEncoder().encode(signed.value)}) : signed;
      }
      if (!Array.isArray(policy?.signatures)) throw new Error('Invalid JWS signature policies');
      const timeout: unknown = decoded(policy.timeout, resources);
      const signatures = [];
      for (const item of policy.signatures) {
        const {algorithm, key: ref} = signer(item);
        const jwk: unknown = resolve(ref, resources);
        const key = algorithm === 'HS256' ? await local(algorithm, jwk) :
          value(await PublicKey.import(publicMetadata(jwk as Jwk)));
        signatures.push({
          algorithms: [algorithm],
          protected: {expected: {}, permitted: ['kid', 'typ', 'cty', 'x5c'], embedded_key: 'refuse'},
          key_resolver: () => ok({algorithm, key}),
        });
      }
      const config = serialization === 'flattened' ? {...signatures[0], timeout} : {timeout, signatures};
      const options = {
        serialization,
        ...(Object.hasOwn(inputs, 'detached_payload') ? {detachedPayload: bytes(inputs.detached_payload, resources)} : {}),
      };
      const checked = await JWS.verifyJson(bytes(inputs.token, resources), config, options);
      return checked.ok ? ok({valid: true, facts: {payload: {b64: encodeBase64Url(checked.value.payload)}}}) : checked;
    } catch (error) {
      return isRequestSealError(error) ? err(error) : {ok: false, loaderReason: 'invalid_manifest'};
    } finally {
      for (const handle of handles.reverse()) await handle.release();
    }
  };
}
