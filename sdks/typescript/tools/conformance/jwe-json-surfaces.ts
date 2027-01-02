import { Custody, JWE, decodeBase64Url, encodeBase64Url, err, isRequestSealError, ok, type Result } from '../../src/index.ts';
import { decoded, resolve } from './wire.ts';
import type { CorpusResources, Surface } from './loader.ts';

function value<T>(result: Result<T>): T {
  if (!result.ok) throw result.error;
  return result.value;
}

function bytes(input: unknown, resources: CorpusResources): Uint8Array<ArrayBuffer> {
  const result: unknown = decoded(input, resources);
  if (!(result instanceof Uint8Array)) throw new Error('Invalid JWE fixture bytes');
  return new Uint8Array(result);
}

function tokenText(input: unknown, mutation: unknown, resources: CorpusResources): string {
  const token = resolve(input, resources) as Record<string, unknown>;
  if (mutation === 'protected') {
    const header = JSON.parse(new TextDecoder().decode(value(decodeBase64Url(token.protected))));
    return JSON.stringify({...token, protected: encodeBase64Url(new TextEncoder().encode(JSON.stringify({...header, kid: header.kid + '-changed'})))});
  }
  if (mutation === 'aad' || mutation === 'ciphertext' || mutation === 'tag') {
    const content = value(decodeBase64Url(token[mutation]));
    content[0] = content[0]! ^ 1;
    return JSON.stringify({...token, [mutation]: encodeBase64Url(content)});
  }
  return JSON.stringify(token);
}

export function jweJsonSurface(produce: boolean): Surface {
  return async ({inputs, policy}, resources) => {
    const serialization = inputs.serialization, algorithm = policy?.algorithm, enc = policy?.encryption;
    if ((serialization !== 'flattened' && serialization !== 'general') || typeof algorithm !== 'string' || typeof enc !== 'string')
      return {ok: false, loaderReason: 'invalid_manifest'};
    try {
      const key = value(await Custody.local({jwe: algorithm}, resolve(policy?.key, resources)));
      try {
        const aad = Object.hasOwn(inputs, 'aad') ? bytes(inputs.aad, resources) : undefined;
        const opts = {serialization};
        const wire = produce ? await JWE.encryptJson([['alg', algorithm], ['enc', enc]], bytes(inputs.payload, resources),
          [{key}], {...opts, ...(aad ? {aad} : {})}) : ok(tokenText(inputs.token, inputs.mutation, resources));
        if (!wire.ok) return wire;
        const opened = await JWE.decryptJson(wire.value, {
          algorithms: [algorithm], encryption: [enc], max_plaintext: 1048576,
          timeout: 30000, resolve_timeout: 10000, unwrap_timeout: 10000,
          protected: {expected: {}, permitted: ['kid']}, key_resolver: () => ok({algorithm, key}),
        }, {
          ...opts,
          ...(serialization === 'general' ? {recipient: decoded(inputs.recipient, resources)} : {}),
          ...(inputs.placement === 'pinned_unprotected' ? {keyManagement: 'pinnedUnprotected', recipientAlgorithm: algorithm} : {}),
          ...(aad ? {aad: {exact: aad}} : {}),
        });
        return opened.ok ? ok({valid: true, facts: {
          payload: {b64: encodeBase64Url(opened.value.plaintext)},
          aad: {b64: encodeBase64Url(opened.value.aad ?? new Uint8Array())},
        }}) : opened;
      } finally {
        await key.release();
      }
    } catch (error) {
      return isRequestSealError(error) ? err(error) : {ok: false, loaderReason: 'invalid_manifest'};
    }
  };
}
