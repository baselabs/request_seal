import {
  Custody, DenySet, Gate, Message, Replay, buildSignatureBase, createClaim, createKeyHandle,
  createMemoryStore, encodeBase64Url, err, isRequestSealError, ok, withDeadline,
  type KeyHandle, type Result,
} from '../../src/index.ts';
import type {Surface} from './loader.ts';
import {decoded, resolve} from './wire.ts';

function value<T>(result: Result<T>): T {
  if (!result.ok) throw result.error;
  return result.value;
}

export function custodySurface(name: string): Surface {
  return async ({inputs}, resources) => {
    const handles: KeyHandle[] = [];
    try {
      const i = decoded(inputs, resources), context = value(withDeadline());
      if (name === 'custody.admission_commitment/v1') {
        const namespace = new TextEncoder().encode('corpus');
        const request = value(await Message.request(i.method, i.url, [], null));
        const store = value(createMemoryStore({maxEntries: 2}));
        if (i.spent_key) {
          const claim = value(createClaim({namespace, key: i.spent_key, retainUntil: i.not_after + 1}));
          if (value(await Replay.claim(store, claim, context)) !== 'claimed') throw new Error('Initial claim refused');
        }
        const commitment = value(await Gate.commitment(request, `(${i.identifiers.join(' ')})`));
        const base = value(buildSignatureBase(request, i.signature_input));
        const checked = await Gate.check(new Uint8Array(base), {
          algorithm: 'ed25519',
          port: () => ok({decision: 'corpus', commitment: i.approved, notAfter: i.not_after}),
          once: {store, namespace}, requiredComponents: i.identifiers, maxLifetime: 30,
          clock: () => i.now, skew: 0, tag: 'corpus',
        }, context);
        return checked.ok ? ok({facts: {commitment: {b64: encodeBase64Url(commitment)}}}) : checked;
      }
      if (name === 'custody.mac/v1') {
        const handle = value(await Custody.local('hmac-sha256', {hmac: i.key}, {capabilities: ['mac']}));
        handles.push(handle);
        const tag = await handle.mac(i.label, i.fields, context);
        return tag.ok ? ok({facts: {tag: {b64: encodeBase64Url(tag.value)}}}) : tag;
      }
      if (name === 'custody.seed_check/v1') {
        const deny = value(DenySet.create(i.deny));
        const jwk = resolve(inputs.jwk, resources);
        const handle = value(await Custody.local('ed25519', jwk, {deny, expectedThumbprint: i.expected_thumbprint}));
        handles.push(handle);
        const key = value(await handle.publicKey(context));
        const thumbprint = await key.thumbprint();
        return thumbprint.ok ? ok({facts: {thumbprint: thumbprint.value}}) : thumbprint;
      }
      if (name === 'custody.purpose/v1') {
        const pem = new TextDecoder().decode(value(resources.read(i.key_file)));
        const inner = value(await Custody.local('ed25519', pem, {issuedFor: i.issued_for}));
        handles.push(inner);
        const handle = value(createKeyHandle('ed25519', {
          sign: (algorithm, data, c, request) => inner.sign(algorithm, data, c, request),
          verify: (algorithm, signature, data, c, request) => inner.verify(algorithm, signature, data, c, request),
          publicKey: c => inner.publicKey(c),
          identity: c => inner.identity(c),
          unwrap: (algorithm, wrapped, c, options) => inner.unwrap(algorithm, wrapped, c, options),
          release: async () => ok(true as const),
          binding: async c => {
            const key = await inner.publicKey(c);
            return key.ok ? ok({algorithm: inner.algorithm, issuedFor: inner.issuedFor, publicKey: key.value}) : key;
          },
        }, undefined, {issuedFor: i.handle_purpose}));
        handles.push(handle);
        if (handle.operationFamily !== i.operation_family) throw new Error('Invalid operation family');
        const options = {operation: i.operation, ...(Object.hasOwn(inputs, 'required') ? {issuedFor: i.required} : {})};
        const signature = await handle.sign('ed25519', i.message, context, options);
        return signature.ok ? ok({facts: {signature: {b64: encodeBase64Url(signature.value)}}}) : signature;
      }
      return {ok: false, loaderReason: 'invalid_manifest'};
    } catch (error) {
      return isRequestSealError(error) ? err(error) : {ok: false, loaderReason: 'invalid_manifest'};
    } finally {
      for (const handle of handles.reverse()) await handle.release();
    }
  };
}
