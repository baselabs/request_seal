import {once} from 'node:events';
import {createServer, request, type IncomingMessage} from 'node:http';
import {
  Custody, Message, Policy, encodeBase64Url, err, isRequestSealError, ok, sign, type Result,
} from '../../src/index.ts';
import {PathScope, captureRequest, requestScope, scopeRequest, verifyRequest} from '../../src/adapters/node-http/index.ts';
import type {Surface, SurfaceResult} from './loader.ts';
import {decoded} from './wire.ts';

function value<T>(result: Result<T>): T {
  if (!result.ok) throw result.error;
  return result.value;
}

export const signedPath: Surface = async (manifest, resources) => {
  if (Object.keys(manifest.inputs).sort().join() !== 'body,capture,components,headers,principal_tenant,target,template')
    return {ok: false, loaderReason: 'invalid_manifest'};
  const i = decoded(manifest.inputs, resources);
  const target = Buffer.from(i.target).toString('latin1');
  const body = i.body === null ? '' : JSON.stringify(i.body);
  if (typeof body !== 'string') return {ok: false, loaderReason: 'invalid_manifest'};
  const method = body.length > 0 ? 'POST' : 'GET';
  const signer = await Custody.generate('ed25519');
  if (!signer.ok) return signer;
  let serve: (req: IncomingMessage) => Promise<SurfaceResult>;
  let observed: SurfaceResult | undefined;
  let problem: unknown;
  const server = createServer((req, response) => {
    void serve(req).then(
      result => {observed = result; response.writeHead(204).end();},
      error => {problem = error; response.writeHead(500).end();},
    );
  });

  try {
    const key = value(await signer.value.publicKey());
    const policy = value(Policy.create({
      algorithms: ['ed25519'], components: i.components, keyResolver: () => ok({algorithm: 'ed25519', key}),
      freshness: 'not_evaluated', content: 'not_required', replay: 'not_required',
    }));
    const tenant = Buffer.from(i.principal_tenant).toString('latin1');
    const scope = value(PathScope.create({template: i.template, tenant: i.capture, principalTenant: () => ok(tenant)}));
    serve = async req => {
      // Early capture/verification failures cannot pass as scope refusals.
      const capture = await captureRequest(req, {maxBytes: 1024});
      if (!capture.ok) return {ok: false, loaderReason: 'invalid_manifest'};
      const verified = await verifyRequest(req, policy, {label: 'sig'});
      if (!verified.ok || verified.value.message.rawTarget !== target)
        return {ok: false, loaderReason: 'invalid_manifest'};
      // The reference runner adds these headers after verification.
      for (const [name, bytes] of i.headers as [string, Uint8Array][]) req.headers[name] = Buffer.from(bytes).toString('latin1');
      const binding = await scopeRequest(req, scope);
      const retained = requestScope(req);
      if (!binding.ok) return !retained.ok && retained.error.reason === binding.error.reason
        ? binding : {ok: false, loaderReason: 'invalid_manifest'};
      if (!retained.ok || retained.value.tenant !== binding.value.tenant)
        return {ok: false, loaderReason: 'invalid_manifest'};
      return ok({facts: {tenant: {b64: encodeBase64Url(new TextEncoder().encode(binding.value.tenant))}}});
    };
    const listening = once(server, 'listening');
    server.listen(0, '127.0.0.1');
    await listening;
    const address = server.address();
    if (!address || typeof address === 'string') return {ok: false, loaderReason: 'invalid_manifest'};
    const authority = `127.0.0.1:${address.port}`;
    const fields = method === 'POST' ? [['content-type', 'application/json']] : [];
    const message = value(await Message.request(method, `http://${authority}${target}`, fields, body));
    const signed = value(await sign(message, {label: 'sig', algorithm: 'ed25519', components: i.components, expiresIn: 60}, signer.value));
    const bytes = signed.body.bytes!;
    const headers = [
      'Host', authority,
      ...signed.fields.flatMap(field => [field.name, Buffer.from(field.value).toString('latin1')]),
      ...(method === 'POST' ? ['Content-Length', String(bytes.length)] : []),
    ];
    const status = await new Promise<number | undefined>((resolve, reject) => {
      const outgoing = request({hostname: '127.0.0.1', port: address.port, path: target, method, headers, agent: false, setHost: false}, response => {
        response.on('error', reject);
        response.resume();
        response.on('end', () => resolve(response.statusCode));
      });
      outgoing.setTimeout(5000, () => outgoing.destroy(new Error('Signed-path request timed out')));
      outgoing.on('error', reject);
      outgoing.end(bytes);
    });
    if (problem !== undefined) throw problem;
    return status === 204 && observed ? observed : {ok: false, loaderReason: 'invalid_manifest'};
  } catch (error) {
    return isRequestSealError(error) ? err(error) : {ok: false, loaderReason: 'invalid_manifest'};
  } finally {
    if (server.listening) {
      server.closeAllConnections();
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
    await signer.value.release();
  }
};
