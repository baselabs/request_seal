<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Exchange a Bounded Authority decision

Use the decision profiles to send an authenticated request and check that the signed
response answers that exact request. The server verifies the request with a trusted
client key, spends its nonce, and signs the response against the verified request
message. The client links its original signed request when it verifies the reply.
The server binds the tenant named in the signed path to the verified principal.

This program runs both sides over loopback HTTP. It models a TLS proxy with a pinned
loopback peer that supplies the public origin. In deployment, configure your actual
TLS listener or trusted proxy and load the signing handles and trusted keys from your
key store. The [profile reference](../reference/profiles.md#bounded-authority) describes the covered fields.

```ts
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request, type IncomingMessage, type ServerResponse } from "node:http";
import {
  AuthorityPolicy, AuthorityResponsePolicy, Custody, Message, createMemoryStore, ok,
  serializeVerification, signAuthorityRequest, signAuthorityResponse, verifyAuthorityResponse, type Result,
} from "@request-seal/core";
import { capture, PathScope, requestScope, scopeRequest, verifyRequest } from "@request-seal/core/node-http";

function must<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}

const origin = "https://authority.example.test";
const version = "2026-11-26";
const installation = "00000000-0000-4000-8000-000000000001";
const now = () => Math.floor(Date.now() / 1000);
const freshness = { clock: now, skew: 5 };
const clientSigner = must(await Custody.generate("ed25519"));
const serverSigner = must(await Custody.generate("ed25519"));
const clientKey = must(await clientSigner.publicKey());
const serverKey = must(await serverSigner.publicKey());
const requestPolicy = must(AuthorityPolicy.create({
  origin, freshness, testKeys: "reject",
  keyResolver: ({ keyid }) => ok(keyid === "client" ? { key: clientKey, principal: "requester" } : null),
  replay: {
    scope: "principal", identifier: "nonce", encoding: "framed",
    namespace: new TextEncoder().encode("decisions"),
    store: must(createMemoryStore({ maxEntries: 32 })), timeoutMs: 1000,
  },
}));
const responsePolicy = must(AuthorityResponsePolicy.create({
  freshness, testKeys: "reject",
  keyResolver: ({ keyid }) => ok(keyid === "server" ? { key: serverKey, principal: "decision-service" } : null),
}));
const assignedTenants = new Map([["requester", installation]]);
const pathScope = must(PathScope.create({
  template: "/tenants/:tenant/decisions", tenant: "tenant", validator: "uuid",
  principalTenant(principal) {
    if (principal === "unattributed" || !("value" in principal)) throw new Error("principal unavailable");
    const tenant = assignedTenants.get(principal.value);
    if (tenant === undefined) throw new Error("tenant unassigned");
    return ok(tenant);
  },
}));

async function serve(incoming: IncomingMessage, outgoing: ServerResponse) {
  const result = await verifyRequest(incoming, requestPolicy, { label: "ba-authority" });
  if (!result.ok) { outgoing.statusCode = 401; outgoing.end(); return; }
  const scoped = await scopeRequest(incoming, pathScope);
  if (!scoped.ok) { outgoing.statusCode = 403; outgoing.end(); return; }
  const admitted = result.value;
  const { tenant } = must(requestScope(incoming));
  // Apply your authorization and check any grant and proof before making the decision.
  const response = must(await Message.response(202, [["content-type", "application/vnd.api+json"]],
    '{"data":[]}', { request: admitted.message }));
  const signed = must(await signAuthorityResponse(response, {
    keyid: "server", version, requestId: "req_abcdefghijklmnopqrstuvwxyz",
    location: "/api/operations/decision-1", retryAfter: 2,
    provenance: {
      operation: "decisions.create", tenant, consumerIdentity: installation,
      consumerCredential: installation, build: "a".repeat(40), contract: "current-v1.0.0",
    },
  }, serverSigner));
  outgoing.statusCode = signed.status!;
  for (const field of signed.fields) outgoing.setHeader(field.name, Buffer.from(field.value).toString("latin1"));
  outgoing.end(signed.body.bytes);
}

const server = createServer((incoming, outgoing) => {
  void serve(incoming, outgoing).catch(() => { outgoing.statusCode = 500; outgoing.end(); });
});
const registration = must(capture(server, { trustedProxies: { peers: ["127.0.0.1/32"], field: "forwarded" } }));
server.listen(0, "127.0.0.1");
await once(server, "listening");
const listener = server.address();
assert.ok(listener && typeof listener === "object");

try {
  const unsigned = must(await Message.request("POST", origin + "/tenants/" + installation + "/decisions?",
    [["content-type", "application/json"]], '{"operation":"check"}'));
  const signed = must(await signAuthorityRequest(unsigned, {
    origin, version, keyid: "client", installation: installation + ".1", idempotencyKey: "decision-1", grant: null,
  }, clientSigner));
  const headers = signed.fields.flatMap(field => [field.name, Buffer.from(field.value).toString("latin1")]);
  headers.push("Host", "proxy.internal", "Forwarded", "proto=https;host=authority.example.test",
    "Content-Length", String(signed.body.bytes?.length ?? 0));
  const incoming = await new Promise<IncomingMessage>((resolve, reject) => {
    const outgoing = request({
      hostname: "127.0.0.1", port: listener.port, method: signed.method!, path: signed.rawTarget!, headers, agent: false,
    }, resolve);
    outgoing.on("error", reject);
    outgoing.end(signed.body.bytes);
  });
  const bytes: Buffer[] = [];
  for await (const chunk of incoming) bytes.push(Buffer.from(chunk));
  assert.equal(incoming.statusCode, 202);
  const fields: [string, string][] = [];
  for (let i = 0; i < incoming.rawHeaders.length; i += 2)
    fields.push([incoming.rawHeaders[i]!, incoming.rawHeaders[i + 1]!]);
  const response = must(await Message.response(incoming.statusCode, fields, Buffer.concat(bytes), { request: signed }));
  const verified = must(await verifyAuthorityResponse(response, responsePolicy));
  assert.equal(Reflect.get(verified.profile, "tenant"), installation);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(must(serializeVerification(verified)))).principal,
    { kind: ["baselabs", "authority_response_principal"], value: "decision-service" });
} finally {
  must(registration.close());
  await new Promise<void>(resolve => server.close(() => resolve()));
  await clientSigner.release();
  await serverSigner.release();
}
```

Use the status and bytes from the verified response. Its principal is the identity
your resolver attached to the responding key. Authorization and the interpretation
of a grant remain with the application.
