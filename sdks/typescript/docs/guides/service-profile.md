<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign a Bounded Authority management request

Use the service profile to authenticate a management call between a TypeScript
client and a service that admits the same [Bounded Authority profiles](../reference/profiles.md).
The client supplies the operation's idempotency key and an Ed25519 signing handle.
The receiver selects the trusted public key and assigns its principal.

The following program sends a signed POST and rejects a copy of the request.
It runs over local HTTP to demonstrate the connection behind a TLS proxy.
The server trusts only the loopback peer for its forwarded public origin.
Deploy with the trust settings for your actual TLS ingress.

```ts
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request } from "node:http";
import {
  Custody, Message, ServicePolicy, createMemoryStore, ok, signServiceRequest, type Result,
} from "@request-seal/core";
import { capture, verifyRequest } from "@request-seal/core/node-http";

function must<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}

const origin = "https://management.example.test";
const signer = must(await Custody.generate("ed25519"));
const trusted = must(await signer.publicKey());
const keyid = "manager-1";
const policy = must(ServicePolicy.create({
  origin,
  keyResolver: ({ keyid: selected }) => ok(selected === keyid ? { key: trusted, principal: "operator" } : null),
  freshness: { clock: () => Math.floor(Date.now() / 1000), skew: 5 },
  testKeys: "reject",
  replay: {
    scope: "principal", identifier: "nonce", encoding: "framed",
    namespace: new TextEncoder().encode("management"),
    store: must(createMemoryStore({ maxEntries: 32 })), timeoutMs: 1000,
  },
}));

const server = createServer((incoming, outgoing) => {
  void verifyRequest(incoming, policy, { label: "ba-management" }).then(result => {
    outgoing.statusCode = result.ok && result.value.verification.principal !== "unattributed" ? 204 : 401;
    outgoing.end();
  }, () => { outgoing.statusCode = 500; outgoing.end(); });
});
const registration = must(capture(server, { trustedProxies: { peers: ["127.0.0.1/32"], field: "forwarded" } }));
server.listen(0, "127.0.0.1");
await once(server, "listening");
const listener = server.address();
assert.ok(listener && typeof listener === "object");

try {
  const message = must(await Message.request("POST", origin + "/api/management/platform/principals",
    [["content-type", "application/json"]], '{"role":"operator"}'));
  const signed = must(await signServiceRequest(message, { origin, keyid, idempotencyKey: "create-operator-1" }, signer));
  const headers = signed.fields.flatMap(field => [field.name, Buffer.from(field.value).toString("latin1")]);
  headers.push("Host", "proxy.internal", "Forwarded", "proto=https;host=management.example.test",
    "Content-Length", String(signed.body.bytes?.length ?? 0));

  const send = () => new Promise<number>((resolve, reject) => {
    const outgoing = request({
      hostname: "127.0.0.1", port: listener.port, method: signed.method!, path: signed.rawTarget!, headers, agent: false,
    }, response => {
      response.on("error", reject);
      response.resume();
      response.on("end", () => resolve(response.statusCode!));
    });
    outgoing.on("error", reject);
    outgoing.end(signed.body.bytes);
  });
  assert.equal(await send(), 204);
  assert.equal(await send(), 401);
} finally {
  must(registration.close());
  await new Promise<void>(resolve => server.close(() => resolve()));
  await signer.release();
}
```

Generate a fresh signature for a retry. Keep the original idempotency key when
retrying the same operation and use [stored responses](stored-responses.md) to
return its previous answer. Share a replay store with Elixir instances by using
the same namespace, scope, identifier, and encoding on both sides.

For a management route that names a tenant, [bind it from the signed path](node-http.md#bind-the-tenant-from-the-signed-path)
after verification.
